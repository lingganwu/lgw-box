#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
lgw-box Lightweight HTTPS Web Panel for sing-box
- Zero third-party dependencies (Python 3 Standard Library only)
- PBKDF2-HMAC-SHA256 auth + HttpOnly/Secure signed cookies + CSRF & brute-force protection
- SSL certificate replacement (Upload file / Paste PEM / Server file path; applies by restarting the panel process — hot-reloading the live SSLContext deadlocks the accept loop, so it is never done)
- Built-in Novice Guide (Protocol recommendations & Domain vs. No-Domain advice)
- Full read/write compatibility with CLI (`lgw`) fragment configs
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import hmac
import http.cookies
import ipaddress
import json
import os
import platform
import re
import secrets
import shutil
import socket
import ssl
import subprocess
import sys
import tarfile
import tempfile
import threading
import time
import urllib.parse
import urllib.request
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

AGENT_BASE = Path(os.environ.get("VA_BASE_DIR", "/etc/lgw-box"))
SB_DIR = AGENT_BASE / "sing-box"
SB_BIN = SB_DIR / "sing-box"
SB_WORK_DIR = SB_DIR / "conf"
SB_FRAG_DIR = SB_WORK_DIR / "config"
SB_RUNTIME_JSON = SB_WORK_DIR / "config.json"

PANEL_DIR = AGENT_BASE / "panel"
AUTH_FILE = PANEL_DIR / "auth.json"
CERT_FILE = PANEL_DIR / "cert.pem"
KEY_FILE = PANEL_DIR / "key.pem"
CERT_META_FILE = PANEL_DIR / "cert_meta.json"

SESSION_TTL = 86400
LOGIN_WINDOW = 900  # Poke 评审（T20261129-033 续）：登录锁定由 5 分钟延长到 15 分钟
LOGIN_MAX_RETRY = 5
USER_NAME_RE = re.compile(r"^[A-Za-z0-9_.\-]{1,64}$")  # 第四批④：与改管理员用户名处统一，允许连字符和点，上限 64 位

_login_fails = {}
_pbk_cache = {}
ACTIVE_SSL_CTX = None

# 并发与限流（#62/#63/#17）
_CONFIG_LOCK = threading.RLock()  # 包住“改分片 + merge + restart”，防连点两次写坏配置
_LOGIN_LOCK = threading.Lock()  # 包住 _login_fails 读改写与全局令牌桶
_GLOBAL_LOGIN_BUCKET = {"tokens": 30.0, "updated": time.time()}
_GLOBAL_LOGIN_BUCKET_MAX = 30.0
_GLOBAL_LOGIN_BUCKET_REFILL = 0.5  # 每秒回填 0.5 个令牌 ≈ 全站每分钟 30 次登录尝试

AUDIT_LOG = PANEL_DIR / "audit.log"
AUDIT_LOG_MAX_BYTES = 1024 * 1024
AUDIT_LOG_KEEP = 3


def _rotate_audit_log():
    """审计日志轮转：超过 1MB 时依次后移，最多保留 3 个旧文件。"""
    try:
        if not AUDIT_LOG.is_file() or AUDIT_LOG.stat().st_size <= AUDIT_LOG_MAX_BYTES:
            return
        for i in range(AUDIT_LOG_KEEP, 0, -1):
            old = PANEL_DIR / f"audit.log.{i}"
            src = AUDIT_LOG if i == 1 else PANEL_DIR / f"audit.log.{i - 1}"
            if src.is_file():
                if old.is_file():
                    old.unlink()
                src.rename(old)
    except Exception:
        pass


def audit_log(event: str, detail: str = "", ip: str = ""):
    """写审计日志：登录、建节点、删用户、改证书、切模式等关键操作。"""
    try:
        PANEL_DIR.mkdir(parents=True, exist_ok=True)
        _rotate_audit_log()
        ts = datetime.now(timezone.utc).astimezone().strftime("%Y-%m-%d %H:%M:%S")
        with AUDIT_LOG.open("a", encoding="utf-8") as f:
            f.write(f"{ts} | {ip or '-'} | {event} | {detail}\n")
        os.chmod(AUDIT_LOG, 0o600)
    except Exception:
        pass


def _global_login_allowed() -> bool:
    """全局登录令牌桶：全站每分钟最多约 30 次登录尝试，防分布式低频撞库拖垮面板。"""
    with _LOGIN_LOCK:
        now = time.time()
        elapsed = now - _GLOBAL_LOGIN_BUCKET["updated"]
        _GLOBAL_LOGIN_BUCKET["tokens"] = min(
            _GLOBAL_LOGIN_BUCKET_MAX,
            _GLOBAL_LOGIN_BUCKET["tokens"] + elapsed * _GLOBAL_LOGIN_BUCKET_REFILL,
        )
        _GLOBAL_LOGIN_BUCKET["updated"] = now
        if _GLOBAL_LOGIN_BUCKET["tokens"] < 1.0:
            return False
        _GLOBAL_LOGIN_BUCKET["tokens"] -= 1.0
        return True

PROTO_SUFFIX_MAP = {
    "02_VLESS_TCP_inbounds.json": ("vless", "VLESS_TLS_Vision", True),
    "04_trojan_TCP_inbounds.json": ("trojan", "Trojan_TLS", False),
    "06_hysteria2_inbounds.json": ("hysteria2", "Hysteria2", False),
    "07_VLESS_vision_reality_inbounds.json": ("vless", "Reality_Vision", True),
    "08_shadowsocks_inbounds.json": ("shadowsocks", "Shadowsocks_2022", False),
    "09_tuic_inbounds.json": ("tuic", "TUIC_v5", False),
    "13_anytls_inbounds.json": ("anytls", "AnyTLS", False),
    # 第三批（协议扩展）：VMess、SS 经典、VLESS+WS、Naive、ShadowTLS
    "14_vmess_inbounds.json": ("vmess", "VMess", False),
    "15_shadowsocks_classic_inbounds.json": ("shadowsocks", "Shadowsocks_Classic", False),
    "16_vless_ws_inbounds.json": ("vless", "VLESS_WS", False),
    "17_naive_inbounds.json": ("naive", "Naive", False),
    "18_shadowtls_inbounds.json": ("shadowtls", "ShadowTLS", False),
}

# Shadowsocks 2022：2022-blake3-aes-128-gcm 的密钥必须是精确 16 字节 base64
# （32 字节是 256-gcm 的长度；给 128-gcm 喂 32 字节密钥 sing-box 会拒绝启动，
#  见 tunnelhq 实测：invalid key length for 2022-blake3-aes-128-gcm, expecting 16 bytes）
SS2022_METHOD = "2022-blake3-aes-128-gcm"
SS2022_KEY_BYTES = 16
# 第三批：SS 经典默认加密方法（AEAD，客户端通用）；ShadowTLS 内层 SS 与客户端
# detour 出站共用该方法。ShadowTLS 分片含两个入站：外层 shadowtls（detour 到内层）
# 与仅监听 127.0.0.1 的内层 SS（标签 _SHADOWTLS_INNER_TAG，面板节点收集/总览要跳过它，
# 它不是可直接用的节点）；客户端外层出站标签前缀 _SHADOWTLS_TRANSPORT_PREFIX + 用户名。
SS_CLASSIC_METHOD = "aes-128-gcm"
_SHADOWTLS_INNER_TAG = "ShadowTLS-SS"
_SHADOWTLS_TRANSPORT_PREFIX = "ShadowTLS-t-"


def _new_ss2022_key() -> str:
    return base64.b64encode(secrets.token_bytes(SS2022_KEY_BYTES)).decode()


def _is_ss2022_key(s: str) -> bool:
    try:
        raw = base64.b64decode(str(s) + "=" * (-len(str(s)) % 4), validate=False)
        return len(raw) == SS2022_KEY_BYTES
    except Exception:
        return False


def _strip_proto_suffix(name: str, suffix: str) -> str:
    """去协议后缀取用户名基名（第六批①）：用户名形如 phone-1-Trojan_TLS，
    协议后缀由分片文件名定（PROTO_SUFFIX_MAP）。只去掉尾部 -<suffix>，保留
    连字符基名（phone-1）；名字不以该后缀结尾时原样返回。绝不用首段截取
    split("-", 1)[0]——它会把 phone-1/phone-2/phone-10 全压成 phone，导致
    删用户、部署新协议、SS2022 重部署时同名混同、误删。"""
    n = name or ""
    if suffix and n.endswith("-" + suffix):
        stripped = n[: -len(suffix) - 1]
        return stripped if stripped else n
    # M3 兼容：旧 CLI 写的无下划线后缀 -Shadowsocks2022 也要能剥掉（新后缀统一 Shadowsocks_2022）
    if suffix == "Shadowsocks_2022" and n.endswith("-Shadowsocks2022"):
        stripped = n[: -len("Shadowsocks2022") - 1]
        return stripped if stripped else n
    return n


class ReusableHTTPSServer(ThreadingHTTPServer):
    allow_reuse_address = True
    daemon_threads = True
    request_queue_size = 32
    MAX_CONCURRENT = 20  # 最多同时处理 20 个请求，超出的在 accept 循环排队
    TLS_HANDSHAKE_TIMEOUT = 5  # 每连接 TLS 握手超时（秒）；超时只关这一个连接（L6：10s 时 25 个裸连接会拖慢合法请求，降到 5s）
    tls_context = None  # HTTPS 时由 main() 填入；为 None 则走明文 HTTP

    def __init__(self, *args, **kwargs):
        self._sem = threading.Semaphore(self.MAX_CONCURRENT)
        super().__init__(*args, **kwargs)

    def process_request(self, request, client_address):
        # 先拿信号量再起线程：满 20 并发时 accept 循环阻塞，不再无限制起线程
        self._sem.acquire()
        try:
            super().process_request(request, client_address)
        except Exception:
            self._sem.release()
            raise

    def process_request_thread(self, request, client_address):
        try:
            # TLS 握手在这里做（每连接自己的线程），不在 accept 循环里做：
            # 监听 socket 保持明文 TCP，accept() 只接连接不握手；一个只连 TCP
            # 不握手的半开连接（扫描器）最多堵住它自己的线程 10 秒（握手超时），
            # 不会堵住整个面板（2026-11-30 D4 实测：半开连接堵住 accept 致面板挂死）。
            # 握手失败直接关连接，不进 handler；信号量由外层 finally 释放。
            ctx = getattr(self, "tls_context", None)
            if ctx is not None:
                try:
                    request.settimeout(self.TLS_HANDSHAKE_TIMEOUT)
                    request = ctx.wrap_socket(request, server_side=True)
                    request.settimeout(None)
                except Exception:
                    try:
                        request.close()
                    except Exception:
                        pass
                    return
            super().process_request_thread(request, client_address)
        finally:
            self._sem.release()


def find_sb_bin() -> str:
    if SB_BIN.is_file() and os.access(SB_BIN, os.X_OK):
        return str(SB_BIN)
    return shutil.which("sing-box") or str(SB_BIN)


def uuid_v4() -> str:
    b = bytearray(secrets.token_bytes(16))
    b[6] = (b[6] & 0x0F) | 0x40
    b[8] = (b[8] & 0x3F) | 0x80
    h = b.hex()
    return f"{h[0:8]}-{h[8:12]}-{h[12:16]}-{h[16:20]}-{h[20:32]}"


def parse_int(val, default: int, min_v: int, max_v: int, name: str) -> tuple[bool, int, str]:
    if val is None or str(val).strip() == "":
        return True, default, ""
    try:
        n = int(str(val).strip())
    except ValueError:
        return False, 0, f"{name}必须是整数"
    if not (min_v <= n <= max_v):
        return False, 0, f"{name}需在 {min_v} ~ {max_v} 之间"
    return True, n, ""


def get_public_ip() -> str:
    PANEL_DIR.mkdir(parents=True, exist_ok=True)
    cache = PANEL_DIR / "public_ip.cache"
    if cache.is_file() and time.time() - cache.stat().st_mtime < 3600:
        val = cache.read_text(encoding="utf-8").strip()
        if val:
            return val
    for cmd in (
        ["curl", "-s", "-4", "-m", "3", "https://api.ipify.org"],
        ["curl", "-s", "-4", "-m", "3", "http://www.cloudflare.com/cdn-cgi/trace"],
        ["curl", "-s", "-6", "-m", "3", "https://api64.ipify.org"],
    ):
        try:
            out = subprocess.check_output(cmd, stderr=subprocess.DEVNULL).decode().strip()
            if "ip=" in out:
                for ln in out.splitlines():
                    if ln.startswith("ip="):
                        out = ln.split("=", 1)[1].strip()
                        break
            if out and len(out) < 64 and "<" not in out:
                cache.write_text(out, encoding="utf-8")
                return out
        except Exception:
            continue
    return "YOUR_SERVER_IP"


def public_ip_last_ok() -> float | None:
    """公网 IP 最近一次成功获取的时间（总监 P0-2A：缺重试按钮与最近成功同步时间戳）。
    get_public_ip 成功时写 public_ip.cache，缓存文件 mtime 即最近成功时间；
    从未成功过返回 None。"""
    try:
        cache = PANEL_DIR / "public_ip.cache"
        if cache.is_file() and cache.read_text(encoding="utf-8").strip():
            return cache.stat().st_mtime
    except Exception:
        pass
    return None


def pbkdf2_hash(password: str, salt_hex: str) -> str:
    return hashlib.pbkdf2_hmac(
        "sha256", password.encode("utf-8"), bytes.fromhex(salt_hex), 200_000
    ).hex()


def generate_self_signed_cert():
    PANEL_DIR.mkdir(parents=True, exist_ok=True)
    # 自签证书 CN 用随机串（#70）：固定 www.bing.com 会让全网同指纹、便于被动关联同一套件，
    # 且浏览器提示“证书名称不匹配”比普通自签更吓人
    cn = "lgw-box-" + secrets.token_hex(4)
    subprocess.run(
        [
            "openssl", "req", "-x509", "-newkey", "ec",
            "-pkeyopt", "ec_paramgen_curve:prime256v1",
            "-days", "3650", "-nodes",
            "-keyout", str(KEY_FILE),
            "-out", str(CERT_FILE),
            "-subj", f"/CN={cn}",
        ],
        check=True,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    os.chmod(CERT_FILE, 0o644)
    os.chmod(KEY_FILE, 0o600)
    # P1-4：自签证书没有外部源，cert_path/key_path 记 None，续期钩子跳过面板同步
    _atomic_write_json(CERT_META_FILE, {"mode": "self-signed", "source": "内置 ECDSA 自签名证书（免域名安全加密模式）", "cert_path": None, "key_path": None})


def inspect_cert_info() -> dict:
    src = "内置自签名证书"
    if CERT_META_FILE.is_file():
        try:
            src = json.loads(CERT_META_FILE.read_text(encoding="utf-8")).get("source", src)
        except Exception:
            pass
    if not CERT_FILE.is_file():
        return {"source": src, "subject": "-", "expires": "-", "days_left": None,
                "is_self_signed": _panel_cert_is_self_signed()}
    try:
        out = subprocess.check_output(
            ["openssl", "x509", "-in", str(CERT_FILE), "-noout", "-subject", "-enddate"],
            stderr=subprocess.DEVNULL,
            timeout=4,
        ).decode("utf-8", errors="ignore")
        subj, exp = "-", "-"
        for ln in out.splitlines():
            if ln.startswith("subject="):
                subj = ln.split("=", 1)[1].strip()
            elif ln.startswith("notAfter="):
                exp = ln.split("=", 1)[1].strip()
        # 剩余天数（#43）：供前端在少于 15 天时弹红色横幅提醒续期
        days_left = None
        try:
            exp_dt = datetime.strptime(exp, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
            days_left = (exp_dt - datetime.now(timezone.utc)).days
        except Exception:
            pass
        return {"source": src, "subject": subj, "expires": exp, "days_left": days_left,
                "is_self_signed": _panel_cert_is_self_signed()}
    except Exception:
        return {"source": src, "subject": "未知", "expires": "未知", "days_left": None,
                "is_self_signed": _panel_cert_is_self_signed()}


def _cert_domains(cert_path: str) -> list:
    """从证书解析可用域名：先取 SAN 里的 DNS，再取 CN。通配符原样返回，调用方需过滤。"""
    domains = []
    try:
        out = subprocess.check_output(
            ["openssl", "x509", "-in", cert_path, "-noout", "-subject", "-ext", "subjectAltName"],
            stderr=subprocess.DEVNULL, timeout=5,
        ).decode("utf-8", errors="ignore")
    except Exception:
        return domains
    for ln in out.splitlines():
        ln = ln.strip()
        if ln.startswith("DNS:"):
            for part in ln.split(","):
                part = part.strip()
                if part.startswith("DNS:"):
                    domains.append(part[4:].strip())
        elif ln.startswith("subject="):
            m = re.search(r"CN\s*=\s*([^,/\n]+)", ln)
            if m:
                domains.append(m.group(1).strip())
    seen = set()
    uniq = []
    for d in domains:
        if d and d not in seen:
            seen.add(d)
            uniq.append(d)
    return uniq


def _apply_cert_to_nodes(filenames: list, cert_path: str, key_path: str) -> str:
    """把域名证书同时应用到指定节点：改对应 inbound 的 server_name 与证书路径并重建配置。
    Reality 节点不碰（其 server_name 是握手目标站，不是证书域名）。"""
    domains = _cert_domains(str(cert_path))
    usable = [d for d in domains if not d.startswith("*.")]
    if not usable:
        return "节点未改：证书里没有可直接作 SNI 的域名（仅通配符），请手动指定 SNI"
    domain = usable[0]
    changed, skipped = [], []
    backups = {}
    try:
        for fname in filenames:
            name = Path(str(fname)).name
            if not name.endswith("inbounds.json"):
                skipped.append(f"{name}（非法文件名）")
                continue
            target = (SB_FRAG_DIR / name).resolve()
            if target.parent != SB_FRAG_DIR.resolve() or not target.is_file():
                skipped.append(f"{name}（文件不存在）")
                continue
            doc = json.loads(target.read_text(encoding="utf-8"))
            touched = False
            for ib in doc.get("inbounds", []):
                tls = ib.get("tls", {})
                if not tls.get("enabled"):
                    continue
                if tls.get("reality", {}).get("enabled"):
                    continue  # Reality 的 server_name 是握手目标站，不改
                tls["server_name"] = domain
                tls["certificate_path"] = str(cert_path)
                tls["key_path"] = str(key_path)
                touched = True
            if not touched:
                skipped.append(f"{name}（无适用 TLS 入站）")
                continue
            backups[target] = target.read_bytes()
            _atomic_write_json(target, doc)
            changed.append(name)
        if not changed:
            return "节点未改：" + "；".join(skipped)
        ok, msg = merge_and_validate()
        if not ok:
            for bf, raw in backups.items():
                _atomic_write(bf, raw)
            return f"节点应用失败，已回滚：{msg}"
        ok_s, err_s = _restart_singbox_verified()
        if not ok_s:
            for bf, raw in backups.items():
                _atomic_write(bf, raw)
            merge_and_validate()
            _ok_r, _err_r = _restart_singbox_verified()
            return f"节点配置已回滚：重启失败（{err_s}），节点仍用旧证书" + ("" if _ok_r else f"（注意：回滚重启后服务仍未起来：{_err_r}）")
        parts = [f"已同步应用到 {len(changed)} 个节点（SNI 改为 {domain}）"]
        if skipped:
            parts.append("跳过：" + "；".join(skipped))
        return "；".join(parts)
    except Exception as exc:
        for bf, raw in backups.items():
            _atomic_write(bf, raw)
        return f"节点应用异常，已回滚：{exc}"


def verify_and_apply_cert(payload: dict) -> tuple[bool, str]:
    mode = payload.get("mode", "path")
    if mode == "reset_self":
        generate_self_signed_cert()
        # 不再热加载：对正在服务的 SSLContext 调 load_cert_chain 会卡死 accept
        # 循环（2026-11-30 老板实测）。改走重启，启动时重新读证书。
        _restart_panel_after_cert()
        return True, "已恢复为内置 10 年期 ECDSA 自签名加密证书！面板正在重启（约几秒），请稍候刷新页面重新打开。（仅对网页面板生效，节点配置未动）"

    with tempfile.TemporaryDirectory() as tmpd:
        tc = Path(tmpd) / "check.crt"
        tk = Path(tmpd) / "check.key"
        if mode == "path":
            cp_in = Path((payload.get("cert_path") or "").strip())
            kp_in = Path((payload.get("key_path") or "").strip())
            if not cp_in.is_file() or not kp_in.is_file():
                return False, f"找不到指定的证书或私钥文件：{cp_in}"
            shutil.copy2(cp_in, tc)
            shutil.copy2(kp_in, tk)
            label = f"服务器路径 ({cp_in})"
            cert_src, key_src = str(cp_in), str(kp_in)  # 节点同步时指向原始域名证书文件
            # P1-4：面板当前证书的外部源，续期钩子据此同步新证书到面板
            meta_crt, meta_key = str(cp_in), str(kp_in)
        elif mode == "pem":
            c_pem = (payload.get("cert_pem") or "").strip()
            k_pem = (payload.get("key_pem") or "").strip()
            if "BEGIN CERTIFICATE" not in c_pem or "PRIVATE KEY" not in k_pem:
                return False, "PEM 内容不完整（需包含 BEGIN CERTIFICATE 与 PRIVATE KEY）"
            _atomic_write(tc, (c_pem + "\n").encode("utf-8"))
            _atomic_write(tk, (k_pem + "\n").encode("utf-8"))
            label = "网页上传自定义 PEM 证书"
            cert_src, key_src = str(CERT_FILE), str(KEY_FILE)  # PEM 方式证书只存在于面板副本
            # P1-4：PEM 上传的证书没有外部源，续期钩子跳过面板同步
            meta_crt, meta_key = None, None
        else:
            return False, "未知的证书更新方式"

        p1 = subprocess.run(["openssl", "x509", "-in", str(tc), "-noout", "-pubkey"], capture_output=True, text=True, timeout=5)
        p2 = subprocess.run(["openssl", "pkey", "-in", str(tk), "-pubout"], capture_output=True, text=True, timeout=5)
        if p1.returncode != 0 or not p1.stdout.strip():
            return False, f"证书文件格式无效：{(p1.stderr or '').strip()}"
        if p2.returncode != 0 or not p2.stdout.strip():
            return False, f"私钥文件格式无效或带有密码保护：{(p2.stderr or '').strip()}"
        if p1.stdout.strip() != p2.stdout.strip():
            return False, "校验未通过：证书与私钥不匹配！已自动拦截，面板不受影响。"

        PANEL_DIR.mkdir(parents=True, exist_ok=True)
        shutil.copy2(tc, CERT_FILE)
        shutil.copy2(tk, KEY_FILE)
        os.chmod(CERT_FILE, 0o644)
        os.chmod(KEY_FILE, 0o600)
        _atomic_write_json(CERT_META_FILE, {"mode": mode, "source": label, "cert_path": meta_crt, "key_path": meta_key})

    # 不再热加载：对正在服务的 SSLContext 调 load_cert_chain 会卡死 accept
    # 循环（2026-11-30 老板实测：进程活着、端口监听、无报错，就是不接新连接）。
    # 证书文件已落盘，节点同步先做完，再重启面板，启动时重新读新证书。
    msg = "证书与私钥配对校验通过，已应用！面板正在重启（约几秒），请稍候刷新页面重新打开（受信任的域名证书显示绿锁，自签证书仍会提示不受信任）。（仅对网页面板生效，节点配置未动；如需同步到节点，请勾选“同时应用到以下节点”）"
    apply_nodes = payload.get("apply_nodes") or []
    if apply_nodes:
        node_msg = _apply_cert_to_nodes(apply_nodes, cert_src, key_src)
        msg = msg + "\n" + node_msg
    _restart_panel_after_cert()
    return True, msg


def apply_current_cert_to_nodes(apply_nodes: list) -> tuple[bool, str]:
    """把面板当前正在用的证书直接应用到勾选的节点（不用重新填路径）。
    证书源取面板自身的 CERT_FILE/KEY_FILE（面板副本）。返回 (ok, 消息)。"""
    if not apply_nodes:
        return False, "请先勾选要应用证书的节点"
    if not CERT_FILE.is_file() or not KEY_FILE.is_file():
        return False, "面板当前没有证书文件，无法应用到节点"
    ok_c, info_c = _check_cert_key_pair(str(CERT_FILE), str(KEY_FILE))
    if not ok_c:
        return False, f"面板当前证书校验未通过：{info_c.get('error', '')}"
    node_msg = _apply_cert_to_nodes(list(apply_nodes), str(CERT_FILE), str(KEY_FILE))
    domains = _cert_domains(str(CERT_FILE))
    dom = domains[0] if domains else "当前证书"
    # _apply_cert_to_nodes 成功时以“已同步应用到”开头；其余（节点未改/应用失败/
    # 重启失败回滚/异常回滚）都是没改成，按失败返回，避免前端误报成功。
    if not node_msg.startswith("已同步应用到"):
        return False, f"{dom}：{node_msg}"
    return True, f"已把当前面板证书（{dom}，到期 {info_c.get('expires', '-')}）应用到节点：{node_msg}"


# ---- 证书自动申请与自动发现（2026-11-30，老板要求）----
# 功能 1：填域名自动申请（HTTP-01，单域名；通配符需 DNS-01，走 lgw 菜单 + Cloudflare Token）。
# 功能 2：方式 A 自动发现服务器上已签发的证书并填入路径。
_DOMAIN_RE = re.compile(r"^(?=.{1,253}$)(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,}$")


def _valid_issue_domain(domain: str, allow_wildcard: bool = False) -> tuple[bool, str]:
    """校验待签发域名。allow_wildcard=True 时允许 *.example.com（仅 DNS-01 可用）。
    返回 (ok, 错误信息)。"""
    d = (domain or "").strip().lower()
    if not d:
        return False, "域名不能为空"
    if "*" in d:
        if not allow_wildcard:
            return False, "通配符证书（*.example.com）不能走 HTTP-01 验证，需 DNS-01：填入 Cloudflare API Token（需 Zone:DNS:Edit 权限）后重试"
        if not d.startswith("*.") or d.count("*") != 1:
            return False, "通配符域名格式不正确（如 *.example.com）"
        d = d[2:]
    try:
        ipaddress.ip_address(d)
        return False, "不能为域名证书申请 IP 地址，请输入域名"
    except ValueError:
        pass
    if len(d) > 253:
        return False, "域名过长（最多 253 字符）"
    if not _DOMAIN_RE.match(d):
        return False, "域名格式不正确（如 sub.example.com；仅限字母、数字、连字符与点，且需带顶级域名）"
    return True, ""


def _check_cert_key_pair(cert_path: str, key_path: str) -> tuple[bool, dict]:
    """校验一对证书/私钥文件：能解析、配对匹配。返回 (ok, 信息 dict)。只读，不写。"""
    cp, kp = Path(str(cert_path)), Path(str(key_path))
    if not cp.is_file() or not kp.is_file():
        return False, {"error": "证书或私钥文件不存在"}
    try:
        p1 = subprocess.run(["openssl", "x509", "-in", str(cp), "-noout", "-pubkey"],
                            capture_output=True, text=True, timeout=5)
        p2 = subprocess.run(["openssl", "pkey", "-in", str(kp), "-pubout"],
                            capture_output=True, text=True, timeout=5)
        if p1.returncode != 0 or not p1.stdout.strip():
            return False, {"error": "证书文件格式无效"}
        if p2.returncode != 0 or not p2.stdout.strip():
            return False, {"error": "私钥文件格式无效或带有密码保护"}
        if p1.stdout.strip() != p2.stdout.strip():
            return False, {"error": "证书与私钥不匹配"}
    except Exception as exc:
        return False, {"error": f"校验失败：{exc}"}
    domains = _cert_domains(str(cp))
    usable = [d for d in domains if not d.startswith("*.")]
    expires, days_left = "-", None
    try:
        out = subprocess.check_output(["openssl", "x509", "-in", str(cp), "-noout", "-enddate"],
                                      stderr=subprocess.DEVNULL, timeout=5).decode("utf-8", errors="ignore")
        for ln in out.splitlines():
            if ln.startswith("notAfter="):
                expires = ln.split("=", 1)[1].strip()
                try:
                    exp_dt = datetime.strptime(expires, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
                    days_left = (exp_dt - datetime.now(timezone.utc)).days
                except Exception:
                    pass
    except Exception:
        pass
    return True, {"domain": usable[0] if usable else (domains[0] if domains else "-"),
                  "domains": domains, "expires": expires, "days_left": days_left}


def discover_certs() -> list:
    """扫描服务器上已签发的证书（只读不写），只返回通过配对校验的候选。
    扫描位置：/etc/lgw-box/tls/、acme.sh（~/.acme.sh/<域名>[/_ecc]/）、certbot
    （/etc/letsencrypt/live/<域名>/）、1Panel（…/sites/*/ssl/）、当前面板证书。
    返回按到期日由远及近排序。"""
    found = []
    seen = set()

    def _add(cert_p, key_p, source):
        key = (str(cert_p), str(key_p))
        if key in seen:
            return
        seen.add(key)
        ok, info = _check_cert_key_pair(str(cert_p), str(key_p))
        if not ok:
            return
        found.append({"domain": info["domain"], "domains": info["domains"],
                      "cert_path": str(cert_p), "key_path": str(key_p),
                      "expires": info["expires"], "days_left": info["days_left"],
                      "source": source})

    # ① lgw-box 自己的 tls 目录（shell --installcert 落点：<域名>.crt + <域名>.key）
    tls_dir = AGENT_BASE / "tls"
    if tls_dir.is_dir():
        for crt in sorted(tls_dir.glob("*.crt")):
            _add(crt, tls_dir / (crt.stem + ".key"), "lgw-box tls 目录")
    # ② acme.sh（~/.acme.sh/<域名> 或 <域名>_ecc/，ec-256 时为后者）
    acme_home = Path.home() / ".acme.sh"
    if acme_home.is_dir():
        for d in sorted(acme_home.iterdir()):
            if not d.is_dir() or d.name.startswith("."):
                continue
            full = d / "fullchain.cer"
            cert = full if full.is_file() else (d / (d.name.replace("_ecc", "") + ".cer"))
            key = d / (d.name.replace("_ecc", "") + ".key")
            _add(cert, key, f"acme.sh（{d.name}）")
    # ③ certbot（/etc/letsencrypt/live/<域名>/fullchain.pem + privkey.pem）
    le_live = Path("/etc/letsencrypt/live")
    if le_live.is_dir():
        for d in sorted(le_live.iterdir()):
            if d.is_dir():
                _add(d / "fullchain.pem", d / "privkey.pem", f"certbot（{d.name}）")
    # ④ 1Panel（…/sites/<站点>/ssl/：同名 .pem/.crt 配 .key；另认 fullchain.pem/privkey.pem）
    for ssl_dir in sorted(Path("/opt/1panel/apps/openresty/openresty/www/sites").glob("*/ssl")):
        if not ssl_dir.is_dir():
            continue
        _add(ssl_dir / "fullchain.pem", ssl_dir / "privkey.pem", f"1Panel（{ssl_dir.parent.name}）")
        for crt in sorted(list(ssl_dir.glob("*.pem")) + list(ssl_dir.glob("*.crt"))):
            if crt.name in ("fullchain.pem", "privkey.pem"):
                continue
            _add(crt, ssl_dir / (crt.stem + ".key"), f"1Panel（{ssl_dir.parent.name}）")
    # ⑤ 当前面板在用的证书
    _add(CERT_FILE, KEY_FILE, "当前面板证书")

    def _sort_key(c):
        dl = c.get("days_left")
        return -(dl if isinstance(dl, int) else -10**9)
    found.sort(key=_sort_key)
    return found


HOOK_VERSION_MARKER = "# lgw-box reload-cert hook v2 (panel-cert-sync)"


def _ensure_reload_cert_hook() -> None:
    """保证 ACME 续期钩子存在（与 shell 的 reload-cert.sh 同款）。

    v2（P1-4）：钩子除重建 sing-box 配置外，还把续期后的新证书同步到面板证书位置并
    重启面板——否则面板一直用旧证书直到过期（旧钩子只动 sing-box）。
    面板当前证书的来源记在 cert_meta.json（cert_path/key_path）；自签/PEM 上传的
    面板证书没有外部源，跳过同步，只做 sing-box 重建。
    缺失时写一份；已有旧版（无 v2 标记）时重写升级；带 v2 标记的不动。
    """
    hook = AGENT_BASE / "reload-cert.sh"
    if hook.is_file():
        try:
            if HOOK_VERSION_MARKER in hook.read_text(encoding="utf-8", errors="ignore"):
                return
        except Exception:
            return
    lines = [
        "#!/usr/bin/env bash",
        HOOK_VERSION_MARKER,
        "# lgw-box ACME 续期钩子：重新合并分片并重启 sing-box（证书已内联进 config.json，必须重建才生效）；",
        "# 若面板当前证书来自外部域名证书文件，同步新证书到面板并重启面板。",
        f"SB_BIN=\"{SB_BIN}\"",
        f"SB_CONF_DIR=\"{SB_WORK_DIR}\"",
        f"SB_FRAG_DIR=\"{SB_FRAG_DIR}\"",
        f"PANEL_DIR=\"{PANEL_DIR}\"",
        "set -e",
        "# P1-4：面板证书同步（cert_meta.json 的 cert_path/key_path 指出面板当前证书的外部源；",
        "# 自签/PEM 上传无外部源，跳过）。新旧一致时不重启面板；同步失败不影响下面的 sing-box 重建。",
        "if command -v python3 >/dev/null 2>&1 && [ -f \"${PANEL_DIR}/cert_meta.json\" ]; then",
        "    SRC_CRT=\"$(python3 -c \"import json;print(json.load(open('${PANEL_DIR}/cert_meta.json')).get('cert_path') or '')\" 2>/dev/null || true)\"",
        "    SRC_KEY=\"$(python3 -c \"import json;print(json.load(open('${PANEL_DIR}/cert_meta.json')).get('key_path') or '')\" 2>/dev/null || true)\"",
        "    if [ -n \"${SRC_CRT}\" ] && [ -f \"${SRC_CRT}\" ] && [ -n \"${SRC_KEY}\" ] && [ -f \"${SRC_KEY}\" ]; then",
        "        if ! cmp -s \"${SRC_CRT}\" \"${PANEL_DIR}/cert.pem\" || ! cmp -s \"${SRC_KEY}\" \"${PANEL_DIR}/key.pem\"; then",
        "            if cp \"${SRC_CRT}\" \"${PANEL_DIR}/cert.pem\" && cp \"${SRC_KEY}\" \"${PANEL_DIR}/key.pem\"; then",
        "                chmod 644 \"${PANEL_DIR}/cert.pem\"",
        "                chmod 600 \"${PANEL_DIR}/key.pem\"",
        "                if command -v systemctl >/dev/null 2>&1 && systemctl is-active --quiet lgw-box-panel 2>/dev/null; then",
        "                    systemctl restart lgw-box-panel || true",
        "                elif command -v rc-service >/dev/null 2>&1; then",
        "                    rc-service lgw-box-panel restart || true",
        "                fi",
        "            fi",
        "        fi",
        "    fi",
        "fi",
        "\"${SB_BIN}\" merge config.tmp.json -C \"${SB_FRAG_DIR}\" -D \"${SB_CONF_DIR}\"",
        "\"${SB_BIN}\" check -c \"${SB_CONF_DIR}/config.tmp.json\" -D \"${SB_CONF_DIR}\"",
        "mv -f \"${SB_CONF_DIR}/config.tmp.json\" \"${SB_CONF_DIR}/config.json\"",
        "chmod 600 \"${SB_CONF_DIR}/config.json\"",
        "if command -v systemctl >/dev/null 2>&1 && systemctl is-active --quiet sing-box 2>/dev/null; then",
        "    systemctl restart sing-box",
        "elif command -v rc-service >/dev/null 2>&1; then",
        "    rc-service sing-box restart",
        "fi",
    ]
    try:
        hook.write_text("\n".join(lines) + "\n", encoding="utf-8")
        os.chmod(hook, 0o755)
    except Exception:
        pass


def _find_acme_sh() -> str | None:
    """找本机 acme.sh：优先 ~/.acme.sh/acme.sh，其次 PATH。"""
    cand = Path.home() / ".acme.sh" / "acme.sh"
    if cand.is_file():
        return str(cand)
    found = shutil.which("acme.sh")
    return found or None


def _port80_occupied() -> bool:
    """判 80 端口是否已被占用（Caddy/Nginx 等）：先试 bind，权限不足时退到 connect 探测。"""
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            s.bind(("0.0.0.0", 80))
            return False
        except OSError as exc:
            if exc.errno == 98:  # EADDRINUSE
                return True
            # EACCES 等：无权 bind，改用 connect 探测
        finally:
            s.close()
    except Exception:
        pass
    try:
        c = socket.create_connection(("127.0.0.1", 80), timeout=2)
        c.close()
        return True
    except Exception:
        return False


_CERT_ISSUE_JOBS: dict = {}
_CERT_ISSUE_LOCK = threading.Lock()
CERT_ISSUE_JOBS_FILE = PANEL_DIR / "cert_issue_jobs.json"


def _save_cert_issue_jobs() -> None:
    """把已完结（done/failed）的签发任务持久化到磁盘：换证书后面板会重启，
    内存里的任务会丢，前端轮询会 404 误报失败。只存完结任务（running 的任务
    重启即死，不存），最多留最近 20 条。注意：调用时不要已持有
    _CERT_ISSUE_LOCK（本函数内部会加锁）。"""
    try:
        with _CERT_ISSUE_LOCK:
            done = {k: v for k, v in _CERT_ISSUE_JOBS.items() if v.get("status") in ("done", "failed")}
            snapshot = dict(list(done.items())[-20:])
        if not snapshot:
            return
        PANEL_DIR.mkdir(parents=True, exist_ok=True)
        tmp = CERT_ISSUE_JOBS_FILE.with_suffix(".json.tmp")
        tmp.write_text(json.dumps(snapshot, ensure_ascii=False), encoding="utf-8")
        os.replace(tmp, CERT_ISSUE_JOBS_FILE)
        os.chmod(CERT_ISSUE_JOBS_FILE, 0o600)
    except Exception:
        pass


def _load_cert_issue_jobs() -> None:
    """启动时恢复已完结的签发任务（供重启后前端轮询查到 done）。"""
    try:
        if not CERT_ISSUE_JOBS_FILE.is_file():
            return
        data = json.loads(CERT_ISSUE_JOBS_FILE.read_text(encoding="utf-8"))
        if isinstance(data, dict):
            with _CERT_ISSUE_LOCK:
                for k, v in data.items():
                    if isinstance(v, dict) and v.get("status") in ("done", "failed"):
                        _CERT_ISSUE_JOBS[k] = v
    except Exception:
        pass


_load_cert_issue_jobs()


def _valid_issue_email(email: str) -> bool:
    """校验 Let's Encrypt 注册邮箱：简单格式检查（须含 @ 且 @ 后有域名点）。"""
    e = (email or "").strip()
    if not e or len(e) > 254 or " " in e:
        return False
    if e.count("@") != 1:
        return False
    _local, _dom = e.split("@")
    return bool(_local) and "." in _dom and not _dom.startswith(".") and not _dom.endswith(".")


def start_cert_issue(domain: str, apply_nodes: list, cf_token: str = "", email: str = "") -> tuple[bool, str]:
    """启动一次证书自动签发（后台线程跑，立即返回 job_id）。已有任务进行中时拒绝。
    cf_token 非空时走 Cloudflare DNS-01（支持通配符、无需开 80 端口）；
    email 非空时用作 Let's Encrypt 注册邮箱，留空则用随机邮箱。"""
    cf_token = (cf_token or "").strip()
    email = (email or "").strip()
    ok, err = _valid_issue_domain(domain, allow_wildcard=bool(cf_token))
    if not ok:
        return False, err
    if email and not _valid_issue_email(email):
        return False, "注册邮箱格式不正确（如 you@example.com）"
    d = domain.strip().lower()
    with _CERT_ISSUE_LOCK:
        for job in _CERT_ISSUE_JOBS.values():
            if job.get("status") == "running":
                return False, "已有证书签发任务进行中，请等它完成后再试"
        job_id = secrets.token_hex(8)
        _CERT_ISSUE_JOBS[job_id] = {"job_id": job_id, "status": "running", "domain": d,
                                     "step": "准备", "message": "正在准备签发…", "detail": "",
                                     "expires": None, "created_at": time.time()}
    t = threading.Thread(target=_run_cert_issue, args=(job_id, d, list(apply_nodes or []), cf_token, email), daemon=True)
    t.start()
    return True, job_id


def get_cert_issue_status(job_id: str) -> dict | None:
    with _CERT_ISSUE_LOCK:
        job = _CERT_ISSUE_JOBS.get(job_id or "")
        return dict(job) if job else None


def _cert_issue_fail(job_id: str, step: str, message: str, detail: str = "") -> None:
    with _CERT_ISSUE_LOCK:
        job = _CERT_ISSUE_JOBS.get(job_id)
        if job:
            job.update({"status": "failed", "step": step, "message": message, "detail": detail})


def _cert_issue_step(job_id: str, step: str, message: str) -> None:
    with _CERT_ISSUE_LOCK:
        job = _CERT_ISSUE_JOBS.get(job_id)
        if job:
            job.update({"step": step, "message": message})


def _run_cert_issue(job_id: str, domain: str, apply_nodes: list, cf_token: str = "", email: str = "") -> None:
    """后台签发流程：acme.sh 检查 →（DNS-01 时跳过 DNS 解析与 80 端口检查）→ --issue → --installcert → 应用到面板。
    cf_token 非空时走 Cloudflare DNS-01（acme.sh --dns dns_cf，支持通配符、无需开 80 端口，
    Token 经环境变量传给 acme.sh，acme.sh 自行存入配置供续期用，面板不另存 Token）；
    否则走 HTTP-01（80 空闲 standalone、被占 webroot）。
    email 非空时用作 --accountemail，留空则用随机邮箱 lgw-<16 位随机十六进制>@<domain>。
    任何一步失败都不动现有证书（面板证书只在最后一步校验通过后才替换）。"""
    try:
        # ① acme.sh
        _cert_issue_step(job_id, "检查 acme.sh", "正在检查本机 acme.sh…")
        acme = _find_acme_sh()
        if not acme:
            _cert_issue_fail(job_id, "缺少 acme.sh",
                             "本机未安装 acme.sh，无法自动签发",
                             "安装方法（二选一）：① 终端执行 lgw 菜单 → 申请自有域名证书（会自动装 acme.sh）；"
                             "② 终端执行 curl -fsSL https://get.acme.sh | sh 。装好后再点一次自动申请。")
            return
        tls_dir = AGENT_BASE / "tls"
        tls_dir.mkdir(parents=True, exist_ok=True)
        env = dict(os.environ)
        env["HOME"] = str(Path.home())
        # 注册邮箱：填了就用填的；没填用随机（2026-11-30 定：别的地方一键申请都随机写邮箱，
        # 避免 acme.sh 存的旧邮箱带通配符域名被 Let's Encrypt 拒 invalidContact）。
        # domain 入口已过 _valid_issue_domain 校验（DNS-01 时 base 部分不含 *），拼出的邮箱一定合法。
        _mail_domain = domain[2:] if domain.startswith("*.") else domain
        _acme_mail = email if email else f"lgw-{secrets.token_hex(8)}@{_mail_domain}"
        if cf_token:
            # DNS-01：不查 DNS 解析（通配符域名本身不解析到 IP）、不查 80 端口，
            # 只凭 Cloudflare Token 做 TXT 验证。
            _cert_issue_step(job_id, "签发中（DNS-01）",
                             "正在用 Cloudflare DNS API 验证并签发（约数十秒）…")
            env["CF_Token"] = cf_token
            issue_cmd = [acme, "--issue", "--dns", "dns_cf", "-d", domain, "-k", "ec-256",
                         "--server", "letsencrypt", "--accountemail", _acme_mail]
            try:
                r = subprocess.run(issue_cmd, capture_output=True, text=True, timeout=300, env=env)
            except subprocess.TimeoutExpired:
                _cert_issue_fail(job_id, "签发超时",
                                 "acme.sh 签发超过 5 分钟未返回，已终止；现有证书未动",
                                 "可能原因：Let's Encrypt 连接慢、Cloudflare API 超时。请检查 Token 权限（需 Zone:DNS:Edit）后再试。")
                return
            if r.returncode != 0:
                tail = ((r.stdout or "") + "\n" + (r.stderr or "")).strip().splitlines()[-12:]
                joined = "\n".join(tail)
                hint = ""
                if "invalidContact" in joined or "Wildcard domain names" in joined:
                    hint = ("可能原因：Let's Encrypt 注册邮箱无效。\n"
                            "修复：换一个注册邮箱，或留空用随机邮箱，再点一次申请。现有证书未动。")
                elif "too many certificates" in joined or "rateLimited" in joined:
                    hint = "可能原因：该域名近期签发次数超限（Let's Encrypt 限流），请稍后再试。"
                elif "Could not get" in joined or "Invalid domain" in joined or "DNS" in joined:
                    hint = "可能原因：Cloudflare Token 权限不足（需 Zone:DNS:Edit）、或域名不在该 Cloudflare 账号下、或域名未托管在 Cloudflare。"
                _cert_issue_fail(job_id, "签发失败",
                                 "acme.sh 签发失败；现有证书未动" + (f"（{hint.splitlines()[0]}）" if hint else ""),
                                 (hint + "\n" if hint else "") + "acme.sh 输出（末尾）：\n" + "\n".join(tail))
                return
            # DNS-01 成功：跳过 HTTP-01 的 ②③④，直接走到 ⑤⑥ 安装证书并应用
            _cert_issue_install(job_id, domain, apply_nodes, acme)
            return
        # ② DNS 是否指到本机（仅 HTTP-01）
        _cert_issue_step(job_id, "检查域名解析", f"正在确认 {domain} 是否解析到本机…")
        try:
            resolved = socket.gethostbyname(domain)
        except Exception:
            _cert_issue_fail(job_id, "域名未解析",
                             f"域名 {domain} 无法解析（DNS 未生效或域名不存在）",
                             "请确认域名已添加 A 记录并指到本机公网 IP，等 DNS 生效（一般几分钟）后再试。")
            return
        pub = get_public_ip()
        if pub and pub != "YOUR_SERVER_IP" and resolved != pub:
            _cert_issue_fail(job_id, "域名未指到本机",
                             f"域名 {domain} 解析到 {resolved}，与本机公网 IP {pub} 不一致",
                             "请把该域名的 A 记录改成本机公网 IP，等 DNS 生效后再试。")
            return
        # ③ 80 端口：空闲走 standalone，被占走 webroot
        _cert_issue_step(job_id, "检查 80 端口", "正在检查 80 端口是否空闲…")
        occupied = _port80_occupied()
        webroot = AGENT_BASE / "acme-webroot"
        # 2026-11-30：显式带注册邮箱 --accountemail；不带时 acme.sh 用 account.conf 里存的
        # 旧邮箱注册账号，服务器上那个可能是装 acme.sh 时用通配符域名拼出来的 admin@*.xxx，
        # Let's Encrypt 直接拒 invalidContact（400）。随机部分用 secrets.token_hex(8) 真随机。
        issue_cmd = [acme, "--issue", "-d", domain, "-k", "ec-256", "--server", "letsencrypt",
                     "--accountemail", _acme_mail]
        if occupied:
            webroot.mkdir(parents=True, exist_ok=True)
            issue_cmd += ["--webroot", str(webroot)]
            _cert_issue_step(job_id, "签发中（webroot）",
                             "80 端口已被占用（如 Caddy），改用 webroot 模式签发…")
        else:
            issue_cmd += ["--standalone"]
            _cert_issue_step(job_id, "签发中（standalone）", "80 端口空闲，正在签发（约数十秒）…")
        # ④ --issue（最长 5 分钟）
        try:
            r = subprocess.run(issue_cmd, capture_output=True, text=True, timeout=300, env=env)
        except subprocess.TimeoutExpired:
            _cert_issue_fail(job_id, "签发超时",
                             "acme.sh 签发超过 5 分钟未返回，已终止；现有证书未动",
                             "可能原因：Let's Encrypt 连接慢、80 端口被安全组拦截。请检查云安全组放行 TCP 80 后再试。")
            return
        if r.returncode != 0:
            tail = ((r.stdout or "") + "\n" + (r.stderr or "")).strip().splitlines()[-12:]
            hint = ""
            joined = "\n".join(tail)
            if "Timeout during connect" in joined or "Connection refused" in joined:
                hint = "可能原因：Let's Encrypt 连不上本机 80 端口——云安全组未放行 TCP 80，或域名解析未生效。"
            elif "invalidContact" in joined or "Wildcard domain names" in joined:
                # 2026-11-30：acme.sh 存的注册邮箱带通配符域名（装 acme.sh 时用 *.xxx 拼的
                # admin@*.xxx），Let's Encrypt 拒注册。现有证书未动。
                hint = ("可能原因：acme.sh 存的 Let's Encrypt 注册邮箱带通配符域名，已失效。\n"
                        "修复：终端执行 ~/.acme.sh/acme.sh --register-account -m lgw-$(openssl rand -hex 8)@<你的域名> 重新注册，"
                        "再点一次申请。现有证书未动。")
            elif "Invalid response" in joined and occupied:
                hint = ("可能原因：webroot 挑战文件没被 80 端口的服务 serve 出来。"
                        "若用 Caddy，请在对应站点加：\n"
                        "handle /.well-known/acme-challenge/* {\n"
                        f"    root * {webroot}\n"
                        "    file_server\n"
                        "}\n"
                        "然后 caddy reload，再重新申请。")
            elif "too many certificates" in joined or "rateLimited" in joined:
                hint = "可能原因：该域名近期签发次数超限（Let's Encrypt 限流），请稍后再试。"
            elif "Verify error" in joined:
                hint = "可能原因：域名验证失败，请确认域名 A 记录指到本机且 80 端口可从公网访问。"
            _cert_issue_fail(job_id, "签发失败",
                             "acme.sh 签发失败；现有证书未动" + (f"（{hint.splitlines()[0]}）" if hint else ""),
                             (hint + "\n" if hint else "") + "acme.sh 输出（末尾）：\n" + "\n".join(tail))
            return
        # ⑤⑥ 安装证书并应用到面板（与 DNS-01 分支共用同一 helper）
        _cert_issue_install(job_id, domain, apply_nodes, acme)
        return
    except Exception as exc:
        _cert_issue_fail(job_id, "异常", f"签发过程出现异常：{exc}；现有证书未动", "")


def _cert_issue_install(job_id: str, domain: str, apply_nodes: list, acme: str) -> None:
    """签发成功后的通用收尾：--installcert 到 lgw-box tls 目录 → 校验 → 应用到面板。
    DNS-01 与 HTTP-01 两个分支共用；任何一步失败都不动现有面板证书。"""
    tls_dir = AGENT_BASE / "tls"
    tls_dir.mkdir(parents=True, exist_ok=True)
    env = dict(os.environ)
    env["HOME"] = str(Path.home())
    _cert_issue_step(job_id, "安装证书", "签发成功，正在安装证书到面板…")
    _ensure_reload_cert_hook()
    crt_p, key_p = tls_dir / f"{domain}.crt", tls_dir / f"{domain}.key"
    try:
        r = subprocess.run([acme, "--installcert", "-d", domain,
                            "--fullchainpath", str(crt_p), "--keypath", str(key_p), "--ecc",
                            "--reloadcmd", str(AGENT_BASE / "reload-cert.sh")],
                           capture_output=True, text=True, timeout=60, env=env)
    except subprocess.TimeoutExpired:
        _cert_issue_fail(job_id, "安装超时", "安装证书超过 60 秒未返回；证书文件可能已签发，现有面板证书未动",
                         "请到证书页用方式 A 填入已签发的证书路径重试，或重新申请。")
        return
    if r.returncode != 0 or not crt_p.is_file() or not key_p.is_file():
        tail = ((r.stdout or "") + "\n" + (r.stderr or "")).strip().splitlines()[-8:]
        _cert_issue_fail(job_id, "安装失败", "证书已签发但安装到 tls 目录失败；现有面板证书未动",
                         "acme.sh --installcert 输出（末尾）：\n" + "\n".join(tail))
        return
    try:
        os.chmod(key_p, 0o600)
    except Exception:
        pass
    ok_c, info_c = _check_cert_key_pair(str(crt_p), str(key_p))
    if not ok_c:
        _cert_issue_fail(job_id, "安装失败", "新证书校验未通过；现有面板证书未动",
                         info_c.get("error", ""))
        return
    # 应用到面板（复用现有逻辑：配对校验 + 应用 + 可选同步到节点；应用后重启面板，不热加载）
    _cert_issue_step(job_id, "应用到面板", "正在把新证书应用到面板…")
    with _CONFIG_LOCK:
        ok, msg = verify_and_apply_cert({"mode": "path", "cert_path": str(crt_p),
                                         "key_path": str(key_p), "apply_nodes": apply_nodes})
    if not ok:
        _cert_issue_fail(job_id, "应用失败", f"新证书已签发到 {crt_p}，但应用到面板失败：{msg}",
                         "面板仍用旧证书；可到证书页用方式 A 填入该路径手动应用。")
        return
    with _CERT_ISSUE_LOCK:
        job = _CERT_ISSUE_JOBS.get(job_id)
        if job:
            job.update({"status": "done", "step": "完成",
                        "message": f"已申请并应用：{domain}（到期 {info_c.get('expires', '-')}）",
                        "detail": msg, "expires": info_c.get("expires")})
    # verify_and_apply_cert 已排好面板重启：先把 done 落盘，重启后前端轮询
    # 才能查到 done（否则内存任务丢失，轮询 404 误报失败）。
    _save_cert_issue_jobs()
    audit_log("cert-issue", f"域名 {domain} 自动签发并应用成功", "")


def _password_weak(pwd: str) -> str:
    """弱密码检查：返回弱的原因，强度足够返回 ''。"""
    if len(pwd) < 12:
        return "密码少于 12 位"
    classes = sum([
        any(c.islower() for c in pwd),
        any(c.isupper() for c in pwd),
        any(c.isdigit() for c in pwd),
        any(not c.isalnum() for c in pwd),
    ])
    if classes < 2:
        return "密码字符种类太少（建议大小写字母 + 数字 + 符号至少两种）"
    return ""


def init_security(user: str = None, password: str = None, port: int = None, use_https: bool = None):
    PANEL_DIR.mkdir(parents=True, exist_ok=True)
    os.chmod(PANEL_DIR, 0o700)

    if not AUTH_FILE.is_file() or user is not None or password is not None:
        saved_port = 2012
        saved_https = True
        if AUTH_FILE.is_file():
            try:
                _old = json.loads(AUTH_FILE.read_text(encoding="utf-8"))
                saved_port = _old.get("port", 2012)
                saved_https = _old.get("use_https", True)
            except Exception:
                pass
        # 未显式传端口时保留旧端口；显式传了则用新端口
        effective_port = port if port is not None else saved_port
        uname = user or "admin"
        raw_pwd = password if password else secrets.token_urlsafe(12)
        if password:
            _weak = _password_weak(password)
            if _weak:
                print(f" [lgw-box Web Panel] 警告：{ _weak }，面板暴露在公网时弱密码会被爆破，建议用 12 位以上混合密码")
        salt = secrets.token_hex(16)
        auth_obj = {
            "username": uname,
            "salt": salt,
            "password_hash": pbkdf2_hash(raw_pwd, salt),
            "secret_key": secrets.token_hex(32),
            # 锁定 #1：会话吊销纪元，初始 0；logout/改密码时 +1 使旧 token 立即失效
            "session_epoch": 0,
            "port": effective_port,
            "use_https": saved_https if use_https is None else bool(use_https),
        }
        # 第六批⑦：CLI 重置密码（--init-user/--init-pass）时保留旧 auth.json 里
        # 本函数不负责的字段（sub_token、base_path 及将来新增的字段），否则重建
        # 会清空订阅 token 与自定义访问路径，全部客户端订阅立即断线。只保留不在
        # 新对象里的键，用户名/盐/密码哈希/secret_key/端口/模式一律以新值为准。
        try:
            _old_auth = json.loads(AUTH_FILE.read_text(encoding="utf-8")) if AUTH_FILE.is_file() else {}
        except Exception:
            _old_auth = {}
        if isinstance(_old_auth, dict):
            for _k, _v in _old_auth.items():
                if _k not in auth_obj:
                    auth_obj[_k] = _v
        _save_auth(auth_obj)
        _scheme = "https" if auth_obj["use_https"] else "http"
        print("=" * 64)
        print(" [lgw-box Web Panel] 管理员登录凭证已生成（请立即复制保存）")
        print(f" 访问地址 : {_scheme}://{get_public_ip()}:{auth_obj['port']}/")
        print(f" 用户名   : {uname}")
        print(f" 密  码   : {raw_pwd}")
        print(" 新手提示 : 请在云服务商后台安全组/防火墙放行上述 TCP 端口；")
        if auth_obj["use_https"]:
            print("            首次用 IP 访问提示自签证书属正常加密保护，点「高级 -> 继续前往」即可。")
        else:
            print("            当前为 HTTP 明文模式（局域网/内网使用），公网使用建议切回 HTTPS。")
        print("=" * 64)
    elif use_https is not None or port is not None:
        # 仅切换 HTTP/HTTPS 模式或端口，不动账号密码（#34：显式传了 port 也要写回 auth.json，
        # 否则服务监听端口与 auth.json 记录分叉，模式切换会跳错地址）
        try:
            _auth = json.loads(AUTH_FILE.read_text(encoding="utf-8"))
            if use_https is not None:
                _auth["use_https"] = bool(use_https)
            if port is not None:
                _auth["port"] = int(port)
            _save_auth(_auth)
            _scheme = "https" if _auth.get("use_https", True) else "http"
            _what = []
            if use_https is not None:
                _what.append(f"访问模式已切换为 {_scheme.upper()}")
            if port is not None:
                _what.append(f"端口已更新为 {int(port)}")
            print(f" [lgw-box Web Panel] {'；'.join(_what)}，地址：{_scheme}://{get_public_ip()}:{_auth.get('port', 2012)}/")
        except Exception as exc:
            print(f" [lgw-box Web Panel] 切换访问模式失败：{exc}")

    if not CERT_FILE.is_file() or not KEY_FILE.is_file():
        tls_dir = AGENT_BASE / "tls"
        reused = False
        if tls_dir.is_dir():
            crts = sorted(p for p in tls_dir.glob("*.crt") if p.stat().st_size > 0)
            keys = {k.stem: k for k in tls_dir.glob("*.key") if k.stat().st_size > 0}
            for c in crts:
                if c.stem in keys:
                    shutil.copy2(c, CERT_FILE)
                    shutil.copy2(keys[c.stem], KEY_FILE)
                    os.chmod(KEY_FILE, 0o600)
                    # P1-4：自动复用的域名证书同样记外部源，续期钩子据此同步到面板
                    _atomic_write_json(CERT_META_FILE, {"mode": "auto-tls", "source": f"自动复用域名证书 ({c.name})", "cert_path": str(c), "key_path": str(keys[c.stem])})
                    reused = True
                    break
        if not reused:
            generate_self_signed_cert()


def load_auth() -> dict:
    return json.loads(AUTH_FILE.read_text(encoding="utf-8"))


def _save_auth(auth: dict) -> None:
    """写 auth.json：原子写（同目录临时文件 + os.replace）+ 0600。
    所有 auth.json 写盘都走这里，避免并发写互相覆盖、避免半截文件；
    凭据文件只允许属主读（Cue-3）。读-改-写序列的调用方须在外层持 _CONFIG_LOCK。"""
    tmp = AUTH_FILE.with_suffix(".tmp")
    tmp.write_text(json.dumps(auth, indent=2), encoding="utf-8")
    os.chmod(tmp, 0o600)
    os.replace(tmp, AUTH_FILE)


def _atomic_write(path: Path, data: bytes, mode: int = 0o600) -> None:
    """原子写文件：同目录临时文件（pid+随机串，防并发互盖）+ os.replace + chmod。
    锁定 #2：所有配置写盘（分片、元数据、中继、证书、服务文件、二进制）都走这里，
    不直接覆盖原文件；默认 0600（配置里含私钥/密码等凭据），服务文件等传 0o644。
    临时文件用 os.open(O_CREAT, 0600) 建（Cue-3：umask 022 下也不让同机其他用户
    在 chmod 之前读到凭据），落盘后再按 mode chmod。"""
    tmp = path.with_name(f".{path.name}.tmp.{os.getpid()}.{secrets.token_hex(4)}")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        # T20261130-027 实测：os.write() 只调一次且不看返回值时，磁盘写满会静默
        # 截断（/tmp tmpfs 写满时 81MB 二进制只落盘 74MB，仍返回成功，装出的
        # sing-box 一跑就段错误）。必须循环写满，写不满/写出 0 字节即报错，
        # 失败时删掉临时文件、不把残文件 replace 上去。
        view = memoryview(data)
        while view:
            n = os.write(fd, view)
            if n == 0:
                raise OSError("写入失败：write 返回 0 字节（磁盘可能已满）")
            view = view[n:]
    except BaseException:
        try:
            os.close(fd)
        except Exception:
            pass
        try:
            os.unlink(tmp)
        except Exception:
            pass
        raise
    os.close(fd)
    os.chmod(tmp, mode)
    os.replace(tmp, path)


def _atomic_write_json(path: Path, obj, mode: int = 0o600) -> None:
    _atomic_write(path, (json.dumps(obj, indent=2, ensure_ascii=False) + "\n").encode("utf-8"), mode)


def get_panel_base_path() -> str:
    """面板自定义访问路径（第四批⑦）：auth.json 的 base_path，未配置返回 ""。"""
    try:
        return (load_auth().get("base_path") or "").strip()
    except Exception:
        return ""


def _valid_base_path(v: str):
    """校验并规范化自定义访问路径："" 表示未配置；否则须以 / 开头、无尾斜杠、
    每段仅限字母/数字/点/下划线/连字符，且不能是 /api 或 /sub（会与 API 路由冲突）。"""
    v = (v or "").strip().rstrip("/")
    if not v:
        return ""
    if not v.startswith("/") or "//" in v or ".." in v or len(v) > 64:
        return None
    if not re.fullmatch(r"/[A-Za-z0-9._\-]+(/[A-Za-z0-9._\-]+)*", v):
        return None
    if v in ("/api", "/sub") or v.startswith("/api/") or v.startswith("/sub/"):
        return None
    return v


def set_panel_base_path(value: str) -> tuple[bool, str]:
    """改面板访问路径：只写 auth.json 的 base_path，不动账号密码与端口。
    面板只走端口 + 路径直连（https://服务器IP:端口/路径），不经任何反代
    （2026-11-30 老板定：不要 Caddy 反代、不装看守、不搞复杂）。"""
    norm = _valid_base_path(value)
    if norm is None:
        return False, "访问路径无效：须以 / 开头、每段仅限字母/数字/点/下划线/连字符，且不能是 /api 或 /sub"
    try:
        auth = load_auth()
    except Exception as exc:
        return False, f"读取鉴权配置失败：{exc}"
    auth["base_path"] = norm
    try:
        _save_auth(auth)
    except Exception as exc:
        return False, f"写入鉴权配置失败：{exc}"
    if not norm:
        return True, "已清除自定义访问路径，面板跟随当前访问地址"
    return True, f"面板访问路径已改为 {norm}，请用新路径访问。"


def set_panel_mode(use_https: bool) -> tuple[bool, str]:
    """切换面板 HTTP/HTTPS 模式并重启面板服务生效。"""
    try:
        auth = load_auth()
    except Exception as exc:
        return False, f"读取鉴权配置失败：{exc}"
    auth["use_https"] = bool(use_https)
    try:
        _save_auth(auth)
    except Exception as exc:
        return False, f"写入鉴权配置失败：{exc}"

    mode = "HTTPS" if use_https else "HTTP"
    scheme = "https" if use_https else "http"
    port = auth.get("port", 2012)

    # 判断面板是否以服务方式运行；若不是，配置已保存但需手动重启
    _svc = False
    try:
        r = subprocess.run(["systemctl", "is-active", "--quiet", "lgw-box-panel.service"],
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=5)
        _svc = (r.returncode == 0)
    except Exception:
        _svc = False
    if not _svc:
        try:
            r = subprocess.run(["rc-service", "lgw-box-panel", "status"],
                               stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=5)
            _svc = (r.returncode == 0)
        except Exception:
            _svc = False
    if not _svc:
        return True, f"配置已保存为 {mode} 模式，但面板不是以服务方式运行，未自动重启；请手动重启面板进程后用 {scheme}://服务器IP:{port}/ 打开。"

    def _restart():
        time.sleep(0.8)
        try:
            subprocess.run(["systemctl", "restart", "lgw-box-panel.service"],
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=15)
        except Exception:
            try:
                subprocess.run(["rc-service", "lgw-box-panel", "restart"],
                               stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=15)
            except Exception:
                pass

    threading.Thread(target=_restart, daemon=True).start()
    return True, f"已切换为 {mode} 模式，面板正在重启，请稍候用 {scheme}://服务器IP:{port}/ 重新打开；若 10 秒后仍打不开，请在终端执行 systemctl restart lgw-box-panel。"


def get_panel_mode() -> dict:
    try:
        auth = load_auth()
    except Exception:
        return {"use_https": True, "port": 2012}
    return {"use_https": bool(auth.get("use_https", True)), "port": auth.get("port", 2012)}


def change_admin_password(old_password: str, new_password: str, new_username: str = None) -> tuple[bool, str]:
    """改管理员密码/用户名（T20261129-033 P1）：
    验旧密码 → 新盐 + 新哈希 + 轮换 secret_key（旧会话立即失效，须用新密码重新登录）。"""
    try:
        auth = load_auth()
    except Exception as exc:
        return False, f"读取鉴权配置失败：{exc}"
    if not hmac.compare_digest(pbkdf2_hash(old_password or "", auth["salt"]), auth["password_hash"]):
        return False, "旧密码不正确"
    new_password = (new_password or "").strip()
    # 第四批①[高·安全]：strip 后先判非空（输两个空格也不能改成空密码）；
    # 长度只建议、不强制（总监已确认生产上 8 位强制要求没了，改为“建议 12 位以上”），
    # 短密码只由 _password_weak 给弱密码提醒，不拒绝。
    if not new_password:
        return False, "新密码不能为空"
    _new_user = None
    if new_username is not None:
        _new_user = new_username.strip()
        if _new_user and not USER_NAME_RE.match(_new_user):
            return False, "用户名仅限 1~64 位英文字母、数字、下划线、点或连字符（如 phone、pad_1、phone-1）"
    auth["salt"] = secrets.token_hex(16)
    auth["password_hash"] = pbkdf2_hash(new_password, auth["salt"])
    auth["secret_key"] = secrets.token_hex(32)
    # 锁定 #1：改密码复用同一套 session_epoch 吊销机制（epoch+1，旧 token 立即失效）；
    # secret_key 轮换保留——它还负责 clash_api secret 同步，不是第二套会话吊销机制。
    auth["session_epoch"] = int(auth.get("session_epoch", 0)) + 1
    if _new_user:
        auth["username"] = _new_user
    try:
        _save_auth(auth)
    except Exception as exc:
        return False, f"写入鉴权配置失败：{exc}"
    # 同步 clash_api secret（CUE §1）：secret_key 轮换后，基础配置里的 clash_api secret
    # 也要换成新值并重建/重启 sing-box，否则面板拿新密钥调旧配置会 401，流量断掉。
    # 同步失败不影响改密码本身（基础配置会还原，流量不断），只在文案里说明。
    try:
        sync_note = _sync_clash_secret_after_password_change(auth["secret_key"][:16])
    except Exception as exc:
        sync_note = f"；流量同步异常（{exc}），流量统计可能暂时不可用，请手动点「重启服务」"
    warn = _password_weak(new_password)
    tail = f"（提醒：{warn}）" if warn else ""
    return True, ("密码已修改" + (f"，用户名已改为 {auth['username']}") +
                  f"，旧密码与旧会话立即失效，请用新密码重新登录{tail}{sync_note}")


def _sync_clash_secret_after_password_change(new_secret: str) -> str:
    """改密码后同步 clash_api secret：基础配置换新值 → 合并校验 → 重启 sing-box。
    sing-box 未安装时只写基础配置（下次部署即用新值）；未运行时只合并、不重启
    （config.json 已换新值，下次启动即生效）。任一步失败都把基础配置还原为旧值
    （面板仍读旧值，流量不断），返回说明；成功返回同步说明，空串表示无需同步。"""
    base_f = SB_FRAG_DIR / "00_base.json"
    if not base_f.is_file():
        return ""
    try:
        old_raw = base_f.read_bytes()
        doc = json.loads(old_raw.decode("utf-8"))
    except Exception:
        return "；流量同步跳过（基础配置损坏），请手动点「重启服务」"
    old_secret = ((doc.get("experimental") or {}).get("clash_api") or {}).get("secret")
    if old_secret == new_secret:
        return ""
    try:
        exp = doc.setdefault("experimental", {})
        clash = exp.setdefault("clash_api", {})
        clash["secret"] = new_secret
        _atomic_write_json(base_f, doc)
    except Exception as exc:
        return f"；流量同步失败（写基础配置失败：{exc}），请手动点「重启服务」"
    sb = find_sb_bin()
    if not (os.path.isfile(sb) or shutil.which(sb)):
        return ""
    ok, m = merge_and_validate()
    if not ok:
        try:
            _atomic_write(base_f, old_raw)
        except Exception:
            pass
        return f"；流量同步失败（配置合并失败，已还原：{m}），请手动点「重启服务」"
    if not is_singbox_active():
        return "；流量统计已同步到配置（sing-box 当前未运行，下次启动即生效）"
    ok_s, err_s = _restart_singbox_verified()
    if not ok_s:
        try:
            _atomic_write(base_f, old_raw)
        except Exception:
            pass
        merge_and_validate()
        _ok_r, _err_r = _restart_singbox_verified()
        return f"；流量同步失败（sing-box 重启失败，已还原：{err_s}），请手动点「重启服务」" + ("" if _ok_r else f"（注意：回滚重启后服务仍未起来：{_err_r}）")
    return "；流量统计已同步（sing-box 已重建重启）"


def _panel_service_active() -> bool:
    """面板是否以 systemd/OpenRC 服务方式运行（set_panel_mode 同款判断）。"""
    try:
        r = subprocess.run(["systemctl", "is-active", "--quiet", "lgw-box-panel.service"],
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=5)
        if r.returncode == 0:
            return True
    except Exception:
        pass
    try:
        r = subprocess.run(["rc-service", "lgw-box-panel", "status"],
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=5)
        return r.returncode == 0
    except Exception:
        return False


def _restart_panel_service():
    """后台线程重启面板服务（systemd 优先，OpenRC 兜底）。"""
    def _run():
        time.sleep(0.8)
        try:
            subprocess.run(["systemctl", "restart", "lgw-box-panel.service"],
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=15)
        except Exception:
            try:
                subprocess.run(["rc-service", "lgw-box-panel", "restart"],
                               stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=15)
            except Exception:
                pass
    threading.Thread(target=_run, daemon=True).start()


def _restart_panel_after_cert() -> None:
    """换证书后重启面板进程（2026-11-30，老板实测定位：热加载是 bug）。

    之前 verify_and_apply_cert 换完证书直接调 ACTIVE_SSL_CTX.load_cert_chain()，
    想“零停机热加载”。Python 的 ssl 模块不支持这么干：面板自己的当前连接正
    用着同一个上下文，握手进行中改证书等于动了底层状态，accept 循环直接卡死
    ——进程活着、端口监听、日志无报错，就是不接新连接；重启面板后立刻恢复。
    所以换证书后必须重启进程，启动时重新建 SSLContext 读新证书文件。

    服务方式走 systemctl（OpenRC 兜底）；非服务方式（直接 python3 server.py
    启动）走 os.execv 原地重执行自身（同 PID，启动参数不变，init 相关参数会
    剥掉，避免重跑 init 改写 auth.json）。后台线程等 0.8s 再动手，让本次
    HTTP 响应先发出去。
    安全阀：只有本进程就是面板服务本身（argv[0] 是 server.py）才重启；
    测试/CLI 直接调 verify_and_apply_cert 时不触发，避免把调用者进程重执行成面板。"""
    if os.path.basename(sys.argv[0]) != "server.py":
        return
    def _run():
        time.sleep(0.8)
        if _panel_service_active():
            try:
                subprocess.run(["systemctl", "restart", "lgw-box-panel.service"],
                               stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=15)
            except Exception:
                try:
                    subprocess.run(["rc-service", "lgw-box-panel", "restart"],
                                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=15)
                except Exception:
                    pass
            # systemctl/rc-service 若已把旧进程停掉，上面那行不会返回；能执行到
            # 这里说明服务重启没动到本进程，继续走 execv 兜底，保证一定重启。
        try:
            sys.stdout.flush()
            sys.stderr.flush()
        except Exception:
            pass
        argv = _strip_init_args(sys.argv)
        try:
            # 带 -u 重执行：解释器参数不进 sys.argv，不加的话重启后的进程是块缓冲，
            # 日志要攒满才落盘（排障时看不到实时日志）。
            os.execv(sys.executable, [sys.executable, "-u", os.path.abspath(argv[0]), *argv[1:]])
        except Exception:
            pass
    threading.Thread(target=_run, daemon=True).start()


def _strip_init_args(argv: list) -> list:
    """去掉重启时不能重跑的 init 参数：--init-only（重跑会直接退出不服务）、
    --init-user/--init-pass（重跑会改写 auth.json、轮换 secret_key 踢掉所有会话）、
    --init-pass-stdin。只剥参数本身，其余启动参数（--port/--http/--https）原样保留。"""
    skip_next = False
    out = []
    for a in argv:
        if skip_next:
            skip_next = False
            continue
        if a in ("--init-user", "--init-pass"):
            skip_next = True
            continue
        if a.startswith("--init-user=") or a.startswith("--init-pass="):
            continue
        if a in ("--init-pass-stdin", "--init-only"):
            continue
        out.append(a)
    return out or argv


def _rewrite_service_port(port: int) -> str:
    """把面板服务启动命令里的 --port 改成新端口（T20261129-033 P1，F25 防分叉关键）：
    systemd 单元与 OpenRC 脚本都把端口写死在启动命令里，只改 auth.json 不改它们，
    重启后服务仍监听旧端口、auth.json 却记新端口——正是 F25 分叉。改端口必须三处同步：
    auth.json + 服务启动命令 + 重启。返回改动说明（空串表示无服务文件可改）。"""
    notes = []
    svc = Path("/etc/systemd/system/lgw-box-panel.service")
    if svc.is_file():
        try:
            txt = svc.read_text(encoding="utf-8")
            new_txt, n = re.subn(r"(--port\s+)\d+", r"\g<1>" + str(port), txt)
            if n:
                _atomic_write(svc, new_txt.encode("utf-8"), 0o644)
                subprocess.run(["systemctl", "daemon-reload"],
                               stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=10)
                notes.append("systemd 单元已同步")
            else:
                notes.append("systemd 单元无 --port 可改（已按 auth.json 启动）")
        except Exception as exc:
            return f"改写 systemd 单元失败：{exc}"
    rc = Path("/etc/init.d/lgw-box-panel")
    if rc.is_file():
        try:
            txt = rc.read_text(encoding="utf-8")
            new_txt, n = re.subn(r"(--port\s+)\d+", r"\g<1>" + str(port), txt)
            if n:
                _atomic_write(rc, new_txt.encode("utf-8"), 0o644)
                notes.append("OpenRC 脚本已同步")
        except Exception as exc:
            return f"改写 OpenRC 脚本失败：{exc}"
    return "；".join(notes)


def set_panel_port(port) -> tuple[bool, str]:
    """改面板端口（T20261129-033 P1）：auth.json + 服务启动命令 + 重启三步一体，绝不分叉（F25）。
    服务启动时 --port 优先于 auth.json，所以必须先改服务文件再重启，否则重启后仍是旧端口。"""
    try:
        port = int(port)
    except Exception:
        return False, "端口须为 1-65535 的数字"
    if not (1 <= port <= 65535):
        return False, "端口须在 1-65535 之间"
    if port == 9090:
        return False, "端口 9090 已被 clash_api 占用，请换一个端口"
    try:
        auth = load_auth()
    except Exception as exc:
        return False, f"读取鉴权配置失败：{exc}"
    old_port = auth.get("port", 2012)
    if port == old_port:
        return True, f"面板端口已是 {port}，无需更改"
    if _port_listening(port, "tcp"):
        return False, f"端口 {port} 已被占用（有进程在监听），请换一个端口"
    # 已配置给节点的端口也不能抢
    frag_ports = set()
    try:
        if SB_FRAG_DIR.is_dir():
            for jf in SB_FRAG_DIR.glob("*.json"):
                try:
                    doc = json.loads(jf.read_text(encoding="utf-8"))
                except Exception:
                    continue
                for ib in doc.get("inbounds", []) or []:
                    if isinstance(ib.get("listen_port"), int):
                        frag_ports.add(ib["listen_port"])
    except Exception:
        pass
    if port in frag_ports:
        return False, f"端口 {port} 已被节点占用（分片配置），请换一个端口"
    auth["port"] = port
    try:
        _save_auth(auth)
    except Exception as exc:
        return False, f"写入鉴权配置失败：{exc}"
    scheme = "https" if auth.get("use_https", True) else "http"
    # 先同步服务启动命令（无论服务当前是否在运行——服务文件存在就必须跟 auth.json 一致，
    # 否则服务停着时改端口、下次启动仍是旧端口，F25 分叉重现）
    svc_note = _rewrite_service_port(port)
    if svc_note.startswith("改写") and "失败" in svc_note:
        return False, f"auth.json 已写入新端口 {port}，但{svc_note}；服务未重启，当前仍监听旧端口 {old_port}，请 SSH 手动修服务文件后重启。"
    if not _panel_service_active():
        return True, (f"端口已写入 auth.json（{old_port} → {port}）{('，' + svc_note) if svc_note else ''}，"
                      f"但面板不是以服务方式运行，未自动重启；"
                      f"请手动重启面板进程后用 {scheme}://服务器IP:{port}/ 打开。")
    _restart_panel_service()
    return True, (f"端口已改为 {port}（auth.json 与服务启动命令已同步{('，' + svc_note) if svc_note else ''}），"
                  f"面板正在重启，请稍候用 {scheme}://服务器IP:{port}/ 重新打开；"
                  f"若 10 秒后仍打不开，请在终端执行 systemctl restart lgw-box-panel。")


def get_bbr_status() -> dict:
    """当前拥塞控制与 BBR 开关状态。"""
    cur = ""
    try:
        cur = subprocess.run(["sysctl", "-n", "net.ipv4.tcp_congestion_control"],
                             capture_output=True, text=True, timeout=4).stdout.strip()
    except Exception:
        pass
    if not cur:
        try:
            cur = Path("/proc/sys/net/ipv4/tcp_congestion_control").read_text().strip()
        except Exception:
            cur = "unknown"
    enabled = (cur == "bbr") and BBR_SYSCTL_CONF.is_file()
    return {"enabled": enabled, "current": cur}


def set_bbr(enabled: bool) -> tuple[bool, str]:
    """BBR 开关（T20261129-033 P1）：开 = 写 sysctl 配置并应用（与 CLI 同一套）；
    关 = 删配置并切回 cubic + 默认队列。"""
    if enabled:
        ok, note = apply_bbr_and_buffers()
        if not ok:
            return False, f"BBR 开启失败：{note}"
        return True, f"BBR 已开启，当前拥塞控制：{note}"
    try:
        if BBR_SYSCTL_CONF.is_file():
            BBR_SYSCTL_CONF.unlink()
    except Exception as exc:
        return False, f"删除 BBR 配置失败：{exc}"
    try:
        subprocess.run(["sysctl", "-w", "net.ipv4.tcp_congestion_control=cubic"],
                       capture_output=True, text=True, timeout=5)
        subprocess.run(["sysctl", "-w", "net.core.default_qdisc=pfifo_fast"],
                       capture_output=True, text=True, timeout=5)
        cur = subprocess.run(["sysctl", "-n", "net.ipv4.tcp_congestion_control"],
                             capture_output=True, text=True, timeout=4).stdout.strip()
    except Exception as exc:
        return False, f"切换拥塞控制失败：{exc}"
    return True, f"BBR 已关闭，当前拥塞控制：{cur or 'cubic'}（已恢复 cubic）"


def sign_session(username: str, secret: str, epoch: int = 0) -> str:
    """会话 token：username|exp|epoch|sig。epoch 绑定签发时的 session_epoch（锁定 #1），
    logout/改密码时 epoch+1，旧 token 立即失效。升级前签发的旧格式 token（无 epoch 段）
    校验失败，用户只需重新登录一次。"""
    exp = int(time.time()) + SESSION_TTL
    msg = f"{username}|{exp}|{int(epoch)}"
    sig = hmac.new(secret.encode(), msg.encode(), hashlib.sha256).hexdigest()
    return base64.urlsafe_b64encode(f"{msg}|{sig}".encode()).decode()


def verify_session(token: str, secret: str, epoch: int = 0) -> bool:
    if not token:
        return False
    try:
        raw = base64.urlsafe_b64decode(token.encode()).decode()
        username, exp_s, epoch_s, sig = raw.split("|", 3)
        if int(epoch_s) != int(epoch):
            return False
        if int(exp_s) < int(time.time()):
            return False
        exp_sig = hmac.new(secret.encode(), f"{username}|{exp_s}|{epoch_s}".encode(), hashlib.sha256).hexdigest()
        return hmac.compare_digest(sig, exp_sig)
    except Exception:
        return False


def open_firewall_port(port: int, proto: str = "tcp"):
    try:
        if shutil.which("ufw"):
            st = subprocess.run(["ufw", "status"], capture_output=True, text=True, timeout=4)
            if "Status: active" in st.stdout:
                subprocess.run(["ufw", "allow", f"{port}/{proto}"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        elif shutil.which("firewall-cmd"):
            st = subprocess.run(["systemctl", "is-active", "firewalld"], capture_output=True, text=True, timeout=4)
            if st.stdout.strip() == "active":
                subprocess.run(["firewall-cmd", "--zone=public", f"--add-port={port}/{proto}", "--permanent"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
                subprocess.run(["firewall-cmd", "--reload"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    except Exception:
        pass


def ensure_singbox_installed() -> tuple[bool, str]:
    sb = find_sb_bin()
    if os.path.isfile(sb) and os.access(sb, os.X_OK):
        return True, sb

    arch_map = {"x86_64": "linux-amd64", "amd64": "linux-amd64", "aarch64": "linux-arm64", "arm64": "linux-arm64", "armv8": "linux-arm64"}
    arch = arch_map.get(platform.machine().lower())
    if not arch:
        return False, f"当前 CPU 架构 ({platform.machine()}) 暂不支持自动下载"

    try:
        SB_DIR.mkdir(parents=True, exist_ok=True)
        req = urllib.request.Request("https://api.github.com/repos/SagerNet/sing-box/releases/latest", headers={"User-Agent": "lgw-box-Panel"})
        with urllib.request.urlopen(req, timeout=12) as resp:
            rel = json.loads(resp.read().decode("utf-8"))
        tag = rel["tag_name"]
        url = f"https://github.com/SagerNet/sing-box/releases/download/{tag}/sing-box-{tag.lstrip('v')}-{arch}.tar.gz"

        with tempfile.TemporaryDirectory() as tmpd:
            tgz = Path(tmpd) / "sb.tar.gz"
            req_bin = urllib.request.Request(url, headers={"User-Agent": "lgw-box-Panel"})
            with urllib.request.urlopen(req_bin, timeout=30) as resp:
                data = resp.read()
            # 包大小校验：过小/过大都拒绝（非正常 tarball）
            if len(data) < 1024 * 1024 or len(data) > 200 * 1024 * 1024:
                return False, f"sing-box 安装包大小异常（{len(data)} 字节），已拒绝安装"
            tgz.write_bytes(data)
            fname = f"sing-box-{tag.lstrip('v')}-{arch}.tar.gz"
            # P0-3（T20261130-027）：校验策略统一为三级，失败即停、绝不无校验安装。
            # 1) release assets 里的 checksums/sha256 文件（官方若恢复发布）；
            # 2) GitHub release API 自带的 asset digest 字段（"sha256:..."，实测 v1.14.6
            #    的 linux-amd64 包自带）；3) 两者都没有 → 明确报错拒绝安装。
            # （H1 时 checksums.txt 已停发，旧逻辑在 1) 缺失时只警告后继续装，
            #  等于长期无校验安装；digest 是现在唯一可用的官方校验值。）
            got_sum = hashlib.sha256(data).hexdigest()
            verified = False
            sum_name = None
            asset_digest = None
            for a in (rel.get("assets") or []):
                nm = (a or {}).get("name") or ""
                if nm == fname:
                    asset_digest = (a or {}).get("digest") or ""
                if sum_name is None and re.search(r"checksum|sha256", nm, re.I):
                    sum_name = nm
            if sum_name:
                try:
                    req_chk = urllib.request.Request(
                        f"https://github.com/SagerNet/sing-box/releases/download/{tag}/{sum_name}",
                        headers={"User-Agent": "lgw-box-Panel"})
                    with urllib.request.urlopen(req_chk, timeout=15) as resp:
                        checksums = resp.read().decode("utf-8", errors="ignore")
                except Exception:
                    pass
                else:
                    want = None
                    for ln in checksums.splitlines():
                        parts = ln.split()
                        if len(parts) >= 2 and parts[-1].strip().lstrip("*") == fname:
                            want = parts[0].strip().lower()
                            break
                    if want:
                        if not hmac.compare_digest(got_sum, want):
                            return False, "sing-box 安装包 SHA256 校验失败（与官方 checksums 文件不符），已拒绝安装"
                        verified = True
            if not verified and asset_digest:
                want = asset_digest.strip().lower()
                if want.startswith("sha256:"):
                    if hmac.compare_digest(got_sum, want[len("sha256:"):]):
                        verified = True
                    else:
                        return False, "sing-box 安装包 SHA256 校验失败（与 GitHub release API 的 asset digest 不符），已拒绝安装"
                # 非 sha256 的 digest（如 sha512）暂无法比对：不视为“已校验”，
                # 落到下面的“无法校验”分支拒绝安装，不静默放行。
            if not verified:
                return False, ("无法校验 sing-box 安装包完整性：官方 release 既未提供 checksums 文件，"
                               "release API 也未返回该安装包的 sha256 digest，已拒绝安装（请稍后重试或检查 GitHub 访问）")
            bin_data = None
            with tarfile.open(tgz, "r:gz") as tf:
                for m in tf.getmembers():
                    if m.name.endswith("/sing-box") and m.isfile():
                        fobj = tf.extractfile(m)
                        if fobj:
                            bin_data = fobj.read()
                            break
            if not bin_data:
                return False, "解压 sing-box 二进制失败"
            # ELF 头校验：必须是 ELF 可执行文件
            if not bin_data.startswith(b"\x7fELF"):
                return False, "sing-box 二进制不是 ELF 可执行文件，已拒绝安装"
            _atomic_write(SB_BIN, bin_data, 0o755)
            # T20261130-027 实测：只验 tarball 不验落盘二进制不够——/tmp 写满时
            # 落盘曾静默截断（74MB/81MB），装完一跑就段错误。落盘后按大小 +
            # SHA256 再验一次，对不上就删残文件、报失败，绝不留坏二进制。
            # 注意：落盘的是解压出的二进制，必须与 bin_data 的哈希比对——
            # got_sum 是安装包（tarball）的哈希，两者永远不同，错用会导致
            # 每次安装都在最后一步失败并删掉刚装好的二进制（2026-12-01 实测抓到）。
            bin_sum = hashlib.sha256(bin_data).hexdigest()
            try:
                landed = SB_BIN.stat().st_size
                landed_sum = hashlib.sha256(SB_BIN.read_bytes()).hexdigest()
            except Exception as exc:
                return False, f"sing-box 落盘后校验失败（无法读取已安装的二进制）: {exc}"
            if landed != len(bin_data) or not hmac.compare_digest(landed_sum, bin_sum):
                try:
                    SB_BIN.unlink()
                except Exception:
                    pass
                return False, (f"sing-box 落盘后校验失败：已安装 {landed} 字节、期望 {len(bin_data)} 字节，"
                               f"SHA256 {landed_sum[:16]}…、期望 {bin_sum[:16]}…"
                               "（磁盘可能已满），残文件已删除，请清理磁盘后重试")

        if not SB_BIN.is_file():
            return False, "解压 sing-box 二进制失败"

        if shutil.which("systemctl"):
            svc = Path("/etc/systemd/system/sing-box.service")
            if not svc.is_file():
                _atomic_write(svc, (
                    "[Unit]\nDescription=sing-box service\nAfter=network.target nss-lookup.target\n\n"
                    "[Service]\nUser=root\nWorkingDirectory=/root\n"
                    "CapabilityBoundingSet=CAP_NET_ADMIN CAP_NET_BIND_SERVICE CAP_DAC_READ_SEARCH\n"
                    "AmbientCapabilities=CAP_NET_ADMIN CAP_NET_BIND_SERVICE CAP_DAC_READ_SEARCH\n"
                    f"ExecStart={SB_BIN} run -c {SB_RUNTIME_JSON}\n"
                    "Restart=on-failure\nRestartSec=3\nLimitNOFILE=infinity\n\n"
                    "[Install]\nWantedBy=multi-user.target\n"
                ).encode("utf-8"), 0o644)
                subprocess.run(["systemctl", "daemon-reload"], check=False)
                subprocess.run(["systemctl", "enable", "sing-box.service"], check=False)
        elif Path("/etc/alpine-release").is_file():
            init_p = Path("/etc/init.d/sing-box")
            _atomic_write(init_p, (
                "#!/sbin/openrc-run\ndescription=\"sing-box\"\n"
                f"command=\"{SB_BIN}\"\ncommand_args=\"run -c {SB_RUNTIME_JSON}\"\n"
                "command_background=true\npidfile=\"/var/run/sing-box.pid\"\n"
            ).encode("utf-8"), 0o755)
            subprocess.run(["rc-update", "add", "sing-box", "default"], check=False)

        return True, str(SB_BIN)
    except Exception as exc:
        return False, f"自动下载安装 sing-box 失败: {exc}"


def control_singbox(action: str) -> tuple[bool, str]:
    if shutil.which("systemctl"):
        r = subprocess.run(["systemctl", action, "sing-box"], capture_output=True, text=True, timeout=15)
        return r.returncode == 0, (r.stderr or r.stdout).strip()
    if shutil.which("rc-service"):
        r = subprocess.run(["rc-service", "sing-box", action], capture_output=True, text=True, timeout=15)
        return r.returncode == 0, (r.stderr or r.stdout).strip()
    return False, "未找到服务管理器"


def _restart_singbox_verified(timeout: float = 5.0) -> tuple[bool, str]:
    """重启 sing-box 并验证服务真的起来了（锁定 #2）：只看 systemctl restart 返回 0 不够，
    配置过了 check 也可能在启动时失败（端口被占等）。重启后轮询 is_singbox_active()，
    超时仍未 active 视为重启失败，调用方走回滚。回滚重启也用它验证。"""
    ok, err = control_singbox("restart")
    if not ok:
        return False, err
    deadline = time.time() + timeout
    while time.time() < deadline:
        if is_singbox_active():
            return True, ""
        time.sleep(0.5)
    return False, "sing-box 重启命令已返回，但服务未进入 active 状态（可能启动失败，请执行 systemctl status sing-box 查看）"


def is_singbox_active() -> bool:
    if shutil.which("systemctl"):
        r = subprocess.run(["systemctl", "is-active", "sing-box"], capture_output=True, text=True, timeout=4)
        if r.stdout.strip() == "active":
            return True
    return subprocess.run(["pgrep", "-f", "sing-box"], capture_output=True).returncode == 0


# SRS 远程规则集（F4）：与 documents/sing-box.json 模板同名同源（MetaCubeX .srs）
def _github_url(u: str) -> str:
    """L1：与 CLI github_url()（01_env.sh:139）一致——默认直连 raw.githubusercontent.com，
    仅当环境变量 GH_PROXY/GH_MIRROR 设置时才加代理前缀；不再硬编码 gh-proxy.com。"""
    proxy = (os.environ.get("GH_PROXY") or os.environ.get("GH_MIRROR") or "").rstrip("/")
    return f"{proxy}/{u}" if proxy else u


SRS_RULE_SETS = [
    {"tag": "geosite-cn", "type": "remote", "format": "binary",
     "url": _github_url("https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/sing/geo/geosite/cn.srs"),
     "http_client": "direct-client", "update_interval": "1d"},
    {"tag": "geosite-geolocation-!cn", "type": "remote", "format": "binary",
     "url": _github_url("https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/sing/geo/geosite/geolocation-!cn.srs"),
     "http_client": "direct-client", "update_interval": "1d"},
    {"tag": "geoip-cn", "type": "remote", "format": "binary",
     "url": _github_url("https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/sing/geo/geoip/cn.srs"),
     "http_client": "direct-client", "update_interval": "1d"},
    {"tag": "geoip-private", "type": "remote", "format": "binary",
     "url": _github_url("https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/sing/geo/geoip/private.srs"),
     "http_client": "direct-client", "update_interval": "1d"},
]


def _ensure_base_sections(doc: dict):
    """往 00_base.json 里接入 SRS 规则集 + 国内外分离 DNS + clash_api（F4/F5）。
    幂等：rule_set 与规则只补缺失项，不动其他自定义内容；DNS 整段由面板管理。"""
    doc["log"] = {"level": "warn", "timestamp": True}
    # sing-box 1.14 已移除旧版 DNS server 格式（address/strategy/detour 逐 server 写）：
    # server 一律用 type + server，strategy/final 只放顶层，与 modules/02_singbox.sh 的
    # ensure_sb_base_json 模板一致；旧格式 merge 直接 FATAL（legacy DNS server formats
    # are deprecated in 1.12.0 and removed in 1.14.0）。
    doc["dns"] = {
        "servers": [
            {"tag": "dns_direct", "type": "udp", "server": "223.5.5.5"},
            {"tag": "dns_proxy", "type": "https", "server": "1.1.1.1", "server_port": 443, "path": "/dns-query"},
            {"tag": "dns_fakeip", "type": "fakeip",
             "inet4_range": "198.18.0.0/15", "inet6_range": "fc00::/18"},
            {"tag": "local", "type": "local"},
        ],
        "rules": [
            {"rule_set": "geosite-cn", "server": "dns_direct"},
            {"rule_set": "geosite-geolocation-!cn", "server": "dns_fakeip"},
        ],
        "final": "dns_direct",
        "strategy": "prefer_ipv4",
    }
    exp = doc.setdefault("experimental", {})
    clash = {"external_controller": "127.0.0.1:9090", "external_ui": "", "default_mode": "rule"}
    secret = _clash_api_secret()
    if secret:
        clash["secret"] = secret
    exp["clash_api"] = clash
    if "outbounds" not in doc:
        doc["outbounds"] = [{"type": "direct", "tag": "direct"}]
    route = doc.setdefault("route", {})
    route.setdefault("default_domain_resolver", "local")
    # sing-box 1.14：rule_set 的 download_detour 已废弃（1.16 移除），改走显式 http_client；
    # 无 detour 的直连客户端（直接拨号）可避开 1.14.0 的 "empty direct" 校验 bug，
    # 也不触发隐式默认客户端的废弃 WARN；default_http_client 须显式指定才不报 WARN。
    hc = doc.setdefault("http_clients", [])
    if not any(isinstance(c, dict) and c.get("tag") == "direct-client" for c in hc):
        hc.append({"tag": "direct-client"})
    route.setdefault("default_http_client", "direct-client")
    rs = route.setdefault("rule_set", [])
    # 迁移旧配置：已落盘的 download_detour 条目（1.14 WARN，1.16 将失效）改走 http_client；
    # shell 写的无下载字段条目也补上，避免回落到隐式默认客户端；用户自有的 http_client 不动。
    for r in rs:
        if isinstance(r, dict) and r.get("type") == "remote":
            if "download_detour" in r:
                del r["download_detour"]
            r.setdefault("http_client", "direct-client")
            # L1 迁移：旧硬编码 gh-proxy.com 前缀改走 _github_url()（默认直连；配了 GH_PROXY 则用配置的代理）
            _u = r.get("url") or ""
            if _u.startswith("https://gh-proxy.com/"):
                r["url"] = _github_url(_u[len("https://gh-proxy.com/"):])
    have = {r.get("tag") for r in rs if isinstance(r, dict)}
    for s in SRS_RULE_SETS:
        if s["tag"] not in have:
            rs.append(dict(s))
    rules = route.setdefault("rules", [])
    if not any(isinstance(r, dict) and r.get("action") == "sniff" for r in rules):
        rules.insert(0, {"action": "sniff", "timeout": "1s"})
    if not any(isinstance(r, dict) and r.get("protocol") == "dns" and r.get("action") == "hijack-dns" for r in rules):
        rules.insert(1, {"protocol": "dns", "action": "hijack-dns"})
    # M1：补 CLI 已有的两条防滥用规则（25 端口 reject、私有 IP reject），幂等 upsert；
    # 放在 geoip/geosite 直连规则之前，保证先拦后放（sing-box 按顺序匹配）。
    if not any(isinstance(r, dict) and r.get("port") == 25 and r.get("action") == "reject" for r in rules):
        rules.append({"port": 25, "action": "reject"})
    if not any(isinstance(r, dict) and r.get("ip_is_private") is True and r.get("action") == "reject" for r in rules):
        rules.append({"ip_is_private": True, "action": "reject"})
    for rs_tag in ("geosite-cn", "geoip-cn", "geoip-private", "geosite-geolocation-!cn"):
        if not any(isinstance(r, dict) and r.get("rule_set") == rs_tag for r in rules):
            rules.append({"rule_set": rs_tag, "outbound": "direct"})
    route["rules"] = rules


def ensure_base_fragment():
    SB_FRAG_DIR.mkdir(parents=True, exist_ok=True)
    base_f = SB_FRAG_DIR / "00_base.json"
    if base_f.is_file():
        try:
            doc = json.loads(base_f.read_text(encoding="utf-8"))
        except Exception:
            doc = {}
    else:
        doc = {
            "log": {"level": "warn", "timestamp": True},
            "dns": {"servers": [{"tag": "local", "type": "local"}]},
            "outbounds": [{"type": "direct", "tag": "direct"}],
            "route": {
                "default_domain_resolver": "local",
                "rules": [
                    {"action": "sniff", "timeout": "1s"},
                    {"protocol": "dns", "action": "hijack-dns"},
                ],
            },
        }
    _ensure_base_sections(doc)
    _sync_relay_rules_to_doc(doc)
    _atomic_write_json(base_f, doc)


def merge_and_validate() -> tuple[bool, str]:
    sb = find_sb_bin()
    if not os.path.isfile(sb) and not shutil.which(sb):
        return False, "尚未安装 sing-box，请先点击一键部署节点"

    ensure_base_fragment()
    SB_WORK_DIR.mkdir(parents=True, exist_ok=True)
    # 临时文件名带 pid + 随机串（#62）：固定名并发时会互相覆盖
    tmp_cfg = SB_WORK_DIR / f"config.tmp_check.{os.getpid()}.{secrets.token_hex(4)}.json"
    tmp_cfg.unlink(missing_ok=True)

    # 节点停用：只把已启用的分片拷进临时目录再 merge（停用的不进合并配置，客户端连不上；
    # 分片文件本身保留在原地，配置和用户都在）。不用改名/移文件，避免崩溃后丢节点；
    # 也不往分片里写元数据——sing-box merge 对未知顶级键报 unknown field。
    # 00_base.json 与非 *inbounds.json 的分片恒进；*inbounds.json 按元数据 enabled 过滤。
    # shell 的 rebuild_and_restart_singbox 用同一规则（见 modules/02_singbox.sh），
    # 否则 CLI 重建会把面板停用的节点重新带入。
    _meta = _load_node_meta()
    _merge_dir = SB_WORK_DIR / f"merge_frag.{os.getpid()}.{secrets.token_hex(4)}"
    _merge_dir.mkdir(parents=True, exist_ok=True)
    try:
        for _jf in SB_FRAG_DIR.glob("*.json"):
            if _jf.name == "00_base.json" or not _jf.name.endswith("inbounds.json"):
                shutil.copy2(_jf, _merge_dir / _jf.name)
            elif _node_meta_for(_jf.name, _meta)["enabled"]:
                shutil.copy2(_jf, _merge_dir / _jf.name)
        try:
            m = subprocess.run([sb, "merge", tmp_cfg.name, "-C", str(_merge_dir), "-D", str(SB_WORK_DIR)], cwd=str(SB_WORK_DIR), capture_output=True, text=True, timeout=15)
        except subprocess.TimeoutExpired:
            tmp_cfg.unlink(missing_ok=True)
            return False, "sing-box merge 超时（15 秒内未返回），请检查服务状态后重试"
        if m.returncode != 0 or not tmp_cfg.is_file():
            tmp_cfg.unlink(missing_ok=True)
            return False, f"合并分片失败: {(m.stderr or m.stdout).strip()}"

        try:
            c = subprocess.run([sb, "check", "-c", str(tmp_cfg), "-D", str(SB_WORK_DIR)], cwd=str(SB_WORK_DIR), capture_output=True, text=True, timeout=15)
        except subprocess.TimeoutExpired:
            tmp_cfg.unlink(missing_ok=True)
            return False, "sing-box check 超时（15 秒内未返回），请检查服务状态后重试"
        if c.returncode != 0:
            tmp_cfg.unlink(missing_ok=True)
            return False, f"sing-box 配置语法校验未通过: {(c.stderr or c.stdout).strip()}"

        os.replace(tmp_cfg, SB_RUNTIME_JSON)
        # merge 会把证书/私钥内联进 config.json（#73）：落盘后立即收紧权限，防同机其他用户读走私钥
        try:
            os.chmod(SB_RUNTIME_JSON, 0o600)
        except Exception:
            pass
        return True, "OK"
    finally:
        shutil.rmtree(_merge_dir, ignore_errors=True)


def get_reality_pbk(priv_key: str) -> str:
    rk = SB_FRAG_DIR / "reality_key"
    if rk.is_file():
        for ln in rk.read_text(encoding="utf-8", errors="ignore").splitlines():
            if "publicKey:" in ln:
                val = ln.split("publicKey:", 1)[1].strip()
                if val:
                    return val
    if not priv_key:
        return ""
    if priv_key in _pbk_cache:
        return _pbk_cache[priv_key]
    try:
        raw = base64.urlsafe_b64decode(priv_key + "=" * (-len(priv_key) % 4))
        if len(raw) == 32:
            der = bytes.fromhex("302e020100300506032b656e04220420") + raw
            p = subprocess.run(["openssl", "pkey", "-inform", "DER", "-pubout", "-outform", "DER"], input=der, capture_output=True, timeout=3)
            if p.returncode == 0 and len(p.stdout) >= 32:
                pbk = base64.urlsafe_b64encode(p.stdout[-32:]).decode().rstrip("=")
                _pbk_cache[priv_key] = pbk
                return pbk
    except Exception:
        pass
    return ""


def check_port_conflict(port: int, ignore_filename: str = "") -> str:
    try:
        panel_port = load_auth().get("port", 2012)
        if port == panel_port:
            return f"端口 {port} 已被当前网页管理面板占用，请换一个端口"
    except Exception:
        pass
    if SB_FRAG_DIR.is_dir():
        for jf in SB_FRAG_DIR.glob("*inbounds.json"):
            if jf.name == ignore_filename:
                continue
            try:
                doc = json.loads(jf.read_text(encoding="utf-8"))
                for ib in doc.get("inbounds", []):
                    if ib.get("listen_port") == port:
                        return f"端口 {port} 已被节点 [{jf.name}] 占用，请换一个端口"
            except Exception:
                continue
    return ""


def get_base_users() -> list[tuple[str, str]]:
    if SB_FRAG_DIR.is_dir():
        for jf in sorted(SB_FRAG_DIR.glob("*inbounds.json")):
            try:
                users = json.loads(jf.read_text(encoding="utf-8")).get("inbounds", [{}])[0].get("users", [])
                if users:
                    # 第六批①：去协议后缀取基名，不取首段（phone-1/phone-2 不能压成 phone）
                    _, _sfx, _ = PROTO_SUFFIX_MAP.get(jf.name, ("", "", False))
                    return [
                        (_strip_proto_suffix(u.get("name") or u.get("username") or "default", _sfx),
                         u.get("uuid") or u.get("password") or uuid_v4())
                        for u in users
                    ]
            except Exception:
                continue
    return [("default", uuid_v4())]


BBR_SYSCTL_CONF = Path("/etc/sysctl.d/99-lgw-box-singbox.conf")
BBR_SYSCTL_CONTENT = """net.core.default_qdisc = fq
net.ipv4.tcp_congestion_control = bbr
net.core.rmem_max = 33554432
net.core.wmem_max = 33554432
net.core.rmem_default = 1048576
net.core.wmem_default = 1048576
net.ipv4.tcp_rmem = 4096 87380 33554432
net.ipv4.tcp_wmem = 4096 65536 33554432
net.ipv4.udp_rmem_min = 16384
net.ipv4.udp_wmem_min = 16384
net.ipv4.tcp_fastopen = 3
net.ipv4.tcp_mtu_probing = 1
net.ipv4.tcp_slow_start_after_idle = 0
net.core.somaxconn = 8192
"""


def apply_bbr_and_buffers() -> tuple[bool, str]:
    """面板版 BBR + 32MB 缓冲调优（#38）：与 CLI apply_bbr_and_buffers 同一套 sysctl，幂等写入。"""
    try:
        BBR_SYSCTL_CONF.parent.mkdir(parents=True, exist_ok=True)
        if not (BBR_SYSCTL_CONF.is_file() and BBR_SYSCTL_CONF.read_text(encoding="utf-8") == BBR_SYSCTL_CONTENT):
            BBR_SYSCTL_CONF.write_text(BBR_SYSCTL_CONTENT, encoding="utf-8")
        r = subprocess.run(["sysctl", "--system"], capture_output=True, text=True, timeout=10)
        if r.returncode != 0:
            r2 = subprocess.run(["sysctl", "-p", str(BBR_SYSCTL_CONF)], capture_output=True, text=True, timeout=10)
            if r2.returncode != 0:
                return False, "sysctl 应用失败"
        cc = subprocess.run(["sysctl", "-n", "net.ipv4.tcp_congestion_control"], capture_output=True, text=True, timeout=4)
        return True, cc.stdout.strip() or "bbr"
    except Exception as exc:
        return False, str(exc)


def _existing_node_info(target_name: str) -> dict:
    """F11：读已存在同协议分片的摘要（端口、用户数），供覆盖前确认用。"""
    f = SB_FRAG_DIR / target_name
    if not f.is_file():
        return {}
    try:
        doc = json.loads(f.read_text(encoding="utf-8"))
        ib = doc.get("inbounds", [{}])[0]
        return {"file": target_name, "tag": ib.get("tag", target_name),
                "port": ib.get("listen_port", "-"), "users": len(ib.get("users", []))}
    except Exception:
        return {"file": target_name, "tag": target_name, "port": "-", "users": 0}


# ==================== 纯 Python QR 编码器（F1，二维码）====================
# byte 模式、纠错等级 M、自动选版本 1-10、8 种掩码取惩罚分最低。
# 不调任何第三方二维码服务（订阅链接含凭据，外发即泄露）。
# 已用独立脚本验证：finder/timing/format（BCH）/version/RS 综合征/数据往返/余位/掩码最优。
def _qr_gf_tables():
    exp = [0] * 512
    log = [0] * 256
    x = 1
    for i in range(255):
        exp[i] = x
        log[x] = i
        x <<= 1
        if x & 0x100:
            x ^= 0x11D
    for i in range(255, 512):
        exp[i] = exp[i - 255]
    return exp, log


_QR_GF_EXP, _QR_GF_LOG = _qr_gf_tables()


def _qr_gf_mul(a, b):
    if a == 0 or b == 0:
        return 0
    return _QR_GF_EXP[_QR_GF_LOG[a] + _QR_GF_LOG[b]]


def _qr_rs_generator(degree):
    poly = [1]
    for i in range(degree):
        a = _QR_GF_EXP[i]
        nxt = [0] * (len(poly) + 1)
        for j, c in enumerate(poly):
            nxt[j] ^= c
            nxt[j + 1] ^= _qr_gf_mul(c, a)
        poly = nxt
    return poly


def _qr_rs_remainder(data, degree):
    gen = _qr_rs_generator(degree)
    res = [0] * degree
    for b in data:
        factor = b ^ res[0]
        res = res[1:] + [0]
        for i in range(degree):
            res[i] ^= _qr_gf_mul(gen[i + 1], factor)
    return res


def _qr_format_bits(mask):
    data = (0b00 << 3) | mask  # 纠错等级 M = 00
    rem = data
    for _ in range(10):
        rem = (rem << 1) ^ ((rem >> 9) * 0x537)
    return ((data << 10) | rem) ^ 0x5412


def _qr_version_bits(version):
    rem = version
    for _ in range(12):
        rem = (rem << 1) ^ ((rem >> 11) * 0x1F25)
    return (version << 12) | rem


_QR_ALIGN_CENTERS = {
    1: [], 2: [6, 18], 3: [6, 22], 4: [6, 26], 5: [6, 30],
    6: [6, 34], 7: [6, 22, 38], 8: [6, 24, 42], 9: [6, 26, 46], 10: [6, 28, 50],
}

# (每块 EC 码字数, [(块数, 每块数据码字数), ...]) 纠错等级 M，ISO/IEC 18004 表
_QR_BLOCKS_M = {
    1: (10, [(1, 16)]),
    2: (16, [(1, 28)]),
    3: (26, [(1, 44)]),
    4: (18, [(2, 32)]),
    5: (24, [(2, 43)]),
    6: (16, [(4, 27)]),
    7: (18, [(4, 31)]),
    8: (22, [(2, 38), (2, 39)]),
    9: (22, [(3, 36), (2, 37)]),
    10: (26, [(4, 43), (1, 44)]),
}


def _qr_data_codewords(raw, version):
    ec_per_block, groups = _QR_BLOCKS_M[version]
    total_data = sum(n * dc for n, dc in groups)
    cc_bits = 8 if version <= 9 else 16
    bits = []

    def put(value, length):
        for i in range(length - 1, -1, -1):
            bits.append((value >> i) & 1)

    put(0b0100, 4)
    put(len(raw), cc_bits)
    for b in raw:
        put(b, 8)
    capacity = total_data * 8
    put(0, min(4, capacity - len(bits)))
    while len(bits) % 8:
        bits.append(0)
    pad = [0xEC, 0x11]
    i = 0
    while len(bits) < capacity:
        put(pad[i % 2], 8)
        i += 1
    out = []
    for k in range(0, len(bits), 8):
        v = 0
        for bit in bits[k:k + 8]:
            v = (v << 1) | bit
        out.append(v)
    return out


def _qr_interleave(data_cw, version):
    ec_per_block, groups = _QR_BLOCKS_M[version]
    blocks = []
    idx = 0
    for n, dc in groups:
        for _ in range(n):
            blocks.append(data_cw[idx:idx + dc])
            idx += dc
    ec_blocks = [_qr_rs_remainder(b, ec_per_block) for b in blocks]
    out = []
    for i in range(max(len(b) for b in blocks)):
        for b in blocks:
            if i < len(b):
                out.append(b[i])
    for i in range(ec_per_block):
        for e in ec_blocks:
            out.append(e[i])
    return out


def _qr_mask_bit(mask, r, c):
    if mask == 0:
        return (r + c) % 2 == 0
    if mask == 1:
        return r % 2 == 0
    if mask == 2:
        return c % 3 == 0
    if mask == 3:
        return (r + c) % 3 == 0
    if mask == 4:
        return (r // 2 + c // 3) % 2 == 0
    if mask == 5:
        return (r * c) % 2 + (r * c) % 3 == 0
    if mask == 6:
        return ((r * c) % 2 + (r * c) % 3) % 2 == 0
    return ((r + c) % 2 + (r * c) % 3) % 2 == 0


def _qr_penalty(modules):
    size = len(modules)
    result = 0
    for y in range(size):
        run_color, run_len = None, 0
        for x in range(size):
            if modules[y][x] == run_color:
                run_len += 1
            else:
                if run_len >= 5:
                    result += run_len - 2
                run_color, run_len = modules[y][x], 1
        if run_len >= 5:
            result += run_len - 2
    for x in range(size):
        run_color, run_len = None, 0
        for y in range(size):
            if modules[y][x] == run_color:
                run_len += 1
            else:
                if run_len >= 5:
                    result += run_len - 2
                run_color, run_len = modules[y][x], 1
        if run_len >= 5:
            result += run_len - 2
    for y in range(size - 1):
        for x in range(size - 1):
            c = modules[y][x]
            if c == modules[y][x + 1] == modules[y + 1][x] == modules[y + 1][x + 1]:
                result += 3
    for y in range(size):
        bits = 0
        for x in range(size):
            bits = ((bits << 1) & 0x7FF) | (1 if modules[y][x] else 0)
            if x >= 10 and bits in (0x5D0, 0x05D):
                result += 40
    for x in range(size):
        bits = 0
        for y in range(size):
            bits = ((bits << 1) & 0x7FF) | (1 if modules[y][x] else 0)
            if y >= 10 and bits in (0x5D0, 0x05D):
                result += 40
    dark = sum(1 for row in modules for m in row if m)
    total = size * size
    k = (abs(dark * 20 - total * 10) + total - 1) // total - 1
    result += k * 10
    return result


def qr_matrix(data):
    """返回 (version, mask, modules)：modules 为 size×size 的 bool 矩阵（True=黑）。"""
    raw = data.encode("utf-8") if isinstance(data, str) else bytes(data)
    version = None
    for v in range(1, 11):
        _, groups = _QR_BLOCKS_M[v]
        total_data = sum(n * dc for n, dc in groups)
        cc_bits = 8 if v <= 9 else 16
        if len(raw) <= (total_data * 8 - 4 - cc_bits) // 8:
            version = v
            break
    if version is None:
        raise ValueError("数据过长，超出版本 10 纠错等级 M 的容量（最多 213 字节）")
    size = 21 + 4 * (version - 1)
    modules = [[False] * size for _ in range(size)]
    is_func = [[False] * size for _ in range(size)]

    def set_func(x, y, val):
        modules[y][x] = bool(val)
        is_func[y][x] = True

    for i in range(size):  # 时序图案
        set_func(6, i, i % 2 == 0)
        set_func(i, 6, i % 2 == 0)
    for cx, cy in ((3, 3), (size - 4, 3), (3, size - 4)):  # 定位图案 + 分隔符
        for dy in range(-4, 5):
            for dx in range(-4, 5):
                xx, yy = cx + dx, cy + dy
                if 0 <= xx < size and 0 <= yy < size:
                    dist = max(abs(dx), abs(dy))
                    set_func(xx, yy, dist != 2 and dist != 4)
    for a in _QR_ALIGN_CENTERS[version]:  # 校正图案
        for b in _QR_ALIGN_CENTERS[version]:
            if (a, b) in ((6, 6), (6, size - 7), (size - 7, 6)):
                continue
            for dy in range(-2, 3):
                for dx in range(-2, 3):
                    set_func(a + dx, b + dy, max(abs(dx), abs(dy)) != 1)
    for i in range(6):  # 预留格式信息位
        set_func(8, i, False)
        set_func(i, 8, False)
    set_func(8, 7, False)
    set_func(8, 8, False)
    set_func(7, 8, False)
    for i in range(9, 15):
        set_func(14 - i, 8, False)
    for i in range(8):
        set_func(size - 1 - i, 8, False)
    for i in range(8, 15):
        set_func(8, size - 15 + i, False)
    set_func(8, size - 8, True)  # 暗模块：行 4V+9、列 8（ISO 18004 §6.9.1，不属于格式信息）
    if version >= 7:  # 预留版本信息位
        for i in range(18):
            a = size - 11 + i % 3
            b = i // 3
            set_func(a, b, False)
            set_func(b, a, False)

    codewords = _qr_interleave(_qr_data_codewords(raw, version), version)
    bits = []
    for cw in codewords:
        for i in range(7, -1, -1):
            bits.append((cw >> i) & 1)
    bit_idx = 0
    for right in range(size - 1, 0, -2):
        if right <= 6:
            right -= 1
        for vert in range(size):
            for j in range(2):
                x = right - j
                up = ((right + 1) & 2) == 0
                y = size - 1 - vert if up else vert
                if not is_func[y][x] and bit_idx < len(bits):
                    modules[y][x] = bool(bits[bit_idx])
                    bit_idx += 1
    assert bit_idx == len(bits), f"QR 数据位未填完: {bit_idx}/{len(bits)}"

    def draw_format(m, mask):
        fb = _qr_format_bits(mask)

        def bit(i):
            return (fb >> i) & 1

        for i in range(6):
            m[i][8] = bool(bit(i))
        m[7][8] = bool(bit(6))
        m[8][8] = bool(bit(7))
        m[8][7] = bool(bit(8))
        for i in range(9, 15):
            m[8][14 - i] = bool(bit(i))
        for i in range(8):
            m[8][size - 1 - i] = bool(bit(i))
        for i in range(8, 15):
            m[size - 15 + i][8] = bool(bit(i))
        m[size - 8][8] = True

    def draw_version(m):
        vb = _qr_version_bits(version)
        for i in range(18):
            bit = (vb >> i) & 1
            a = size - 11 + i % 3
            b = i // 3
            m[b][a] = bool(bit)
            m[a][b] = bool(bit)

    best = None
    for mask in range(8):
        trial = [row[:] for row in modules]
        for y in range(size):
            for x in range(size):
                if not is_func[y][x] and _qr_mask_bit(mask, y, x):
                    trial[y][x] = not trial[y][x]
        draw_format(trial, mask)
        if version >= 7:
            draw_version(trial)
        pen = _qr_penalty(trial)
        if best is None or pen < best[0]:
            best = (pen, mask, trial)
    return version, best[1], best[2]


def qr_svg(data) -> str:
    """订阅链接 → 二维码 SVG 字符串（前端直接 innerHTML 展示）。"""
    version, mask, modules = qr_matrix(data)
    size = len(modules)
    quiet = 4
    n = size + quiet * 2
    path = []
    for y in range(size):
        for x in range(size):
            if modules[y][x]:
                path.append(f"M{x + quiet} {y + quiet}h1v1H{x + quiet}z")
    return (
        f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {n} {n}" shape-rendering="crispEdges">'
        f'<rect width="{n}" height="{n}" fill="#ffffff"/>'
        f'<path d="{" ".join(path)}" fill="#000000"/></svg>'
    )


# ==================== 订阅分发（F1）====================
# P1-6：订阅 token 有效期 90 天；创建时间记 auth.json 的 sub_token_created（epoch 秒）
# 轮换开关：auth.json 的 sub_token_rotate_enabled（bool，默认 true）与 sub_token_ttl_days
# （int，默认 90 天）；旧 auth.json 无这两个字段时按默认值读，不崩、不强制回填。
# /sub 本身不做强制过期拦截（只比对 token），开关关时只影响显示提醒。
SUB_TOKEN_TTL_DAYS_DEFAULT = 90
SUB_TOKEN_TTL_DAYS_MIN = 1
SUB_TOKEN_TTL_DAYS_MAX = 3650


def _sub_token_ttl_days_from(auth: dict) -> int:
    v = (auth or {}).get("sub_token_ttl_days")
    if isinstance(v, bool) or not isinstance(v, (int, float)):
        return SUB_TOKEN_TTL_DAYS_DEFAULT
    v = int(v)
    if v < SUB_TOKEN_TTL_DAYS_MIN or v > SUB_TOKEN_TTL_DAYS_MAX:
        return SUB_TOKEN_TTL_DAYS_DEFAULT
    return v


def _sub_token_rotate_enabled_from(auth: dict) -> bool:
    v = (auth or {}).get("sub_token_rotate_enabled")
    if not isinstance(v, bool):
        return True
    return v


def get_sub_token_ttl_days() -> int:
    """订阅 token 有效期天数（auth.json 的 sub_token_ttl_days，默认 90）。"""
    try:
        return _sub_token_ttl_days_from(load_auth())
    except Exception:
        return SUB_TOKEN_TTL_DAYS_DEFAULT


def get_sub_token_rotate_enabled() -> bool:
    """订阅 token 到期轮换开关（auth.json 的 sub_token_rotate_enabled，默认 true）。"""
    try:
        return _sub_token_rotate_enabled_from(load_auth())
    except Exception:
        return True


def set_sub_token_settings(rotate_enabled=None, ttl_days=None) -> tuple[bool, str]:
    """写订阅 token 轮换开关/有效期天数（auth.json 读-改-写，调用方持 _CONFIG_LOCK）。
    只改传了的字段；ttl_days 须为 1~3650 的整数，rotate_enabled 须为 bool。"""
    auth = load_auth()
    if rotate_enabled is not None:
        if not isinstance(rotate_enabled, bool):
            return False, "rotate_enabled 须为 true/false"
        auth["sub_token_rotate_enabled"] = rotate_enabled
    if ttl_days is not None:
        if isinstance(ttl_days, bool) or not isinstance(ttl_days, (int, float)):
            return False, "ttl_days 须为 1~3650 的整数天数"
        ttl_days = int(ttl_days)
        if ttl_days < SUB_TOKEN_TTL_DAYS_MIN or ttl_days > SUB_TOKEN_TTL_DAYS_MAX:
            return False, "ttl_days 须为 1~3650 的整数天数"
        auth["sub_token_ttl_days"] = ttl_days
    _save_auth(auth)
    return True, "订阅 token 设置已保存"


def get_or_create_sub_token() -> str:
    """订阅 token：32 字节 hex，存 auth.json；首次调用时生成。
    锁定 #2：生成是 auth.json 读-改-写，内部持 _CONFIG_LOCK（RLock，调用方已持锁时可重入）。
    P1-6：创建时记 sub_token_created；旧 token 无该字段时用 auth.json 文件 mtime 回填
    （token 创建不晚于最后一次 auth.json 写盘；极少数情况下 mtime 是改密码等操作的时间，
    显示的年龄是下限，提醒只会晚不会早）。"""
    with _CONFIG_LOCK:
        try:
            auth = load_auth()
        except Exception:
            return ""
        tok = auth.get("sub_token", "")
        now = int(time.time())
        if not (isinstance(tok, str) and len(tok) == 64 and all(c in "0123456789abcdef" for c in tok)):
            tok = secrets.token_hex(32)
            auth["sub_token"] = tok
            auth["sub_token_created"] = now
            _save_auth(auth)
        elif not isinstance(auth.get("sub_token_created"), (int, float)) or auth["sub_token_created"] <= 0:
            try:
                auth["sub_token_created"] = int(os.path.getmtime(AUTH_FILE))
            except Exception:
                auth["sub_token_created"] = now
            _save_auth(auth)
        return tok


def sub_token_info() -> dict:
    """P1-6：订阅 token 有效期信息。created 为创建时间（epoch 秒），days_left 为剩余天数
    （按配置的有效期天数；可为负数表示已过期）；无记录时两者均为 None。只读，不创建 token。
    轮换开关：rotate_enabled 关时 days_left 为 None（token 不过期，只显示创建时间）；
    ttl_days 为当前配置的有效期天数。"""
    try:
        auth = load_auth()
    except Exception:
        return {"created": None, "days_left": None, "rotate_enabled": True,
                "ttl_days": SUB_TOKEN_TTL_DAYS_DEFAULT}
    created = auth.get("sub_token_created")
    rotate_enabled = _sub_token_rotate_enabled_from(auth)
    ttl_days = _sub_token_ttl_days_from(auth)
    if not isinstance(created, (int, float)) or created <= 0:
        return {"created": None, "days_left": None, "rotate_enabled": rotate_enabled,
                "ttl_days": ttl_days}
    created = int(created)
    if not rotate_enabled:
        return {"created": created, "days_left": None, "rotate_enabled": False,
                "ttl_days": ttl_days}
    days_left = ttl_days - (int(time.time()) - created) // 86400
    return {"created": created, "days_left": days_left, "rotate_enabled": True,
            "ttl_days": ttl_days}


def rotate_sub_token() -> str:
    # 锁定 #2：内部持锁（RLock，handler 已持锁时可重入），读-改-写不被并发改密码等操作打断
    # P1-6：轮换即新 token 的创建，创建时间同步更新
    with _CONFIG_LOCK:
        auth = load_auth()
        tok = secrets.token_hex(32)
        auth["sub_token"] = tok
        auth["sub_token_created"] = int(time.time())
        _save_auth(auth)
        return tok


def sub_urls(token: str) -> dict:
    return {
        "sing_box": f"/sub/{token}?format=sing-box",
        "mihomo": f"/sub/{token}?format=mihomo",
        "plain": f"/sub/{token}",
    }


def _ss_client_password(inbound: dict, user: dict) -> str:
    """H2（副总监）：多用户 SS-2022 客户端密码须是 <serverPSK>:<userPSK>（sing-box 1.14 要求）。
    分片顶层 password 是服务端 PSK，users[].password 是用户密钥；仅当两者都存在且不等
    时才拼。单用户（首用户密码=服务端 PSK）或无顶层 PSK 时原样返回用户密钥。
    注意：复合密码只适用于 2022-blake3 方法；SS 经典（aes-*-gcm 等）没有服务端 PSK
    机制，顶层 password 只是首用户密码的复本，拼复合密码反而连不上——经典直接返回用户密钥。"""
    method = (inbound.get("method") or "")
    usr = (user.get("password") or "").strip()
    if not method.startswith("2022-blake3"):
        return usr
    srv = (inbound.get("password") or "").strip()
    if srv and usr and srv != usr:
        return f"{srv}:{usr}"
    return usr


def _client_outbound(ib: dict, user: dict, public_ip: str) -> dict | None:
    """服务端入站 → sing-box 客户端出站。绝不带面板密码与私钥（Reality 只给公钥）。"""
    proto = ib.get("type", "")
    port = ib.get("listen_port", "")
    tls = ib.get("tls", {})
    sni = tls.get("server_name", "")
    reality = tls.get("reality", {})
    is_reality = bool(reality.get("enabled"))
    is_self = _is_self_signed_node(tls.get("certificate_path", ""), sni)
    host = public_ip if (is_reality or is_self) else sni
    if not host or host == "YOUR_SERVER_IP":
        host = public_ip
    tag = ib.get("tag", proto)
    if proto == "vless":
        ob = {"type": "vless", "tag": tag, "server": host, "server_port": port,
              "uuid": user.get("uuid", ""), "flow": user.get("flow", "") or "xtls-rprx-vision"}
        if is_reality:
            pbk = get_reality_pbk(reality.get("private_key", ""))
            sids = reality.get("short_id") or [""]
            sid = next((x for x in sids if x), "")
            ob["tls"] = {"enabled": True, "server_name": sni,
                         "utls": {"enabled": True, "fingerprint": "chrome"},
                         "reality": {"enabled": True, "public_key": pbk, "short_id": sid}}
        else:
            # 锁定 #3：订阅里不再写 insecure（默认值校验开启；自签场景用户在客户端自行信任证书）
            ob["tls"] = {"enabled": True, "server_name": sni,
                         "utls": {"enabled": True, "fingerprint": "chrome"}}
        net = (ib.get("transport") or {}).get("type", "tcp")
        if net == "ws":
            p = ((ib.get("transport") or {}).get("path") or "").strip()
            ob["transport"] = {"type": "ws", "path": p or "/"}
        return ob
    if proto == "hysteria2":
        return {"type": "hysteria2", "tag": tag, "server": host, "server_port": port,
                "password": user.get("password", ""),
                "tls": {"enabled": True, "server_name": sni or "www.bing.com",
                        "alpn": ["h3"]}}
    if proto == "tuic":
        return {"type": "tuic", "tag": tag, "server": host, "server_port": port,
                "uuid": user.get("uuid", ""), "password": user.get("password", ""),
                "congestion_control": ib.get("congestion_control", "bbr"),
                "tls": {"enabled": True, "server_name": sni, "alpn": ["h3"]}}
    if proto == "trojan":
        return {"type": "trojan", "tag": tag, "server": host, "server_port": port,
                "password": user.get("password", ""),
                "tls": {"enabled": True, "server_name": sni,
                        "utls": {"enabled": True, "fingerprint": "chrome"}}}
    if proto == "anytls":
        return {"type": "anytls", "tag": tag, "server": host, "server_port": port,
                "password": user.get("password", ""),
                "tls": {"enabled": True, "server_name": sni}}
    if proto == "vmess":
        return {"type": "vmess", "tag": tag, "server": host, "server_port": port,
                "uuid": user.get("uuid", ""), "security": "auto", "alter_id": 0}
    if proto == "naive":
        return {"type": "naive", "tag": tag, "server": host, "server_port": port,
                "username": user.get("username") or user.get("name") or "",
                "password": user.get("password", ""),
                "tls": {"enabled": True, "server_name": sni}}
    if proto == "shadowtls":
        # 第三批：ShadowTLS 是双层结构——客户端先由 shadowtls 外层出站（见
        # _shadowtls_transport_outbound）建外层，再由 SS 出站经 detour 走内层。
        # 内外两层用同一用户凭据（部署时内外用户密码写同一个），所以这里返回的
        # SS 出站密码就是用户密码；detour 指向该用户的专属外层出站（标签按用户名区分，
        # 多用户不能共用一个外层出站——外层密码是 per-user 的）。
        uname = user.get("name") or user.get("username") or "default"
        return {"type": "shadowsocks", "tag": tag, "server": host, "server_port": port,
                "method": SS_CLASSIC_METHOD, "password": user.get("password", ""),
                "detour": f"{_SHADOWTLS_TRANSPORT_PREFIX}{uname}"}
    if proto == "shadowsocks":
        return {"type": "shadowsocks", "tag": tag, "server": host, "server_port": port,
                "method": ib.get("method", SS2022_METHOD), "password": _ss_client_password(ib, user)}
    return None


def _shadowtls_transport_outbound(ib: dict, user: dict, public_ip: str) -> dict | None:
    """ShadowTLS 外层出站（per-user）：与 _client_outbound 返回的内层 SS 出站配对，
    SS 出站的 detour 指向这里的标签。密码是该用户的凭据（与内层 SS 密码相同）。"""
    if ib.get("type") != "shadowtls":
        return None
    port = ib.get("listen_port", "")
    hs = ((ib.get("handshake") or {}).get("server") or "").strip()
    uname = user.get("name") or user.get("username") or "default"
    return {"type": "shadowtls", "tag": f"{_SHADOWTLS_TRANSPORT_PREFIX}{uname}",
            "server": public_ip, "server_port": port, "version": 3,
            "password": user.get("password", ""),
            "tls": {"enabled": True, "server_name": hs or "www.bing.com"}}


def _inbound_users(fname: str, ib: dict) -> list:
    """取某入站的用户列表（原始分片用户 dict）。
    第四批②：SS2022 旧分片（单 password、无 users[]）的显示兼容——用顶层 password
    合成一条 default 用户（名字沿用分片的协议后缀约定，如 default-Shadowsocks_2022），
    让节点表/总览/订阅都能显示；不改分片格式。已有 users[] 时原样返回。"""
    users = ib.get("users") or []
    if users:
        return list(users)
    pwd = ib.get("password")
    if isinstance(pwd, str) and pwd:
        _, suffix, _ = PROTO_SUFFIX_MAP.get(fname, (ib.get("type", ""), ib.get("type", ""), False))
        return [{"name": f"default-{suffix}", "password": pwd}]
    return []


def _collect_nodes() -> list:
    """返回 [(inbound, user), ...]，跳过 socks/direct/mixed/tun 类入站。"""
    nodes = []
    if SB_FRAG_DIR.is_dir():
        for jf in sorted(SB_FRAG_DIR.glob("*inbounds.json")):
            try:
                doc = json.loads(jf.read_text(encoding="utf-8"))
            except Exception:
                continue
            for ib in doc.get("inbounds", []):
                if ib.get("type") in ("socks", "direct", "mixed", "tun"):
                    continue
                # 第三批：ShadowTLS 内层 SS（仅 127.0.0.1）不是可直接用的节点，跳过
                if ib.get("tag") == _SHADOWTLS_INNER_TAG:
                    continue
                for u in _inbound_users(jf.name, ib):
                    nodes.append((ib, u))
    return nodes


def _yaml_scalar(v):
    if isinstance(v, bool):
        return "true" if v else "false"
    if isinstance(v, int):
        return str(v)
    if v is None:
        return "null"
    return json.dumps(str(v), ensure_ascii=False)


def _yaml_flow(obj):
    if isinstance(obj, dict):
        return "{" + ", ".join(f"{k}: {_yaml_flow(v)}" for k, v in obj.items()) + "}"
    if isinstance(obj, list):
        return "[" + ", ".join(_yaml_flow(v) for v in obj) + "]"
    return _yaml_scalar(obj)


def _mihomo_yaml(nodes, public_ip: str) -> str:
    lines = ["# lgw-box 订阅（Mihomo / Clash）"]
    skipped_anytls = 0
    skipped_naive = 0
    skipped_shadowtls = 0
    proxies = []
    for ib, u in nodes:
        proto = ib.get("type", "")
        tls = ib.get("tls", {})
        sni = tls.get("server_name", "")
        reality = tls.get("reality", {})
        is_reality = bool(reality.get("enabled"))
        is_self = _is_self_signed_node(tls.get("certificate_path", ""), sni)
        host = public_ip if (is_reality or is_self) else sni
        if not host or host == "YOUR_SERVER_IP":
            host = public_ip
        port = ib.get("listen_port", "")
        name = u.get("name") or u.get("username") or "default"
        if proto == "vless":
            p = {"name": name, "type": "vless", "server": host, "port": port,
                 "uuid": u.get("uuid", ""), "tls": True, "servername": sni,
                 # M7：mihomo 里 fingerprint 已改名 client-fingerprint，旧键会被忽略
                 "client-fingerprint": "chrome", "network": "tcp", "udp": True}
            if u.get("flow"):
                p["flow"] = u["flow"]
            if is_reality:
                pbk = get_reality_pbk(reality.get("private_key", ""))
                sids = reality.get("short_id") or [""]
                sid = next((x for x in sids if x), "")
                p["reality-opts"] = {"public-key": pbk, "short-id": sid}
            # 第三批：VLESS+WS 入站的 transport 是 ws，mihomo 用 network: ws + ws-opts
            net = (ib.get("transport") or {}).get("type", "tcp")
            if net == "ws":
                p["network"] = "ws"
                p["ws-opts"] = {"path": ((ib.get("transport") or {}).get("path") or "/")}
            proxies.append(p)
        elif proto == "vmess":
            proxies.append({"name": name, "type": "vmess", "server": host, "port": port,
                            "uuid": u.get("uuid", ""), "alterId": 0, "cipher": "auto",
                            "tls": False, "udp": True})
        elif proto == "naive":
            # 第三批：mihomo 1.19.34 不支持 naive（-t 报 unsupport proxy type: naive），跳过
            skipped_naive += 1
        elif proto == "shadowtls":
            # 第三批：mihomo 1.19.34 不支持 shadowtls（-t 报 unsupport proxy type: shadowtls），跳过
            skipped_shadowtls += 1
        elif proto == "hysteria2":
            proxies.append({"name": name, "type": "hysteria2", "server": host, "port": port,
                            "password": u.get("password", ""), "sni": sni or "www.bing.com",
                            "alpn": ["h3"]})
        elif proto == "tuic":
            proxies.append({"name": name, "type": "tuic", "server": host, "port": port,
                            "uuid": u.get("uuid", ""), "password": u.get("password", ""),
                            "sni": sni, "alpn": ["h3"],
                            "congestion-controller": ib.get("congestion_control", "bbr")})
        elif proto == "trojan":
            proxies.append({"name": name, "type": "trojan", "server": host, "port": port,
                            "password": u.get("password", ""), "sni": sni,
                            # M7：trojan 补 udp: true（mihomo 默认不转发 UDP，不写会丢 UDP 流量）
                            "udp": True})
        elif proto == "shadowsocks":
            proxies.append({"name": name, "type": "ss", "server": host, "port": port,
                            "cipher": ib.get("method", SS2022_METHOD),
                            # M7：ss 补 udp: true
                            "udp": True,
                            "password": _ss_client_password(ib, u)})
        elif proto == "anytls":
            skipped_anytls += 1
    if skipped_anytls:
        lines.append(f"# 注意：AnyTLS 节点 Mihomo 不支持，已跳过 {skipped_anytls} 个")
    if skipped_naive:
        lines.append(f"# 注意：Naive 节点 Mihomo 不支持，已跳过 {skipped_naive} 个（可用 sing-box 订阅）")
    if skipped_shadowtls:
        lines.append(f"# 注意：ShadowTLS 节点 Mihomo 不支持，已跳过 {skipped_shadowtls} 个（可用 sing-box 订阅）")
    lines.append("proxies:")
    if not proxies:
        lines.append("  []")
    for p in proxies:
        lines.append(f"  - {_yaml_flow(p)}")
    names = [p["name"] for p in proxies]
    lines.append("proxy-groups:")
    lines.append(f"  - {{name: \"PROXY\", type: select, proxies: {_yaml_flow(names + ['DIRECT'])}}}")
    lines.append(f"  - {{name: \"auto\", type: url-test, proxies: {_yaml_flow(names)}, url: \"https://www.gstatic.com/generate_204\", interval: 300, tolerance: 50}}")
    lines.append("rules:")
    lines.append("  - MATCH,PROXY")
    return "\n".join(lines) + "\n"


def build_sub_content(fmt: str) -> tuple[str, str, bytes]:
    """订阅内容。返回 (content_type, filename, body)；filename 为 None 时不发 Content-Disposition。"""
    pub_ip = get_public_ip()
    nodes = _collect_nodes()
    if fmt == "sing-box":
        outbounds = []
        _seen_tags = set()
        for ib, u in nodes:
            ob = _client_outbound(ib, u, pub_ip)
            if ob:
                # E4 后续（H3 修后才暴露）：同一入站多用户时 outbound tag 会重复，
                # sing-box 1.14 直接 FATAL（duplicate outbound/endpoint tag）。重名时
                # 用用户名后缀区分；单用户时 tag 不变，老订阅不受影响。
                _t = ob["tag"]
                if _t in _seen_tags:
                    _uname = (u.get("name") or u.get("username") or "default")
                    ob["tag"] = f"{_t}-{_uname}"
                _seen_tags.add(ob["tag"])
                outbounds.append(ob)
                # 第三批：ShadowTLS 每个用户还要一个专属外层出站（SS 出站经 detour 走它），
                # 标签按用户名区分，多用户不能共用（外层密码是 per-user 的）。
                if ib.get("type") == "shadowtls":
                    _tob = _shadowtls_transport_outbound(ib, u, pub_ip)
                    if _tob and _tob["tag"] not in _seen_tags:
                        _seen_tags.add(_tob["tag"])
                        outbounds.append(_tob)
        tags = [o["tag"] for o in outbounds]
        cfg = {
            "log": {"level": "warn", "timestamp": True},
            "dns": {"servers": [
                # H3：1.14 已移除旧版 DNS server 格式（address/strategy/detour 逐 server 写），
                # 订阅出口漏改会导致 1.14 客户端 FATAL；改成新格式，strategy 放 dns 顶层，
                # 去掉 detour:"auto"（urltest 当 DNS 出口本身也有成环风险）
                {"tag": "dns_remote", "type": "https", "server": "1.1.1.1",
                 "server_port": 443, "path": "/dns-query"},
                {"tag": "local", "type": "local"},
            ], "final": "dns_remote", "strategy": "prefer_ipv4"},
            "inbounds": [{"type": "mixed", "tag": "mixed-in", "listen": "127.0.0.1", "listen_port": 1080}],
            "outbounds": outbounds + [
                {"type": "direct", "tag": "direct"},
                {"type": "urltest", "tag": "auto", "outbounds": tags,
                 "url": "https://www.gstatic.com/generate_204", "interval": "3m", "tolerance": 50},
            ],
            "route": {"default_domain_resolver": "dns_remote",
                      "rules": [{"protocol": "dns", "action": "hijack-dns"}],
                      "final": "auto", "auto_detect_interface": True},
        }
        return ("application/json; charset=utf-8", "lgw-box-sing-box.json",
                json.dumps(cfg, indent=2, ensure_ascii=False).encode("utf-8"))
    if fmt == "mihomo":
        return ("text/yaml; charset=utf-8", "lgw-box-mihomo.yaml",
                _mihomo_yaml(nodes, pub_ip).encode("utf-8"))
    uris = [u for u in (build_uri(ib, user, pub_ip) for ib, user in nodes) if u]
    return ("text/plain; charset=utf-8", None,
            base64.b64encode("\n".join(uris).encode("utf-8")))


# ==================== 流量统计（F5，clash_api）====================
_TRAFFIC_LOCK = threading.Lock()
_TRAFFIC_STATE = {"ts": None, "up": 0, "down": 0, "total_up": 0, "total_down": 0,
                  "by_inbound": {}, "conn": {}, "core_total_up": 0, "core_total_down": 0,
                  "prev_core_up": None, "prev_core_down": None,
                  "day_up": 0, "day_down": 0, "month_up": 0, "month_down": 0,
                  "day": "", "month": "", "_loaded": False,
                  # 按日账本：{"YYYY-MM-DD": {"up": N, "down": N}}，只留最近 365 天；
                  # 跨天时上一天的当日桶归档进来（不再丢），供周/自定义周期求和
                  "days": {}}
_TRAFFIC_FILE = PANEL_DIR / "traffic.json"
_TRAFFIC_DAYS_KEEP = 365


def _traffic_prune_days(st: dict) -> None:
    """按日账本只留最近 365 天（_traffic_save 时调，字典 ≤365 项，开销可忽略）。"""
    try:
        cutoff = (datetime.now(timezone.utc).date() - timedelta(days=_TRAFFIC_DAYS_KEEP)).isoformat()
        for k in [k for k in st.get("days", {}) if k < cutoff]:
            del st["days"][k]
    except Exception:
        pass


def _traffic_load():
    """从磁盘恢复今日/当月/累计流量（T20261129-033 P0：面板重启不丢失；跨天/跨月时对应桶归零）。
    旧格式平滑迁移：没有 "days" 字段的文件，把文件里当日桶按其 date 记一笔进账本；
    文件 date 不是今天且当日桶非零时也归档（面板隔夜重启、来不及走跨天归档的情形），总计不丢。"""
    st = _TRAFFIC_STATE
    today = time.strftime("%Y-%m-%d", time.localtime())
    month = time.strftime("%Y-%m", time.localtime())
    try:
        doc = json.loads(_TRAFFIC_FILE.read_text(encoding="utf-8"))
        st["total_up"] = int(doc.get("total_up", 0) or 0)
        st["total_down"] = int(doc.get("total_down", 0) or 0)
        st["day_up"] = int(doc.get("day_up", 0) or 0) if doc.get("date") == today else 0
        st["day_down"] = int(doc.get("day_down", 0) or 0) if doc.get("date") == today else 0
        st["month_up"] = int(doc.get("month_up", 0) or 0) if doc.get("month") == month else 0
        st["month_down"] = int(doc.get("month_down", 0) or 0) if doc.get("month") == month else 0
        days = doc.get("days") or {}
        if isinstance(days, dict):
            st["days"] = {k: {"up": int(v.get("up", 0) or 0), "down": int(v.get("down", 0) or 0)}
                          for k, v in days.items() if isinstance(v, dict)}
        else:
            st["days"] = {}
        # 分入站累计也持久化（节点流量上限与单节点流量显示重启后不丢）
        _bi = doc.get("by_inbound") or {}
        if isinstance(_bi, dict):
            st["by_inbound"] = {k: {"up": int(v.get("up", 0) or 0), "down": int(v.get("down", 0) or 0)}
                                for k, v in _bi.items() if isinstance(v, dict)}
        # 迁移/补归档：文件里的当日桶若属于过去某天，记进账本（不丢、不重复记今天）
        fdate = doc.get("date") or ""
        fup = int(doc.get("day_up", 0) or 0)
        fdown = int(doc.get("day_down", 0) or 0)
        if fdate and fdate != today and (fup or fdown):
            st["days"].setdefault(fdate, {"up": fup, "down": fdown})
        _traffic_prune_days(st)
    except Exception:
        pass
    st["day"] = today
    st["month"] = month


def _traffic_save():
    """把今日/当月/累计流量写盘（小文件，每 5 秒一次，可忽略）；按日账本一并写盘。"""
    try:
        st = _TRAFFIC_STATE
        _traffic_prune_days(st)
        _TRAFFIC_FILE.write_text(json.dumps({
            "date": st.get("day", ""), "month": st.get("month", ""),
            "day_up": st["day_up"], "day_down": st["day_down"],
            "month_up": st["month_up"], "month_down": st["month_down"],
            "total_up": st["total_up"], "total_down": st["total_down"],
            "days": st.get("days", {}),
            "by_inbound": st.get("by_inbound", {}),
        }, ensure_ascii=False), encoding="utf-8")
        os.chmod(_TRAFFIC_FILE, 0o600)
    except Exception:
        pass


def _read_base_clash_secret() -> str:
    """读 00_base.json 里 sing-box 实际在用的 clash_api secret（面板自适应服务器实际配置）。
    基础配置由面板或 Shell 生成；文件/字段缺失或损坏时返回空串，调用方再回退。"""
    try:
        base_f = SB_FRAG_DIR / "00_base.json"
        if base_f.is_file():
            doc = json.loads(base_f.read_text(encoding="utf-8"))
            v = ((doc.get("experimental") or {}).get("clash_api") or {}).get("secret")
            if isinstance(v, str) and v:
                return v
    except Exception:
        pass
    return ""


def _clash_api_secret() -> str:
    """面板调 clash_api 用的 Bearer：以 00_base.json 里的 secret 为准（与运行中的 sing-box 一致），
    文件/字段没有时再回退到 secret_key 前 16 位。改密码轮换 secret_key 后若未重建 sing-box，
    这里仍读基础配置里的旧值，流量不断；重建并同步后读到新值。"""
    try:
        return _read_base_clash_secret() or load_auth().get("secret_key", "")[:16]
    except Exception:
        return ""


def _is_conn_refused(exc: BaseException) -> bool:
    """URLError 等包装后的连接被拒判断：reason 是 ConnectionRefusedError 或 errno 111。"""
    r = getattr(exc, "reason", exc)
    if isinstance(r, ConnectionRefusedError):
        return True
    if getattr(r, "errno", None) == 111:
        return True
    s = str(r)
    return "[Errno 111]" in s or "Connection refused" in s


def _clash_get(path: str, timeout: int = 3):
    req = urllib.request.Request(
        f"http://127.0.0.1:9090{path}",
        headers={"Authorization": f"Bearer {_clash_api_secret()}"},
    )
    return urllib.request.urlopen(req, timeout=timeout)


def _traffic_range_summary(st: dict, range_name: str, from_date: str) -> dict | None:
    """按统计周期汇总累计流量（供 /api/traffic?range=...）：
    day=当日，week=本周（周一起），month=当月，total=总计，custom=从 from 起到今天。
    day/month/total 直接用现有桶（语义不变）；week/custom 用按日账本 + 当日活桶求和。"""
    today = time.strftime("%Y-%m-%d", time.localtime())
    days = st.get("days", {}) or {}
    day_up = int(st.get("day_up", 0) or 0)
    day_down = int(st.get("day_down", 0) or 0)

    def _sum_days(start: str, end: str) -> tuple[int, int]:
        up = down = 0
        for k in sorted(days):
            if start <= k <= end:
                up += int(days[k].get("up", 0) or 0)
                down += int(days[k].get("down", 0) or 0)
        # 今天在活桶里，不在账本里；起止包含今天就加上
        if start <= today <= end:
            up += day_up
            down += day_down
        return up, down

    if range_name == "day":
        return {"range": "day", "from": today, "to": today, "up": day_up, "down": day_down}
    if range_name == "month":
        return {"range": "month", "from": today[:8] + "01", "to": today,
                "up": int(st.get("month_up", 0) or 0), "down": int(st.get("month_down", 0) or 0)}
    if range_name == "total":
        return {"range": "total", "from": None, "to": today,
                "up": int(st.get("total_up", 0) or 0), "down": int(st.get("total_down", 0) or 0)}
    if range_name == "week":
        # 本周一：today 减去 weekday（周一=0）
        try:
            d = datetime.strptime(today, "%Y-%m-%d").date()
            mon = (d - timedelta(days=d.weekday())).isoformat()
        except Exception:
            mon = today
        up, down = _sum_days(mon, today)
        return {"range": "week", "from": mon, "to": today, "up": up, "down": down}
    if range_name == "custom":
        start = ""
        try:
            start = datetime.strptime(from_date or "", "%Y-%m-%d").date().isoformat()
        except Exception:
            start = ""
        if not start or start > today:
            start = today
        up, down = _sum_days(start, today)
        return {"range": "custom", "from": start, "to": today, "up": up, "down": down}
    return None


def traffic_snapshot(range_name: str = None, from_date: str = None) -> dict:
    """/traffic 读一行实时速率 + /connections 拿连接数与各连接入站标签；
    clash_api 不可用时返回 available=False，不抛 500。"""
    try:
        with _clash_get("/traffic") as resp:
            line = resp.readline().decode("utf-8", errors="ignore").strip()
        cur = json.loads(line)
        up, down = int(cur.get("up", 0)), int(cur.get("down", 0))
    except urllib.error.HTTPError as exc:
        # 401：面板密钥与 sing-box 配置里的 clash_api secret 不一致（常见于改密码后未重建），
        # 不是 sing-box 未运行；其他 HTTP 码另算
        # last_ok：最近一次成功同步的时间戳（总监 P1-1），供前端显示“最近一次成功同步”
        _last_ok = _TRAFFIC_STATE.get("ts")
        if exc.code == 401:
            return {"ok": False, "available": False, "reason": "auth", "last_ok": _last_ok,
                    "error": "clash_api 鉴权失败（401）：面板密钥与 sing-box 配置里的 clash_api secret 不一致，请在仪表盘点「重启服务」重建 sing-box 配置后重试"}
        return {"ok": False, "available": False, "reason": "http", "last_ok": _last_ok,
                "error": f"clash_api 请求失败（HTTP {exc.code}），请检查 sing-box 状态后重试"}
    except Exception as exc:
        _last_ok = _TRAFFIC_STATE.get("ts")
        if _is_conn_refused(exc):
            return {"ok": False, "available": False, "reason": "down", "last_ok": _last_ok,
                    "error": "clash_api 连不上（127.0.0.1:9090 连接被拒）：sing-box 未运行或未监听 9090，请先部署或重启 sing-box"}
        return {"ok": False, "available": False, "reason": "other", "last_ok": _last_ok,
                "error": f"clash_api 不可用：{exc}"}
    conns = []
    core_up = core_down = 0
    conns_ok = False
    try:
        with _clash_get("/connections") as resp:
            cdoc = json.loads(resp.read().decode("utf-8", errors="ignore"))
        conns = cdoc.get("connections", []) or []
        core_up = int(cdoc.get("uploadTotal", 0) or 0)
        core_down = int(cdoc.get("downloadTotal", 0) or 0)
        conns_ok = True
    except Exception:
        pass
    now = time.time()
    with _TRAFFIC_LOCK:
        st = _TRAFFIC_STATE
        if not st.get("_loaded"):
            _traffic_load()
            st["_loaded"] = True
        # 今日/当月归零（T20261129-033）：跨天清当日桶，跨月清当月桶
        today = time.strftime("%Y-%m-%d", time.localtime(now))
        month = time.strftime("%Y-%m", time.localtime(now))
        if st.get("day") != today:
            # 跨天归档：上一天的当日桶先记进按日账本（不丢），再清零
            old_day = st.get("day") or ""
            if old_day and (st.get("day_up") or st.get("day_down")):
                st.setdefault("days", {})[old_day] = {"up": int(st["day_up"] or 0),
                                                      "down": int(st["day_down"] or 0)}
                _traffic_prune_days(st)
            st["day"] = today
            st["day_up"] = 0
            st["day_down"] = 0
        if st.get("month") != month:
            st["month"] = month
            st["month_up"] = 0
            st["month_down"] = 0
        # 第六批⑤：累计改用 clash_api 核心累计量（uploadTotal/downloadTotal）的差值，
        # 不再用“上一采样速率 × 时间间隔”。旧做法 dt 无上限：流量页一关就停采样，
        # 几小时后再打开，第一采样把几小时前的旧速率 × 整个间隔全算进去（5MB/s × 8h
        # 约 151GB 凭空流量）。核心累计量是 sing-box 自启动以来的真实总量，差值即
        # 本次间隔内实际传输的字节，与间隔长短无关；sing-box 重启导致累计量归零时
        # 差值为负，钳制为 0。/connections 取失败时不更新基线（本次记 0，下次成功
        # 采样的差值会把中间的量补回来，不丢不重）。
        if conns_ok:
            if st.get("prev_core_up") is not None:
                du = max(0, core_up - st["prev_core_up"])
                dd = max(0, core_down - st["prev_core_down"])
                st["total_up"] += du
                st["total_down"] += dd
                st["day_up"] += du
                st["day_down"] += dd
                st["month_up"] += du
                st["month_down"] += dd
            st["prev_core_up"] = core_up
            st["prev_core_down"] = core_down
        st["ts"] = now
        st["up"] = up
        st["down"] = down
        st["core_total_up"] = core_up
        st["core_total_down"] = core_down
        seen = {}
        for c in conns:
            cid = c.get("id")
            md = c.get("metadata", {}) or {}
            itype = md.get("type", "") or ""
            itag = itype.split("/", 1)[1] if "/" in itype else (itype or "unknown")
            cu = int(c.get("upload", 0) or 0)
            cd = int(c.get("download", 0) or 0)
            prev = st["conn"].get(cid)
            if prev is not None:
                du, dd = max(0, cu - prev[0]), max(0, cd - prev[1])
                if du or dd:
                    e = st["by_inbound"].setdefault(itag, {"up": 0, "down": 0})
                    e["up"] += du
                    e["down"] += dd
            seen[cid] = (cu, cd)
        st["conn"] = seen
        # 配额/到期自动停用：有节点被停用时后台合并+重启（不阻塞本次流量响应）。
        # 注意：流量只在面板打开时采样，未打开时不执行——与流量统计本身的采样约束一致。
        _auto = _check_node_auto_disable(st["by_inbound"])
        if _auto:
            def _bg_restart():
                with _CONFIG_LOCK:
                    _restart_after_merge()
            threading.Thread(target=_bg_restart, daemon=True).start()
        _traffic_save()
        out = {"ok": True, "available": True, "up": up, "down": down,
               "connections": len(conns), "last_ok": now,
               "total_up": st["total_up"], "total_down": st["total_down"],
               "day_up": st["day_up"], "day_down": st["day_down"],
               "month_up": st["month_up"], "month_down": st["month_down"],
               "core_total_up": st["core_total_up"], "core_total_down": st["core_total_down"],
               "by_inbound": {k: dict(v) for k, v in st["by_inbound"].items()},
               # UI 创新：流量图只读现有按日账本（365 天）；当日桶尚未归档，前端用
               # day_up/day_down 补今天一点。统计逻辑（采样/累计/剪裁）一字未动。
               "days": {k: dict(v) for k, v in (st.get("days") or {}).items()}}
        # 周期汇总（无参数时不加 "range" 键，返回形状不变）
        if range_name:
            _rs = _traffic_range_summary(st, range_name, from_date)
            if _rs is not None:
                out["range"] = _rs
        return out


def _check_node_auto_disable(by_inbound: dict) -> list:
    """配额/到期自动停用（流量页 5 秒采样时调，调用方传分入站累计）：
    对已启用节点，若已用流量（分入站累计，上行+下行）≥ 流量上限，或今天已过到期日，
    则把元数据 enabled 改 false 并打上原因标记（auto_disabled: quota/expired），
    返回被停用的分片名列表；调用方负责合并+重启。无事返回 []。
    到期日当天仍有效（today > expires 才停用）；quota_bytes 0=不限。"""
    if not SB_FRAG_DIR.is_dir():
        return []
    today = time.strftime("%Y-%m-%d", time.localtime())
    meta = _load_node_meta()
    changed = []
    dirty = False
    for jf in sorted(SB_FRAG_DIR.glob("*inbounds.json")):
        m = _node_meta_for(jf.name, meta)
        if not m["enabled"]:
            continue
        try:
            tag = json.loads(jf.read_text(encoding="utf-8")).get("inbounds", [{}])[0].get("tag", "")
        except Exception:
            continue
        reason = ""
        quota = m["quota_bytes"]
        if quota > 0:
            t = (by_inbound or {}).get(tag) or {}
            used = int(t.get("up", 0) or 0) + int(t.get("down", 0) or 0)
            if used >= quota:
                reason = "quota"
        if not reason and m["expires"]:
            try:
                exp = datetime.strptime(m["expires"], "%Y-%m-%d").date().isoformat()
                if today > exp:
                    reason = "expired"
            except Exception:
                pass
        if reason:
            cur = dict(meta.get(jf.name) or {})
            cur["enabled"] = False
            cur["auto_disabled"] = reason
            meta[jf.name] = cur
            changed.append(jf.name)
            dirty = True
    if dirty:
        _save_node_meta(meta)
    return changed


def _traffic_clear() -> None:
    """清空流量累计记录（POST /api/traffic/clear）：当日/当月/总计三个桶、按日账本、
    分入站累计全部归零并写盘。只清面板的累计记录：实时速率、sing-box 核心计数
    （prev_core_* 基线保留，清空后新流量照常累计，不丢）和当前连接表不动。"""
    with _TRAFFIC_LOCK:
        st = _TRAFFIC_STATE
        if not st.get("_loaded"):
            _traffic_load()
            st["_loaded"] = True
        st["day_up"] = 0
        st["day_down"] = 0
        st["month_up"] = 0
        st["month_down"] = 0
        st["total_up"] = 0
        st["total_down"] = 0
        st["days"] = {}
        st["by_inbound"] = {}
        _traffic_save()


# ==================== 健康检查（F7）====================
def _port_listening(port: int, proto: str = "tcp") -> bool:
    """端口是否在监听：先读 /proc/net/{tcp,udp}{,6}，读不到再用 ss 兜底。"""
    want = f"{int(port):04X}"
    files = ["/proc/net/tcp", "/proc/net/tcp6"] if proto == "tcp" else ["/proc/net/udp", "/proc/net/udp6"]
    try:
        for fn in files:
            with open(fn, encoding="utf-8") as f:
                next(f)
                for ln in f:
                    parts = ln.split()
                    if len(parts) < 4:
                        continue
                    local = parts[1]
                    if ":" in local and local.rsplit(":", 1)[1].upper() == want:
                        if proto == "udp" or parts[3].upper() == "0A":
                            return True
        return False
    except Exception:
        pass
    try:
        out = subprocess.check_output(["ss", "-lntu"], text=True, timeout=4)
        for ln in out.splitlines():
            if f":{port} " in ln or f":{port}\t" in ln:
                low = ln.lower()
                if proto == "udp" and "udp" not in low:
                    continue
                if proto == "tcp" and "tcp" not in low:
                    continue
                return True
    except Exception:
        pass
    return False


def _health_check(port: int, proto: str) -> str:
    """部署后健康检查：服务 active + 端口监听；失败不回滚，但必须明确提示。"""
    active = is_singbox_active()
    listening = False
    for _ in range(3):
        if _port_listening(port, proto):
            listening = True
            break
        time.sleep(1)
    if active and listening:
        return f"健康检查通过：服务运行中，端口 {port}（{proto.upper()}）监听正常。"
    if not active:
        return f"健康检查异常：sing-box 服务未运行（端口 {port} 未监听），请在终端执行 systemctl status sing-box 查看。"
    return (f"节点已部署但端口 {port}（{proto.upper()}）未监听，可能原因：配置未生效/端口被占用；"
            f"请检查云安全组与本机防火墙，或在终端执行 ss -lntu | grep {port}。")


# ==================== 中继 / 链式代理（F6，最小可用版）====================
RELAY_META_FILE = PANEL_DIR / "relays.json"
RELAY_TAG_RE = re.compile(r"^[A-Za-z0-9_-]{1,32}$")


def _load_relays() -> dict:
    try:
        if RELAY_META_FILE.is_file():
            doc = json.loads(RELAY_META_FILE.read_text(encoding="utf-8"))
            if isinstance(doc, dict):
                return doc
    except Exception:
        pass
    return {}


def _save_relays(doc: dict):
    PANEL_DIR.mkdir(parents=True, exist_ok=True)
    # 锁定 #2：原子写（临时文件 + os.replace），不直接覆盖
    _atomic_write_json(RELAY_META_FILE, doc)


# ==================== 节点元数据（启用/流量上限/备注/到期）====================
# 元数据存在独立 sidecar 文件 node_meta.json（按分片文件名键入），绝不写进分片 JSON：
# sing-box merge 对分片里的未知顶级键报 unknown field（实测 _lgw_meta 直接 FATAL），
# 所以分片文件本身只含协议配置。旧分片无元数据时全部按默认处理（已启用、不限制、无备注、不过期）。
NODE_META_FILE = PANEL_DIR / "node_meta.json"


def _load_node_meta() -> dict:
    try:
        if NODE_META_FILE.is_file():
            doc = json.loads(NODE_META_FILE.read_text(encoding="utf-8"))
            if isinstance(doc, dict):
                return doc
    except Exception:
        pass
    return {}


def _save_node_meta(doc: dict):
    PANEL_DIR.mkdir(parents=True, exist_ok=True)
    # 锁定 #2：原子写（临时文件 + os.replace），不直接覆盖
    _atomic_write_json(NODE_META_FILE, doc)


def _node_meta_for(fname: str, meta: dict | None = None) -> dict:
    """取某分片的节点元数据（带默认值）；meta 为已读入的整表，省得反复读盘。
    enabled 默认 True；quota_bytes 0=不限；expires ""=不过期；
    auto_disabled ""=非自动停用，"quota"=流量用完，"expired"=已到期。"""
    m = (meta or {}).get(fname) or {}
    if not isinstance(m, dict):
        m = {}
    try:
        quota = int(m.get("quota_bytes", 0) or 0)
    except Exception:
        quota = 0
    return {"enabled": m.get("enabled", True) is not False,
            "quota_bytes": max(0, quota),
            "auto_disabled": str(m.get("auto_disabled", "") or ""),
            "note": str(m.get("note", "") or "")[:200],
            "expires": str(m.get("expires", "") or "")}


def _any_enabled_inbound() -> bool:
    """是否还有已启用的节点分片（停用最后一个节点时停服务用）。"""
    if not SB_FRAG_DIR.is_dir():
        return False
    meta = _load_node_meta()
    for jf in SB_FRAG_DIR.glob("*inbounds.json"):
        if _node_meta_for(jf.name, meta)["enabled"]:
            return True
    return False


def _restart_after_merge() -> tuple[bool, str]:
    """合并后重启：有启用节点则 restart；一个不剩则 stop 服务并删运行时配置
    （与删最后一个节点同款处理）。供节点停用/启用与配额自动停用调用。"""
    ok, msg = merge_and_validate()
    if not ok:
        return False, msg
    if _any_enabled_inbound():
        ok_s, err_s = _restart_singbox_verified()
        return (ok_s, "已合并并重启 sing-box" if ok_s else f"重启失败：{err_s}")
    control_singbox("stop")
    SB_RUNTIME_JSON.unlink(missing_ok=True)
    return True, "已合并，全部节点已停用，sing-box 服务已停止"


def _set_node_meta(fname: str, **kw) -> dict:
    """写某分片的节点元数据（只改给出的键），返回写后该分片的元数据（带默认值）。"""
    meta = _load_node_meta()
    cur = dict(meta.get(fname) or {})
    if not isinstance(cur, dict):
        cur = {}
    for k, v in kw.items():
        if v is None:
            cur.pop(k, None)
        else:
            cur[k] = v
    meta[fname] = cur
    _save_node_meta(meta)
    return _node_meta_for(fname, meta)


def _relay_outbound(rel: dict) -> dict:
    proto = rel["proto"]
    base = {"type": proto, "tag": f"relay-{rel['tag']}",
            "server": rel["server"], "server_port": int(rel["port"])}
    if proto == "vless":
        base["uuid"] = rel["credential"]
        tls = {"enabled": True, "server_name": rel.get("sni") or rel["server"],
               "insecure": bool(rel.get("insecure", False)),
               "utls": {"enabled": True, "fingerprint": "chrome"}}
        if rel.get("pbk"):
            tls["reality"] = {"enabled": True, "public_key": rel["pbk"],
                              "short_id": rel.get("sid") or ""}
        base["tls"] = tls
        if rel.get("flow"):
            base["flow"] = rel["flow"]
    elif proto == "hysteria2":
        base["password"] = rel["credential"]
        base["tls"] = {"enabled": True, "server_name": rel.get("sni") or rel["server"],
                       "insecure": bool(rel.get("insecure", False)), "alpn": ["h3"]}
    elif proto == "trojan":
        base["password"] = rel["credential"]
        base["tls"] = {"enabled": True, "server_name": rel.get("sni") or rel["server"],
                       "insecure": bool(rel.get("insecure", False)),
                       "utls": {"enabled": True, "fingerprint": "chrome"}}
    return base


def _sync_relay_rules_to_doc(doc: dict):
    """按 relays.json 重建 00_base.json 里的中继规则：清掉旧中继规则，
    把启用的插到 sniff/hijack-dns 之后、SRS 规则之前（路由按顺序先匹配）。"""
    route = doc.setdefault("route", {})
    rules = route.get("rules", [])
    rules = [r for r in rules if not (isinstance(r, dict) and str(r.get("outbound", "")).startswith("relay-"))]
    insert_at = 0
    for i, r in enumerate(rules):
        if isinstance(r, dict) and r.get("action") == "sniff":
            insert_at = i + 1
        elif isinstance(r, dict) and r.get("protocol") == "dns" and r.get("action") == "hijack-dns":
            insert_at = i + 1
    relays = _load_relays()
    new_rules = [{"inbound": rel["inbound"], "outbound": f"relay-{tag}"}
                 for tag, rel in relays.items() if rel.get("enabled", True)]
    rules[insert_at:insert_at] = new_rules
    route["rules"] = rules


def _relay_inbound_tags() -> set:
    tags = set()
    if SB_FRAG_DIR.is_dir():
        for jf in SB_FRAG_DIR.glob("*inbounds.json"):
            try:
                doc = json.loads(jf.read_text(encoding="utf-8"))
                for ib in doc.get("inbounds", []):
                    tags.add(ib.get("tag", ""))
            except Exception:
                continue
    return tags


def add_relay(payload: dict) -> tuple[bool, str]:
    tag = (payload.get("tag") or "").strip()
    if not RELAY_TAG_RE.match(tag):
        return False, "中继名仅限 1~32 位字母、数字、下划线或连字符"
    proto = (payload.get("proto") or "").strip()
    if proto not in ("vless", "hysteria2", "trojan"):
        return False, "中继协议仅支持 VLESS / Hysteria2 / Trojan"
    server = (payload.get("server") or "").strip()
    if not server or "/" in server or " " in server or ":" in server:
        return False, "中继地址格式不合法（填域名或 IP，不要带端口与协议头）"
    ok_p, port, err_p = parse_int(payload.get("port"), 0, 1, 65535, "中继端口")
    if not ok_p or port == 0:
        return False, err_p or "请填写中继端口"
    cred = (payload.get("credential") or "").strip()
    if not cred:
        return False, "请填写中继凭据（VLESS 填 UUID，HY2/Trojan 填密码）"
    inbound = (payload.get("inbound") or "").strip()
    if inbound not in _relay_inbound_tags():
        return False, f"未找到入站标签 [{inbound}]，请先部署节点"
    rel = {"tag": tag, "proto": proto, "server": server, "port": port,
           "credential": cred, "inbound": inbound,
           "sni": (payload.get("sni") or "").strip(),
           "insecure": bool(payload.get("insecure", False)),
           "pbk": (payload.get("pbk") or "").strip(),
           "sid": (payload.get("sid") or "").strip(),
           "flow": (payload.get("flow") or "").strip(),
           "enabled": True}
    relays = _load_relays()
    frag = SB_FRAG_DIR / f"09_relay_{tag}_outbounds.json"
    if tag in relays or frag.is_file():
        return False, f"中继 [{tag}] 已存在，请换个名字或先删除旧中继"
    SB_FRAG_DIR.mkdir(parents=True, exist_ok=True)
    _atomic_write_json(frag, {"outbounds": [_relay_outbound(rel)]})
    relays[tag] = rel
    _save_relays(relays)
    ok, msg = merge_and_validate()
    if not ok:
        frag.unlink(missing_ok=True)
        relays.pop(tag, None)
        _save_relays(relays)
        return False, f"配置预检失败，已回滚：{msg}"
    ok_s, err_s = _restart_singbox_verified()
    if not ok_s:
        frag.unlink(missing_ok=True)
        relays.pop(tag, None)
        _save_relays(relays)
        merge_and_validate()
        _ok_r, _err_r = _restart_singbox_verified()
        return False, f"重启失败，已回滚：{err_s}" + ("" if _ok_r else f"（注意：回滚重启后服务仍未起来：{_err_r}）")
    return True, f"已添加中继 relay-{tag}（{proto} {server}:{port}），入站 [{inbound}] 的流量将经该中继出站。"


def delete_relay(payload: dict) -> tuple[bool, str]:
    tag = (payload.get("tag") or "").strip()
    relays = _load_relays()
    if tag not in relays:
        return False, f"未找到中继 [{tag}]"
    rel = relays.pop(tag)
    frag = SB_FRAG_DIR / f"09_relay_{tag}_outbounds.json"
    bak = frag.read_bytes() if frag.is_file() else None
    if frag.is_file():
        frag.unlink()
    _save_relays(relays)
    ok, msg = merge_and_validate()
    if not ok:
        if bak is not None:
            _atomic_write(frag, bak)
        relays[tag] = rel
        _save_relays(relays)
        return False, f"配置预检失败，已回滚：{msg}"
    ok_s, err_s = _restart_singbox_verified()
    if not ok_s:
        if bak is not None:
            _atomic_write(frag, bak)
        relays[tag] = rel
        _save_relays(relays)
        merge_and_validate()
        _ok_r, _err_r = _restart_singbox_verified()
        return False, f"重启失败，已回滚：{err_s}" + ("" if _ok_r else f"（注意：回滚重启后服务仍未起来：{_err_r}）")
    return True, f"已删除中继 relay-{tag}，入站 [{rel['inbound']}] 恢复直连。"


def toggle_relay(payload: dict) -> tuple[bool, str]:
    tag = (payload.get("tag") or "").strip()
    relays = _load_relays()
    if tag not in relays:
        return False, f"未找到中继 [{tag}]"
    enabled = payload.get("enabled")
    if not isinstance(enabled, bool):
        return False, "enabled 须为 true/false"
    old = relays[tag].get("enabled", True)
    relays[tag]["enabled"] = enabled
    _save_relays(relays)
    ok, msg = merge_and_validate()
    if not ok:
        relays[tag]["enabled"] = old
        _save_relays(relays)
        return False, f"配置预检失败，已回滚：{msg}"
    ok_s, err_s = _restart_singbox_verified()
    if not ok_s:
        relays[tag]["enabled"] = old
        _save_relays(relays)
        merge_and_validate()
        _ok_r, _err_r = _restart_singbox_verified()
        return False, f"重启失败，已回滚：{err_s}" + ("" if _ok_r else f"（注意：回滚重启后服务仍未起来：{_err_r}）")
    state = "启用" if enabled else "停用"
    note = "流量经中继出站" if enabled else "入站恢复直连"
    return True, f"中继 relay-{tag} 已{state}（{note}）。"


# ==================== 编辑已有节点（F8）====================
def edit_inbound_node(payload: dict) -> tuple[bool, str]:
    """读分片 → 只改提交的字段 → merge → restart。不删重建，不轮换 Reality 密钥，不改用户 UUID。"""
    fname = Path(payload.get("file", "")).name
    if not fname.endswith("inbounds.json") or fname.startswith("09_relay_"):
        return False, "非法文件名"
    target = (SB_FRAG_DIR / fname).resolve()
    if target.parent != SB_FRAG_DIR.resolve() or not target.is_file():
        return False, "节点文件不存在"
    fields = payload.get("fields") or {}
    if not isinstance(fields, dict) or not fields:
        return False, "没有要改的字段"
    # 节点元数据（备注/流量上限/到期日）：只写 sidecar，不动分片；只改这些时不重启
    meta_kw = {}
    if "note" in fields:
        meta_kw["note"] = str(fields.get("note") or "")[:200]
    if "quota_bytes" in fields:
        try:
            _q = int(fields.get("quota_bytes") or 0)
        except Exception:
            return False, "流量上限须为数字（字节）"
        if _q < 0:
            return False, "流量上限不能为负数"
        meta_kw["quota_bytes"] = _q
    if "expires" in fields:
        _exp = str(fields.get("expires") or "").strip()
        if _exp:
            try:
                _exp = datetime.strptime(_exp, "%Y-%m-%d").date().isoformat()
            except Exception:
                return False, "到期日格式须为 YYYY-MM-DD（如 2026-12-31），留空为不过期"
        meta_kw["expires"] = _exp
    doc = json.loads(target.read_text(encoding="utf-8"))
    ib = doc["inbounds"][0]
    proto = ib.get("type", "")
    tag = ib.get("tag", fname)
    changed = []
    bak = target.read_bytes()
    try:
        if "port" in fields and str(fields["port"]).strip() != "":
            ok_p, port, err_p = parse_int(fields["port"], 0, 1, 65535, "端口号")
            if not ok_p:
                return False, err_p
            if port != ib.get("listen_port"):
                conflict = check_port_conflict(port, fname)
                if conflict:
                    return False, conflict
                # 系统进程占用检查：新端口已监听且不是本面板任何分片的端口
                if _port_listening(port, "udp" if proto in ("hysteria2", "tuic") else "tcp"):
                    return False, f"端口 {port} 已被系统其他进程占用（不在本面板节点列表中），请换一个端口"
                old_port = ib.get("listen_port")
                ib["listen_port"] = port
                changed.append(f"端口 {old_port} → {port}")
        if "sni" in fields and str(fields["sni"]).strip() != "":
            sni = str(fields["sni"]).strip()
            if "/" in sni or " " in sni:
                return False, "SNI 格式不合法"
            tls = ib.get("tls", {})
            if proto == "shadowtls":
                # 第三批：ShadowTLS 无 TLS 字段，SNI 位改的是握手域名 handshake.server
                hs = ib.setdefault("handshake", {})
                old = hs.get("server", "")
                hs["server"] = sni
                changed.append(f"握手域名 {old} → {sni}")
            elif not tls.get("enabled"):
                return False, "该节点未启用 TLS，无法改 SNI"
            elif tls.get("reality", {}).get("enabled"):
                old = tls.get("server_name", "")
                tls["server_name"] = sni
                tls["reality"]["handshake"]["server"] = sni
                changed.append(f"SNI {old} → {sni}（私钥未动）")
            else:
                old = tls.get("server_name", "")
                tls["server_name"] = sni
                changed.append(f"SNI {old} → {sni}")
        # HY2 带宽：前端传的是面板显示值（显示上行 = 配置下行），写回时做同一映射的逆变换，
        # 映射语义本身不动（老板裁决：HY2 上下行不改）
        if proto == "hysteria2":
            if "down_mbps" in fields and str(fields["down_mbps"]).strip() != "":
                ok_d, d, err_d = parse_int(fields["down_mbps"], 0, 10, 10000, "下行带宽")
                if not ok_d:
                    return False, err_d
                ib["up_mbps"] = d
                changed.append(f"显示下行带宽 → {d} Mbps")
            if "up_mbps" in fields and str(fields["up_mbps"]).strip() != "":
                ok_u, u, err_u = parse_int(fields["up_mbps"], 0, 10, 10000, "上行带宽")
                if not ok_u:
                    return False, err_u
                ib["down_mbps"] = u
                changed.append(f"显示上行带宽 → {u} Mbps")
        if "password" in fields and str(fields["password"]).strip() != "":
            new_pwd = str(fields["password"]).strip()
            users = ib.get("users", [])
            if not users:
                return False, "该节点没有用户，无法改密码"
            if proto in ("vless", "vmess"):
                for u in users:
                    u["uuid"] = uuid_v4()
                changed.append(f"已为 {len(users)} 个用户更换 UUID")
            elif proto == "shadowsocks":
                # 第三批：SS 经典换普通密码（UUID 串），只有 SS2022 才换 16 字节密钥
                _is2022 = (ib.get("method") or "").startswith("2022-blake3")
                for u in users:
                    u["password"] = _new_ss2022_key() if _is2022 else uuid_v4()
                changed.append(f"已为 {len(users)} 个用户更换 {'SS2022 密钥' if _is2022 else 'SS 经典密码'}")
            elif proto == "tuic":
                for u in users:
                    u["password"] = new_pwd
                changed.append(f"已为 {len(users)} 个用户更换密码（UUID 未动）")
            else:
                for u in users:
                    u["password"] = new_pwd
                changed.append(f"已为 {len(users)} 个用户更换密码")
            # 第三批：ShadowTLS 改密码后内层 SS 密码也要同步（内外用同一凭据）
            _sync_shadowtls_inner(doc)
        if "path" in fields and str(fields["path"]).strip() != "":
            # 第三批：VLESS-WS 的 WS 路径可改（只对 transport=ws 的 vless 入站有效）
            if proto != "vless" or (ib.get("transport") or {}).get("type") != "ws":
                return False, "只有 VLESS-WS 节点能改 WS 路径"
            _np = str(fields["path"]).strip()
            if not _np.startswith("/"):
                _np = "/" + _np
            if " " in _np or "?" in _np or "#" in _np:
                return False, "WS 路径格式不合法（以 / 开头，不含空格与 ?#）"
            _old_p = (ib.get("transport") or {}).get("path", "")
            ib.setdefault("transport", {})["path"] = _np
            changed.append(f"WS 路径 {_old_p} → {_np}")
        # 节点元数据（备注/流量上限/到期日）：只写 sidecar，不动分片；只改这些时不重启
        _meta_changed = []
        if meta_kw:
            _set_node_meta(fname, **meta_kw)
            _meta_changed.append("备注/上限/到期日已保存")
        if not changed and not _meta_changed:
            return False, "没有有效的改动"
        if changed:
            _atomic_write_json(target, doc)
    except Exception as exc:
        _atomic_write(target, bak)
        return False, f"编辑异常，已回滚：{exc}"
    if not changed:
        # 只改了元数据：不合并、不重启
        return True, f"节点 [{tag}] 已更新：" + "；".join(_meta_changed) + "（未重启）。"
    ok, msg = merge_and_validate()
    if not ok:
        _atomic_write(target, bak)
        return False, f"配置预检失败，已回滚：{msg}"
    ok_s, err_s = _restart_singbox_verified()
    if not ok_s:
        _atomic_write(target, bak)
        merge_and_validate()
        _ok_r, _err_r = _restart_singbox_verified()
        return False, f"重启失败，已回滚：{err_s}" + ("" if _ok_r else f"（注意：回滚重启后服务仍未起来：{_err_r}）")
    return True, f"节点 [{tag}] 已更新：" + "；".join(changed) + "，已平滑重启。"


def _pick_node_tls() -> tuple[str, str, str]:
    """取节点 TLS 材料（TUIC/Trojan/AnyTLS 一键部署共用，与 HY2 分支同一规则）：
    无自签证书时先生成；/etc/lgw-box/tls 下有域名证书则优先采用，否则用面板自签证书。
    返回 (cert_path, key_path, sni)。"""
    if not CERT_FILE.is_file() or not KEY_FILE.is_file():
        generate_self_signed_cert()
    c_path, k_path, sni_val = str(CERT_FILE), str(KEY_FILE), "www.bing.com"
    tls_dir = AGENT_BASE / "tls"
    if tls_dir.is_dir():
        crts = sorted(p for p in tls_dir.glob("*.crt") if p.stat().st_size > 0)
        keys = {k.stem: k for k in tls_dir.glob("*.key") if k.stat().st_size > 0}
        for c in crts:
            if c.stem in keys:
                c_path, k_path, sni_val = str(c), str(keys[c.stem]), c.stem
                break
    return c_path, k_path, sni_val


def _tuic_uuid(cred: str) -> str:
    """TUIC 的 uuid 字段必须是合法 UUID：凭据本身是 UUID 就复用，否则新生成一个
    （base_users 的凭据可能是密码串，直接当 uuid 写会让 sing-box check 报错）。"""
    if cred and re.fullmatch(r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}", cred):
        return cred
    return uuid_v4()


def quick_deploy_node(payload: dict) -> tuple[bool, str, dict]:
    """面板一键部署入口：加配置锁（#62）与异常兜底（#60），保证任何异常都返回 JSON 而不是断开连接。
    返回 (ok, msg, extra)：extra 为 {} 或 {"confirm_required": True, "existing": {...}}（F11）。"""
    with _CONFIG_LOCK:
        try:
            return _quick_deploy_node_impl(payload)
        except subprocess.TimeoutExpired:
            return False, "部署超时（sing-box 命令 15 秒内未返回），请稍后重试", {}
        except Exception as exc:
            return False, f"部署异常：{exc}", {}


def _quick_deploy_node_impl(payload: dict) -> tuple[bool, str, dict]:
    proto = payload.get("proto", "")
    ok_sb, sb_or_err = ensure_singbox_installed()
    if not ok_sb:
        return False, sb_or_err, {}
    # H1：无校验文件时安装继续，但警告要带进部署结果（不要悄悄装个未校验的二进制）。
    # 注意：ensure 成功时返回值是“路径 + \n注意：警告”；后面 3540 行把 sb_or_err 当二进制
    # 路径调 generate reality-keypair，这里先把警告拆出来、把路径还原干净再往下走。
    if "\n注意：" in sb_or_err:
        sb_or_err, _sb_note = sb_or_err.split("\n注意：", 1)
    else:
        _sb_note = ""

    SB_FRAG_DIR.mkdir(parents=True, exist_ok=True)
    base_users = get_base_users()
    _bbr_ok, _bbr_note = True, ""

    if proto == "reality":
        target_name = "07_VLESS_vision_reality_inbounds.json"
        ok_p, port, err_p = parse_int(payload.get("port"), secrets.randbelow(15000) + 20000, 1, 65535, "端口号")
        if not ok_p:
            return False, err_p, {}
        conflict = check_port_conflict(port, target_name)
        if conflict:
            return False, conflict, {}

        sni = (payload.get("sni") or "addons.mozilla.org").strip()
        if not sni or "/" in sni or " " in sni:
            return False, "伪装域名 SNI 格式不合法（如 addons.mozilla.org）", {}

        # F11：同协议分片已存在时先返回确认请求，不覆盖、不轮换密钥
        _cf = _existing_node_info(target_name)
        if _cf and not payload.get("force"):
            return False, f"已存在同协议节点 [{_cf['tag']}]（端口 {_cf['port']}，{_cf['users']} 个用户），重新部署将覆盖并轮换 Reality 密钥", {"confirm_required": True, "existing": _cf}

        kp = subprocess.check_output([sb_or_err, "generate", "reality-keypair"], text=True, timeout=5)
        priv_k = next((ln.split()[-1].strip() for ln in kp.splitlines() if "PrivateKey" in ln), "")
        pub_k = next((ln.split()[-1].strip() for ln in kp.splitlines() if "PublicKey" in ln), "")
        if not priv_k or not pub_k:
            return False, "生成 Reality 密钥失败", {}

        _rk_f = SB_FRAG_DIR / "reality_key"
        _rk_old = _rk_f.read_bytes() if _rk_f.is_file() else None
        _rk_f.write_text(f"publicKey:{pub_k}\n", encoding="utf-8")
        target_f = SB_FRAG_DIR / target_name
        old_raw = target_f.read_bytes() if target_f.is_file() else None
        doc = {
            "inbounds": [
                {
                    "type": "vless",
                    "tag": "VLESS-Reality",
                    "listen": "::",
                    "listen_port": port,
                    "tcp_fast_open": True,
                    "tcp_multi_path": True,
                    "users": [{"name": f"{p}-Reality_Vision", "uuid": _tuic_uuid(c), "flow": "xtls-rprx-vision"} for p, c in base_users],
                    "tls": {
                        "enabled": True,
                        "server_name": sni,
                        "reality": {
                            "enabled": True,
                            "handshake": {"server": sni, "server_port": 443},
                            "private_key": priv_k,
                            "short_id": ["", secrets.token_hex(8)],
                        },
                    },
                }
            ]
        }
        _atomic_write_json(target_f, doc)
        open_firewall_port(port, "tcp")

    elif proto == "hysteria2":
        target_name = "06_hysteria2_inbounds.json"
        ok_p, port, err_p = parse_int(payload.get("port"), secrets.randbelow(15000) + 30000, 1, 65535, "UDP 端口")
        if not ok_p:
            return False, err_p, {}
        conflict = check_port_conflict(port, target_name)
        if conflict:
            return False, conflict, {}
        ok_d, down_mbps, err_d = parse_int(payload.get("down_mbps"), 300, 10, 10000, "下行带宽")
        if not ok_d:
            return False, err_d, {}
        ok_u, up_mbps, err_u = parse_int(payload.get("up_mbps"), 100, 10, 10000, "上行带宽")
        if not ok_u:
            return False, err_u, {}

        # F11：同协议分片已存在时先返回确认请求
        _cf = _existing_node_info(target_name)
        if _cf and not payload.get("force"):
            return False, f"已存在同协议节点 [{_cf['tag']}]（端口 {_cf['port']}，{_cf['users']} 个用户），重新部署将覆盖", {"confirm_required": True, "existing": _cf}

        if not CERT_FILE.is_file() or not KEY_FILE.is_file():
            generate_self_signed_cert()

        # 若 /etc/lgw-box/tls 下已有域名证书则自动优先采用，否则采用面板自签证书
        c_path, k_path, sni_val = str(CERT_FILE), str(KEY_FILE), "www.bing.com"
        tls_dir = AGENT_BASE / "tls"
        if tls_dir.is_dir():
            crts = sorted(p for p in tls_dir.glob("*.crt") if p.stat().st_size > 0)
            keys = {k.stem: k for k in tls_dir.glob("*.key") if k.stat().st_size > 0}
            for c in crts:
                if c.stem in keys:
                    c_path, k_path, sni_val = str(c), str(keys[c.stem]), c.stem
                    break

        target_f = SB_FRAG_DIR / target_name
        old_raw = target_f.read_bytes() if target_f.is_file() else None
        doc = {
            "inbounds": [
                {
                    "type": "hysteria2",
                    "tag": "Hysteria2-Speed",
                    "listen": "::",
                    "listen_port": port,
                    "up_mbps": down_mbps,
                    "down_mbps": up_mbps,
                    "users": [{"name": f"{p}-Hysteria2", "password": c} for p, c in base_users],
                    "tls": {
                        "enabled": True,
                        "server_name": sni_val,
                        "alpn": ["h3"],
                        "certificate_path": c_path,
                        "key_path": k_path,
                    },
                }
            ]
        }
        _atomic_write_json(target_f, doc)
        open_firewall_port(port, "udp")
        open_firewall_port(port, "tcp")
        # 面板部署 HY2 同样做 BBR + 32MB 缓冲调优（#38，与 CLI 同一套 sysctl）
        _bbr_ok, _bbr_note = apply_bbr_and_buffers()

    elif proto == "shadowsocks":
        # F2：Shadowsocks 2022（2022-blake3-aes-128-gcm，多用户同端口）
        target_name = "08_shadowsocks_inbounds.json"
        ok_p, port, err_p = parse_int(payload.get("port"), secrets.randbelow(10000) + 40000, 1, 65535, "端口号")
        if not ok_p:
            return False, err_p, {}
        conflict = check_port_conflict(port, target_name)
        if conflict:
            return False, conflict, {}
        # F11：同协议分片已存在时先返回确认请求
        _cf = _existing_node_info(target_name)
        if _cf and not payload.get("force"):
            return False, f"已存在同协议节点 [{_cf['tag']}]（端口 {_cf['port']}，{_cf['users']} 个用户），重新部署将覆盖并为全部用户换新密钥", {"confirm_required": True, "existing": _cf}
        target_f = SB_FRAG_DIR / target_name
        old_raw = target_f.read_bytes() if target_f.is_file() else None
        # 已有用户带入：凭据是合法 16 字节 base64 密钥就复用，否则为该用户生成新密钥
        # （UUID/普通密码不是合法 SS2022 密钥，不能直接当密码用）
        ss_users = []
        for p, c in base_users:
            key = c if _is_ss2022_key(c) else _new_ss2022_key()
            ss_users.append({"name": f"{p}-Shadowsocks_2022", "password": key})
        # 保留本分片已有的协议专属用户（F9 按协议加的用户）：get_base_users 只取首个分片，
        # 直接覆盖会把仅存在于本协议的用户静默丢掉
        if old_raw:
            try:
                _old_doc = json.loads(old_raw.decode("utf-8"))
                # 第六批①：去 -Shadowsocks_2022 后缀取基名，不取首段（phone-1/phone-2 不能压成 phone）
                _have = {_strip_proto_suffix(u["name"], "Shadowsocks_2022") for u in ss_users}
                for _u in _old_doc.get("inbounds", [{}])[0].get("users", []):
                    _pfx = _strip_proto_suffix(_u.get("name") or "", "Shadowsocks_2022")
                    if _pfx and _pfx not in _have:
                        _k = _u.get("password", "")
                        ss_users.append({"name": f"{_pfx}-Shadowsocks_2022",
                                         "password": _k if _is_ss2022_key(_k) else _new_ss2022_key()})
                        _have.add(_pfx)
            except Exception:
                pass
        doc = {
            "inbounds": [
                {
                    "type": "shadowsocks",
                    "tag": "Shadowsocks-2022",
                    "listen": "::",
                    "listen_port": port,
                    "method": SS2022_METHOD,
                    # sing-box 1.14 要求：2022-blake3 入站必须有顶层 password（PSK），
                    # 只有 users[].password 时 initialize 报 missing psk；取首个用户的
                    # 密钥，与现网单用户分片（顶层 password）同一机制。
                    "password": ss_users[0]["password"] if ss_users else _new_ss2022_key(),
                    "users": ss_users,
                }
            ]
        }
        _atomic_write_json(target_f, doc)
        open_firewall_port(port, "tcp")
        open_firewall_port(port, "udp")

    elif proto == "tuic":
        # TUIC v5：模板与 modules/02_singbox.sh 的扩展部署（09_tuic_inbounds.json）一致
        target_name = "09_tuic_inbounds.json"
        ok_p, port, err_p = parse_int(payload.get("port"), secrets.randbelow(10000) + 40000, 1, 65535, "UDP 端口")
        if not ok_p:
            return False, err_p, {}
        conflict = check_port_conflict(port, target_name)
        if conflict:
            return False, conflict, {}
        # F11：同协议分片已存在时先返回确认请求
        _cf = _existing_node_info(target_name)
        if _cf and not payload.get("force"):
            return False, f"已存在同协议节点 [{_cf['tag']}]（端口 {_cf['port']}，{_cf['users']} 个用户），重新部署将覆盖", {"confirm_required": True, "existing": _cf}
        c_path, k_path, sni_val = _pick_node_tls()
        target_f = SB_FRAG_DIR / target_name
        old_raw = target_f.read_bytes() if target_f.is_file() else None
        doc = {
            "inbounds": [
                {
                    "type": "tuic",
                    "tag": "TUIC-v5",
                    "listen": "::",
                    "listen_port": port,
                    "congestion_control": "bbr",
                    "users": [{"name": f"{p}-TUIC_v5", "uuid": _tuic_uuid(c), "password": c} for p, c in base_users],
                    "tls": {
                        "enabled": True,
                        "server_name": sni_val,
                        "alpn": ["h3"],
                        "certificate_path": c_path,
                        "key_path": k_path,
                    },
                }
            ]
        }
        _atomic_write_json(target_f, doc)
        open_firewall_port(port, "udp")

    elif proto == "trojan":
        # Trojan-TLS：模板与 modules/02_singbox.sh 的扩展部署（04_trojan_TCP_inbounds.json）一致
        target_name = "04_trojan_TCP_inbounds.json"
        ok_p, port, err_p = parse_int(payload.get("port"), secrets.randbelow(10000) + 40000, 1, 65535, "端口号")
        if not ok_p:
            return False, err_p, {}
        conflict = check_port_conflict(port, target_name)
        if conflict:
            return False, conflict, {}
        # F11：同协议分片已存在时先返回确认请求
        _cf = _existing_node_info(target_name)
        if _cf and not payload.get("force"):
            return False, f"已存在同协议节点 [{_cf['tag']}]（端口 {_cf['port']}，{_cf['users']} 个用户），重新部署将覆盖", {"confirm_required": True, "existing": _cf}
        c_path, k_path, sni_val = _pick_node_tls()
        target_f = SB_FRAG_DIR / target_name
        old_raw = target_f.read_bytes() if target_f.is_file() else None
        doc = {
            "inbounds": [
                {
                    "type": "trojan",
                    "tag": "Trojan-TLS",
                    "listen": "::",
                    "listen_port": port,
                    "users": [{"name": f"{p}-Trojan_TLS", "password": c} for p, c in base_users],
                    "tls": {
                        "enabled": True,
                        "server_name": sni_val,
                        "certificate_path": c_path,
                        "key_path": k_path,
                    },
                }
            ]
        }
        _atomic_write_json(target_f, doc)
        open_firewall_port(port, "tcp")

    elif proto == "anytls":
        # AnyTLS：模板与 modules/02_singbox.sh 的扩展部署（13_anytls_inbounds.json）一致
        target_name = "13_anytls_inbounds.json"
        ok_p, port, err_p = parse_int(payload.get("port"), secrets.randbelow(10000) + 40000, 1, 65535, "端口号")
        if not ok_p:
            return False, err_p, {}
        conflict = check_port_conflict(port, target_name)
        if conflict:
            return False, conflict, {}
        # F11：同协议分片已存在时先返回确认请求
        _cf = _existing_node_info(target_name)
        if _cf and not payload.get("force"):
            return False, f"已存在同协议节点 [{_cf['tag']}]（端口 {_cf['port']}，{_cf['users']} 个用户），重新部署将覆盖", {"confirm_required": True, "existing": _cf}
        c_path, k_path, sni_val = _pick_node_tls()
        target_f = SB_FRAG_DIR / target_name
        old_raw = target_f.read_bytes() if target_f.is_file() else None
        doc = {
            "inbounds": [
                {
                    "type": "anytls",
                    "tag": "AnyTLS",
                    "listen": "::",
                    "listen_port": port,
                    "users": [{"name": f"{p}-AnyTLS", "password": c} for p, c in base_users],
                    "tls": {
                        "enabled": True,
                        "server_name": sni_val,
                        "certificate_path": c_path,
                        "key_path": k_path,
                    },
                }
            ]
        }
        _atomic_write_json(target_f, doc)
        open_firewall_port(port, "tcp")
    elif proto == "vmess":
        # 第三批：VMess（UUID 体系，alterId 固定 0）
        target_name = "14_vmess_inbounds.json"
        ok_p, port, err_p = parse_int(payload.get("port"), secrets.randbelow(10000) + 40000, 1, 65535, "端口号")
        if not ok_p:
            return False, err_p, {}
        conflict = check_port_conflict(port, target_name)
        if conflict:
            return False, conflict, {}
        # F11：同协议分片已存在时先返回确认请求
        _cf = _existing_node_info(target_name)
        if _cf and not payload.get("force"):
            return False, f"已存在同协议节点 [{_cf['tag']}]（端口 {_cf['port']}，{_cf['users']} 个用户），重新部署将覆盖", {"confirm_required": True, "existing": _cf}
        target_f = SB_FRAG_DIR / target_name
        old_raw = target_f.read_bytes() if target_f.is_file() else None
        doc = {
            "inbounds": [
                {
                    "type": "vmess",
                    "tag": "VMess",
                    "listen": "::",
                    "listen_port": port,
                    "users": [{"name": f"{p}-VMess", "uuid": _tuic_uuid(c), "alterId": 0} for p, c in base_users],
                }
            ]
        }
        _atomic_write_json(target_f, doc)
        open_firewall_port(port, "tcp")

    elif proto == "ssclassic":
        # 第三批：Shadowsocks 经典（aes-128-gcm，普通密码；与 SS2022 分开的独立节点）
        target_name = "15_shadowsocks_classic_inbounds.json"
        ok_p, port, err_p = parse_int(payload.get("port"), secrets.randbelow(10000) + 40000, 1, 65535, "端口号")
        if not ok_p:
            return False, err_p, {}
        conflict = check_port_conflict(port, target_name)
        if conflict:
            return False, conflict, {}
        # F11：同协议分片已存在时先返回确认请求
        _cf = _existing_node_info(target_name)
        if _cf and not payload.get("force"):
            return False, f"已存在同协议节点 [{_cf['tag']}]（端口 {_cf['port']}，{_cf['users']} 个用户），重新部署将覆盖并为全部用户换新密码", {"confirm_required": True, "existing": _cf}
        target_f = SB_FRAG_DIR / target_name
        old_raw = target_f.read_bytes() if target_f.is_file() else None
        ss_users = [{"name": f"{p}-Shadowsocks_Classic", "password": c} for p, c in base_users]
        # 保留本分片已有的协议专属用户（与 SS2022 分支同一逻辑）：get_base_users 只取首个分片，
        # 直接覆盖会把仅存在于本协议的用户静默丢掉
        if old_raw:
            try:
                _old_doc = json.loads(old_raw.decode("utf-8"))
                _have = {_strip_proto_suffix(u["name"], "Shadowsocks_Classic") for u in ss_users}
                for _u in _old_doc.get("inbounds", [{}])[0].get("users", []):
                    _pfx = _strip_proto_suffix(_u.get("name") or "", "Shadowsocks_Classic")
                    if _pfx and _pfx not in _have:
                        ss_users.append({"name": f"{_pfx}-Shadowsocks_Classic",
                                         "password": _u.get("password", "") or uuid_v4()})
                        _have.add(_pfx)
            except Exception:
                pass
        doc = {
            "inbounds": [
                {
                    "type": "shadowsocks",
                    "tag": "Shadowsocks-Classic",
                    "listen": "::",
                    "listen_port": port,
                    "method": SS_CLASSIC_METHOD,
                    # 顶层 password 是首用户密码的复本（SS2022 分支同一机制）；
                    # 经典没有服务端 PSK 复合密码，_ss_client_password 只对 2022-blake3 拼复合
                    "password": ss_users[0]["password"] if ss_users else uuid_v4(),
                    "users": ss_users,
                }
            ]
        }
        _atomic_write_json(target_f, doc)
        open_firewall_port(port, "tcp")
        open_firewall_port(port, "udp")

    elif proto == "vless-ws":
        # 第三批：VLESS + WebSocket + TLS（可走 CDN、标准 443 思路；用户无 flow，WS 不用 vision）
        target_name = "16_vless_ws_inbounds.json"
        ok_p, port, err_p = parse_int(payload.get("port"), secrets.randbelow(10000) + 40000, 1, 65535, "端口号")
        if not ok_p:
            return False, err_p, {}
        conflict = check_port_conflict(port, target_name)
        if conflict:
            return False, conflict, {}
        # F11：同协议分片已存在时先返回确认请求
        _cf = _existing_node_info(target_name)
        if _cf and not payload.get("force"):
            return False, f"已存在同协议节点 [{_cf['tag']}]（端口 {_cf['port']}，{_cf['users']} 个用户），重新部署将覆盖", {"confirm_required": True, "existing": _cf}
        ws_path = (payload.get("path") or "").strip()
        if ws_path:
            if not ws_path.startswith("/"):
                ws_path = "/" + ws_path
            if " " in ws_path or "?" in ws_path or "#" in ws_path:
                return False, "WS 路径格式不合法（以 / 开头，不含空格与 ?#）", {}
        else:
            ws_path = "/" + secrets.token_hex(4)
        c_path, k_path, sni_val = _pick_node_tls()
        target_f = SB_FRAG_DIR / target_name
        old_raw = target_f.read_bytes() if target_f.is_file() else None
        doc = {
            "inbounds": [
                {
                    "type": "vless",
                    "tag": "VLESS-WS",
                    "listen": "::",
                    "listen_port": port,
                    "users": [{"name": f"{p}-VLESS_WS", "uuid": _tuic_uuid(c)} for p, c in base_users],
                    "tls": {
                        "enabled": True,
                        "server_name": sni_val,
                        "certificate_path": c_path,
                        "key_path": k_path,
                    },
                    "transport": {"type": "ws", "path": ws_path},
                }
            ]
        }
        _atomic_write_json(target_f, doc)
        open_firewall_port(port, "tcp")

    elif proto == "naive":
        # 第三批：NaiveProxy（username + password，走 TLS；mihomo 不支持，只进 sing-box 订阅）
        target_name = "17_naive_inbounds.json"
        ok_p, port, err_p = parse_int(payload.get("port"), secrets.randbelow(10000) + 40000, 1, 65535, "端口号")
        if not ok_p:
            return False, err_p, {}
        conflict = check_port_conflict(port, target_name)
        if conflict:
            return False, conflict, {}
        # F11：同协议分片已存在时先返回确认请求
        _cf = _existing_node_info(target_name)
        if _cf and not payload.get("force"):
            return False, f"已存在同协议节点 [{_cf['tag']}]（端口 {_cf['port']}，{_cf['users']} 个用户），重新部署将覆盖", {"confirm_required": True, "existing": _cf}
        c_path, k_path, sni_val = _pick_node_tls()
        target_f = SB_FRAG_DIR / target_name
        old_raw = target_f.read_bytes() if target_f.is_file() else None
        doc = {
            "inbounds": [
                {
                    "type": "naive",
                    "tag": "Naive",
                    "listen": "::",
                    "listen_port": port,
                    # 注意：sing-box 1.14.6 的 naive 用户结构只有 username+password，
                    # 没有 name 字段；多写 name 会导致 sing-box check 报
                    # unknown field "name"、部署回滚（2026-12-01 e2e 实测）。
                    "users": [{"username": p, "password": c} for p, c in base_users],
                    "tls": {
                        "enabled": True,
                        "server_name": sni_val,
                        "certificate_path": c_path,
                        "key_path": k_path,
                    },
                    "network": "tcp",
                }
            ]
        }
        _atomic_write_json(target_f, doc)
        open_firewall_port(port, "tcp")

    elif proto == "shadowtls":
        # 第三批：ShadowTLS v3（双层：外层 shadowtls + 内层 SS，内外用同一用户凭据；
        # 内层 SS 只监听 127.0.0.1，端口随机、不与任何已有分片端口冲突）
        target_name = "18_shadowtls_inbounds.json"
        ok_p, port, err_p = parse_int(payload.get("port"), secrets.randbelow(10000) + 40000, 1, 65535, "端口号")
        if not ok_p:
            return False, err_p, {}
        conflict = check_port_conflict(port, target_name)
        if conflict:
            return False, conflict, {}
        # F11：同协议分片已存在时先返回确认请求
        _cf = _existing_node_info(target_name)
        if _cf and not payload.get("force"):
            return False, f"已存在同协议节点 [{_cf['tag']}]（端口 {_cf['port']}，{_cf['users']} 个用户），重新部署将覆盖", {"confirm_required": True, "existing": _cf}
        hs = (payload.get("sni") or "www.bing.com").strip()
        if not hs or "/" in hs or " " in hs:
            return False, "握手域名格式不合法（如 www.bing.com）", {}
        _inner_port = 0
        for _ in range(50):
            _cand = secrets.randbelow(10000) + 40000
            if _cand != port and not check_port_conflict(_cand, target_name):
                _inner_port = _cand
                break
        if not _inner_port:
            return False, "内层端口随机分配失败（40000-49999 均被占用），请稍后重试", {}
        target_f = SB_FRAG_DIR / target_name
        old_raw = target_f.read_bytes() if target_f.is_file() else None
        doc = {
            "inbounds": [
                {
                    "type": "shadowtls",
                    "tag": "ShadowTLS",
                    "listen": "::",
                    "listen_port": port,
                    "version": 3,
                    "users": [{"name": f"{p}-ShadowTLS", "password": c} for p, c in base_users],
                    "handshake": {"server": hs, "server_port": 443},
                    "detour": _SHADOWTLS_INNER_TAG,
                },
                {
                    "type": "shadowsocks",
                    "tag": _SHADOWTLS_INNER_TAG,
                    "listen": "127.0.0.1",
                    "listen_port": _inner_port,
                    "method": SS_CLASSIC_METHOD,
                    "password": base_users[0][1] if base_users else uuid_v4(),
                    "users": [{"name": f"{p}-ShadowTLS", "password": c} for p, c in base_users],
                },
            ]
        }
        _atomic_write_json(target_f, doc)
        open_firewall_port(port, "tcp")
    else:
        return False, "未知协议类型", {}

    ok, msg = merge_and_validate()
    if not ok:
        if old_raw is None:
            target_f.unlink(missing_ok=True)
        else:
            _atomic_write(target_f, old_raw)
        # Reality 分支同时回滚 reality_key，避免公钥与回滚后的配置脱节
        if proto == "reality":
            if _rk_old is None:
                _rk_f.unlink(missing_ok=True)
            else:
                _atomic_write(_rk_f, _rk_old)
        return False, f"配置预检失败，已回滚：{msg}", {}

    ok_svc, svc_err = _restart_singbox_verified()
    if not ok_svc:
        # 重启失败：同样回滚节点文件与 config.json，并用旧配置重启（#31/F6）
        if old_raw is None:
            target_f.unlink(missing_ok=True)
        else:
            _atomic_write(target_f, old_raw)
        if proto == "reality":
            if _rk_old is None:
                _rk_f.unlink(missing_ok=True)
            else:
                _atomic_write(_rk_f, _rk_old)
        merge_and_validate()
        _ok_r, _err_r = _restart_singbox_verified()
        return False, f"重启 sing-box 失败，未生效、已还原旧配置：{svc_err}" + ("" if _ok_r else f"（注意：回滚重启后服务仍未起来：{_err_r}）"), {}
    if proto in ("reality", "trojan", "anytls", "vmess", "vless-ws", "naive", "shadowtls"):
        p_label = f"TCP {port}"
    elif proto in ("shadowsocks", "ssclassic"):
        p_label = f"TCP/UDP {port}"
    else:
        p_label = f"UDP {port}"
    _tail = f"节点部署成功！请确认云服务商后台防火墙/安全组已放行 {p_label} 端口。"
    if proto == "hysteria2":
        _tail += "已应用 BBR + 32MB 缓冲调优。" if _bbr_ok else "BBR 调优未生效，请 SSH 执行 lgw 再选 6 开启 BBR。"
    # F7：部署后健康检查（服务 active + 端口监听），失败不回滚但必须明确提示
    _hc_proto = "udp" if proto in ("hysteria2", "tuic") else "tcp"
    _tail += "\n" + _health_check(port, _hc_proto)
    if _sb_note:
        _tail += "\n注意：" + _sb_note
    return True, _tail, {}


def delete_inbound_node(payload: dict) -> tuple[bool, str]:
    fname = Path(payload.get("file", "")).name
    if not fname.endswith("inbounds.json"):
        return False, "非法文件名"
    target = (SB_FRAG_DIR / fname).resolve()
    if target.parent != SB_FRAG_DIR.resolve() or not target.is_file():
        return False, "节点文件不存在"

    # 第六批⑥：删节点前先读出入站标签，并找出引用它的中继。删节点后若 relays.json
    # 里还留着这些中继，合并配置会留一条永不匹配的死规则（inbound 已不存在）。
    # 先删引用中继再合并，合并出来的配置就干净；合并/重启失败时连同中继一起回滚。
    try:
        _tag = json.loads(target.read_text(encoding="utf-8")).get("inbounds", [{}])[0].get("tag", "")
    except Exception:
        _tag = ""
    _relays_bak = None
    _removed_relays = []
    if _tag:
        try:
            _relays = _load_relays()
            _removed_relays = [t for t, r in _relays.items() if r.get("inbound") == _tag]
            if _removed_relays:
                _relays_bak = dict(_relays)
                for t in _removed_relays:
                    del _relays[t]
                _save_relays(_relays)
        except Exception:
            _relays_bak = None
            _removed_relays = []
    _relay_note = (f"，同时删掉了引用该节点的 {len(_removed_relays)} 个中继："
                   f"{'、'.join('relay-' + t for t in _removed_relays)}") if _removed_relays else ""

    remaining = [f for f in SB_FRAG_DIR.glob("*inbounds.json") if f.name != fname]
    bak = target.read_bytes()
    target.unlink()

    if not remaining:
        control_singbox("stop")
        SB_RUNTIME_JSON.unlink(missing_ok=True)
        return True, f"已删除节点 [{fname}] 并停止 sing-box 服务{_relay_note}"

    ok, msg = merge_and_validate()
    if not ok:
        _atomic_write(target, bak)
        if _relays_bak is not None:
            _save_relays(_relays_bak)
        return False, f"删除后校验异常，已恢复：{msg}"
    ok_s, err_s = _restart_singbox_verified()
    if not ok_s:
        # 重启失败：恢复节点文件与中继，服务仍在跑旧配置，明确报错而不是报删除成功（#18）
        _atomic_write(target, bak)
        if _relays_bak is not None:
            _save_relays(_relays_bak)
        return False, f"节点文件已恢复：sing-box 重启失败（{err_s}），删除未生效，请检查配置或手动重启"
    return True, f"已删除节点 [{fname}] 并平滑重启 sing-box{_relay_note}"


def toggle_inbound_node(payload: dict) -> tuple[bool, str]:
    """启用/停用节点：只改元数据 enabled（分片文件不动），然后合并+重启
    （全部停用时停服务，与删最后一个节点同款处理）。重新启用时清掉自动停用标记。
    合并/重启失败时回滚元数据并尽力恢复旧配置。"""
    fname = Path(payload.get("file", "")).name
    if not fname.endswith("inbounds.json"):
        return False, "非法文件名"
    target = (SB_FRAG_DIR / fname).resolve()
    if target.parent != SB_FRAG_DIR.resolve() or not target.is_file():
        return False, "节点文件不存在"
    enabled = payload.get("enabled")
    if not isinstance(enabled, bool):
        return False, "enabled 须为 true/false"
    try:
        tag = json.loads(target.read_text(encoding="utf-8")).get("inbounds", [{}])[0].get("tag", fname)
    except Exception:
        tag = fname
    _set_node_meta(fname, enabled=enabled, auto_disabled="")
    ok, msg = _restart_after_merge()
    if not ok:
        _set_node_meta(fname, enabled=not enabled, auto_disabled="")
        _restart_after_merge()
        return False, f"操作失败，已回滚：{msg}"
    return True, f"节点 [{tag}] 已{'启用' if enabled else '停用'}：{msg}"


def set_inbound_meta(payload: dict) -> tuple[bool, str]:
    """改节点元数据（备注/流量上限/到期日）：只写 sidecar，不动分片、不重启。
    quota_bytes 0=不限；expires ""=不过期；note 最长 200 字。"""
    fname = Path(payload.get("file", "")).name
    if not fname.endswith("inbounds.json"):
        return False, "非法文件名"
    target = (SB_FRAG_DIR / fname).resolve()
    if target.parent != SB_FRAG_DIR.resolve() or not target.is_file():
        return False, "节点文件不存在"
    kw = {}
    if "note" in payload:
        kw["note"] = str(payload.get("note") or "")[:200]
    if "quota_bytes" in payload:
        try:
            q = int(payload.get("quota_bytes") or 0)
        except Exception:
            return False, "流量上限须为数字（字节）"
        if q < 0:
            return False, "流量上限不能为负数"
        kw["quota_bytes"] = q
    if "expires" in payload:
        exp = str(payload.get("expires") or "").strip()
        if exp:
            try:
                exp = datetime.strptime(exp, "%Y-%m-%d").date().isoformat()
            except Exception:
                return False, "到期日格式须为 YYYY-MM-DD（如 2026-12-31），留空为不过期"
        kw["expires"] = exp
    if not kw:
        return False, "没有要改的字段"
    _set_node_meta(fname, **kw)
    return True, "节点备注/上限/到期日已保存（不重启，立即生效）"


def _panel_cert_is_self_signed() -> bool:
    """面板证书是否为内置自签证书：读 cert_meta.json 的 mode 字段（显式标记，#71）。
    无元数据时（旧版本生成的证书）按自签处理，保持旧行为。"""
    if CERT_META_FILE.is_file():
        try:
            return json.loads(CERT_META_FILE.read_text(encoding="utf-8")).get("mode", "") == "self-signed"
        except Exception:
            pass
    return True


def _is_self_signed_node(cert_p: str, sni: str) -> bool:
    """节点是否使用面板内置自签证书：证书路径就是面板证书文件，且元数据标记为自签。
    证书路径为空且 SNI 也为空时视为自签（CLI 建的无证书节点）。"""
    if cert_p:
        try:
            same = Path(cert_p).resolve() == CERT_FILE.resolve()
        except Exception:
            same = os.path.normpath(cert_p) == os.path.normpath(str(CERT_FILE))
        return bool(same and _panel_cert_is_self_signed())
    return not sni


def build_uri(inbound: dict, user: dict, public_ip: str) -> str:
    proto = inbound.get("type", "")
    port = inbound.get("listen_port", "")
    tls = inbound.get("tls", {})
    sni = tls.get("server_name", "")
    transport = inbound.get("transport", {})
    net = transport.get("type", "tcp")

    reality = tls.get("reality", {})
    is_reality = bool(reality.get("enabled"))
    cert_p = tls.get("certificate_path", "")
    is_self_cert = _is_self_signed_node(cert_p, sni)

    host = public_ip if (is_reality or is_self_cert) else sni
    if ":" in host and not host.startswith("["):
        host = f"[{host}]"

    uname = user.get("name") or user.get("username") or "default"
    remark = urllib.parse.quote(uname)
    sni_q = urllib.parse.quote(sni, safe="")  # SNI 等参数 URL 编码（#12）：防 &/# 破坏链接

    if proto == "vless":
        uid = user.get("uuid", "")
        flow = urllib.parse.quote(user.get("flow", ""), safe="")
        if is_reality:
            pbk = get_reality_pbk(reality.get("private_key", ""))
            sids = reality.get("short_id") or [""]
            # M2：不猜 short_id——旧写死常量已去掉；取不到就留空（sid 参数空着，客户端走空 short_id）
            sid = next((x for x in sids if x), "")
            return f"vless://{uid}@{host}:{port}?encryption=none&security=reality&type=tcp&sni={sni_q}&fp=chrome&pbk={urllib.parse.quote(pbk, safe='')}&sid={urllib.parse.quote(sid, safe='')}&flow={flow}#{remark}"
        _ws_path = ""
        if net == "ws":
            _p = (transport.get("path") or "").strip()
            if _p:
                _ws_path = "&path=" + urllib.parse.quote(_p, safe="/")
        # 锁定 #3：链接里不再带 allowInsecure（#58 的旧做法已废止）——默认值必须是校验开启；
        # 自签证书场景由用户在客户端里自行信任证书，不要在链接里替用户关掉校验。
        return f"vless://{uid}@{host}:{port}?encryption=none&security=tls&type={net}&sni={sni_q}&fp=chrome&flow={flow}{_ws_path}#{remark}"

    if proto == "hysteria2":
        pwd = urllib.parse.quote(user.get("password", ""))
        peer = sni or "www.bing.com"
        peer_q = urllib.parse.quote(peer, safe="")
        # 锁定 #3：不再带 insecure=（自签场景用户在客户端自行信任证书）
        return f"hysteria2://{pwd}@{host}:{port}?peer={peer_q}&sni={peer_q}&alpn=h3#{remark}"

    if proto == "tuic":
        uid = user.get("uuid", "")
        pwd = urllib.parse.quote(user.get("password", ""))
        cc = inbound.get("congestion_control", "bbr")
        # 锁定 #3：不再带 allow_insecure=
        return f"tuic://{uid}:{pwd}@{host}:{port}?congestion_control={cc}&alpn=h3&sni={sni_q}&udp_relay_mode=native#{remark}"

    if proto == "trojan":
        pwd = urllib.parse.quote(user.get("password", ""))
        # 锁定 #3：不再带 allowInsecure=
        return f"trojan://{pwd}@{host}:{port}?security=tls&sni={sni_q}&fp=chrome#{remark}"

    if proto == "anytls":
        pwd = urllib.parse.quote(user.get("password", ""))
        # 锁定 #3：不再带 insecure=
        return f"anytls://{pwd}@{host}:{port}?peer={sni_q}&sni={sni_q}#{remark}"

    if proto == "vmess":
        # 第三批：标准 v2ray VMess 链接（base64 JSON，v=2）；IPv6 地址去括号后放进 JSON
        _add = host[1:-1] if host.startswith("[") and host.endswith("]") else host
        _vm = {"v": "2", "ps": uname, "add": _add, "port": str(port),
               "id": user.get("uuid", ""), "aid": "0", "scy": "auto",
               "net": "tcp", "type": "none", "host": "", "path": "",
               "tls": "", "sni": "", "alpn": ""}
        return "vmess://" + base64.b64encode(
            json.dumps(_vm, ensure_ascii=False).encode("utf-8")).decode()

    if proto == "naive":
        # 第三批：Naive 链接（naive+https 方案，用户名/密码 URL 编码）
        _nu = urllib.parse.quote(user.get("username") or uname, safe="")
        _np = urllib.parse.quote(user.get("password", ""), safe="")
        return f"naive+https://{_nu}:{_np}@{host}:{port}#{remark}"

    if proto == "shadowtls":
        # 第三批：ShadowTLS 链接只含外层（version/sni/外层密码）；内层 SS 与外层用同一
        # 用户凭据，完整双层配置见 sing-box 订阅。握手域名取入站 handshake.server。
        _hs = ((inbound.get("handshake") or {}).get("server") or "").strip() or sni or "www.bing.com"
        _sp = urllib.parse.quote(user.get("password", ""), safe="")
        return (f"shadowtls://{_sp}@{host}:{port}?version=3"
                f"&sni={urllib.parse.quote(_hs, safe='')}#{remark}")

    if proto == "shadowsocks":
        # F2：ss://<base64url 无填充(method:password)>@host:port#remark
        # H2：多用户时 password 用复合密码 <serverPSK>:<userPSK>
        method = inbound.get("method", SS2022_METHOD)
        pwd = _ss_client_password(inbound, user)
        inner = base64.urlsafe_b64encode(f"{method}:{pwd}".encode()).decode().rstrip("=")
        return f"ss://{inner}@{host}:{port}#{remark}"

    return ""


def _valid_pub_origin(pub: str) -> str:
    """校验前端传来的 pub（页面 origin+BASE_PATH）：必须是 http/https、无 userinfo、
    host 为域名或 IP、端口合法、路径仅限安全字符、无 query/fragment、总长有限。
    非法返回 ''，调用方回退到原来的直连 URL。"""
    if not pub or not isinstance(pub, str) or len(pub) > 256:
        return ""
    try:
        u = urllib.parse.urlsplit(pub)
    except Exception:
        return ""
    if u.scheme not in ("http", "https"):
        return ""
    if u.username or u.password:
        return ""
    host = u.hostname
    if not host:
        return ""
    try:
        ipaddress.ip_address(host)
    except Exception:
        if not re.fullmatch(r"[A-Za-z0-9]([A-Za-z0-9\-]*[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9\-]*[A-Za-z0-9])?)*", host):
            return ""
    try:
        port = u.port
    except ValueError:
        return ""
    if port is not None and not (1 <= port <= 65535):
        return ""
    if u.query or u.fragment:
        return ""
    if u.path and not re.fullmatch(r"/[A-Za-z0-9._\-/]*", u.path):
        return ""
    return pub.rstrip("/") or pub


def get_panel_version() -> str:
    """面板版本：只显示 AGENT_BASE/VERSION 里的语义版本（如 1.1.0），
    不拼 commit sha（老板要求：括号里的 sha 不用显示，06 自己知道就行）。
    VERSION 缺失时显示“未知”。"""
    try:
        vf = AGENT_BASE / "VERSION"
        if vf.is_file():
            lines = vf.read_text(encoding="utf-8").splitlines()
            if lines:
                ver = lines[0].strip()
                if ver:
                    return ver
    except Exception:
        pass
    return "未知"


def _fmt_bytes(n) -> str:
    """字节数 → 人类可读（B/KB/MB/GB/TB），仪表盘系统资源展示用。"""
    try:
        n = float(n)
    except Exception:
        return "-"
    if n < 0:
        return "-"
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if n < 1024 or unit == "TB":
            return f"{n:.0f} {unit}" if unit == "B" else f"{n:.1f} {unit}"
        n /= 1024
    return f"{n:.1f} TB"


def _fmt_uptime(seconds) -> str:
    """秒 → 运行时间（X天Y小时 / X小时Y分 / X分），不可用返回 None。"""
    try:
        s = int(float(seconds))
    except Exception:
        return None
    if s < 0:
        return None
    d, s = divmod(s, 86400)
    h, s = divmod(s, 3600)
    m = s // 60
    if d:
        return f"{d}天{h}小时"
    if h:
        return f"{h}小时{m}分"
    return f"{m}分"


def _sys_resources() -> dict:
    """系统资源（仪表盘“服务器”区）：运行时间、内存、磁盘、CPU/负载；缺失返回 None，前端显示 '-'。"""
    uptime = None
    try:
        uptime = _fmt_uptime(Path("/proc/uptime").read_text(encoding="utf-8").split()[0])
    except Exception:
        pass
    mem_total = mem_avail = None
    try:
        for ln in Path("/proc/meminfo").read_text(encoding="utf-8").splitlines():
            if ln.startswith("MemTotal:"):
                mem_total = int(ln.split()[1]) * 1024
            elif ln.startswith("MemAvailable:"):
                mem_avail = int(ln.split()[1]) * 1024
    except Exception:
        pass
    memory = None
    memory_pct = None
    if mem_total:
        mem_used = max(0, mem_total - (mem_avail or 0))
        memory_pct = round(mem_used / mem_total * 100, 1)
        memory = f"{_fmt_bytes(mem_used)} / {_fmt_bytes(mem_total)}（{memory_pct}%）"
    disk = None
    disk_pct = None
    try:
        du = shutil.disk_usage(str(AGENT_BASE))
        disk_pct = round(du.used / du.total * 100, 1) if du.total else None
        disk = f"{_fmt_bytes(du.used)} / {_fmt_bytes(du.total)}（{disk_pct}%）"
    except Exception:
        pass
    cpu = None
    try:
        ncpu = os.cpu_count() or 0
        loads = os.getloadavg() if hasattr(os, "getloadavg") else None
        if ncpu and loads:
            cpu = f"{ncpu} 核 · 负载 {loads[0]:.2f} / {loads[1]:.2f} / {loads[2]:.2f}"
        elif ncpu:
            cpu = f"{ncpu} 核"
    except Exception:
        pass
    return {"uptime": uptime, "memory": memory, "memory_pct": memory_pct,
            "disk": disk, "disk_pct": disk_pct, "cpu": cpu}


_PROTO_LABEL = {"vless": "VLESS", "hysteria2": "Hysteria2", "shadowsocks": "SS2022",
                "tuic": "TUIC", "trojan": "Trojan", "anytls": "AnyTLS",
                "vmess": "VMess", "naive": "Naive", "shadowtls": "ShadowTLS"}
_PROTO_ORDER = ["VLESS Reality", "VLESS TLS", "VLESS WS", "Hysteria2", "SS2022", "SS经典",
                "TUIC", "Trojan", "AnyTLS", "VMess", "Naive", "ShadowTLS"]


def _node_summary(inbounds: list) -> dict:
    """节点总览（仪表盘“节点总览”区）：总数、总用户数、按协议分组（只列已部署的，带端口）。"""
    groups = {}
    users = 0
    for ib in inbounds:
        users += len(ib.get("users") or [])
        t = ib.get("type", "")
        label = _PROTO_LABEL.get(t, t or "未知")
        if t == "vless":
            # 第三批：VLESS+WS 单独分组（transport=ws），不跟 VLESS TLS 混
            if (ib.get("transport") or "") == "ws":
                label = "VLESS WS"
            else:
                label = "VLESS Reality" if ib.get("security") == "reality" else "VLESS TLS"
        elif t == "shadowsocks":
            # 第三批：SS 经典（非 2022-blake3 方法）单独分组，不跟 SS2022 混
            if not (ib.get("method") or "").startswith("2022-blake3"):
                label = "SS经典"
        g = groups.setdefault(label, {"label": label, "count": 0, "ports": []})
        g["count"] += 1
        p = ib.get("port")
        if isinstance(p, int) and p not in g["ports"]:
            g["ports"].append(p)
    protocols = [groups[k] for k in _PROTO_ORDER if k in groups]
    protocols += [v for k, v in groups.items() if k not in _PROTO_ORDER]
    for g in protocols:
        g["ports"] = sorted(g["ports"])
    return {"total": len(inbounds), "users": users, "protocols": protocols}


def _traffic_today() -> dict:
    """仪表盘今日流量速览：先采样一次（仪表盘自己的 5 秒轮询驱动采样，不依赖流量页打开——
    只开仪表盘时流量页不采样，之前这里永远是 '-'），再读当日桶。clash_api 不可用时
    采样失败，返回上次已持久化的当日数（available 按 traffic.json 的 date 判断）；
    当天无记录时 available=False，前端显示 '-'。"""
    try:
        traffic_snapshot()
    except Exception:
        pass
    with _TRAFFIC_LOCK:
        st = _TRAFFIC_STATE
        if not st.get("_loaded"):
            _traffic_load()
            st["_loaded"] = True
        today = time.strftime("%Y-%m-%d", time.localtime())
        up = int(st.get("day_up", 0) or 0)
        down = int(st.get("day_down", 0) or 0)
        available = False
        try:
            doc = json.loads(_TRAFFIC_FILE.read_text(encoding="utf-8"))
            available = doc.get("date") == today
        except Exception:
            available = False
        return {"up": up, "down": down, "available": available}


def _traffic_by_inbound() -> dict:
    """分入站累计流量（节点列表/仪表盘单节点流量显示）：优先读内存态（5 秒采样已在更新），
    未加载时从 traffic.json 读盘；没有数据返回 {}。键为入站标签，值为 {"up","down"}。"""
    with _TRAFFIC_LOCK:
        st = _TRAFFIC_STATE
        if not st.get("_loaded"):
            _traffic_load()
            st["_loaded"] = True
        return {k: dict(v) for k, v in (st.get("by_inbound") or {}).items()}


def collect_dashboard(pub: str = "") -> dict:
    pub_ip = get_public_ip()
    active = is_singbox_active()

    ver = "未安装（点击下方一键部署自动安装）"
    sb = find_sb_bin()
    if os.path.isfile(sb) or shutil.which(sb):
        try:
            out = subprocess.check_output([sb, "version"], stderr=subprocess.DEVNULL, timeout=4).decode()
            for ln in out.splitlines():
                if "sing-box version" in ln:
                    ver = ln.split("sing-box version")[-1].strip()
                    break
        except Exception:
            pass

    cc_p = Path("/proc/sys/net/ipv4/tcp_congestion_control")
    bbr = cc_p.read_text().strip() if cc_p.is_file() else "unknown"
    rmem = "-"
    try:
        rmem = f"{int(Path('/proc/sys/net/core/rmem_max').read_text().strip()) // (1024 * 1024)} MB"
    except Exception:
        pass

    load = os.getloadavg() if hasattr(os, "getloadavg") else (0.0, 0.0, 0.0)
    inbounds = []
    _node_meta = _load_node_meta()
    _traf = _traffic_by_inbound()

    if SB_FRAG_DIR.is_dir():
        for jf in sorted(SB_FRAG_DIR.glob("*inbounds.json")):
            try:
                doc = json.loads(jf.read_text(encoding="utf-8"))
            except Exception:
                continue
            for idx, ib in enumerate(doc.get("inbounds", [])):
                proto = ib.get("type", "")
                if proto in ("socks", "direct", "mixed", "tun"):
                    continue
                # 第三批：ShadowTLS 内层 SS（仅 127.0.0.1）不是可直接用的节点，跳过
                if ib.get("tag") == _SHADOWTLS_INNER_TAG:
                    continue
                tls = ib.get("tls", {})
                sec = "reality" if tls.get("reality", {}).get("enabled") else ("tls" if tls.get("enabled") else "none")
                users = []
                # 第四批②：SS2022 旧分片单 password、无 users[] 时合成一条 default 用户显示
                # 第六批①：prefix 去协议后缀取基名，不取首段（phone-1-Trojan_TLS → phone-1，
                # 合成用户 default-Shadowsocks_2022 → default）；删用户按此 prefix 匹配，
                # 删 phone-1 不动 phone-2/phone-10，确认框也显示 [phone-1]
                _, _sfx, _ = PROTO_SUFFIX_MAP.get(jf.name, ("", "", False))
                for u in _inbound_users(jf.name, ib):
                    uname = u.get("name") or u.get("username") or "default"
                    users.append({
                        "name": uname,
                        "prefix": _strip_proto_suffix(uname, _sfx),
                        "credential": u.get("uuid") or u.get("password") or "",
                        "uri": build_uri(ib, u, pub_ip),
                    })
                inbounds.append({
                    "file": jf.name,
                    "inbound_index": idx,
                    "type": proto,
                    "tag": ib.get("tag", jf.stem),
                    "port": ib.get("listen_port", "-"),
                    "security": sec,
                    # 第三批：ShadowTLS 无 tls 字段，握手域名是 handshake.server，放 sni 位显示
                    "sni": tls.get("server_name", "") or ((ib.get("handshake") or {}).get("server") or ""),
                    # 第三批：节点总览分组用（VLESS-WS 与 SS 经典要单独分组）
                    "transport": (ib.get("transport") or {}).get("type", "tcp"),
                    "ws_path": (ib.get("transport") or {}).get("path", ""),
                    "method": ib.get("method", ""),
                    "up_mbps": ib.get("down_mbps"),
                    "down_mbps": ib.get("up_mbps"),
                    "users": users,
                    # 节点管理：元数据（启用/上限/备注/到期）与单节点累计流量（无数据为 null，前端显示 '-'）
                    "meta": _node_meta_for(jf.name, _node_meta),
                    "traffic": _traf.get(ib.get("tag", "")),
                })

    _mode = get_panel_mode()
    _sub_tok = get_or_create_sub_token()
    _sub_urls = sub_urls(_sub_tok)
    # P0 二维码（T20261129-033）：订阅二维码直接随 dashboard 下发，前端免单独请求。
    # 生产环境曾出现 /api/sub/qr 单独拉取失败导致三个码全挂；现算好 SVG 一并下发，
    # 前端优先用下发的 SVG，/api/sub/qr 仍保留作兜底。
    # 二维码地址（CUE §2）：优先用前端传来的 pub（当前访问地址 origin+BASE_PATH，
    # 经域名访问就是域名 URL，证书可信）；pub 缺失/非法时回退到公网 IP+端口直连 URL；
    # 公网 IP 也拿不到时不预生成，前端按实际访问域名现拉（与展示的链接保持一致）。
    _qr_origin = _valid_pub_origin(pub)
    if not _qr_origin and pub_ip and pub_ip != "YOUR_SERVER_IP":
        _qr_origin = f"{'https' if _mode['use_https'] else 'http'}://{pub_ip}:{_mode['port']}"
    _sub_qr = {}
    if _qr_origin:
        for _k, _rel in _sub_urls.items():
            try:
                _sub_qr[_k] = qr_svg(_qr_origin + _rel)
            except Exception:
                pass
    _relays = _load_relays()
    # P1-6：订阅 token 有效期信息一并下发，订阅页显示创建时间与剩余天数
    _tok_info = sub_token_info()
    return {
        "status": {
            "active": active,
            "version": ver,
            "panel_version": get_panel_version(),
            "bbr": f"{bbr} (Socket缓冲 {rmem})",
            "public_ip": pub_ip,
            "public_ip_last_ok": public_ip_last_ok(),
            "load": f"{load[0]:.2f} / {load[1]:.2f} / {load[2]:.2f}",
            "frag_dir": str(SB_FRAG_DIR),
            "use_https": _mode["use_https"],
            "panel_port": _mode["port"],
        },
        "cert": inspect_cert_info(),
        "inbounds": inbounds,
        # 仪表盘新增：节点总览、系统资源、今日流量速览（只加新键，不动原有键）
        "nodes": _node_summary(inbounds),
        "system": _sys_resources(),
        "traffic_today": _traffic_today(),
        # F1：订阅链接（登录后可见，相对路径；前端按当前访问地址 location.origin+BASE_PATH 拼绝对地址）
        "subscription": {"urls": _sub_urls, "token_prefix": _sub_tok[:8], "qr": _sub_qr,
                         "token_created": _tok_info["created"], "token_days_left": _tok_info["days_left"],
                         "token_rotate_enabled": _tok_info["rotate_enabled"],
                         "token_ttl_days": _tok_info["ttl_days"]},
        # F6：中继列表（凭据不下发给前端）
        "relays": [{k: v for k, v in rel.items() if k != "credential"}
                   for tag, rel in sorted(_relays.items())],
    }


def make_user_obj(fname: str, proto: str, prefix: str, cred: str, existing: list) -> dict:
    _, suffix, vision = PROTO_SUFFIX_MAP.get(fname, (proto, proto, False))
    full = f"{prefix}-{suffix}"
    if proto == "vless":
        flow = "xtls-rprx-vision" if vision else (existing[0].get("flow", "") if existing else "")
        # M4 同类：手填凭据不是合法 UUID 时不能直接当 uuid 写（sing-box check 会报错），新生成一个
        return {"name": full, "uuid": _tuic_uuid(cred), **({"flow": flow} if flow else {})}
    if proto in ("hysteria2", "trojan", "anytls"):
        return {"name": full, "password": cred}
    if proto == "tuic":
        return {"name": full, "uuid": _tuic_uuid(cred), "password": cred}
    if proto == "vmess":
        # 第三批：VMess 用户只有 uuid + alterId（alterId 固定 0，1.14 已废弃该字段的非零值）
        return {"name": full, "uuid": _tuic_uuid(cred), "alterId": 0}
    if proto == "naive":
        # 第三批：Naive 用户是 username + password（username 取用户前缀）。
        # 注意：sing-box 1.14.6 的 naive 用户结构没有 name 字段，多写会导致
        # sing-box check 报 unknown field "name"；身份识别用 username。
        return {"username": prefix, "password": cred}
    if proto == "shadowtls":
        # 第三批：ShadowTLS 用户只有 password；内外两层用同一凭据，
        # 内层 SS 用户由 _sync_shadowtls_inner() 从外层用户同步（不由这里写）。
        return {"name": full, "password": cred}
    if proto == "shadowsocks":
        if suffix == "Shadowsocks_Classic":
            # 第三批：SS 经典凭据是普通密码（UUID 串当密码也行），不是 16 字节 base64 密钥
            return {"name": full, "password": cred}
        # F2：SS2022 凭据必须是合法 16 字节 base64 密钥，不是就现生成一个
        key = cred if _is_ss2022_key(cred) else _new_ss2022_key()
        return {"name": full, "password": key}
    return {"name": full, "uuid": cred}


def _sync_shadowtls_inner(doc: dict) -> None:
    """第三批：ShadowTLS 分片的内层 SS 用户与外层用户保持一致（同名同密码）。
    内层 SS 只认密码，名字仅作标识；顶层 password 取首用户密码（与 SS2022 分片同一机制）。
    加/删/轮换用户后调一次，外层用户变了内层跟着变，否则新用户连不上、旧用户删不掉。"""
    inbounds = doc.get("inbounds", [])
    if len(inbounds) < 2:
        return
    outer = inbounds[0]
    inner = inbounds[1]
    if outer.get("type") != "shadowtls" or inner.get("tag") != _SHADOWTLS_INNER_TAG:
        return
    inner["users"] = [{"name": u.get("name", ""), "password": u.get("password", "")}
                      for u in outer.get("users", [])]
    if inner["users"]:
        inner["password"] = inner["users"][0]["password"]


def _name_matches(stored: str, typed: str) -> bool:
    """用户名匹配（第四批④）：typed 是用户在表单里输入的用户名。
    旧规则只认首段（stored 按首个 '-' 切分的前缀），带连字符的用户名（如 phone-1，
    存为 phone-1-Trojan_TLS）就匹配不上。改为：stored 等于 typed，或 stored 以
    typed + '-' 开头（连字符边界，防止 phone-1 误匹配 phone-10）。旧前缀匹配是
    其子集（stored = typed + '-' + 后缀时同样成立），行为只放宽、不收紧。"""
    if not typed:
        return False
    s = stored or ""
    return s == typed or s.startswith(typed + "-")


def _user_matches(u: dict, typed: str) -> bool:
    """用户匹配（第三批 Naive）：naive 入站用户没有 name 字段（sing-box 1.14.6
    naive user 结构只认 username+password），其身份就是 username；其余协议用 name。"""
    if not typed:
        return False
    return _name_matches(u.get("name") or "", typed) or _name_matches(u.get("username") or "", typed)


def _resolve_user_scope(payload: dict) -> tuple[list, str]:
    """F9：scope 为 all（默认）或某个分片文件名/入站标签，返回对应的分片文件列表与 scope 原值。"""
    scope = (payload.get("scope") or "all").strip()
    files = sorted(SB_FRAG_DIR.glob("*inbounds.json")) if SB_FRAG_DIR.is_dir() else []
    if scope in ("all", ""):
        return files, "all"
    matched = []
    for f in files:
        try:
            doc = json.loads(f.read_text(encoding="utf-8"))
            tag = doc.get("inbounds", [{}])[0].get("tag", "")
        except Exception:
            tag = ""
        if f.name == scope or tag == scope:
            matched.append(f)
    return matched, scope


def mutate_users(action: str, payload: dict) -> tuple[bool, str]:
    files, scope = _resolve_user_scope(payload)
    if not files:
        if scope == "all":
            return False, "当前还没有任何节点，请先在上方点击「一键部署」创建节点"
        return False, f"未找到协议 [{scope}] 对应的节点"

    backups = {f: f.read_bytes() for f in files}
    try:
        if action == "add":
            name = (payload.get("name") or "").strip()
            if not USER_NAME_RE.match(name):
                return False, "用户名仅限 1~64 位英文字母、数字、下划线、点或连字符（如 phone、pad_1、phone-1）"
            cred = (payload.get("uuid") or "").strip() or uuid_v4()

            # 重名整体拒绝（#33）：旧逻辑跳过冲突节点、给其他节点写新凭据，同一用户名会各协议不同凭据，
            # 最后还报“已同步所有”，属于假成功
            conflicted = []
            for f in files:
                doc = json.loads(backups[f].decode("utf-8"))
                users = doc["inbounds"][0].get("users", [])
                if any(_user_matches(u, name) for u in users):
                    conflicted.append(f.name)
            if conflicted:
                return False, f"用户 '{name}' 已存在于节点 [{', '.join(conflicted)}]，请换个用户名或先删除旧用户"

            added = 0
            for f in files:
                doc = json.loads(backups[f].decode("utf-8"))
                ib = doc["inbounds"][0]
                users = ib.setdefault("users", [])
                users.append(make_user_obj(f.name, ib.get("type", ""), name, cred, users))
                _sync_shadowtls_inner(doc)
                _atomic_write_json(f, doc)
                added += 1

        elif action == "delete":
            pfx = (payload.get("prefix") or "").strip()
            cred = (payload.get("credential") or "").strip()
            deleted = 0
            for f in files:
                doc = json.loads(backups[f].decode("utf-8"))
                ib = doc["inbounds"][0]
                users = ib.get("users", [])
                filtered = [
                    u for u in users
                    if not ((pfx and _user_matches(u, pfx)) or (cred and (u.get("uuid") == cred or u.get("password") == cred)))
                ]
                # 只有真正会把该节点删空时才拒绝；要删的用户不在此节点时不拦
                if users and len(filtered) == 0:
                    for bf, raw in backups.items():
                        _atomic_write(bf, raw)
                    return False, "该节点仅剩此用户，请先为该节点加一个用户，或删除整个节点"
                if len(filtered) != len(users):
                    deleted += 1
                ib["users"] = filtered
                _sync_shadowtls_inner(doc)
                _atomic_write_json(f, doc)

        elif action == "rotate":
            # F9：改用户密钥——只改 scope 内该用户的凭据，VLESS 换 UUID，其余换密码（TUIC 只换密码不换 UUID）
            pfx = (payload.get("prefix") or payload.get("name") or "").strip()
            cred = (payload.get("credential") or "").strip()
            if not pfx and not cred:
                return False, "请先填写要轮换密钥的用户名"
            rotated = []
            new_creds = []
            for f in files:
                doc = json.loads(backups[f].decode("utf-8"))
                ib = doc["inbounds"][0]
                users = ib.get("users", [])
                hit = False
                for u in users:
                    if (pfx and _user_matches(u, pfx)) or (cred and (u.get("uuid") == cred or u.get("password") == cred)):
                        proto = ib.get("type", "")
                        if proto in ("vless", "vmess"):
                            u["uuid"] = uuid_v4()
                            new_creds.append(u["uuid"])
                        elif proto == "shadowsocks":
                            # 第三批：SS 经典轮换用普通密码（UUID 串），只有 SS2022 才换 16 字节密钥
                            _sfx2 = PROTO_SUFFIX_MAP.get(f.name, ("", "", False))[1]
                            if _sfx2 == "Shadowsocks_Classic":
                                u["password"] = uuid_v4()
                            else:
                                u["password"] = _new_ss2022_key()
                            new_creds.append(u["password"])
                        else:
                            u["password"] = uuid_v4()
                            new_creds.append(u["password"])
                        hit = True
                if not hit:
                    # 第四批②：SS2022 旧分片（单 password、无 users[]）——轮换显示上合成的
                    # default 用户时，实际换的是顶层 password；只有 users[] 为空且目标
                    # 对得上合成用户（按 _name_matches 比对，如 default 或全名）时才换，
                    # scope 已由 files 限定，不会换到别的协议。
                    _top_pwd = ib.get("password")
                    _, _sfx, _ = PROTO_SUFFIX_MAP.get(
                        f.name, (ib.get("type", ""), ib.get("type", ""), False))
                    if (not users and isinstance(_top_pwd, str) and _top_pwd
                            and ((pfx and _name_matches(f"default-{_sfx}", pfx))
                                 or (cred and cred == _top_pwd))):
                        _proto = ib.get("type", "")
                        _new = _new_ss2022_key() if _proto == "shadowsocks" else uuid_v4()
                        ib["password"] = _new
                        new_creds.append(_new)
                        hit = True
                if hit:
                    rotated.append(ib.get("tag", f.name))
                    _sync_shadowtls_inner(doc)
                    _atomic_write_json(f, doc)
            if not rotated:
                return False, f"未在{'全部协议' if scope == 'all' else scope}找到用户 '{pfx or cred}'"
        else:
            return False, "未知操作"

        ok, msg = merge_and_validate()
        if not ok:
            for bf, raw in backups.items():
                _atomic_write(bf, raw)
            return False, f"配置预检失败，已自动回滚：{msg}"

        ok_s, err_s = _restart_singbox_verified()
        if not ok_s:
            for bf, raw in backups.items():
                _atomic_write(bf, raw)
            merge_and_validate()
            _ok_r, _err_r = _restart_singbox_verified()
            return False, f"重启异常，已自动回滚：{err_s}" + ("" if _ok_r else f"（注意：回滚重启后服务仍未起来：{_err_r}）")
        # 成功提示含用户名和节点数（#53），不再只说“已同步所有”
        if action == "add":
            scope_note = "" if scope == "all" else f"（该用户仅在 {scope} 协议可用）"
            return True, f"已添加用户 {name}（{added} 个节点）{scope_note}，已同步并平滑重启 sing-box！"
        if action == "rotate":
            scope_note = "全部协议" if scope == "all" else scope
            # 第六批⑧-3：多协议轮换时不单列第一个凭据（各协议新凭据不同，单列会误导
            # 用户以为该凭据通用）；只轮换了一个协议时仍可直接显示新凭据
            if len(rotated) > 1:
                return True, f"已为用户 {pfx or cred} 在[{', '.join(rotated)}]轮换密钥（{scope_note}），各协议新凭据不同，请到节点列表或订阅页分别复制，旧链接已失效。"
            return True, f"已为用户 {pfx or cred} 在[{', '.join(rotated)}]轮换密钥（{scope_note}），新凭据：{new_creds[0] if new_creds else ''}，旧链接已失效，请重新复制订阅。"
        scope_note = "" if scope == "all" else f"（仅 {scope}）"
        return True, f"已删除用户 {pfx}（{deleted} 个节点）{scope_note}，已同步并平滑重启 sing-box！"
    except Exception as exc:
        for bf, raw in backups.items():
            _atomic_write(bf, raw)
        return False, f"操作异常已回滚：{exc}"


HTML_PAGE = """<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>lgw-box · sing-box 网页管理面板</title>
<style>
:root{--bg:#0b1120;--panel:#162032;--border:#293548;--text:#f1f5f9;--sub:#c3cede;--pri:#38bdf8;--ok:#22c55e;--warn:#f59e0b;--err:#ef4444;}
*{box-sizing:border-box;margin:0;padding:0;font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif;}
body{background:var(--bg);color:var(--text);padding:20px;min-height:100vh;line-height:1.5;font-size:13px;}
.wrap{max-width:1160px;margin:0 auto;}
.card{background:var(--panel);border:1px solid var(--border);border-radius:12px;padding:18px 20px;margin-bottom:18px;}
.flex{display:flex;align-items:center;justify-content:space-between;gap:12px;flex-wrap:wrap;}
/* 第四批⑤：节点卡片头在桌面宽度下按钮组不换行（标题区可收缩、文字内部换行）；
   窄屏（≤820px）恢复换行，按钮组落到标题下方，避免横向溢出。 */
.node-head{flex-wrap:nowrap;}
.node-head>div:first-child{min-width:0;}
.node-head .node-btns{flex:none;flex-wrap:nowrap;}
/* 第六批⑨：≤820px 时只恢复 .node-head 换行不够，.node-btns 自身仍 nowrap，
   320–375px 视口下三个按钮（约 298px）会溢出；媒体查询里也让按钮组换行 */
/* 3 个小毛病 #2：上面这步还不够——.node-btns 是 flex:none（不许收缩），4 个按钮约 360px
   仍把卡片撑到 622px。窄屏让按钮组独占一行（flex:1 1 100%）并允许内部换行，卡片不再超宽 */
@media (max-width:820px){.node-head{flex-wrap:wrap;}.node-head .node-btns{flex-wrap:wrap;flex:1 1 100%;min-width:0;}}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(220px,1fr));gap:12px;margin-top:14px;align-items:stretch;}
.guide-grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(310px,1fr));gap:12px;margin-top:14px;align-items:stretch;}
.guide-box{background:#0f172a;border:1px solid var(--border);border-radius:10px;padding:14px;display:flex;flex-direction:column;}
/* 证书页方式 B 通栏（与自动申请/方式 A 两栏上下拼，不再半幅悬空） */
.guide-box-wide{grid-column:1/-1;}
.guide-box h3{font-size:13px;margin-bottom:6px;color:var(--pri);}
.guide-box p{font-size:12px;color:var(--sub);line-height:1.6;}
/* CUE §5：固定可见字段名（替代纯 placeholder），填完仍能看到字段名 */
.fld{display:flex;flex-direction:column;gap:3px;min-width:0;}
.fld-t{font-size:12px;color:var(--sub);}
.stat{background:#0f172a;border:1px solid var(--border);border-radius:9px;padding:13px;display:flex;flex-direction:column;}
.stat .k{font-size:12px;color:var(--sub);margin-bottom:5px;line-height:1.5;}
.stat .v{font-size:16px;font-weight:600;line-height:1.5;}
/* 统一状态 pill（圆点 + 文字，颜色按状态走绿/红/橙/灰）：仪表盘统计格里的状态一律用它，
   不再混用红点+文字 / .tag / 纯文字三种写法。指挥台 hero 的大圆点+大字是主视觉，单独保留。 */
.pill{display:inline-flex;align-items:center;gap:6px;padding:3px 10px;border-radius:999px;font-size:12px;font-weight:600;line-height:1.5;white-space:nowrap;}
.pill::before{content:'';width:7px;height:7px;border-radius:50%;background:currentColor;flex:none;}
.pill-ok{background:rgba(34,197,94,.14);color:#4ade80;}
.pill-err{background:rgba(239,68,68,.14);color:#fca5a5;}
.pill-warn{background:rgba(245,158,11,.14);color:#fbbf24;}
.pill-mut{background:rgba(148,163,184,.14);color:#94a3b8;}
/* 深色自定义文件按钮（替换浏览器原生白底 Choose File 控件） */
.file-btn{display:inline-flex;align-items:center;gap:8px;background:#0f172a;border:1px solid var(--border);border-radius:8px;padding:8px 12px;cursor:pointer;font-size:13px;color:var(--text);max-width:100%;}
.file-btn:hover{border-color:var(--pri);}
.file-btn input{display:none;}
.file-btn-label{flex:none;font-weight:600;color:var(--pri);}
.file-name{color:var(--sub);font-size:12px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;min-width:0;}
/* 空状态（图标 + 一句话 + 操作按钮）：节点、用户页空页不再只有一行字 */
.empty-state{display:flex;flex-direction:column;align-items:center;gap:10px;text-align:center;padding:28px 16px;color:var(--sub);font-size:13px;line-height:1.7;}
.empty-state svg{opacity:.4;}
.empty-title{color:var(--text);font-size:14px;font-weight:600;}
/* 二维码“已隐藏”深色占位（不再是白底空盒子） */
.qr-hidden{display:flex;flex-direction:column;align-items:center;justify-content:center;gap:8px;color:var(--sub);font-size:12px;text-align:center;padding:8px;}
.qr-hidden svg{opacity:.35;}
/* 用户页表单行：同一行等高对齐（输入框/下拉/按钮同高 36px），桌面不换行，窄屏再换行 */
.form-row{flex-wrap:nowrap;}
.form-row input,.form-row select,.form-row button{height:36px;}
@media (max-width:820px){.form-row{flex-wrap:wrap;}.form-row input,.form-row select{width:100% !important;}}
/* 仪表盘分区小标题（服务状态 / 节点总览 / 服务器 / 证书） */
.sec-h{font-size:13px;font-weight:700;color:var(--pri);margin:14px 0 0;letter-spacing:.06em;}
/* 节点总览卡片横跨整行 */
.stat-wide{grid-column:1/-1;}
/* 状态圆点（sing-box 运行中绿色 / 未运行红色） */
.dot{display:inline-block;width:9px;height:9px;border-radius:50%;margin-right:7px;vertical-align:1px;}
.dot-ok{background:var(--ok);box-shadow:0 0 7px var(--ok);}
.dot-err{background:var(--err);box-shadow:0 0 7px var(--err);}
/* 流量周期选择按钮的选中态 */
.range-btn.active{background:var(--pri);color:#0b1120;}
.tag{display:inline-block;padding:2px 9px;border-radius:99px;font-size:12px;font-weight:600;}
.tag-ok{background:rgba(34,197,94,.16);color:var(--ok);}
.tag-warn{background:rgba(245,158,11,.16);color:var(--warn);}
.tag-err{background:rgba(239,68,68,.16);color:var(--err);}
.tag-proto{background:rgba(56,189,248,.16);color:var(--pri);text-transform:uppercase;}
input,textarea{background:#0f172a;border:1px solid var(--border);color:var(--text);padding:8px 12px;border-radius:8px;font-size:13px;outline:none;width:100%;}
input:focus,textarea:focus{border-color:var(--pri);}
button{border:none;border-radius:8px;padding:8px 14px;font-size:13px;font-weight:600;cursor:pointer;transition:opacity .15s;white-space:nowrap;}
button:hover{opacity:.86;}
.b-pri{background:var(--pri);color:#0b1120;}
.b-ok{background:var(--ok);color:#052e16;}
.b-sec{background:#334155;color:var(--text);}
.b-del{background:var(--err);color:#fff;}
table{width:100%;border-collapse:collapse;margin-top:12px;font-size:13px;}
.table-wrap{overflow-x:auto;-webkit-overflow-scrolling:touch;}
.table-wrap table{min-width:560px;}
th,td{padding:10px 8px;border-bottom:1px solid var(--border);text-align:left;}
th{color:var(--sub);font-weight:500;}
code{background:#0f172a;padding:3px 6px;border-radius:4px;font-size:12px;word-break:break-all;overflow-wrap:anywhere;}
/* 总监 P2-2：长串容器（订阅链接、凭据）375px 下不撑爆，点遮挡文本直接复制完整内容 */
code.subUrl,code.credCell{overflow-wrap:anywhere;word-break:break-all;cursor:pointer;}
details summary{cursor:pointer;font-weight:600;font-size:15px;user-select:none;}
.hidden{display:none!important;}
@keyframes spin{to{transform:rotate(360deg);}}
.spin{width:28px;height:28px;margin:0 auto 12px;border:3px solid var(--border);border-top-color:var(--pri);border-radius:50%;animation:spin .8s linear infinite;}
#loginBox{max-width:390px;margin:95px auto;}
.toast{position:fixed;right:20px;bottom:20px;background:#0284c7;color:#fff;padding:11px 16px;border-radius:8px;font-size:13px;z-index:99;max-width:430px;box-shadow:0 8px 24px rgba(0,0,0,.4);}
/* 多级菜单（T20261129-033 P1）：左侧导航 + 内容区，8 个一级页面 */
.layout{display:flex;gap:16px;align-items:flex-start;}
.side{position:sticky;top:20px;flex:0 0 188px;background:var(--panel);border:1px solid var(--border);border-radius:12px;padding:12px;display:flex;flex-direction:column;gap:6px;}
.side-title{padding:6px 10px 10px;border-bottom:1px solid var(--border);margin-bottom:6px;}
/* UI 创新：品牌 wordmark（房子标记 + lgw-box + 版本芯片）、指挥台 hero、协议色条与流量条、流量图 */
.brand{display:flex;align-items:center;gap:8px;color:var(--text);}
.brand-mark{color:var(--pri);display:flex;flex:none;}
.brand-mark svg{width:22px;height:22px;}
.brand-name{font-size:15px;font-weight:700;letter-spacing:.01em;}
.ver-chip{margin-left:auto;font-size:10px;font-weight:600;color:var(--pri);border:1px solid var(--pri);border-radius:99px;padding:1px 7px;opacity:.9;white-space:nowrap;}
.hero{display:flex;align-items:center;gap:20px;flex-wrap:wrap;background:linear-gradient(120deg,#12233a,#0f172a);border:1px solid var(--border);border-radius:12px;padding:16px 20px;margin-bottom:6px;}
.hero-status{display:flex;align-items:center;gap:14px;min-width:210px;}
.hero-dot{width:16px;height:16px;border-radius:50%;flex:none;background:#475569;}
.hero-dot.dot-ok{background:var(--ok);box-shadow:0 0 12px var(--ok);}
.hero-dot.dot-err{background:var(--err);box-shadow:0 0 12px var(--err);}
.hero-state{font-size:22px;font-weight:800;line-height:1.2;}
.hero-sub{font-size:12px;color:var(--sub);margin-top:3px;}
.hero-metrics{display:flex;gap:28px;flex-wrap:wrap;margin-left:auto;}
.hero-m .k{font-size:12px;color:var(--sub);margin-bottom:3px;}
.hero-m .v{font-size:18px;font-weight:700;}
.proto-bar{height:4px;border-radius:12px 12px 0 0;margin:-18px -20px 14px;}
.quota-bar{height:6px;background:#0f172a;border:1px solid var(--border);border-radius:99px;overflow:hidden;margin-top:6px;max-width:320px;}
.quota-fill{height:100%;border-radius:99px;}
.chart-wrap{margin-top:14px;background:#0f172a;border:1px solid var(--border);border-radius:10px;padding:14px;}
#trafficChart{width:100%;height:180px;display:block;margin-top:10px;}
/* UI 创新（老板 2026-11-30）：导航图标 + 激活态左侧竖线；按钮 hover 上浮、焦点描边、主按钮渐变阴影 */
.nav{display:flex;align-items:center;width:100%;text-align:left;background:transparent;color:var(--text);padding:10px 12px;border-radius:8px;font-size:14px;transition:background .15s,box-shadow .15s;}
.nav svg{width:16px;height:16px;flex:none;margin-right:9px;}
.nav:hover{background:#1e293b;opacity:1;}
.nav.active{background:var(--pri);color:#0b1120;box-shadow:inset 3px 0 0 rgba(11,17,32,.6);}
.nav:focus-visible,button:focus-visible,input:focus-visible,textarea:focus-visible,select:focus-visible{outline:2px solid var(--pri);outline-offset:2px;}
button{transition:opacity .15s,transform .15s,box-shadow .15s,background .15s;}
button:hover{transform:translateY(-1px);}
button:active{transform:translateY(0);}
.b-pri{background:linear-gradient(180deg,#4cc3f9,#0ea5e9);box-shadow:0 2px 10px rgba(56,189,248,.3);}
.card{transition:border-color .15s;}
.card:hover{border-color:#3b4a61;}
.nav-sep{height:1px;background:var(--border);margin:6px 4px;}
.content{flex:1;min-width:0;}
.page{width:100%;}
.subtabs{display:flex;gap:8px;margin-bottom:14px;flex-wrap:wrap;}
.subtab{background:#1e293b;color:var(--text);padding:8px 16px;}
.subtab.active{background:var(--pri);color:#0b1120;}
@media (max-width:820px){.layout{flex-direction:column;align-items:stretch;}.side{position:static;flex:none;width:100%;flex-direction:row;flex-wrap:wrap;}.side-title{width:100%;}.nav{width:auto;flex:1 1 auto;justify-content:center;}}
/* 3 个小毛病 #2（续）：.layout 是 align-items:flex-start，纵向排列时 .content 不拉伸、按
   内容最大宽（用户表 min-width:560px + 卡片内边距 ≈ 600px）撑开，把布局视口撑到 622px。
   窄屏改成 stretch，.content 贴满容器宽，表格在 .table-wrap 内横向滚动，不再撑出窗口 */
</style>
</head>
<body>
<div id="loadingBox" style="max-width:390px;margin:95px auto;text-align:center;color:var(--sub);font-size:14px;"><div class="spin"></div>正在加载…</div>
<div id="loginBox" class="card hidden">
  <h2 style="font-size:18px;margin-bottom:6px;">lgw-box · 节点管理台登录</h2>
  <p style="font-size:12px;color:var(--sub);margin-bottom:14px;">SSH 终端输入 <code>lgw</code> 选择 1 → 3 可随时重置密码</p>
  <div style="display:flex;flex-direction:column;gap:12px;">
    <input id="uIn" placeholder="管理员用户名 (默认 admin)" autocomplete="username">
    <input id="pIn" type="password" placeholder="管理员密码" autocomplete="current-password">
    <button class="b-pri" id="loginBtn" data-act="login">安全登录</button>
    <div id="lErr" style="color:var(--err);font-size:13px;"></div>
  </div>
</div>

<div id="mainBox" class="wrap hidden">
<div class="layout">
  <nav class="side" id="sideMenu">
    <div class="side-title brand">
      <span class="brand-mark"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M3 11.5 12 4l9 7.5"/><path d="M5.5 10.5V20h13v-9.5"/><path d="M10 20v-5h4v5"/></svg></span>
      <span class="brand-name">lgw-box</span>
      <span class="ver-chip" id="sideVer">-</span>
    </div>
    <button class="nav active" data-page="dashboard"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><rect x="3" y="3" width="7" height="7" rx="1.5"/><rect x="14" y="3" width="7" height="7" rx="1.5"/><rect x="3" y="14" width="7" height="7" rx="1.5"/><rect x="14" y="14" width="7" height="7" rx="1.5"/></svg>仪表盘</button>
    <button class="nav" data-page="nodes"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><circle cx="6" cy="6" r="2.5"/><circle cx="18" cy="6" r="2.5"/><circle cx="12" cy="18" r="2.5"/><path d="M8.2 7.5 10.8 16M15.8 7.5 13.2 16M8.5 6h7"/></svg>节点管理</button>
    <button class="nav" data-page="users"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="8" r="3.5"/><path d="M5 20c1.5-3.5 4-5 7-5s5.5 1.5 7 5"/></svg>用户管理</button>
    <button class="nav" data-page="sub"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M10 14a4 4 0 0 0 6 0l2-2a4 4 0 0 0-6-6l-1 1"/><path d="M14 10a4 4 0 0 0-6 0l-2 2a4 4 0 0 0 6 6l1-1"/></svg>订阅管理</button>
    <button class="nav" data-page="cert"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M12 3 5 6v5c0 4.5 3 8 7 10 4-2 7-5.5 7-10V6z"/><path d="m9 12 2 2 4-4"/></svg>证书</button>
    <button class="nav" data-page="relay"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M4 8h13l-3-3"/><path d="M20 16H7l3 3"/></svg>中继</button>
    <button class="nav" data-page="traffic"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M6 20v-8"/><path d="M12 20V6"/><path d="M18 20v-5"/><path d="M3 20h18"/></svg>流量统计</button>
    <button class="nav" data-page="settings"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M4 7h9M19 7h1M4 17h3M13 17h7"/><circle cx="16" cy="7" r="2.2"/><circle cx="10" cy="17" r="2.2"/></svg>系统设置</button>
    <div class="nav-sep"></div>
    <button class="nav" data-act="logout">退出登录</button>
  </nav>
  <div class="content">
  <div class="page" id="page-dashboard">
  <div class="card">
    <div class="flex">
      <div>
        <h1 style="font-size:20px;">lgw-box · sing-box 轻量管理面板</h1>
        <div style="font-size:12px;color:var(--sub);margin-top:4px;" id="dirInfo"></div>
      </div>
      <div class="flex">
        <button class="b-sec" data-act="copy-all">一键复制整机分享内容</button>
        <button class="b-pri" data-act="restart-svc">合并并重启 sing-box</button>
        <button class="b-sec" id="modeBtn" data-act="toggle-mode">切换为 HTTP</button>
      </div>
    </div>
    <div class="hero">
      <div class="hero-status">
        <span class="hero-dot" id="heroDot"></span>
        <div>
          <div class="hero-state" id="vState">-</div>
          <div class="hero-sub">sing-box <span id="vVer">-</span> · 面板 <span id="vPanelVer">-</span></div>
        </div>
      </div>
      <div class="hero-metrics">
        <div class="hero-m"><div class="k">实时速率（上行 / 下行）</div><div class="v" id="heroRate">-</div></div>
        <div class="hero-m"><div class="k">运行时间</div><div class="v" id="vUptime">-</div></div>
        <div class="hero-m"><div class="k">今日流量（上行 / 下行）</div><div class="v" id="vTraffic">-</div></div>
      </div>
    </div>
    <div class="sec-h">服务状态</div>
    <div class="grid">
      <div class="stat"><div class="k">clash_api</div><div class="v" id="vClash">-</div></div>
      <div class="stat"><div class="k">面板访问模式</div><div class="v" id="vMode">-</div></div>
    </div>
    <div class="sec-h">节点总览</div>
    <div class="grid">
      <div class="stat stat-wide"><div class="k">已部署节点 · <span id="vNodeCount">-</span></div><div class="v" id="vNodes" style="font-size:13px;font-weight:400;line-height:1.8;">-</div></div>
    </div>
    <div class="sec-h">服务器</div>
    <div class="grid">
      <div class="stat"><div class="k">公网 IP</div><div class="v" id="vIp">-</div></div>
      <div class="stat"><div class="k">CPU / 负载</div><div class="v" id="vCpu">-</div></div>
      <div class="stat"><div class="k">内存</div><div class="v" id="vMem">-</div></div>
      <div class="stat"><div class="k">磁盘</div><div class="v" id="vDisk">-</div></div>
      <div class="stat"><div class="k">拥塞控制 & 缓冲</div><div class="v" id="vBbr">-</div></div>
    </div>
    <div class="sec-h">证书</div>
    <div class="grid">
      <div class="stat"><div class="k">面板证书到期</div><div class="v" id="vCert">-</div></div>
    </div>
    <div id="ipWarn" class="hidden" style="margin-top:12px;background:rgba(239,68,68,.14);border:1px solid var(--err);color:#fca5a5;border-radius:8px;padding:10px 14px;font-size:13px;">公网 IP 获取失败，导出链接里还是 YOUR_SERVER_IP，导入后需手动改主机名；请检查 VPS 出网/DNS 后重试。<span id="ipLastOk"></span> <button class="b-sec" data-act="retry-pubip" style="margin-left:8px;">重试获取</button></div>
  </div>
  <div class="card">
    <strong style="font-size:15px;">快捷入口</strong>
    <div style="font-size:12px;color:var(--sub);margin:6px 0 12px;">左侧菜单进入各功能页；常用操作：</div>
    <div style="display:flex;gap:8px;flex-wrap:wrap;">
      <button class="b-sec" data-act="goto-page" data-page="nodes" data-sub="nodes-add">新增节点</button>
      <button class="b-sec" data-act="goto-page" data-page="sub">查看订阅地址 / 二维码</button>
      <button class="b-sec" data-act="goto-page" data-page="traffic">查看流量</button>
      <button class="b-sec" data-act="goto-page" data-page="settings">系统设置</button>
    </div>
  </div>
  </div>
  <div class="page hidden" id="page-traffic">
  <div class="card">
    <div class="flex">
      <div>
        <strong style="font-size:15px;">流量监控（实时速率 · 连接数 · 累计）</strong>
        <div style="font-size:12px;color:var(--sub);margin-top:3px;">今日/当月/总计为面板累计（持久保存，重启不丢失）；速率每 5 秒刷新一次；下方可按周期查看累计（按日记账，保留 365 天）</div>
      </div>
      <div style="display:flex;gap:12px;align-items:center;flex-wrap:wrap;">
        <div style="font-size:12px;color:var(--sub);text-align:right;">
          <div id="trafficNote">clash_api 未连接</div>
          <div id="trafficSync">最近一次成功同步：-</div>
        </div>
        <button class="b-sec" data-act="traffic-retry">重试连接</button>
      </div>
    </div>
    <div id="trafficDiag" class="hidden" style="margin-top:10px;background:rgba(239,68,68,.14);border:1px solid var(--err);color:#fca5a5;border-radius:8px;padding:10px 14px;font-size:13px;"></div>
    <div style="display:flex;gap:8px;flex-wrap:wrap;align-items:center;justify-content:space-between;margin-top:14px;">
      <div style="display:flex;gap:8px;flex-wrap:wrap;align-items:center;">
        <span style="font-size:13px;color:var(--sub);">统计周期：</span>
        <button class="b-sec range-btn active" data-act="traffic-range" data-range="day">今日</button>
        <button class="b-sec range-btn" data-act="traffic-range" data-range="week">本周</button>
        <button class="b-sec range-btn" data-act="traffic-range" data-range="month">本月</button>
        <button class="b-sec range-btn" data-act="traffic-range" data-range="total">总计</button>
        <button class="b-sec range-btn" data-act="traffic-range" data-range="custom">自定义起始日</button>
        <input type="date" id="rangeFrom" class="hidden" style="width:auto;max-width:180px;">
      </div>
      <button class="b-del" data-act="traffic-clear">清空记录</button>
    </div>
    <div class="grid">
      <div class="stat"><div class="k">实时上行</div><div class="v" id="tUp">-</div></div>
      <div class="stat"><div class="k">实时下行</div><div class="v" id="tDown">-</div></div>
      <div class="stat"><div class="k">当前连接数</div><div class="v" id="tConn">-</div></div>
      <div class="stat"><div class="k">今日流量（上行 / 下行）</div><div class="v" id="tDay">-</div></div>
      <div class="stat"><div class="k">当月流量（上行 / 下行）</div><div class="v" id="tMonth">-</div></div>
      <div class="stat"><div class="k">总计（上行 / 下行）</div><div class="v" id="tTotal">-</div></div>
      <div class="stat"><div class="k" id="tRangeK">周期累计（今日）</div><div class="v" id="tRange">-</div></div>
    </div>
    <div class="chart-wrap">
      <div class="flex">
        <strong style="font-size:13px;">每日流量趋势</strong>
        <span style="font-size:12px;color:var(--sub);" id="chartRangeLbl">近 30 天</span>
        <span style="font-size:12px;margin-left:auto;"><span style="color:#38bdf8;">━ 上行</span>　<span style="color:#22c55e;">━ 下行</span></span>
      </div>
      <canvas id="trafficChart"></canvas>
      <div id="chartEmpty" class="hidden" style="text-align:center;color:var(--sub);font-size:12px;padding:70px 0;">暂无流量数据（有连接产生流量后显示）</div>
    </div>
    <div id="tByInbound" style="margin-top:10px;font-size:13px;color:var(--sub);"></div>
  </div>
  </div>
  <div class="page hidden" id="page-nodes">
  <div class="subtabs">
    <button class="subtab active" data-sub="nodes-list">节点列表</button>
    <button class="subtab" data-sub="nodes-add">新增节点</button>
  </div>
 <div id="sub-nodes-add" class="hidden">
<div class="card">
<strong style="font-size:15px;">快速新增节点</strong>
<div style="font-size:12px;color:var(--sub);margin:6px 0 12px;">不用展开指南，直接填端口点一键部署；协议怎么选、要不要绑域名，见下方指南。</div>
<div style="display:flex;gap:18px;flex-wrap:wrap;align-items:flex-end;">
<div style="display:flex;gap:8px;flex-wrap:wrap;align-items:flex-end;">
<label class="fld"><span class="fld-t">Reality 端口（留空随机）</span><input id="rPort" placeholder="端口(留空随机)" style="width:125px;"></label>
<label class="fld" style="width:200px;"><span class="fld-t">伪装域名 SNI</span><input id="rSni" value="addons.mozilla.org" placeholder="伪装域名 SNI"></label>
<button class="b-pri" data-act="quick-create" data-proto="reality">一键部署 Reality</button>
</div>
<div style="display:flex;gap:8px;flex-wrap:wrap;align-items:flex-end;">
<label class="fld"><span class="fld-t">HY2 UDP 端口（留空随机）</span><input id="hPort" placeholder="UDP端口(随机)" style="width:125px;"></label>
<label class="fld"><span class="fld-t">下行 Mbps</span><input id="hDown" value="300" placeholder="下行Mbps" style="width:95px;"></label>
<button class="b-pri" data-act="quick-create" data-proto="hysteria2">一键部署 HY2</button>
</div>
<div style="display:flex;gap:8px;flex-wrap:wrap;align-items:flex-end;">
<label class="fld"><span class="fld-t">SS2022 端口（40000-49999 随机）</span><input id="sPort" placeholder="端口(40000-49999随机)" style="width:155px;"></label>
<button class="b-pri" data-act="quick-create" data-proto="shadowsocks">一键部署 SS2022</button>
</div>
<div style="display:flex;gap:8px;flex-wrap:wrap;align-items:flex-end;">
<label class="fld"><span class="fld-t">TUIC 端口（40000-49999 随机）</span><input id="tPort" placeholder="端口(40000-49999随机)" style="width:155px;"></label>
<button class="b-pri" data-act="quick-create" data-proto="tuic">一键部署 TUIC</button>
</div>
<div style="display:flex;gap:8px;flex-wrap:wrap;align-items:flex-end;">
<label class="fld"><span class="fld-t">Trojan 端口（40000-49999 随机）</span><input id="trPort" placeholder="端口(40000-49999随机)" style="width:155px;"></label>
<button class="b-pri" data-act="quick-create" data-proto="trojan">一键部署 Trojan</button>
</div>
<div style="display:flex;gap:8px;flex-wrap:wrap;align-items:flex-end;">
<label class="fld"><span class="fld-t">AnyTLS 端口（40000-49999 随机）</span><input id="aPort" placeholder="端口(40000-49999随机)" style="width:155px;"></label>
<button class="b-pri" data-act="quick-create" data-proto="anytls">一键部署 AnyTLS</button>
</div>
<div style="display:flex;gap:8px;flex-wrap:wrap;align-items:flex-end;">
<label class="fld"><span class="fld-t">VMess 端口（40000-49999 随机）</span><input id="vPort" placeholder="端口(40000-49999随机)" style="width:155px;"></label>
<button class="b-pri" data-act="quick-create" data-proto="vmess">一键部署 VMess</button>
</div>
<div style="display:flex;gap:8px;flex-wrap:wrap;align-items:flex-end;">
<label class="fld"><span class="fld-t">SS 经典端口（40000-49999 随机）</span><input id="scPort" placeholder="端口(40000-49999随机)" style="width:155px;"></label>
<button class="b-pri" data-act="quick-create" data-proto="ssclassic">一键部署 SS 经典</button>
</div>
<div style="display:flex;gap:8px;flex-wrap:wrap;align-items:flex-end;">
<label class="fld"><span class="fld-t">VLESS-WS 端口（40000-49999 随机）</span><input id="wPort" placeholder="端口(40000-49999随机)" style="width:155px;"></label>
<label class="fld"><span class="fld-t">WS 路径（留空随机）</span><input id="wPath" placeholder="/随机" style="width:110px;"></label>
<button class="b-pri" data-act="quick-create" data-proto="vless-ws">一键部署 VLESS-WS</button>
</div>
<div style="display:flex;gap:8px;flex-wrap:wrap;align-items:flex-end;">
<label class="fld"><span class="fld-t">Naive 端口（40000-49999 随机）</span><input id="nPort" placeholder="端口(40000-49999随机)" style="width:155px;"></label>
<button class="b-pri" data-act="quick-create" data-proto="naive">一键部署 Naive</button>
</div>
<div style="display:flex;gap:8px;flex-wrap:wrap;align-items:flex-end;">
<label class="fld"><span class="fld-t">ShadowTLS 端口（40000-49999 随机）</span><input id="stPort" placeholder="端口(40000-49999随机)" style="width:155px;"></label>
<label class="fld" style="width:200px;"><span class="fld-t">握手域名</span><input id="stSni" value="www.bing.com" placeholder="握手域名"></label>
<button class="b-pri" data-act="quick-create" data-proto="shadowtls">一键部署 ShadowTLS</button>
</div>
</div>
<details id="guideDetails" open style="margin-top:14px;">
<summary>新手必读部署指南：协议推荐原因 & 到底要不要绑域名？</summary>
<div class="guide-grid">
<div class="guide-box">
<h3>1. 主力首选：VLESS + Reality + Vision <span class="tag tag-ok">强烈推荐 · 免域名</span></h3>
<p><strong>推荐原因：</strong>借用 Mozilla/微软/苹果等大厂网站完成真实 TLS 握手，在常见检测下抗封锁与隐蔽性较好，<strong>无需买域名、无需签发证书、密钥长期有效</strong>（不像域名证书要 90 天续签一次）；但 SNI 目标站策略变化或被针对性封锁时仍可能失效，没有“永不过期”的保证。握手延迟极低，多数线路下可做日常主力（实际效果仍取决于线路质量与目标站策略）。</p>
</div>
<div class="guide-box">
<h3>2. 跨洋速度档：Hysteria2 <span class="tag tag-warn">高延迟提速 · 免域名可用</span></h3>
<p><strong>推荐原因：</strong>基于 QUIC/UDP 协议，专为<strong>美西跨洋高延迟（如洛杉矶）或晚高峰高丢包线路</strong>设计，在 VPS 出口带宽与线路条件允许时，单连接可接近跑满本地家宽（实际速度取 VPS 出口带宽、线路质量、本地家宽三者中的最小值）。自用直接采用内置自签证书即可；带宽请按实际家宽填写。</p>
</div>
<div class="guide-box">
<h3>3. Shadowsocks 2022 <span class="tag tag-ok">链式中转 · 2022-blake3</span></h3>
<p><strong>推荐原因：</strong>2022-blake3-aes-128-gcm 抗重放攻击，适合做链式代理/中转落地；多用户同端口，每用户独立密钥。</p>
</div>
<div class="guide-box">
<h3>5. 第三批新增：VMess / SS 经典 / VLESS-WS / Naive / ShadowTLS</h3>
<p><strong>VMess：</strong>UUID 体系，老客户端兼容最好（v2rayN / Shadowrocket 等都支持），特征较陈旧，不建议做主力。<br>
<strong>SS 经典：</strong>aes-128-gcm，通用 SS 客户端都能连，适合只认 SS 的场景；与 SS2022 是两个独立节点。<br>
<strong>VLESS-WS：</strong>VLESS 走 WebSocket + TLS，能套 CDN、用标准 443 端口、按路径分流，适合域名已接 CDN 的场景。<br>
<strong>Naive：</strong>基于 HTTP/2 的代理，流量像正常网页浏览，抗主动探测较好；注意 Mihomo 客户端不支持 Naive（订阅里已自动跳过，用 sing-box 订阅）。<br>
<strong>ShadowTLS：</strong>外层伪装成到大厂网站的正常 TLS 握手，内层再走 SS，隐蔽性较好；同样 Mihomo 不支持（订阅里已自动跳过，用 sing-box 订阅）。</p>
</div>
<div class="guide-box">
<h3>4. 到底需不需要绑定自己的域名？</h3>
<p>
• <strong>90% 个人自用建议</strong>：省钱、免开 80 端口验证、不会因 90 天续签失败断网，也不必在公开 SSL 证书透明度日志（CT Log）里留下 VPS IP 的办证记录。但注意：不绑域名≠隐藏 IP——DNS 解析记录、SNI 目标站的访问日志、流量特征分析仍可能暴露 VPS IP；如需隐藏 IP，仍要配合中转/落地等手段。<br>
• <strong>何时才绑域名？</strong>① 多机经常换 IP（改 DNS 免改客户端）；② 想消除本面板首次打开的自签提示（建议用闲置域名申请 <code>*.xxx</code> 通配符证书在下方替换，切勿使用正规主站域名）。<br>
• <strong>VMess / SS 经典 / VLESS-WS / Naive / ShadowTLS：</strong>第三批新增协议，见下方第 5 条；VMess 适合老客户端兼容，SS 经典适合通用 SS 客户端，VLESS-WS 能走 CDN、标准 443，Naive 抗主动探测较好，ShadowTLS 伪装成正常 TLS 握手。
</p>
</div>
</div>
</details>
</div>
</div>
  <div id="sub-nodes-list">
  <div id="editBox" class="card hidden">
    <div class="flex">
      <strong style="font-size:15px;" id="editTitle">编辑节点</strong>
      <button class="b-sec" data-act="close-edit">取消</button>
    </div>
    <div style="font-size:12px;color:var(--sub);margin:6px 0 12px;">只改提交的字段；改 Reality 的 SNI 只改 server_name 与握手目标，不动私钥；改端口会检查冲突与系统进程占用；只改备注/上限/到期日不重启</div>
    <div style="display:flex;gap:8px;flex-wrap:wrap;align-items:flex-end;">
      <label class="fld"><span class="fld-t">端口（留空不改）</span><input id="ePort" placeholder="端口（留空不改）" style="width:130px;"></label>
      <label class="fld"><span class="fld-t">SNI（留空不改）</span><input id="eSni" placeholder="SNI（留空不改）" style="width:220px;"></label>
      <label class="fld"><span class="fld-t">WS 路径（仅 VLESS-WS，留空不改）</span><input id="ePath" placeholder="WS 路径（仅 VLESS-WS）" style="width:170px;"></label>
      <label class="fld"><span class="fld-t">下行 Mbps（HY2，留空不改）</span><input id="eDown" placeholder="下行 Mbps（HY2，留空不改）" style="width:170px;"></label>
      <label class="fld"><span class="fld-t">上行 Mbps（HY2，留空不改）</span><input id="eUp" placeholder="上行 Mbps（HY2，留空不改）" style="width:170px;"></label>
      <label class="fld"><span class="fld-t">新密码（留空不改；VLESS 为全部用户换 UUID）</span><input id="ePwd" placeholder="新密码（留空不改；VLESS 为全部用户换 UUID）" style="width:280px;"></label>
      <label class="fld"><span class="fld-t">备注（显示在列表里）</span><input id="eNote" placeholder="备注，如 给朋友的" style="width:200px;"></label>
      <label class="fld"><span class="fld-t">流量上限（0=不限；只改上限不重启）</span><input id="eQuota" placeholder="流量上限数字" style="width:120px;"></label>
      <label class="fld"><span class="fld-t">单位</span><select id="eQuotaUnit" style="background:#0f172a;border:1px solid var(--border);color:var(--text);padding:8px 12px;border-radius:8px;"><option value="1048576">MB</option><option value="1073741824" selected>GB</option></select></label>
      <label class="fld"><span class="fld-t">到期日（留空=不过期；到点自动停用）</span><input id="eExpires" type="date" style="width:170px;"></label>
      <button class="b-pri" data-act="submit-edit">保存修改</button>
    </div>
  </div>

  <div id="ibList"></div>
  </div>
  </div>
  <div class="page hidden" id="page-cert">
  <div class="card">
      <strong style="font-size:15px;">面板 SSL 证书设置</strong>
      <div style="font-size:12px;color:var(--sub);margin-top:3px;">上传 / 替换自定义证书路径 · 应用后重启面板生效</div>
      <div style="margin-top:12px;font-size:13px;color:var(--sub);background:#0f172a;padding:10px 14px;border-radius:8px;border:1px solid var(--border);">
        当前生效证书：<strong style="color:var(--text);" id="cSource">-</strong> | 主体：<code id="cSubj">-</code> | 到期：<code id="cExp">-</code>
      </div>
      <div id="certKind" style="margin-top:8px;font-size:12px;color:var(--sub);line-height:1.7;"></div>
      <div id="certWarn" class="hidden" style="margin-top:10px;background:rgba(239,68,68,.14);border:1px solid var(--err);color:#fca5a5;border-radius:8px;padding:10px 14px;font-size:13px;"></div>
      <div style="margin-top:12px;font-size:13px;">
        <label style="display:flex;gap:8px;align-items:flex-start;cursor:pointer;">
          <input type="checkbox" id="applyNodesChk" style="width:auto;margin-top:3px;">
          <span>同时应用到以下节点（把对应节点的 server_name 与证书路径一起改掉并重建配置）<br><span style="color:var(--sub);font-size:12px;">Reality 节点不参与（server_name 是握手目标站）；无 TLS 的协议（如 Shadowsocks-2022）也不参与。不勾选时换证书仅对网页面板生效，节点配置完全不动。勾选只对下面三种方式（自动申请 / 方式 A / 方式 B）点按钮那一刻生效；证书已经在面板上了、只想补勾节点时，点下面的“把当前面板证书应用到勾选的节点”。</span></span>
        </label>
        <div id="certNodeList" style="display:flex;gap:14px;flex-wrap:wrap;margin:8px 0 0 26px;"></div>
        <div style="display:flex;gap:8px;flex-wrap:wrap;align-items:center;margin:10px 0 0 26px;">
          <button class="b-sec" data-act="apply-cert-nodes" id="applyCertNodesBtn">把当前面板证书应用到勾选的节点</button>
          <span id="applyNodesStatus" style="font-size:12px;color:var(--sub);"></span>
        </div>
      </div>
      <div class="guide-grid" style="margin-top:12px;">
        <div class="guide-box">
          <h3>自动申请证书（填域名，一键签发并应用）</h3>
          <p style="margin-bottom:8px;">填一个域名，面板自动用 acme.sh 向 Let's Encrypt 申请并应用：</p>
          <div style="display:flex;flex-direction:column;gap:8px;">
            <label class="fld"><span class="fld-t">域名（单域名如 sub.example.com，或通配符 *.example.com）</span><input id="issueDomainIn" placeholder="域名，如 sub.example.com 或 *.example.com"></label>
            <label class="fld"><span class="fld-t">Cloudflare API Token（可选，填了走 DNS-01 验证）</span><input id="issueCfTokenIn" type="password" placeholder="Cloudflare API Token，留空走 HTTP-01" autocomplete="off"></label>
            <label class="fld"><span class="fld-t">注册邮箱（可选，Let's Encrypt 账号邮箱）</span><input id="issueEmailIn" placeholder="邮箱，如 you@example.com，留空用随机邮箱"></label>
            <div style="display:flex;gap:8px;flex-wrap:wrap;align-items:center;margin-top:auto;padding-top:8px;">
              <button class="b-pri" data-act="issue-cert" id="issueCertBtn">自动申请并应用</button>
              <span id="issueStatus" style="font-size:12px;color:var(--sub);"></span>
            </div>
            <div style="font-size:12px;color:var(--sub);line-height:1.7;">两种验证方式：<b>HTTP-01</b>（不填 Token）：域名 A 记录须指到本机公网 IP，云安全组放行 TCP 80；80 端口空闲走 standalone、被占走 webroot（挑战文件写到 /etc/lgw-box/acme-webroot，需 80 端口的服务能 serve 该目录）。<b>DNS-01</b>（填 Cloudflare API Token，需 Zone:DNS:Edit 权限）：域名须托管在 Cloudflare，无需开 80 端口，支持通配符证书（*.example.com）。注册邮箱留空时用随机邮箱（lgw-随机串@域名），填了就用你填的。Token 只在本次签发时传给 acme.sh，面板不另存。签发失败不改动现有证书。</div>
          </div>
        </div>
        <div class="guide-box">
          <h3>方式 A：填写服务器已有证书文件路径</h3>
          <p style="margin-bottom:8px;">适合已通过 <code>lgw</code> 菜单、acme.sh 或 1Panel 签好证书的用户：</p>
          <div id="discoverBox" class="hidden" style="margin-bottom:8px;">
            <label class="fld"><span class="fld-t">已发现的证书（自动填入，可切换）</span><select id="discoverSel" style="background:#0f172a;border:1px solid var(--border);color:var(--text);padding:8px 12px;border-radius:8px;"></select></label>
            <div id="discoverNote" style="font-size:12px;color:var(--sub);margin-top:4px;line-height:1.7;"></div>
          </div>
          <div id="discoverEmpty" class="hidden" style="font-size:12px;color:var(--sub);margin-bottom:8px;">未发现已签发证书，请用上面的自动申请，或手动填写下方路径。</div>
          <div style="display:flex;flex-direction:column;gap:8px;">
            <label class="fld"><span class="fld-t">证书公钥路径（服务器已有文件）</span><input id="certPathIn" placeholder="证书公钥路径，如 /etc/lgw-box/tls/sub.example.com.crt"></label>
            <label class="fld"><span class="fld-t">证书私钥路径（服务器已有文件）</span><input id="keyPathIn" placeholder="证书私钥路径，如 /etc/lgw-box/tls/sub.example.com.key"></label>
            <div style="display:flex;gap:8px;flex-wrap:wrap;margin-top:auto;padding-top:8px;">
              <button class="b-sec" data-act="apply-cert-path">校验并应用路径证书</button>
              <button class="b-sec" data-act="reset-self-cert">恢复默认自签证书</button>
            </div>
          </div>
        </div>
        <div class="guide-box guide-box-wide">
          <h3>方式 B：选择本地证书文件上传 / 粘贴 PEM 内容</h3>
          <div style="display:flex;gap:14px;margin-bottom:8px;align-items:flex-end;flex-wrap:wrap;">
            <label class="fld"><span class="fld-t">① 证书公钥文件（.crt / .pem / .cer）</span>
            <span class="file-btn"><input type="file" accept=".crt,.pem,.cer" data-target="certPemIn"><span class="file-btn-label">选择证书文件</span><span class="file-name">未选择文件</span></span></label>
            <label class="fld"><span class="fld-t">② 证书私钥文件（.key / .pem）</span>
            <span class="file-btn"><input type="file" accept=".key,.pem" data-target="keyPemIn"><span class="file-btn-label">选择私钥文件</span><span class="file-name">未选择文件</span></span></label>
          </div>
          <div style="font-size:12px;color:var(--sub);margin-bottom:8px;">两个文件不要选反：公钥文件进上面证书框，私钥文件进下面私钥框；也可以直接在下方粘贴 PEM 内容。</div>
          <div style="display:flex;flex-direction:column;gap:8px;">
            <label class="fld"><span class="fld-t">证书 PEM 全文（公钥）</span><textarea id="certPemIn" rows="2" placeholder="粘贴证书全文 (-----BEGIN CERTIFICATE----- ...)"></textarea></label>
            <label class="fld"><span class="fld-t">私钥 PEM 全文（私钥）</span><textarea id="keyPemIn" rows="2" placeholder="粘贴私钥全文（PEM 格式）"></textarea></label>
            <button class="b-sec" data-act="apply-cert-pem">校验并上传替换证书</button>
          </div>
        </div>
      </div>
  </div>
  </div>
  <div class="page hidden" id="page-users">
  <div class="card">
    <div class="flex">
      <div>
        <strong style="font-size:15px;">多协议同步用户管理（与 SSH 终端 `lgw` 命令实时互通）</strong>
        <div style="font-size:12px;color:var(--sub);margin-top:3px;">仅限字母/数字/下划线；默认同步全部协议，选某个协议时只加进该协议；「轮换密钥」只换选中协议里该用户的凭据</div>
      </div>
      <div class="form-row" style="display:flex;gap:8px;align-items:flex-end;">
        <label class="fld"><span class="fld-t">用户名</span><input id="gName" placeholder="用户名 (如 phone / pad_1)" style="width:205px;"></label>
        <label class="fld"><span class="fld-t">自定义 UUID/密码（留空随机）</span><input id="gUuid" placeholder="自定义 UUID/密码 (留空随机)" style="width:225px;"></label>
        <label class="fld"><span class="fld-t">同步范围</span><select id="gScope" style="width:150px;background:#0f172a;border:1px solid var(--border);color:var(--text);padding:8px 12px;border-radius:8px;"><option value="all">全部协议</option></select></label>
        <button class="b-pri" data-act="add-user">+ 新增用户</button>
        <button class="b-sec" data-act="rotate-user">轮换密钥</button>
      </div>
    </div>
    <div id="scopeHint" style="font-size:12px;color:var(--sub);margin-top:8px;">作用范围：全部协议</div>
    <div style="font-size:12px;color:var(--sub);margin-top:4px;">分协议轮换指引：先更新客户端到最新订阅，再按协议逐个轮换；轮换后旧凭据立即失效，对应协议的客户端要重新导入新链接。不要多个协议同时轮换，以免分不清哪个客户端还没更新。</div>
  </div>
  <div class="card">
    <strong style="font-size:15px;">现有账户总览</strong>
    <div style="font-size:12px;color:var(--sub);margin:6px 0 12px;">按协议列出当前全部用户；凭据默认遮挡，点“显示”查看单个（与节点列表同一套遮挡规则）。</div>
    <div id="userOverview" style="font-size:13px;">加载中…</div>
  </div>
  </div>
  <div class="page hidden" id="page-sub">
  <div class="card">
    <div class="flex">
      <div>
        <strong style="font-size:15px;">订阅地址（三种格式，扫码或链接导入，手机直接用）</strong>
        <div style="font-size:12px;color:var(--sub);margin-top:3px;">链接含订阅 token，等同于节点密码，请勿公开转发；泄露时点“重置 token”让旧链接立即失效</div>
      </div>
      <button class="b-sec" data-act="rotate-sub">重置订阅 token</button>
    </div>
    <div style="display:flex;gap:10px;align-items:center;flex-wrap:wrap;margin-top:12px;font-size:13px;">
      <label style="display:flex;gap:6px;align-items:center;"><input type="checkbox" id="subRotateChk" checked> 到期轮换</label>
      <label style="display:flex;gap:6px;align-items:center;">有效期 <input id="subTtlIn" type="number" min="1" max="3650" value="90" style="width:80px;"> 天</label>
      <button class="b-sec" data-act="save-sub-token">保存轮换设置</button>
      <span style="color:var(--sub);font-size:12px;">关掉轮换后 token 不过期，订阅链接一直有效（/sub 不做强制过期拦截）。</span>
    </div>
    <div id="subList" style="margin-top:12px;"></div>
  </div>
  </div>
  <div class="page hidden" id="page-relay">
  <div class="card">
    <details open>
      <summary>中继 / 链式代理（国内入口机 → 落地机，单跳）</summary>
      <div style="margin-top:12px;display:flex;gap:8px;flex-wrap:wrap;align-items:flex-end;">
        <label class="fld"><span class="fld-t">中继名</span><input id="rlTag" placeholder="中继名（如 hk1）" style="width:120px;"></label>
        <label class="fld"><span class="fld-t">协议</span><select id="rlProto" style="width:130px;background:#0f172a;border:1px solid var(--border);color:var(--text);padding:8px 12px;border-radius:8px;">
          <option value="vless">VLESS</option>
          <option value="hysteria2">Hysteria2</option>
          <option value="trojan">Trojan</option>
        </select></label>
        <label class="fld"><span class="fld-t">落地服务器域名/IP</span><input id="rlServer" placeholder="落地服务器域名/IP" style="width:180px;"></label>
        <label class="fld"><span class="fld-t">端口</span><input id="rlPort" placeholder="端口" style="width:90px;"></label>
        <label class="fld"><span class="fld-t">凭据（UUID/密码）</span><input id="rlCred" placeholder="凭据（UUID/密码）" style="width:200px;"></label>
        <label class="fld"><span class="fld-t">接入入站</span><select id="rlInbound" style="width:170px;background:#0f172a;border:1px solid var(--border);color:var(--text);padding:8px 12px;border-radius:8px;"></select></label>
        <button class="b-pri" data-act="add-relay">+ 添加中继</button>
      </div>
      <div style="display:flex;gap:8px;flex-wrap:wrap;margin-top:8px;align-items:flex-end;">
        <label class="fld"><span class="fld-t">SNI（可选，默认填服务器地址）</span><input id="rlSni" placeholder="SNI（可选，默认填服务器地址）" style="width:220px;"></label>
        <label class="fld"><span class="fld-t">Reality 公钥 pbk（VLESS 中继可选）</span><input id="rlPbk" placeholder="Reality 公钥 pbk（VLESS 中继可选）" style="width:260px;"></label>
        <label class="fld"><span class="fld-t">short_id（可选）</span><input id="rlSid" placeholder="short_id（可选）" style="width:130px;"></label>
      </div>
      <div id="relayList" style="margin-top:12px;"></div>
    </details>
  </div>
  </div>
  <div class="page hidden" id="page-settings">
  <div class="subtabs">
    <button class="subtab active" data-sub="settings-panel">面板设置</button>
    <button class="subtab" data-sub="settings-account">账号安全</button>
  </div>
  <div id="sub-settings-panel">
  <div class="card">
    <strong style="font-size:15px;">面板端口</strong>
    <div style="font-size:12px;color:var(--sub);margin:6px 0 12px;">当前端口：<code id="setPortCur">-</code>；改完同时写入配置并重启面板服务，浏览器会自动跳到新端口。端口不能与节点端口、9090（clash_api）冲突。面板只走端口 + 路径直连，不经任何反代。</div>
    <div style="display:flex;gap:8px;flex-wrap:wrap;align-items:flex-end;">
      <label class="fld"><span class="fld-t">新端口</span><input id="setPortIn" placeholder="新端口，如 2012" style="width:160px;"></label>
      <button class="b-pri" data-act="set-port">保存并重启面板</button>
    </div>
  </div>
  <div class="card">
    <strong style="font-size:15px;">面板访问路径（自定义子路径）</strong>
    <div style="font-size:12px;color:var(--sub);margin:6px 0 12px;">当前路径：<code id="setBasePathCur">-</code>；留空 = 跟随当前访问地址（默认，不破坏现有部署）。改完用新路径重新打开面板（端口 + 路径直连，不经任何反代）。</div>
    <div style="display:flex;gap:8px;flex-wrap:wrap;align-items:flex-end;">
      <label class="fld"><span class="fld-t">访问路径（留空清除，如 /mypanel）</span><input id="setBasePathIn" placeholder="访问路径，如 /mypanel" style="width:220px;"></label>
      <button class="b-pri" data-act="set-base-path">保存访问路径</button>
    </div>
  </div>
  <div class="card">
    <strong style="font-size:15px;">BBR 拥塞控制开关</strong>
    <div style="font-size:12px;color:var(--sub);margin:6px 0 12px;">当前拥塞控制：<code id="setBbrCur">-</code>；开启 = 应用 BBR + 32MB 缓冲调优（与 lgw 菜单同款）；关闭 = 删配置并切回 cubic。</div>
    <div style="display:flex;gap:8px;flex-wrap:wrap;">
      <button class="b-pri" data-act="set-bbr" data-enabled="true">开启 BBR</button>
      <button class="b-sec" data-act="set-bbr" data-enabled="false">关闭 BBR（切回 cubic）</button>
    </div>
  </div>
  <div class="card">
    <strong style="font-size:15px;">面板访问模式（HTTP / HTTPS）</strong>
    <div style="font-size:12px;color:var(--sub);margin:6px 0 12px;">当前模式：<code id="setModeCur">-</code>；HTTP 明文模式只监听 127.0.0.1（需 SSH 隧道），公网请用 HTTPS。</div>
    <div style="display:flex;gap:8px;flex-wrap:wrap;">
      <button class="b-sec" id="modeBtn2" data-act="toggle-mode">切换模式</button>
    </div>
  </div>
  <div class="card">
    <strong style="font-size:15px;">订阅 token 轮换</strong>
    <div style="font-size:12px;color:var(--sub);margin:6px 0 12px;">当前 token 前 8 位：<code id="setSubTok">-</code>；轮换后旧的三个订阅链接立即失效，所有客户端需重新扫码/导入。</div>
    <div id="setSubTokInfo" style="font-size:12px;margin:0 0 12px;"></div>
    <div style="display:flex;gap:8px;flex-wrap:wrap;">
      <button class="b-sec" data-act="rotate-sub">重置订阅 token</button>
    </div>
  </div>
  </div>
  <div id="sub-settings-account" class="hidden">
  <div class="card">
    <strong style="font-size:15px;">修改密码（用户名可一起改）</strong>
    <div style="font-size:12px;color:var(--sub);margin:6px 0 12px;">当前用户名：<code id="setUserCur">-</code>；改完立即生效，旧密码与旧会话立即失效，请用新密码重新登录。新密码建议 12 位以上混合字符。</div>
    <div style="display:flex;flex-direction:column;gap:8px;max-width:420px;">
      <label class="fld"><span class="fld-t">旧密码</span><input id="pwOld" type="password" placeholder="旧密码" autocomplete="current-password"></label>
      <label class="fld"><span class="fld-t">新密码（建议 12 位以上）</span><input id="pwNew" type="password" placeholder="新密码（建议 12 位以上）" autocomplete="new-password"></label>
      <label class="fld"><span class="fld-t">再输一次新密码</span><input id="pwNew2" type="password" placeholder="再输一次新密码" autocomplete="new-password"></label>
      <label class="fld"><span class="fld-t">新用户名（可选，留空不改）</span><input id="pwUser" placeholder="新用户名（可选，留空不改）" autocomplete="off"></label>
      <div><button class="b-pri" data-act="change-password">确认修改密码</button></div>
    </div>
  </div>
  </div>
  </div>
  </div>
</div>
</div>
<div id="toast" class="toast hidden"></div>

<script>
let allUris=[];
// 反代子路径加固（T20261129-033 续 / Poke 评审 §1）：面板可能挂在子路径（如 /lgw-panel/）下，
// API 须走与页面同基路径的前缀；直接访问（/ 或 /index.html）时 BASE_PATH 为空，行为不变。
// 第四批⑦：自定义访问路径（设置页可改，存在 auth.json，服务端注入页面）；配置了就优先用它，
// 未配置（空串）时保持现有自动推导，不破坏现有部署。
const CONFIGURED_BASE_PATH=/*__LGW_BASE_PATH__*/"";
const BASE_PATH=(()=>{if(CONFIGURED_BASE_PATH)return CONFIGURED_BASE_PATH;let p=location.pathname;if(p.endsWith('/index.html'))p=p.slice(0,-'/index.html'.length);if(p.endsWith('/'))p=p.slice(0,-1);return p;})();
function msg(t){const el=document.getElementById('toast');el.textContent=t;el.classList.remove('hidden');clearTimeout(window._tm);window._tm=setTimeout(()=>el.classList.add('hidden'),3600);}
function esc(s){return String(s??'').replace(/[&<>"']/g,m=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[m]));}
// UI 创新：6 协议专属配色（VLESS 天蓝 / HY2 紫 / Trojan 绿 / SS2022 橙 / TUIC 粉 / AnyTLS 青）
const PROTO_COLOR={vless:'#38bdf8',hysteria2:'#a78bfa',trojan:'#22c55e',shadowsocks:'#fb923c',tuic:'#f472b6',anytls:'#2dd4bf',vmess:'#eab308',naive:'#f97316',shadowtls:'#a3e635'};
function protoColor(t){if(!t)return '#38bdf8';const k=String(t).toLowerCase();if(k.indexOf('vless')===0)return PROTO_COLOR.vless;if(k==='ss2022')return PROTO_COLOR.shadowsocks;return PROTO_COLOR[k]||'#38bdf8';}
function protoTag(t){const c=protoColor(t);return '<span class="tag tag-proto" style="color:'+c+';background:'+c+'26;border:1px solid '+c+'55">'+esc(t)+'</span>';}
async function req(url,opt={}){
  const hdrs=Object.assign({'Content-Type':'application/json','X-Requested-With':'LgwBoxPanel'},opt.headers||{});
  const r=await fetch(BASE_PATH+url,Object.assign({},opt,{headers:hdrs}));
  if(r.status===401){document.getElementById('mainBox').classList.add('hidden');document.getElementById('loginBox').classList.remove('hidden');throw new Error('401');}
  return r.json();
}
async function login(){
  const username=document.getElementById('uIn').value.trim();
  const password=document.getElementById('pIn').value;
  const r=await fetch(BASE_PATH+'/api/login',{method:'POST',headers:{'Content-Type':'application/json','X-Requested-With':'LgwBoxPanel'},body:JSON.stringify({username,password})});
  const d=await r.json();
  if(r.ok&&d.ok){document.getElementById('lErr').textContent='';refresh();}
  else{document.getElementById('lErr').textContent=d.error||'登录失败';}
}
async function logout(){await req('/api/logout',{method:'POST'});location.reload();}
async function cp(text,tip='已复制到剪贴板'){
  if(navigator.clipboard&&window.isSecureContext){await navigator.clipboard.writeText(text);}
  else{const t=document.createElement('textarea');t.value=text;document.body.appendChild(t);t.select();document.execCommand('copy');t.remove();}
  msg(tip);
}
async function copyAllBase64(){
  if(!allUris.length)return msg('当前还没有节点，请先在指南卡片点击「一键部署 Reality」');
  // 复制前二次校验（#41）：公网 IP 拿不到时链接里是 YOUR_SERVER_IP，须提醒手动改主机名
  if(window._pubIpFailed && !confirm('公网 IP 获取失败，复制的链接里还是 YOUR_SERVER_IP，导入后需手动把主机名改成 VPS 公网 IP 才能用。影响：仅本次复制的链接不可直接导入，节点本身不受影响。恢复：等网络恢复后刷新页面再复制一次即可。仍要复制吗？'))return;
  const b64=btoa(unescape(encodeURIComponent(allUris.join('\\n'))));
  await cp(b64,'已复制整机分享内容！打开 v2rayN / FlClash / Karing / Shadowrocket 直接粘贴导入即可（节点变更后需重新复制导入，不会自动同步）');
}
function readLocalFile(input,targetId){
  const f=input.files&&input.files[0];
  if(!f)return;
  const reader=new FileReader();
  reader.onload=e=>{document.getElementById(targetId).value=e.target.result.trim();msg('已读取文件: '+f.name);};
  reader.readAsText(f);
}
function selectedCertNodes(){
  if(!document.getElementById('applyNodesChk').checked)return [];
  return [...document.querySelectorAll('.certNodeCb:checked')].map(e=>e.value);
}
// 把面板当前证书直接应用到勾选的节点（不用重新填路径）：证书已在面板上时用
async function applyCertToNodes(){
  const nodes=selectedCertNodes();
  const st=document.getElementById('applyNodesStatus');
  const btn=document.getElementById('applyCertNodesBtn');
  if(!document.getElementById('applyNodesChk').checked){msg('请先勾选上方的“同时应用到以下节点”，再勾要应用的节点');return;}
  if(!nodes.length){msg('请先勾选至少一个要应用证书的节点');return;}
  btn.disabled=true;
  st.textContent='正在应用到节点…';
  try{
    const r=await req('/api/cert/apply-nodes',{method:'POST',body:JSON.stringify({apply_nodes:nodes})});
    if(r.ok){msg(r.message);st.textContent='✅ '+r.message;refresh();}
    else{msg(r.error||'应用失败');st.textContent='❌ '+(r.error||'应用失败');}
  }catch(e){st.textContent='请求失败：'+e.message;}
  btn.disabled=false;
}
async function applyCertPath(){
  const cert_path=document.getElementById('certPathIn').value.trim();
  const key_path=document.getElementById('keyPathIn').value.trim();
  if(!cert_path||!key_path)return msg('请完整填写证书与私钥的服务器绝对路径');
  // 第六批⑧：换证书是高风险操作，加确认框（影响对象、断连影响、回退方法）
  const _nodes=selectedCertNodes();
  const _nodeNote=_nodes.length?('并应用到节点 ['+_nodes.join('、')+']，这些节点的 TLS 证书也会更换，客户端需重新导入；'):'（未勾选应用到节点，只换面板证书）；';
  if(!confirm('确定用服务器上的证书文件替换面板证书吗？影响：面板证书应用后将重启面板进程（约几秒），浏览器需重新建立连接；'+_nodeNote+'恢复：换错了点“恢复默认自签证书”可恢复内置自签证书，或重新上传正确的域名证书。'))return;
  const r=await req('/api/cert/update',{method:'POST',body:JSON.stringify({mode:'path',cert_path,key_path,apply_nodes:_nodes})});
  msg(r.message||r.error);
  if(r.ok)refresh();
}
async function applyCertPem(){
  const cert_pem=document.getElementById('certPemIn').value.trim();
  const key_pem=document.getElementById('keyPemIn').value.trim();
  if(!cert_pem||!key_pem)return msg('请先选择文件或粘贴完整的证书与私钥 PEM 内容');
  // 第六批⑧：换证书是高风险操作，加确认框（影响对象、断连影响、回退方法）
  const _nodes=selectedCertNodes();
  const _nodeNote=_nodes.length?('并应用到节点 ['+_nodes.join('、')+']，这些节点的 TLS 证书也会更换，客户端需重新导入；'):'（未勾选应用到节点，只换面板证书）；';
  if(!confirm('确定用粘贴/上传的证书替换面板证书吗？影响：面板证书应用后将重启面板进程（约几秒），浏览器需重新建立连接；'+_nodeNote+'恢复：换错了点“恢复默认自签证书”可恢复内置自签证书，或重新上传正确的域名证书。'))return;
  const r=await req('/api/cert/update',{method:'POST',body:JSON.stringify({mode:'pem',cert_pem,key_pem,apply_nodes:_nodes})});
  msg(r.message||r.error);
  if(r.ok){document.getElementById('certPemIn').value='';document.getElementById('keyPemIn').value='';refresh();}
}
async function resetSelfCert(){
  if(!confirm('确定恢复为内置的 10 年期 ECDSA 自签名证书吗？影响：浏览器又会提示证书不受信任（需点“高级 → 继续前往”），已同步到节点的域名证书不受影响。恢复：之后可随时在“方式 A / 方式 B”重新上传域名证书恢复绿锁。'))return;
  const r=await req('/api/cert/update',{method:'POST',body:JSON.stringify({mode:'reset_self'})});
  msg(r.message||r.error);
  if(r.ok)refresh();
}
// 证书自动申请：POST 启动后台任务，前端每 2 秒轮询状态直到完成/失败
async function issueCert(){
  const domain=document.getElementById('issueDomainIn').value.trim();
  if(!domain)return msg('请先填写要申请证书的域名');
  const cf_token=(document.getElementById('issueCfTokenIn').value||'').trim();
  const email=(document.getElementById('issueEmailIn').value||'').trim();
  const btn=document.getElementById('issueCertBtn');
  const st=document.getElementById('issueStatus');
  btn.disabled=true;
  st.textContent='正在启动签发任务…';
  let jobId='';
  try{
    const r=await req('/api/cert/issue',{method:'POST',body:JSON.stringify({domain,cf_token,email,apply_nodes:selectedCertNodes()})});
    if(!r.ok){msg(r.error||'启动失败');st.textContent=r.error||'启动失败';btn.disabled=false;return;}
    jobId=r.job_id;
    const t0=Date.now();
    while(Date.now()-t0<360000){
      await new Promise(res=>setTimeout(res,2000));
      let s;
      try{s=await req('/api/cert/issue/status?job_id='+encodeURIComponent(jobId));}
      // 面板换证书后会重启（约几秒）：轮询正好撞上重启窗口会网络报错，
      // 别直接判失败，继续等下一轮（6 分钟上限内），重启后任务已落盘，能查到 done。
      catch(e){st.textContent='面板正在重启，正在等待恢复…';continue;}
      if(!s.ok){st.textContent=s.error||'查询任务失败';btn.disabled=false;return;}
      st.textContent='['+s.step+'] '+s.message;
      if(s.status==='done'){msg(s.message);if(s.detail)msg(s.detail);st.textContent='✅ '+s.message;btn.disabled=false;refresh();return;}
      if(s.status==='failed'){msg(s.message);st.textContent='❌ '+s.message+(s.detail?'\\n'+s.detail:'');btn.disabled=false;return;}
    }
    st.textContent='签发超过 6 分钟仍未完成，请刷新页面查看证书是否已更换';
  }catch(e){
    st.textContent='请求失败：'+e.message;
  }
  btn.disabled=false;
}
// 方式 A 自动发现：打开证书页时调用，找到证书就自动填入两个路径框
async function discoverCerts(){
  const box=document.getElementById('discoverBox');
  const empty=document.getElementById('discoverEmpty');
  const sel=document.getElementById('discoverSel');
  const note=document.getElementById('discoverNote');
  const cpIn=document.getElementById('certPathIn');
  const kpIn=document.getElementById('keyPathIn');
  let list=[];
  try{
    const r=await req('/api/cert/discover');
    list=(r&&r.certs)||[];
  }catch(e){return;}
  if(!list.length){box.classList.add('hidden');empty.classList.remove('hidden');return;}
  empty.classList.add('hidden');
  box.classList.remove('hidden');
  sel.innerHTML=list.map((c,i)=>'<option value="'+i+'">'+esc(c.domain)+'（到期 '+esc(c.expires)+'，'+esc(c.source)+'）</option>').join('');
  const fill=i=>{
    const c=list[i];if(!c)return;
    cpIn.value=c.cert_path;kpIn.value=c.key_path;
    note.textContent='来源：'+c.source+'；到期：'+c.expires+(c.days_left!==null&&c.days_left!==undefined?'（剩余 '+c.days_left+' 天）':'')+'；可手动改路径，仍点“校验并应用路径证书”生效。';
  };
  sel.onchange=()=>fill(Number(sel.value));
  // 优先与当前面板证书主体或已填域名匹配，其次按到期日最远（后端已按到期日排过序）
  let best=0;
  const cur=(document.getElementById('cSubj').textContent||'').replace(/^CN\\s*=\\s*/,'').trim();
  const typed=(document.getElementById('issueDomainIn').value||'').trim();
  const pref=[typed,cur];
  for(const p of pref){
    if(!p)continue;
    const idx=list.findIndex(c=>(c.domains||[]).includes(p)||c.domain===p);
    if(idx>=0){best=idx;break;}
  }
  sel.value=String(best);
  // 只在两个输入框都为空时自动填入，不覆盖用户已填内容
  if(!cpIn.value.trim()&&!kpIn.value.trim())fill(best);
  else note.textContent='已发现 '+list.length+' 张证书（见下拉框）；下方路径框已有内容，未自动覆盖，切换下拉框可改填。';
}
async function quickCreate(proto, force){
  msg('正在部署节点（首次若未安装 sing-box 会自动拉取官方核心，约需 3~10 秒）...');
  let body;
  if(proto==='reality'){
    body={proto,port:document.getElementById('rPort').value.trim(),sni:document.getElementById('rSni').value.trim()||'addons.mozilla.org'};
  }else if(proto==='shadowsocks'){
    body={proto,port:document.getElementById('sPort').value.trim()};
  }else if(proto==='tuic'){
    body={proto,port:document.getElementById('tPort').value.trim()};
  }else if(proto==='trojan'){
    body={proto,port:document.getElementById('trPort').value.trim()};
  }else if(proto==='anytls'){
    body={proto,port:document.getElementById('aPort').value.trim()};
  }else if(proto==='vmess'){
    body={proto,port:document.getElementById('vPort').value.trim()};
  }else if(proto==='ssclassic'){
    body={proto,port:document.getElementById('scPort').value.trim()};
  }else if(proto==='vless-ws'){
    body={proto,port:document.getElementById('wPort').value.trim(),path:document.getElementById('wPath').value.trim()};
  }else if(proto==='naive'){
    body={proto,port:document.getElementById('nPort').value.trim()};
  }else if(proto==='shadowtls'){
    body={proto,port:document.getElementById('stPort').value.trim(),sni:document.getElementById('stSni').value.trim()||'www.bing.com'};
  }else{
    body={proto,port:document.getElementById('hPort').value.trim(),down_mbps:document.getElementById('hDown').value.trim()||'300',up_mbps:'100'};
  }
  if(force)body.force=true;
  const r=await req('/api/nodes/quick_create',{method:'POST',body:JSON.stringify(body)});
  // F11：同协议节点已存在时弹确认框，确认后带 force=true 再调一次
  if(r.confirm_required&&r.existing){
    const ex=r.existing;
    if(confirm('已存在节点 ['+ex.tag+']（端口 '+ex.port+'，'+ex.users+' 个用户），重新部署将覆盖'+(proto==='reality'?'并轮换 Reality 密钥，旧的 Reality 订阅链接立即失效':'，该协议全部用户的凭据都会换新，旧订阅链接立即失效')+'。影响：该协议 '+ex.users+' 个用户需重新导入新订阅。恢复：覆盖没有自动备份，旧密钥无法找回——确认前请先在订阅页保存好当前订阅链接；覆盖后只能用新订阅重新导入。确认吗？')){
      return quickCreate(proto, true);
    }
    return;
  }
  msg(r.message||r.error);
  if(r.ok)refresh();
}
async function delNode(file,tag){
  // 第六批⑥：该节点被中继引用时确认框写明，删节点会一并删掉这些中继（后端也做清理，不留死规则）
  const _refs=(window._relays||[]).filter(r=>r.inbound===tag).map(r=>'relay-'+r.tag);
  const _refNote=_refs.length?('该节点正被中继 '+_refs.join('、')+' 引用，删除后这些中继会一并删除（对应入站恢复直连）。'):'';
  if(!confirm('确定删除整个协议节点 ['+tag+'] ('+file+') 吗？'+_refNote+'影响：该节点全部用户立即断线，其订阅链接失效，且删除不可撤销（面板不保留节点备份）。恢复：删错了只能重新部署同协议节点、重新加用户、重新发订阅；确认前请先在订阅页保存好链接。'))return;
  const r=await req('/api/nodes/delete',{method:'POST',body:JSON.stringify({file})});
  msg(r.message||r.error);
  if(r.ok)refresh();
}
async function refresh(){
  try{
    // CUE §2：把当前访问地址（origin+BASE_PATH）当 pub 带给 dashboard，二维码按它拼可信域名
    const d=await req('/api/dashboard?pub='+encodeURIComponent(location.origin+BASE_PATH));
    document.getElementById('loadingBox').classList.add('hidden');
    document.getElementById('loginBox').classList.add('hidden');
    document.getElementById('mainBox').classList.remove('hidden');
    const s=d.status;
    document.getElementById('dirInfo').textContent='配置分片目录: '+s.frag_dir+' | 终端快捷调出命令: lgw';
    // UI 创新：指挥台 hero——大圆点 + 大字状态（运行中绿 / 未运行红），版本进副行
    const _hd=document.getElementById('heroDot');
    if(_hd)_hd.className='hero-dot '+(s.active?'dot-ok':'dot-err');
    document.getElementById('vState').textContent=s.active?'运行中':'未运行';
    document.getElementById('vVer').textContent=s.version;
    document.getElementById('vPanelVer').textContent=s.panel_version||'-';
    const _sv=document.getElementById('sideVer');
    if(_sv)_sv.textContent=/^\\d/.test(s.panel_version||'')?('v'+s.panel_version):(s.panel_version||'-');
    document.getElementById('vBbr').textContent=s.bbr;
    document.getElementById('vIp').textContent=s.public_ip;
    // 仪表盘新增：节点总览、系统资源、证书到期、今日流量速览（字段缺失时显示 '-'，不抛错）
    const _nodes=d.nodes||{};
    const _nps=_nodes.protocols||[];
    document.getElementById('vNodeCount').textContent='共 '+(_nodes.total??0)+' 个 · '+(_nodes.users??0)+' 个用户';
    document.getElementById('vNodes').innerHTML=_nps.length?_nps.map(p=>protoTag(p.label)+' ×'+p.count+' <span style="color:var(--sub);">端口 '+p.ports.join('、')+'</span>').join('<br>'):'暂无节点';
    const _sys=d.system||{};
    document.getElementById('vCpu').textContent=_sys.cpu||'-';
    document.getElementById('vMem').textContent=_sys.memory||'-';
    document.getElementById('vDisk').textContent=_sys.disk||'-';
    document.getElementById('vUptime').textContent=_sys.uptime||'-';
    const _cert=d.cert||{};
    const _dl=_cert.days_left;
    document.getElementById('vCert').textContent=(_dl===null||_dl===undefined)?'-':(_dl<0?'已过期 '+(-_dl)+' 天':(_dl===0?'今天到期':_dl+' 天后到期'))+(_cert.is_self_signed?'（自签）':'');
    const _tt=d.traffic_today||{};
    document.getElementById('vTraffic').textContent=_tt.available?(fmtBytes(_tt.up||0)+' / '+fmtBytes(_tt.down||0)):'-';
    // 公网 IP 拿不到时状态栏红色横幅（#41）
    window._pubIpFailed=(s.public_ip==='YOUR_SERVER_IP');
    document.getElementById('ipWarn').classList.toggle('hidden',!window._pubIpFailed);
    // 总监 P0-2A：最近一次成功获取公网 IP 的时间（后端 public_ip_last_ok，缓存 mtime）
    const _ipOk=document.getElementById('ipLastOk');
    if(_ipOk)_ipOk.textContent=s.public_ip_last_ok?('最近一次成功获取：'+fmtSyncTime(s.public_ip_last_ok)):'从未成功获取过公网 IP';
    const _https = s.use_https !== false;
    document.getElementById('vMode').innerHTML=_https?'<span class="pill pill-ok">HTTPS 加密</span>':'<span class="pill pill-warn">HTTP 明文（仅本机 127.0.0.1）</span>';
    document.getElementById('modeBtn').textContent=_https?'切换为 HTTP':'切换为 HTTPS';
    window._panelUseHttps=_https;
    window._panelPort=s.panel_port||2012;

    if(d.cert){
      document.getElementById('cSource').textContent=d.cert.source;
      document.getElementById('cSubj').textContent=d.cert.subject;
      document.getElementById('cExp').textContent=d.cert.expires;
      // 第四批①：写清当前是自签证书还是域名证书、各自含义（自签：浏览器提示不受信任；
      // 域名证书：受信任，显示绿锁）。certKind 是新增说明行。
      const ck=document.getElementById('certKind');
      if(ck){ck.textContent=d.cert.is_self_signed?'当前是内置自签名证书：浏览器会提示证书不受信任（点「高级 → 继续前往」即可），仅本机/局域网访问可用；对外提供节点服务请上传受信任的域名证书。':'当前是受信任的域名证书：浏览器显示绿锁；请留意到期时间，及时续期，过期后节点握手会失败。';}
      // 证书剩余少于 15 天红色横幅（#43）
      const cw=document.getElementById('certWarn');
      if(d.cert.days_left!==null&&d.cert.days_left!==undefined&&d.cert.days_left<15){
        cw.textContent='证书将于 '+d.cert.days_left+' 天后过期（'+d.cert.expires+'），请及时续期或更换证书，否则到期后节点握手会失败。';
        cw.classList.remove('hidden');
      }else{cw.classList.add('hidden');}
    }
    // 证书“同时应用到以下节点”勾选列表（#42）
    // CUE §7：证书替换不给 Reality 节点渲染勾选框（后端本来就跳过 Reality，前端也不再显示，避免误勾）
    // 第四批①：无 TLS 的协议（security 为 none，如 Shadowsocks-2022）也不列出来——
    // 后端 _apply_cert_to_nodes 本来就跳过 tls 未启用的入站，前端不再显示，避免误勾。
    const _certIbs=(d.inbounds||[]).filter(ib=>ib.security!=='reality'&&ib.security!=='none');
    document.getElementById('certNodeList').innerHTML=_certIbs.map(ib=>`<label style="display:flex;gap:5px;align-items:center;cursor:pointer;"><input type="checkbox" class="certNodeCb" value="${esc(ib.file)}" style="width:auto;">${esc(ib.tag)} (${esc(ib.type)})</label>`).join('')||'<span style="color:var(--sub);">'+((d.inbounds||[]).length?'没有可用 TLS 的节点可应用证书（Reality 节点不参与，Shadowsocks-2022 等无 TLS 的协议也不参与）':'暂无节点')+'</span>';
    if(d.inbounds&&d.inbounds.length){document.getElementById('guideDetails').open=false;}
    // F9：用户管理协议下拉（全部协议 + 各入站标签）
    const scopeSel=document.getElementById('gScope');
    const curScope=scopeSel.value||'all';
    scopeSel.innerHTML='<option value="all">全部协议</option>'+(d.inbounds||[]).map(ib=>`<option value="${esc(ib.tag)}">${esc(ib.tag)}</option>`).join('');
    if([...scopeSel.options].some(o=>o.value===curScope))scopeSel.value=curScope;
    updateScopeHint();
    // CUE §5：用户管理页现有账户总览（按协议分组，凭据默认遮挡，显示按钮复用 toggle-cred 委托）
    const uo=document.getElementById('userOverview');
    if(uo){
      const _uibs=(d.inbounds||[]).filter(ib=>(ib.users||[]).length);
      uo.innerHTML=_uibs.length?_uibs.map(ib=>`
        <div style="padding:8px 0;border-bottom:1px solid var(--border);">
          <strong>${esc(ib.tag)}</strong> ${protoTag(ib.type)}
          <span style="color:var(--sub);font-size:12px;margin-left:8px;">端口 ${esc(ib.port)}${ib.security==='reality'?' · Reality':''}</span>
          <div style="margin-top:4px;display:flex;flex-direction:column;gap:4px;">
            ${ib.users.map(u=>`<div><span>${esc(u.name)}</span> <code class="credCell" data-cred="${esc(u.credential)}" title="点击复制完整凭据">${esc(maskCred(u.credential))}</code> <button class="b-sec" data-act="toggle-cred">显示</button></div>`).join('')}
          </div>
        </div>`).join(''):'<div class="empty-state"><svg width="36" height="36" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="8" r="4"/><path d="M4 21c0-4 3.6-6.5 8-6.5s8 2.5 8 6.5"/></svg><div class="empty-title">暂无用户</div><div>先在上方新增一个用户，会同步到全部协议节点。</div><button class="b-pri" data-act="focus-add-user">去新增用户</button></div>';
    }
    // F6：中继入站下拉 + 中继列表
    const rlSel=document.getElementById('rlInbound');
    const curRl=rlSel.value;
    rlSel.innerHTML=(d.inbounds||[]).map(ib=>`<option value="${esc(ib.tag)}">${esc(ib.tag)}</option>`).join('');
    if(curRl&&[...rlSel.options].some(o=>o.value===curRl))rlSel.value=curRl;
    const rlBox=document.getElementById('relayList');
    const relays=d.relays||[];
    // 第六批⑥：删节点确认框要提示引用该节点的中继，refresh 时把中继列表存到 window 供 delNode 用
    window._relays=relays;
    rlBox.innerHTML=relays.length?relays.map(rl=>`
      <div style="display:flex;gap:10px;align-items:center;flex-wrap:wrap;padding:8px 0;border-bottom:1px solid var(--border);font-size:13px;">
        <strong>relay-${esc(rl.tag)}</strong>
        <span class="tag ${rl.enabled?'tag-ok':'tag-warn'}">${rl.enabled?'启用中':'已停用'}</span>
        <span style="color:var(--sub);">${esc(rl.proto)} ${esc(rl.server)}:${esc(rl.port)} → 入站 ${esc(rl.inbound)}</span>
        <button class="b-sec" data-act="toggle-relay" data-tag="${esc(rl.tag)}" data-enabled="${rl.enabled?'false':'true'}">${rl.enabled?'停用':'启用'}</button>
        <button class="b-del" data-act="del-relay" data-tag="${esc(rl.tag)}">删除中继</button>
      </div>`).join(''):'<span style="color:var(--sub);">暂无中继。填表添加后，指定入站的流量会经该中继出站（单跳）。</span>';
    // F1：订阅分发区
    renderSub(d);
    // F5：流量定时刷新（只起一个定时器）
    if(!window._trafficTimer){refreshTraffic();window._trafficTimer=setInterval(refreshTraffic,5000);}

    allUris=[];
    const box=document.getElementById('ibList');
    box.innerHTML='';
    if(!d.inbounds.length){
      box.innerHTML='<div class="card"><div class="empty-state"><svg width="40" height="40" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"><path d="M21 16V8a2 2 0 0 0-1-1.73l-7-4a2 2 0 0 0-2 0l-7 4A2 2 0 0 0 3 8v8a2 2 0 0 0 1 1.73l7 4a2 2 0 0 0 2 0l7-4A2 2 0 0 0 21 16z"/><path d="M3.3 7 12 12l8.7-5M12 22V12"/></svg><div class="empty-title">还没有任何节点</div><div>零基础新手直接一键部署 Reality，3 秒生成免域名抗封锁节点。</div><button class="b-pri" data-act="quick-create" data-proto="reality">去一键部署 Reality</button></div></div>';
      return;
    }
    d.inbounds.forEach(ib=>{
      ib.users.forEach(u=>{if(u.uri)allUris.push(u.uri);});
      const speedTxt=(ib.up_mbps||ib.down_mbps)?` | 速率档: ↑${ib.up_mbps}M / ↓${ib.down_mbps}M`:'';
      const fwProto=(ib.type==='hysteria2'||ib.type==='tuic')?'UDP':'TCP';
      // 第四批②：“安全”改标为 TLS 状态；none 只是 TLS 状态，协议本身仍可能加密
      //（SS2022 自带 2022-blake3 加密），避免误解为完全没加密。
      const tlsTxt=ib.security==='reality'?'Reality':ib.security==='tls'?'启用':'无';
      const tlsNote=ib.security==='none'&&ib.type==='shadowsocks'?((ib.method||'').indexOf('2022-blake3')===0?'（SS2022 自带 2022-blake3 加密，非明文）':'（SS 经典自带 aes-128-gcm 加密，非明文）'):(ib.security==='none'&&ib.type==='shadowtls'?'（ShadowTLS 外层加密，非明文）':'');
      // 节点管理：启用/停用、流量上限、备注、到期、单节点流量（meta 缺失时按默认处理）
      const meta=ib.meta||{};
      const enabled=meta.enabled!==false;
      const autoDis=meta.auto_disabled||'';
      const statusTag=enabled?'<span class="tag tag-ok">启用中</span>':(autoDis==='quota'?'<span class="tag tag-err">流量已用完</span>':(autoDis==='expired'?'<span class="tag tag-err">已到期</span>':'<span class="tag tag-warn">已停用</span>'));
      const traf=ib.traffic||null;
      const trafTxt=traf?('上行 '+fmtBytes(traf.up)+' / 下行 '+fmtBytes(traf.down)):'-';
      const usedBytes=(traf?traf.up:0)+(traf?traf.down:0);
      const quotaTxt=(meta.quota_bytes>0)?(fmtBytes(meta.quota_bytes)+'（已用 '+fmtBytes(usedBytes)+'）'):'不限';
      const quotaPct=(meta.quota_bytes>0)?Math.min(100,Math.round(usedBytes/meta.quota_bytes*100)):0;
      const pc=protoColor(ib.type);
      const rows=ib.users.length?ib.users.map(u=>`
        <tr>
          <td><strong>${esc(u.name)}</strong></td>
          <td><code class="credCell" data-cred="${esc(u.credential)}" title="点击复制完整凭据">${esc(maskCred(u.credential))}</code>
            <button class="b-sec" data-act="toggle-cred" style="margin-left:6px;">显示</button></td>
          <td>
            ${u.uri?`<button class="b-sec" data-act="copy-uri" data-uri="${esc(u.uri)}">复制节点链接</button>`:'-'}
            <button class="b-del" style="margin-left:6px;" data-act="del-user" data-prefix="${esc(u.prefix)}" data-cred="${esc(u.credential)}">删除用户</button>
          </td>
        </tr>`).join(''):'<tr><td colspan="3"><div style="display:flex;gap:10px;align-items:center;flex-wrap:wrap;color:var(--sub);font-size:13px;"><span>暂无用户</span><button class="b-sec" data-act="focus-add-user" data-tag="${esc(ib.tag)}">＋ 加用户</button><span>或从用户管理页同步添加</span></div></td></tr>';
      const el=document.createElement('div');
      el.className='card';
      if(!enabled)el.style.opacity='0.55';
      el.innerHTML=`
        <div class="proto-bar" style="background:${pc}"></div>
        <div class="flex node-head">
          <div>
            ${protoTag(ib.type)}
            <strong style="margin-left:8px;font-size:16px;">${esc(ib.tag)}</strong>
            <span class="dot ${enabled?'dot-ok':'dot-err'}"></span>${statusTag}
            <span style="color:var(--sub);font-size:12px;margin-left:10px;">云安全组需放行: <strong>${fwProto} ${ib.port}</strong> | TLS: ${tlsTxt}${tlsNote} ${ib.sni?'('+esc(ib.sni)+')':''}${speedTxt}</span>
          </div>
          <div class="node-btns" style="display:flex;gap:8px;">
            <button class="b-sec" data-act="focus-add-user" data-tag="${esc(ib.tag)}">＋ 加用户</button>
            <button class="b-sec" data-act="open-edit" data-file="${esc(ib.file)}" data-tag="${esc(ib.tag)}" data-type="${esc(ib.type)}" data-port="${esc(ib.port)}" data-sni="${esc(ib.sni||'')}" data-path="${esc(ib.ws_path||'')}" data-up="${esc(ib.up_mbps||'')}" data-down="${esc(ib.down_mbps||'')}" data-note="${esc(meta.note||'')}" data-quota="${esc(meta.quota_bytes||'')}" data-expires="${esc(meta.expires||'')}">编辑节点</button>
            ${enabled?`<button class="b-sec" data-act="toggle-node" data-file="${esc(ib.file)}" data-tag="${esc(ib.tag)}" data-enabled="false">停用</button>`:`<button class="b-ok" data-act="toggle-node" data-file="${esc(ib.file)}" data-tag="${esc(ib.tag)}" data-enabled="true">启用</button>`}
            <button class="b-sec" style="color:var(--err);" data-act="del-node" data-file="${esc(ib.file)}" data-tag="${esc(ib.tag)}">删除此协议节点</button>
          </div>
        </div>
        <div style="font-size:12px;color:var(--sub);margin-top:8px;line-height:1.8;">
          ${meta.note?('备注：'+esc(meta.note)+' · '):''}流量上限：${quotaTxt} · 到期：${meta.expires?esc(meta.expires):'不过期'} · 累计流量：<span data-traffic-for="${esc(ib.tag)}">${trafTxt}</span>
        </div>
        ${meta.quota_bytes>0?`<div class="quota-bar" title="已用 ${fmtBytes(usedBytes)} / 上限 ${fmtBytes(meta.quota_bytes)}"><div class="quota-fill" style="width:${quotaPct}%;background:${pc}"></div></div>`:''}
        <div class="table-wrap"><table>
          <thead><tr><th>用户名称</th><th>UUID / 密码</th><th style="width:220px;">操作</th></tr></thead>
          <tbody>${rows}</tbody>
        </table></div>`;
      box.appendChild(el);
    });
  }catch(e){
    // 兜底（T20261129-032 空白页）：dashboard 请求失败时也显示登录框，绝不能两个框都藏着。
    // 401 时 req() 已显示过登录框，这里重复设置无害；网络故障/500/非 JSON 时靠这里兜底。
    // 加载提示同样要藏起来，否则登录框和“正在加载…”会同时出现。
    document.getElementById('loadingBox').classList.add('hidden');
    document.getElementById('mainBox').classList.add('hidden');
    document.getElementById('loginBox').classList.remove('hidden');
    // 第四批③：401 是未登录的预期响应，只显示登录框、不弹 toast；
    // 只有网络错误/500/非 JSON 等真正加载失败时才提示。
    if(e.message!=='401'){msg('面板加载失败，请刷新重试（'+(e.message||'网络异常')+'）');}
  }
}
async function addGlobalUser(){
  const name=document.getElementById('gName').value.trim();
  const uuid=document.getElementById('gUuid').value.trim();
  const scope=document.getElementById('gScope').value;
  if(!name)return msg('请先填写新用户名（如 phone）');
  const r=await req('/api/users/add',{method:'POST',body:JSON.stringify({name,uuid,scope})});
  msg(r.message||r.error);
  if(r.ok){document.getElementById('gName').value='';document.getElementById('gUuid').value='';refresh();}
}
async function rotateUser(){
  const name=document.getElementById('gName').value.trim();
  const scope=document.getElementById('gScope').value;
  if(!name)return msg('请先填写要轮换密钥的用户名（如 phone）');
  // 第六批⑦-2：scope 非 all 时在协议名前加空格（“在Reality_Vision”→“在 Reality_Vision”）
  // 第六批⑧-1：scope=all 是多协议同时轮换，确认框追加提醒（指引说“不要多个协议同时轮换”）
  const _scopeTxt=scope==='all'?'全部协议':' '+scope;
  const _multiWarn=scope==='all'?'注意：这是多协议同时轮换，该用户在全部协议上的旧链接会同时失效；若只想轮换单个协议，请先在上方把作用范围改成对应协议。':'';
  if(!confirm('确定为用户 ['+name+'] 在'+_scopeTxt+'轮换密钥吗？'+_multiWarn+'影响：旧链接立即失效，该用户在所选范围内的节点上会断线。恢复：轮换前请先确认客户端已更新到最新订阅；轮换后在节点列表或订阅页复制该用户的新链接重新导入；旧密钥无法找回。'))return;
  const r=await req('/api/users/rotate',{method:'POST',body:JSON.stringify({prefix:name,scope})});
  msg(r.message||r.error);
  if(r.ok)refresh();
}
async function delUser(prefix,credential){
  if(!confirm('确认从'+(document.getElementById('gScope').value==='all'?'所有节点':document.getElementById('gScope').value)+'中同步删除用户 ['+prefix+'] 吗？影响：该用户在所选范围内的全部节点上立即断线，其链接失效，且删除不可撤销。恢复：删错了用相同用户名重新新增即可（会生成新凭据，需重新发订阅）。'))return;
  const r=await req('/api/users/delete',{method:'POST',body:JSON.stringify({prefix,credential,scope:document.getElementById('gScope').value})});
  msg(r.message||r.error);
  if(r.ok)refresh();
}
function fmtBytes(n){
  n=Number(n)||0;
  if(n<1024)return n+' B';
  if(n<1024*1024)return (n/1024).toFixed(1)+' KB';
  if(n<1024*1024*1024)return (n/1024/1024).toFixed(2)+' MB';
  return (n/1024/1024/1024).toFixed(2)+' GB';
}
function fmtRate(n){
  n=Number(n)||0;
  if(n<1024)return n+' B/s';
  if(n<1024*1024)return (n/1024).toFixed(1)+' KB/s';
  return (n/1024/1024).toFixed(2)+' MB/s';
}
// 流量统计周期（今日/本周/本月/总计/自定义起始日），默认今日；5 秒轮询每次都按当前周期取数
window._trafficRange={range:'day',from:''};
function setTrafficRange(range){
  const fromEl=document.getElementById('rangeFrom');
  if(range==='custom'){
    fromEl.classList.remove('hidden');
    if(!fromEl.value){
      const _t=new Date();
      fromEl.value=_t.getFullYear()+'-'+String(_t.getMonth()+1).padStart(2,'0')+'-'+String(_t.getDate()).padStart(2,'0');
    }
    window._trafficRange={range:'custom',from:fromEl.value};
  }else{
    fromEl.classList.add('hidden');
    window._trafficRange={range:range,from:''};
  }
  document.querySelectorAll('.range-btn').forEach(b=>b.classList.toggle('active',b.dataset.range===range));
  refreshTraffic();
}
async function clearTraffic(){
  if(!confirm('确定清空流量累计记录吗？会清掉当日/当月/总计和按日账本（周期统计用的 365 天账本）以及分入站累计，全部归零；只清面板的累计记录，不影响实时速率和 sing-box 核心计数。清空后不可恢复。'))return;
  const r=await req('/api/traffic/clear',{method:'POST'});
  msg(r.message||r.error);
  if(r.ok)refreshTraffic();
}
function fmtSyncTime(ts){
  // 总监 P1-1：最近一次成功同步的时间戳（epoch 秒 → 本地时间），无记录显示 '-'
  if(!ts)return '-';
  return new Date(ts*1000).toLocaleString();
}
// P1-6：订阅 token 有效期状态（默认 90 天）：创建时间 + 剩余天数，≤7 天警告、过期红色
// 轮换开关：rotateEnabled===false 时不过期，只显示创建时间，不倒计时、不警告
function subTokenStatus(created,daysLeft,rotateEnabled,ttlDays){
  if(!created)return '<span style="color:var(--sub);">订阅 token 创建时间：未知（下次轮换后开始计时）</span>';
  const when=fmtSyncTime(created);
  const ttl=(ttlDays&&ttlDays>0)?ttlDays:90;
  if(rotateEnabled===false)return '<span style="color:var(--sub);">订阅 token 创建于 '+esc(when)+'，轮换已关闭（不过期，订阅链接一直有效）</span>';
  if(daysLeft===null||daysLeft===undefined)return '<span style="color:var(--sub);">订阅 token 创建于 '+esc(when)+'，有效期未知</span>';
  if(daysLeft<0)return '<span class="pill pill-err">订阅 token 已过期 '+(-daysLeft)+' 天，请点“重置 token”重新生成</span>';
  if(daysLeft<=7)return '<span class="pill pill-warn">订阅 token 创建于 '+esc(when)+'，剩余 '+daysLeft+' 天（'+ttl+' 天有效期），即将到期请及时重置</span>';
  return '<span style="color:var(--sub);">订阅 token 创建于 '+esc(when)+'，剩余 '+daysLeft+' 天（'+ttl+' 天有效期）</span>';
}
// 总监 P1-1：clash_api 断开时按原因给诊断引导（后端 /api/traffic 已回 reason）
const _CLASH_DIAG={
  down:'诊断：sing-box 未运行或未监听 9090。检查 00_base.json 的 experimental.clash_api 是否开启（端口 9090），或点仪表盘「重启服务」重建配置。',
  auth:'诊断：面板密钥与 sing-box 配置的 clash_api secret 不一致。点仪表盘「重启服务」重建 sing-box 配置后重试。',
  http:'诊断：clash_api 请求异常，检查 sing-box 状态（systemctl status sing-box）后重试。',
  other:'诊断：检查 sing-box 状态（systemctl status sing-box）后重试。'
};
async function refreshTraffic(){
  const _setClash=txt=>{const _v=document.getElementById('vClash');if(_v)_v.innerHTML=txt==='已连接'?'<span class="pill pill-ok">已连接</span>':txt==='未连接'?'<span class="pill pill-err">未连接</span>':'<span class="pill pill-mut">'+esc(txt)+'</span>';};
  try{
    const _rg=window._trafficRange||{range:'day',from:''};
    let _url='/api/traffic?range='+encodeURIComponent(_rg.range);
    if(_rg.range==='custom'&&_rg.from)_url+='&from='+encodeURIComponent(_rg.from);
    const d=await req(_url);
    const _sync=document.getElementById('trafficSync');
    const _diag=document.getElementById('trafficDiag');
    if(_sync)_sync.textContent='最近一次成功同步：'+fmtSyncTime(d.last_ok);
    if(!d.available){
      document.getElementById('trafficNote').textContent='clash_api 不可用：'+(d.error||'未连接');
      _setClash('未连接');
      if(_diag){_diag.textContent=_CLASH_DIAG[d.reason]||_CLASH_DIAG.other;_diag.classList.remove('hidden');}
      document.getElementById('tUp').textContent='-';
      document.getElementById('tDown').textContent='-';
      document.getElementById('tConn').textContent='-';
      document.getElementById('tDay').textContent='-';
      document.getElementById('tMonth').textContent='-';
      document.getElementById('tTotal').textContent='-';
      document.getElementById('tRange').textContent='-';
      document.getElementById('tByInbound').textContent='';
      // clash_api 不可用时也要画流量图（无数据时显示“暂无流量数据”空态，不能一直空白）
      window._trafficDays=d.days||{};
      window._trafficDay={up:0,down:0};
      drawTrafficChart();
      return;
    }
    document.getElementById('trafficNote').textContent='clash_api 已连接（127.0.0.1:9090）';
    _setClash('已连接');
    if(_diag)_diag.classList.add('hidden');
    document.getElementById('tUp').textContent=fmtRate(d.up);
    document.getElementById('tDown').textContent=fmtRate(d.down);
    document.getElementById('tConn').textContent=d.connections;
    document.getElementById('tDay').textContent=fmtBytes(d.day_up)+' / '+fmtBytes(d.day_down);
    document.getElementById('tMonth').textContent=fmtBytes(d.month_up)+' / '+fmtBytes(d.month_down);
    document.getElementById('tTotal').textContent=fmtBytes(d.total_up)+' / '+fmtBytes(d.total_down);
    // 周期累计（按所选周期刷新；实时速率、连接数、分入站累计不受周期影响）
    const _r=d.range||{range:'day',from:null,to:null,up:d.day_up,down:d.day_down};
    const _rk={day:'周期累计（今日）',week:'周期累计（本周）',month:'周期累计（本月）',total:'周期累计（总计）',custom:'周期累计（自 '+(_r.from||'')+' 起）'}[_r.range]||'周期累计';
    document.getElementById('tRangeK').textContent=_rk;
    document.getElementById('tRange').textContent=fmtBytes(_r.up)+' / '+fmtBytes(_r.down);
    const rows=Object.entries(d.by_inbound||{}).map(([k,v])=>esc(k)+'：上行 '+fmtBytes(v.up)+' / 下行 '+fmtBytes(v.down)).join('<br>');
    document.getElementById('tByInbound').innerHTML=rows?('按入站累计：<br>'+rows):'暂无分入站累计（有连接产生流量后显示）';
    // UI 创新：指挥台实时速率 + 流量图数据（只读账本，统计逻辑不动）
    const _hr=document.getElementById('heroRate');
    if(_hr)_hr.textContent=fmtRate(d.up)+' / '+fmtRate(d.down);
    window._trafficDays=d.days||{};
    window._trafficDay={up:d.day_up||0,down:d.day_down||0};
    drawTrafficChart();
    // 节点列表每行的累计流量也随 5 秒轮询刷新（无数据时不动）
    document.querySelectorAll('[data-traffic-for]').forEach(el=>{
      const _v=(d.by_inbound||{})[el.dataset.trafficFor];
      if(_v)el.textContent='上行 '+fmtBytes(_v.up)+' / 下行 '+fmtBytes(_v.down);
    });
  }catch(e){
    // 总监 P1-1：以前这里静默吞掉请求失败，用户只看到旧数。改为明示 + 可重试。
    document.getElementById('trafficNote').textContent='流量接口请求失败（网络错误），请点「重试连接」';
    const _v=document.getElementById('vClash');if(_v)_v.innerHTML='<span class="pill pill-mut">未知</span>';
    const _diag=document.getElementById('trafficDiag');
    if(_diag){_diag.textContent='诊断：面板到流量接口的请求失败，可能是面板正在重启或网络中断；等几秒后点「重试连接」。';_diag.classList.remove('hidden');}
    // 请求失败也要画流量图（账本数据不动，无数据时显示空态）
    drawTrafficChart();
  }
}
// UI 创新：流量趋势图（canvas 折线，上行天蓝 / 下行绿；窗口跟随周期按钮，默认近 30 天）
function drawTrafficChart(){
  const cv=document.getElementById('trafficChart');
  const em=document.getElementById('chartEmpty');
  if(!cv)return;
  const days=window._trafficDays||{};
  const rg=window._trafficRange||{range:'day',from:''};
  // 窗口：默认/今日/本月→30 天，本周→14 天，总计→90 天，自定义→from 起
  let n=30;
  if(rg.range==='week')n=14;
  else if(rg.range==='total')n=90;
  const now=new Date();
  const today=now.getFullYear()+'-'+String(now.getMonth()+1).padStart(2,'0')+'-'+String(now.getDate()).padStart(2,'0');
  let from=null;
  if(rg.range==='custom'&&rg.from)from=rg.from;
  else{const d0=new Date(now.getTime()-(n-1)*86400000);from=d0.getFullYear()+'-'+String(d0.getMonth()+1).padStart(2,'0')+'-'+String(d0.getDate()).padStart(2,'0');}
  // 拼序列：账本 + 今天（当日桶尚未归档，用 day_up/day_down 补）
  const all={...days};
  const td=window._trafficDay||{up:0,down:0};
  if(!all[today])all[today]={up:td.up,down:td.down};
  const keys=Object.keys(all).filter(k=>k>=from&&k<=today).sort();
  const lbl=document.getElementById('chartRangeLbl');
  if(lbl)lbl.textContent=rg.range==='custom'?('自 '+from+' 起'):('近 '+keys.length+' 天');
  const ups=keys.map(k=>all[k].up||0), downs=keys.map(k=>all[k].down||0);
  const maxV=Math.max(1,...ups,...downs);
  const hasData=ups.some(v=>v>0)||downs.some(v=>v>0);
  if(em)em.classList.toggle('hidden',hasData);
  // 3 个小毛病 #3（附带）：先按有无数据定显隐、再量宽——原来先量宽（display:none 时宽为 0
  // 直接 return），空态一旦出现、有流量后也画不回来；现在有数据先 display:block 再量宽
  if(!hasData){cv.style.display='none';return;}
  cv.style.display='block';
  // 流量页隐藏时 canvas 宽为 0，等切到流量页后由 5 秒轮询重画
  const w=cv.clientWidth;
  if(!w)return;
  const dpr=window.devicePixelRatio||1;
  const H=180;
  cv.width=w*dpr;cv.height=H*dpr;
  const ctx=cv.getContext('2d');
  ctx.scale(dpr,dpr);
  ctx.clearRect(0,0,w,H);
  const L=8,R=8,T=10,B=18, iw=w-L-R, ih=H-T-B;
  const X=i=>keys.length>1?L+iw*i/(keys.length-1):L+iw/2;
  const Y=v=>T+ih*(1-v/maxV);
  ctx.strokeStyle='rgba(195,206,222,.14)';ctx.lineWidth=1;
  ctx.fillStyle='#c3cede';ctx.font='10px sans-serif';ctx.textAlign='left';
  [0.5,1].forEach(f=>{const y=T+ih*(1-f);ctx.beginPath();ctx.moveTo(L,y);ctx.lineTo(w-R,y);ctx.stroke();});
  ctx.fillText(fmtBytes(maxV),L+2,T+9);
  // 3 个小毛病 #3：横轴首/末标签居中画在 x=8 / x=w-8，半个字宽（约 13px）超出画布被裁，
  // “12-01”显示成“12-0”。首标签左对齐、末标签右对齐、中间居中，文字全在画布内
  const xi=[0,Math.floor((keys.length-1)/2),keys.length-1].filter((v,i,a)=>a.indexOf(v)===i);
  xi.forEach(i=>{
    let x=X(i), al='center';
    if(keys.length>1&&i===0){al='left';x=L;}
    else if(keys.length>1&&i===keys.length-1){al='right';x=w-R;}
    ctx.textAlign=al;ctx.fillText(keys[i].slice(5),x,H-5);
  });
  const line=(vals,color)=>{ctx.beginPath();vals.forEach((v,i)=>{const x=X(i),y=Y(v);i?ctx.lineTo(x,y):ctx.moveTo(x,y);});ctx.strokeStyle=color;ctx.lineWidth=2;ctx.stroke();ctx.lineTo(X(vals.length-1),T+ih);ctx.lineTo(X(0),T+ih);ctx.closePath();ctx.fillStyle=color+'22';ctx.fill();};
  line(downs,'#22c55e');
  line(ups,'#38bdf8');
}
function maskSubUrl(url){
  // 总监 P2-2：订阅链接默认遮挡 token，首尾各留 6 位，其余打码；复制仍是完整链接
  url=String(url);
  const i=url.indexOf('/sub/');
  if(i<0)return '••••••••';
  const pre=url.slice(0,i+5);
  const rest=url.slice(i+5);
  const q=rest.indexOf('?');
  const tok=q<0?rest:rest.slice(0,q);
  const suf=q<0?'':rest.slice(q);
  if(tok.length<=12)return pre+tok.slice(0,6)+'…'+suf;
  return pre+tok.slice(0,6)+'…'+tok.slice(-6)+suf;
}
async function loadSubQr(el){
  // 二维码按需加载：优先用 dashboard 下发的 SVG（免单独请求，生产环境曾因单独拉取失败全挂）；
  // 下发的没有再调 /api/sub/qr 兜底，失败显示真实原因
  const pre=(window._preQr||{})[el.dataset.key];
  if(pre){el.innerHTML=pre;const svg=el.querySelector('svg');if(svg){svg.setAttribute('width','152');svg.setAttribute('height','152');}return;}
  try{
    const r=await req('/api/sub/qr?data='+encodeURIComponent(el.dataset.url));
    if(r.ok&&r.svg){el.innerHTML=r.svg;el.querySelector('svg').setAttribute('width','152');el.querySelector('svg').setAttribute('height','152');}
    else{el.innerHTML='<span style="color:#ef4444;font-size:12px;">二维码生成失败'+(r.error?'：'+esc(r.error):'')+'</span>';}
  }catch(e){el.innerHTML='<span style="color:#ef4444;font-size:12px;">二维码加载失败：'+esc(e.message||'网络异常')+'</span>';}
}
async function renderSub(d){
  const box=document.getElementById('subList');
  if(!d.subscription||!d.subscription.urls){box.innerHTML='<span style="color:var(--sub);">订阅未就绪</span>';return;}
  // 二维码“已隐藏”深色占位（淡淡的二维码轮廓图标 + 文字，不再是白底空盒子）；初始渲染与隐藏回填共用
  const QR_HIDDEN='<div class="qr-hidden"><svg width="44" height="44" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round"><rect x="3" y="3" width="7" height="7" rx="1"/><rect x="14" y="3" width="7" height="7" rx="1"/><rect x="3" y="14" width="7" height="7" rx="1"/><path d="M14 14h3v3h-3zM20 14v.01M14 20v.01M20 20v.01"/></svg><span>二维码已隐藏</span><span>点击“显示”查看</span></div>';
  window._qrHidden=QR_HIDDEN;
  // CUE §2（老板确认）：订阅链接用当前访问地址（location.origin+BASE_PATH），
  // 经域名访问就是域名 URL（证书可信），经 IP:2012 访问就是直连 URL；不再优先拼公网 IP
  const origin=location.origin;
  const defs=[
    {key:'plain',label:'通用订阅（Base64 聚合，v2rayN / Shadowrocket 等直接导入）'},
    {key:'sing_box',label:'sing-box 原生 JSON（sing-box 1.10+ 客户端直接导入）'},
    {key:'mihomo',label:'Mihomo / Clash YAML（Clash / Mihomo 客户端导入）'},
  ];
  // CUE §4：订阅链接与二维码默认遮挡，按需揭示；复制按钮照常复制完整链接
  window._preQr=d.subscription.qr||{};
  // P1-6：订阅 token 有效期状态置于三种格式上方；轮换开关与有效期控件回填当前值
  const _tokStatus='<div style="margin-bottom:12px;">'+subTokenStatus(d.subscription.token_created,d.subscription.token_days_left,d.subscription.token_rotate_enabled,d.subscription.token_ttl_days)+'</div>';
  const _chk=document.getElementById('subRotateChk');
  if(_chk)_chk.checked=d.subscription.token_rotate_enabled!==false;
  const _ttl=document.getElementById('subTtlIn');
  if(_ttl)_ttl.value=d.subscription.token_ttl_days||90;
  box.innerHTML=_tokStatus+defs.map(df=>{
    const url=origin+BASE_PATH+d.subscription.urls[df.key];
    return `<div class="subBlock" data-key="${df.key}" style="margin-bottom:14px;">
      <div style="font-size:13px;margin-bottom:6px;">${esc(df.label)}</div>
      <div style="display:flex;gap:8px;align-items:flex-start;flex-wrap:wrap;">
        <code class="subUrl" data-url="${esc(url)}" style="flex:1;min-width:0;" title="点击复制完整订阅链接">${esc(maskSubUrl(url))}</code>
        <button class="b-sec" data-act="toggle-sub">显示</button>
        <button class="b-sec" data-act="copy-sub" data-url="${esc(url)}">复制链接</button>
      </div>
      <div class="qrBox" data-key="${df.key}" data-url="${esc(url)}" style="margin-top:8px;background:#0f172a;border:1px dashed var(--border);padding:8px;border-radius:8px;width:168px;height:168px;display:flex;align-items:center;justify-content:center;">${QR_HIDDEN}</div>
    </div>`;
  }).join('');
}
async function rotateSub(){
  if(!confirm('确定重置订阅 token 吗？影响：旧的三个订阅链接立即失效，所有客户端需重新扫码/导入。恢复：重置后在订阅管理页复制新的三个链接/二维码重新发给客户端；旧 token 无法找回，旧链接永久失效。'))return;
  const r=await req('/api/sub/rotate',{method:'POST'});
  msg(r.message||r.error);
  if(r.ok){refresh();loadSettings();}
}
async function saveSubTokenSettings(){
  const chk=document.getElementById('subRotateChk');
  const ttlEl=document.getElementById('subTtlIn');
  const ttl=parseInt(((ttlEl&&ttlEl.value)||'').trim(),10);
  if(!ttl||ttl<1||ttl>3650)return msg('有效期须为 1~3650 天的整数');
  const r=await req('/api/settings/sub_token',{method:'POST',body:JSON.stringify({rotate_enabled:!!(chk&&chk.checked),ttl_days:ttl})});
  msg(r.message||r.error);
  if(r.ok){refresh();loadSettings();}
}
async function addRelay(){
  const body={
    tag:document.getElementById('rlTag').value.trim(),
    proto:document.getElementById('rlProto').value,
    server:document.getElementById('rlServer').value.trim(),
    port:document.getElementById('rlPort').value.trim(),
    credential:document.getElementById('rlCred').value.trim(),
    inbound:document.getElementById('rlInbound').value,
    sni:document.getElementById('rlSni').value.trim(),
    pbk:document.getElementById('rlPbk').value.trim(),
    sid:document.getElementById('rlSid').value.trim(),
  };
  if(!body.tag||!body.server||!body.port||!body.credential||!body.inbound)return msg('请完整填写中继名、协议、服务器、端口、凭据与入站');
  const r=await req('/api/relay/add',{method:'POST',body:JSON.stringify(body)});
  msg(r.message||r.error);
  if(r.ok){document.getElementById('rlTag').value='';document.getElementById('rlCred').value='';refresh();}
}
async function delRelay(tag){
  if(!confirm('确定删除中继 relay-'+tag+' 吗？影响：对应入站恢复直连，不再经落地机出站。恢复：删错了按原参数（服务器、端口、凭据）在中继页重新添加即可；确认前请记下该中继的参数。'))return;
  const r=await req('/api/relay/delete',{method:'POST',body:JSON.stringify({tag})});
  msg(r.message||r.error);
  if(r.ok)refresh();
}
async function toggleRelay(tag,enabled){
  // 第六批⑧：开关中继是高风险操作，加确认框（影响对象、断连影响、回退方法）
  const _act=enabled?'启用':'停用';
  const _eff=enabled?'对应入站的流量立即改经落地机出站，原直连断开、按新路径重连。':'对应入站立即恢复直连，不再经落地机出站，现有连接会断开重连。';
  const _back=enabled?'点一下“停用”即可恢复直连。':'点一下“启用”即可恢复中继。';
  if(!confirm('确定'+_act+'中继 relay-'+tag+' 吗？影响：'+_eff+'恢复：'+_back))return;
  const r=await req('/api/relay/toggle',{method:'POST',body:JSON.stringify({tag,enabled})});
  msg(r.message||r.error);
  if(r.ok)refresh();
}
let _editFile='';
let _editOrig={note:'',quota_bytes:0,expires:''};
function openEdit(file,tag,type,port,sni,up,down,note,quota,expires,path){
  _editFile=file;
  _editOrig={note:note||'',quota_bytes:Number(quota)||0,expires:expires||''};
  document.getElementById('editTitle').textContent='编辑节点 ['+tag+'] ('+type+')';
  document.getElementById('ePort').value=port&&port!=='-'?port:'';
  document.getElementById('eSni').value=sni||'';
  document.getElementById('ePath').value=path||'';
  // 第三批：WS 路径字段只在 VLESS-WS 节点显示（path 非空即 WS 节点）
  document.getElementById('ePath').closest('.fld').style.display=path?'':'none';
  document.getElementById('eDown').value=down||'';
  document.getElementById('eUp').value=up||'';
  document.getElementById('ePwd').value='';
  document.getElementById('eNote').value=note||'';
  // 流量上限回填：≥1GB 用 GB，否则 ≥1MB 用 MB，否则留空（不限）
  const qb=Number(quota)||0;
  let qv='',qu='1073741824';
  if(qb>=1073741824){const v=qb/1073741824;qv=Number.isInteger(v)?String(v):v.toFixed(2);qu='1073741824';}
  else if(qb>=1048576){const v=qb/1048576;qv=Number.isInteger(v)?String(v):v.toFixed(2);qu='1048576';}
  document.getElementById('eQuota').value=qv;
  document.getElementById('eQuotaUnit').value=qu;
  document.getElementById('eExpires').value=expires||'';
  // 第四批⑤：HY2 带宽字段连 label 一起藏（只藏 input 会残留两行空标签）
  document.getElementById('eDown').closest('.fld').style.display=type==='hysteria2'?'':'none';
  document.getElementById('eUp').closest('.fld').style.display=type==='hysteria2'?'':'none';
  showPage('nodes');showSub('nodes-list');
  document.getElementById('editBox').classList.remove('hidden');
  document.getElementById('editBox').scrollIntoView({behavior:'smooth',block:'center'});
}
function closeEdit(){document.getElementById('editBox').classList.add('hidden');_editFile='';}
async function submitEdit(){
  if(!_editFile)return;
  const fields={};
  const port=document.getElementById('ePort').value.trim();
  const sni=document.getElementById('eSni').value.trim();
  const path=document.getElementById('ePath').value.trim();
  const down=document.getElementById('eDown').value.trim();
  const up=document.getElementById('eUp').value.trim();
  const pwd=document.getElementById('ePwd').value.trim();
  if(port)fields.port=port;
  if(sni)fields.sni=sni;
  if(path)fields.path=path;
  if(down)fields.down_mbps=down;
  if(up)fields.up_mbps=up;
  if(pwd)fields.password=pwd;
  // 元数据字段（备注/上限/到期）：与打开时的原值比对，变了才提交（含清空为不限/不过期）
  const note=document.getElementById('eNote').value;
  const quotaVal=document.getElementById('eQuota').value.trim();
  const quotaUnit=document.getElementById('eQuotaUnit').value;
  const expires=document.getElementById('eExpires').value;
  if(note!==_editOrig.note)fields.note=note;
  if(quotaVal!==''){
    const qn=parseFloat(quotaVal);
    if(isNaN(qn)||qn<0)return msg('流量上限须为 ≥0 的数字（0=不限）');
    const qb=Math.round(qn*Number(quotaUnit));
    if(qb!==_editOrig.quota_bytes)fields.quota_bytes=qb;
  }
  if(expires!==_editOrig.expires)fields.expires=expires;
  if(!Object.keys(fields).length)return msg('没有要改的字段');
  // 第六批⑧：改节点是高风险操作，加确认框（影响对象、断连影响、回退方法）
  const _chg=[];
  if(port)_chg.push('端口改为 '+port);
  if(sni)_chg.push('SNI 改为 '+sni);
  if(down)_chg.push('下行带宽改为 '+down);
  if(up)_chg.push('上行带宽改为 '+up);
  if(pwd)_chg.push('密码改为新值（旧密码立即失效）');
  if('note' in fields)_chg.push('备注改为“'+fields.note+'”');
  if('quota_bytes' in fields)_chg.push('流量上限改为 '+(fields.quota_bytes===0?'不限':fmtBytes(fields.quota_bytes)));
  if('expires' in fields)_chg.push('到期日改为 '+(fields.expires||'不过期'));
  const _hasCfg=port||sni||down||up||pwd;
  const _impact=_hasCfg?'影响：保存后 sing-box 会重启，节点短暂中断、客户端需重连；改端口后旧端口立即失效，订阅链接里的端口也会变。':'影响：只改备注/上限/到期日，不重启 sing-box，保存后立即生效。';
  if(!confirm('确定保存对节点 ['+_editFile+'] 的修改吗？改动：'+_chg.join('、')+'。'+_impact+'恢复：改错了重新打开编辑框改回来即可；改密码后需在订阅页复制新链接重新发给客户端。'))return;
  const r=await req('/api/node/edit',{method:'POST',body:JSON.stringify({file:_editFile,fields})});
  msg(r.message||r.error);
  if(r.ok){closeEdit();refresh();}
}
async function toggleNode(file,tag,enabled){
  const on=enabled==='true';
  if(!confirm(on?('确定启用节点 ['+tag+'] 吗？启用后该节点重新进入合并配置，客户端可连接。影响：sing-box 会重启，节点短暂中断。'):('确定停用节点 ['+tag+'] 吗？停用后该节点不进合并配置，客户端连不上；分片和用户保留，重新启用即恢复。影响：sing-box 会重启，节点短暂中断。')))return;
  const r=await req('/api/node/toggle',{method:'POST',body:JSON.stringify({file,enabled:on})});
  msg(r.message||r.error);
  if(r.ok)refresh();
}
async function restartSvc(){
  // 第六批⑧：重启服务是高风险操作，加确认框（影响对象、断连影响、回退方法）
  if(!confirm('确定重启 sing-box 服务吗？影响：全部节点短暂中断数秒，客户端自动重连；重启期间订阅链接与面板不受影响。恢复：重启失败时面板会提示，服务仍在跑旧配置，可再次点重启，或 SSH 进服务器执行 systemctl status sing-box 查看。'))return;
  const r=await req('/api/service/restart',{method:'POST'});
  msg(r.message||r.error);
  setTimeout(refresh,800);
}
async function togglePanelMode(){
  const cur = window._panelUseHttps !== false;
  const target = !cur;
  const warn = target
    ? '确定要把面板切换为 HTTPS 加密模式吗？影响：面板将重启，地址会变成 https://服务器IP:'+(window._panelPort||2012)+'/，请用新地址重新打开（浏览器仍显示旧地址时请手动改）。恢复：切完如打不开，SSH 进服务器执行 lgw → 选 1 进面板菜单 → 选 7 切回 HTTP。'
    : '确定要把面板切换为 HTTP 明文模式吗？影响：面板将重启；切换后 ① 面板只监听 127.0.0.1，公网无法直接访问（需 SSH 隧道）；② 登录密码明文传输，公网务必切回 HTTPS；③ 建议用安全组白名单限制来源 IP。恢复：万一切完面板打不开了，SSH 进服务器执行 lgw → 选 1 进面板菜单 → 选 7 切换回 HTTPS；或直接执行 python3 /etc/lgw-box/panel/server.py --port '+(window._panelPort||2012)+' --https --init-only 再 systemctl restart lgw-box-panel。';
  if(!confirm(warn)) return;
  const r=await req('/api/mode/set',{method:'POST',body:JSON.stringify({use_https:target})});
  msg(r.message||r.error);
  if(r.ok){
    const scheme = target?'https':'http';
    const port = window._panelPort||2012;
    setTimeout(()=>{ location.href = scheme+'://'+location.hostname+':'+port+BASE_PATH+'/'; }, 2500);
  }
}
// 多级菜单（T20261129-033 P1）：左侧一级导航 + 页面内二级切换
function showPage(page){
  document.querySelectorAll('#sideMenu .nav[data-page]').forEach(b=>b.classList.toggle('active',b.dataset.page===page));
  document.querySelectorAll('.page').forEach(p=>p.classList.toggle('hidden',p.id!=='page-'+page));
  window._curPage=page;
  if(page==='settings')loadSettings();
  if(page==='traffic')refreshTraffic();
  if(page==='cert')discoverCerts();
}
function showSub(sub){
  const grp=sub.split('-')[0];
  document.querySelectorAll('[data-sub]').forEach(b=>{
    if(b.dataset.sub.split('-')[0]===grp)b.classList.toggle('active',b.dataset.sub===sub);
  });
  document.querySelectorAll('[id^="sub-"]').forEach(d=>{
    if(d.id.slice(4).split('-')[0]===grp)d.classList.toggle('hidden',d.id!=='sub-'+sub);
  });
}
// 设置页数值预取+缓存（3 个小毛病 #1）：原来打开设置页才调接口、先渲染空页再填值，
// 生产上接口往返约 1 秒。改成首页加载时就预取一次填好并缓存；打开设置页直接用缓存
// 秒填、再后台刷新一次，数值一打开就出来、不闪空。
let _settingsCache=null;
function fillSettings(d){
  document.getElementById('setPortCur').textContent=d.port;
  document.getElementById('setPortIn').placeholder='新端口，如 '+d.port;
  document.getElementById('setBbrCur').textContent=(d.bbr_enabled?'BBR（已开启）':(d.bbr_current||'-')+'（未开启）');
  document.getElementById('setModeCur').textContent=d.use_https?'HTTPS 加密':'HTTP 明文（仅本机）';
  document.getElementById('modeBtn2').textContent=d.use_https?'切换为 HTTP':'切换为 HTTPS';
  document.getElementById('setSubTok').textContent=d.sub_token_prefix||'-';
  // P1-6：订阅 token 有效期（带轮换开关与有效期天数）
  document.getElementById('setSubTokInfo').innerHTML=subTokenStatus(d.sub_token_created,d.sub_token_days_left,d.sub_token_rotate_enabled,d.sub_token_ttl_days);
  document.getElementById('setUserCur').textContent=d.username||'admin';
  // 第四批⑦：自定义访问路径回显（未配置显示跟随当前访问地址）
  document.getElementById('setBasePathCur').textContent=d.base_path||'（未配置，跟随当前访问地址）';
  document.getElementById('setBasePathIn').value=d.base_path||'';
}
async function loadSettings(){
  // 有缓存先秒填，再后台刷新；无缓存才等一次接口
  if(_settingsCache){fillSettings(_settingsCache);_refreshSettingsCache();return;}
  try{
    const d=await req('/api/settings/get',{method:'POST'});
    if(!d.ok)return;
    _settingsCache=d;fillSettings(d);
  }catch(e){}
}
async function _refreshSettingsCache(){
  try{
    const d=await req('/api/settings/get',{method:'POST'});
    if(d&&d.ok){_settingsCache=d;fillSettings(d);}
  }catch(e){}
}
async function setBasePath(){
  const v=document.getElementById('setBasePathIn').value.trim();
  const show=v||'（清除，跟随当前访问地址）';
  // M8：访问路径不是访问控制——改路径只是换地址，不能当“隐藏入口”用；文案不再暗示它能防未授权访问
  if(!confirm('确定把面板访问路径改为 '+show+' 吗？影响：面板地址换成新路径，须用新路径重新打开面板；注意：访问路径只是地址前缀、不是访问控制，未登录仍需登录才能进面板。节点与订阅不受影响。恢复：改错了直连 http(s)://服务器IP:端口/ 打开面板，在设置页把路径改回或清空。'))return;
  const r=await req('/api/settings/base_path',{method:'POST',body:JSON.stringify({base_path:v})});
  msg(r.message||r.error);
  if(r.ok){
    const np=r.base_path||'';
    setTimeout(()=>{location.href=location.origin+np+'/';},1500);
  }
}
async function setPort(){
  const v=document.getElementById('setPortIn').value.trim();
  if(!v)return msg('请先填写新端口');
  if(!confirm('确定把面板端口改为 '+v+' 吗？影响：面板将重启，旧端口立即失效，浏览器会自动跳到新端口；节点端口不受影响。恢复：万一新端口打不开（被占用或安全组未放行），SSH 进服务器执行 lgw → 选 1 进面板菜单 → 选 2 自定义端口部署面板，填回原端口；或直接改 /etc/lgw-box/panel/auth.json 里的 port 再执行 systemctl restart lgw-box-panel。'))return;
  const r=await req('/api/settings/port',{method:'POST',body:JSON.stringify({port:v})});
  msg(r.message||r.error);
  if(r.ok&&r.port){
    const scheme=location.protocol==='https:'?'https':'http';
    // M5：跳转带上自定义访问路径（BASE_PATH 为空时就是根路径）
    setTimeout(()=>{location.href=scheme+'://'+location.hostname+':'+r.port+BASE_PATH+'/';},2500);
  }
}
async function setBbr(enabled){
  const r=await req('/api/settings/bbr',{method:'POST',body:JSON.stringify({enabled:enabled})});
  msg(r.message||r.error);
  if(r.ok){loadSettings();refresh();}
}
async function changePassword(){
  const oldPw=document.getElementById('pwOld').value;
  // 第四批①：新密码先 trim 再判空，输两个空格直接提示不提交（与后端 strip 后判非空一致）
  const newPw=document.getElementById('pwNew').value.trim();
  const newPw2=document.getElementById('pwNew2').value.trim();
  const newUser=document.getElementById('pwUser').value.trim();
  if(!oldPw||!newPw||!newPw2)return msg('请完整填写旧密码与两次新密码');
  if(newPw!==newPw2)return msg('两次新密码不一致');
  // 第六批⑦-1：填了新用户名时确认框写明会同时改用户名（后端会改用户名，旧文案只说改密码）
  const _userNote=newUser?('用户名将改为 ['+newUser+']，'):'';
  if(!confirm('确定修改密码吗？'+_userNote+'影响：旧密码与当前会话立即失效，需用新密码重新登录。恢复：万一忘了新密码，SSH 进服务器执行 lgw → 选 1 进面板菜单 → 选 3 重置面板管理员用户名与密码，可直接重设（无需旧密码）。'))return;
  const r=await req('/api/password/change',{method:'POST',body:JSON.stringify({old_password:oldPw,new_password:newPw,new_username:newUser||undefined})});
  msg(r.message||r.error);
  if(r.ok){
    document.getElementById('pwOld').value='';
    document.getElementById('pwNew').value='';
    document.getElementById('pwNew2').value='';
    document.getElementById('pwUser').value='';
    setTimeout(()=>location.reload(),1600);
  }
}
function maskCred(c){
  // 总监 P2-2：凭据默认遮挡，首尾各留 6 位便于区分；短凭据全打码
  c=String(c||'');
  if(c.length<=12)return '••••••••';
  return c.slice(0,6)+'••••'+c.slice(-6);
}
function updateScopeHint(){
  // CUE §3：表单上明确显示影响范围
  // 第六批⑧-2：同一 gScope 下拉同时驱动新增/轮换/删除，提示改中性“作用范围”，
  // 不再写“将添加到”（点轮换/删除时用词误导）
  const sel=document.getElementById('gScope');
  const el=document.getElementById('scopeHint');
  if(!sel||!el)return;
  const scope=sel.value||'all';
  if(scope==='all'){
    const tags=[...sel.options].filter(o=>o.value!=='all').map(o=>o.value);
    el.textContent='作用范围：全部协议'+(tags.length?'（'+tags.join('、')+'）':'（暂无节点）')+'，新增/轮换/删除都会同步到所有节点';
  }else{
    el.textContent='作用范围：'+scope+'（仅此协议，其他协议不受影响）';
  }
}
function focusAddUser(tag){
  // CUE §3：从某节点点过来时，默认选中该节点的协议，不再默认“全部协议”，避免误扩到其他节点
  if(tag){
    const sel=document.getElementById('gScope');
    if([...sel.options].some(o=>o.value===tag)){sel.value=tag;}
  }
  updateScopeHint();
  showPage('users');
  const el=document.getElementById('gName');
  el.scrollIntoView({behavior:'smooth',block:'center'});
  el.focus();
}
// 事件委托（#25）：全站不用内联 onclick，凭据经 data-* + esc() 转义后由监听器读取，杜绝 onclick 属性注入
document.addEventListener('click', async e=>{
  // 总监 P2-2：点遮挡的凭据/订阅链接本身，直接复制完整内容并 Toast；按钮（显示/复制）走下方 data-act，不重复触发
  const _cc=e.target.closest('.credCell,.subUrl');
  if(_cc&&!e.target.closest('[data-act]')){
    if(_cc.classList.contains('credCell')&&_cc.dataset.cred){cp(_cc.dataset.cred,'凭据已复制');return;}
    if(_cc.classList.contains('subUrl')&&_cc.dataset.url){cp(_cc.dataset.url,'订阅链接已复制');return;}
  }
  const el=e.target.closest('[data-act]');
  if(!el)return;
  const act=el.dataset.act;
  if(act==='login')login();
  else if(act==='logout')logout();
  else if(act==='copy-all')copyAllBase64();
  else if(act==='restart-svc')restartSvc();
  else if(act==='toggle-mode')togglePanelMode();
  else if(act==='apply-cert-path')applyCertPath();
  else if(act==='apply-cert-pem')applyCertPem();
  else if(act==='apply-cert-nodes')applyCertToNodes();
  else if(act==='reset-self-cert')resetSelfCert();
  else if(act==='issue-cert')issueCert();
  else if(act==='quick-create')quickCreate(el.dataset.proto);
  else if(act==='add-user')addGlobalUser();
  else if(act==='rotate-user')rotateUser();
  else if(act==='rotate-sub')rotateSub();
  else if(act==='save-sub-token')saveSubTokenSettings();
  else if(act==='toggle-sub'){
    // CUE §4：订阅链接与二维码按需揭示/遮挡；复制不受影响（复制按钮读 data-url 完整链接）
    const block=el.closest('.subBlock');
    if(!block)return;
    const codeEl=block.querySelector('.subUrl');
    const qrEl=block.querySelector('.qrBox');
    const full=codeEl.dataset.url;
    if(el.textContent==='显示'){
      codeEl.textContent=full;
      el.textContent='隐藏';
      loadSubQr(qrEl);
    }else{
      codeEl.textContent=maskSubUrl(full);
      el.textContent='显示';
      qrEl.innerHTML=window._qrHidden||'<span style="color:var(--sub);font-size:12px;">二维码已隐藏<br>点击“显示”查看</span>';
    }
  }
  else if(act==='toggle-cred'){
    // CUE §4：节点凭据按需揭示/遮挡（每行独立）
    const cell=el.parentElement.querySelector('.credCell');
    if(!cell)return;
    const full=cell.dataset.cred||'';
    if(el.textContent==='显示'){cell.textContent=full;el.textContent='隐藏';}
    else{cell.textContent=maskCred(full);el.textContent='显示';}
  }
  else if(act==='copy-sub')navigator.clipboard.writeText(el.dataset.url).then(()=>msg('订阅链接已复制（扫码同样可用）'));
  else if(act==='add-relay')addRelay();
  else if(act==='del-relay')delRelay(el.dataset.tag);
  else if(act==='toggle-relay')toggleRelay(el.dataset.tag,el.dataset.enabled==='true');
  else if(act==='open-edit')openEdit(el.dataset.file,el.dataset.tag,el.dataset.type,el.dataset.port,el.dataset.sni,el.dataset.up,el.dataset.down,el.dataset.note,el.dataset.quota,el.dataset.expires,el.dataset.path);
  else if(act==='toggle-node')toggleNode(el.dataset.file,el.dataset.tag,el.dataset.enabled);
  else if(act==='traffic-range')setTrafficRange(el.dataset.range);
  else if(act==='traffic-clear')clearTraffic();
  else if(act==='traffic-retry')refreshTraffic();
  else if(act==='retry-pubip')refresh();
  else if(act==='submit-edit')submitEdit();
  else if(act==='close-edit')closeEdit();
  else if(act==='copy-uri')cp(el.dataset.uri,'节点链接已复制，可直接导入客户端！');
  else if(act==='del-user')delUser(el.dataset.prefix,el.dataset.cred);
  else if(act==='del-node')delNode(el.dataset.file,el.dataset.tag);
  else if(act==='focus-add-user')focusAddUser(el.dataset.tag);
  else if(act==='goto-page'){showPage(el.dataset.page);if(el.dataset.sub)showSub(el.dataset.sub);}
  else if(act==='change-password')changePassword();
  else if(act==='set-port')setPort();
  else if(act==='set-base-path')setBasePath();
  else if(act==='set-bbr')setBbr(el.dataset.enabled==='true');
});
// 左侧一级菜单 / 页面内二级切换（T20261129-033 P1；带 data-act 的快捷按钮走上方委托，不重复触发）
document.addEventListener('click', e=>{
  const nav=e.target.closest('[data-page]:not([data-act])');
  if(nav){showPage(nav.dataset.page);return;}
  const sub=e.target.closest('[data-sub]');
  if(sub){showSub(sub.dataset.sub);return;}
});
document.addEventListener('change', e=>{
  const el=e.target.closest('input[type=file][data-target]');
  if(el){
    // 自定义文件按钮：把选中的文件名写进按钮旁的 .file-name（原生控件已隐藏）
    const fn=el.closest('.file-btn')?el.closest('.file-btn').querySelector('.file-name'):null;
    if(fn&&el.files&&el.files[0])fn.textContent=el.files[0].name;
    readLocalFile(el,el.dataset.target);
  }
});
document.getElementById('pIn').addEventListener('keydown',e=>{if(e.key==='Enter')login();});
document.getElementById('gScope').addEventListener('change',updateScopeHint);
document.getElementById('rangeFrom').addEventListener('change',()=>{window._trafficRange={range:'custom',from:document.getElementById('rangeFrom').value};refreshTraffic();});
window.addEventListener('resize',()=>{if(window._curPage==='traffic')drawTrafficChart();});
document.getElementById('loginBtn').textContent = location.protocol==='https:' ? '安全登录 (HTTPS)' : '安全登录 (HTTP 明文)';
refresh();
loadSettings(); // 预取设置：首页加载即拉一次填好并缓存，打开设置页直接用缓存秒填
</script>
</body>
</html>
"""

# 纯登录页（总监 P0-1）：未登录时只下发这一页，不加载后台主 App。
# 里面没有任何管理界面结构、协议名与参数名；登录成功后跳回根路径再下发整页。
# BASE_PATH 占位与 HTML_PAGE 同款写法，do_GET 下发时替换。
LOGIN_PAGE = """<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>lgw-box · 登录</title>
<style>
:root{--bg:#0f172a;--card:#1e293b;--text:#e2e8f0;--sub:#94a3b8;--pri:#2563eb;--err:#ef4444;--border:#334155;}
*{box-sizing:border-box;}
body{margin:0;background:var(--bg);color:var(--text);font:14px/1.6 system-ui,-apple-system,"PingFang SC","Microsoft YaHei",sans-serif;}
.card{max-width:390px;margin:95px auto;background:var(--card);border:1px solid var(--border);border-radius:12px;padding:24px;}
h2{font-size:18px;margin:0 0 6px;}
p{font-size:12px;color:var(--sub);margin:0 0 14px;}
input{width:100%;padding:10px 12px;border-radius:8px;border:1px solid var(--border);background:#0f172a;color:var(--text);font-size:14px;}
button{width:100%;border:none;border-radius:8px;padding:10px 14px;font-size:14px;font-weight:600;cursor:pointer;background:var(--pri);color:#fff;}
.err{color:var(--err);font-size:13px;min-height:20px;margin-top:4px;}
code{background:#0f172a;padding:3px 6px;border-radius:4px;font-size:12px;word-break:break-all;}
</style>
</head>
<body>
<div class="card">
  <h2>lgw-box · 登录</h2>
  <p>SSH 终端输入 <code>lgw</code> 选择 1 → 3 可随时重置密码</p>
  <div style="display:flex;flex-direction:column;gap:12px;">
    <input id="uIn" placeholder="管理员用户名 (默认 admin)" autocomplete="username">
    <input id="pIn" type="password" placeholder="管理员密码" autocomplete="current-password">
    <button id="loginBtn">安全登录</button>
    <div class="err" id="lErr"></div>
  </div>
</div>
<script>
const BASE_PATH=/*__LGW_BASE_PATH__*/"";
async function doLogin(){
  const username=document.getElementById('uIn').value.trim();
  const password=document.getElementById('pIn').value;
  const err=document.getElementById('lErr');
  try{
    const r=await fetch(BASE_PATH+'/api/login',{method:'POST',headers:{'Content-Type':'application/json','X-Requested-With':'LgwBoxPanel'},body:JSON.stringify({username,password})});
    const d=await r.json();
    if(r.ok&&d.ok){location.href=BASE_PATH+'/';}
    else{err.textContent=d.error||'登录失败';}
  }catch(e){err.textContent='请求失败：'+e.message;}
}
document.getElementById('loginBtn').addEventListener('click',doLogin);
document.getElementById('pIn').addEventListener('keydown',e=>{if(e.key==='Enter')doLogin();});
document.getElementById('loginBtn').textContent=location.protocol==='https:'?'安全登录 (HTTPS)':'安全登录 (HTTP 明文)';
</script>
</body>
</html>
"""


class Handler(BaseHTTPRequestHandler):
    timeout = 10  # socket 读写超时（#16/#63）：慢速不完整请求 10 秒断开，防 Slowloris 占线程

    def send_response(self, code, message=None):
        # 去掉 Server 指纹头（#78）：不暴露 BaseHTTP/Python 版本
        self.send_response_only(code, message)
        self.send_header("Date", self.date_time_string())

    def log_message(self, fmt, *args):
        # 访问日志进审计文件（#68），不再直接丢弃
        try:
            audit_log("http", fmt % args, self.client_address[0])
        except Exception:
            pass

    def reply_json(self, status: int, data: dict, headers: dict = None):
        raw = json.dumps(data, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(raw)))
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Cache-Control", "no-store")  # #78：凭据响应不缓存
        if headers:
            for k, v in headers.items():
                self.send_header(k, v)
        self.end_headers()
        if not getattr(self, "_head_only", False):
            self.wfile.write(raw)

    def reply_redirect(self, location: str):
        """302 重定向（总监 P0-1 路由守卫用）：相对 Location，兼容反代子路径；
        HEAD 请求只发响应头不发 body。"""
        self.send_response(302)
        self.send_header("Location", location)
        self.send_header("Content-Length", "0")
        self.send_header("Cache-Control", "no-store")
        self.end_headers()

    def reply_login_page(self):
        """下发纯登录页（总监 P0-1）：不含任何管理界面结构与参数名。"""
        page = LOGIN_PAGE.replace('/*__LGW_BASE_PATH__*/""', json.dumps(get_panel_base_path(), ensure_ascii=False))
        raw = page.encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(raw)))
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Content-Security-Policy", "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'")
        self.end_headers()
        if not getattr(self, "_head_only", False):
            self.wfile.write(raw)

    def body_json(self) -> dict:
        try:
            n = int(self.headers.get("Content-Length", "0"))
        except (TypeError, ValueError):
            return {}
        if n <= 0 or n > 262144:
            return {}
        try:
            return json.loads(self.rfile.read(n).decode("utf-8"))
        except Exception:
            return {}

    def authed(self) -> bool:
        ck = http.cookies.SimpleCookie()
        try:
            ck.load(self.headers.get("Cookie", ""))
        except Exception:
            return False
        m = ck.get("lgw_box_token")
        if not m:
            return False
        auth = load_auth()
        # 锁定 #1：token 须绑定当前 session_epoch，logout/改密码后旧 token 立即 401
        return verify_session(m.value, auth["secret_key"], auth.get("session_epoch", 0))

    def _norm_path(self):
        # 反代子路径加固（T20261129-033 续 / Poke 评审 §1）：反代不剥前缀时，
        # /lgw-panel/api/...、/lgw-panel/sub/...、/lgw-panel/ 也要能工作（纵深防御）。
        # query 保留。注意 /sub/ 本身（空 token）必须保留，由订阅处理返回 404，
        # 不能当成页面根路径；只有不含 /api/、/sub/ 的路径才按页面根路径折叠。
        parts = urllib.parse.urlsplit(self.path)
        p = parts.path
        # 第四批⑦：自定义访问路径——先剥配置的 base_path 前缀（如 /mypanel），再走通用 marker 逻辑；
        # 未配置时 _bp 为空串，行为与原来一致。
        try:
            _bp = get_panel_base_path()
        except Exception:
            _bp = ""
        if _bp and (p == _bp or p.startswith(_bp + "/")):
            p = p[len(_bp):] or "/"
        for marker in ("/api/", "/sub/"):
            i = p.find(marker)
            if i >= 0:
                if i > 0:
                    p = p[i:]
                break
        else:
            if p == "/" or p.endswith("/") or p.endswith("/index.html"):
                p = "/"
        self.path = urllib.parse.urlunsplit(("", "", p, parts.query, ""))

    def do_HEAD(self):
        # 总监 P0-3：HEAD 以前没实现，BaseHTTPRequestHandler 直接回 501。
        # 与 GET 走同一路由、发同一响应头，只是不写 body。
        self._head_only = True
        try:
            self.do_GET()
        finally:
            self._head_only = False

    def do_GET(self):
        self._norm_path()
        if self.path == "/login":
            # 总监 P0-1：/login 是未登录唯一入口；已登录则回根路径
            if self.authed():
                return self.reply_redirect("./")
            return self.reply_login_page()
        if self.path == "/" or self.path.startswith("/index.html"):
            # 总监 P0-1 路由守卫：未登录不下发整页源码，302 到 /login
            if not self.authed():
                return self.reply_redirect("login")
            # 第四批⑦：把配置的访问路径注入页面，BASE_PATH 优先用它；未配置时为空串，自动推导不变。
            page = HTML_PAGE.replace('/*__LGW_BASE_PATH__*/""', json.dumps(get_panel_base_path(), ensure_ascii=False))
            raw = page.encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(raw)))
            self.send_header("X-Frame-Options", "DENY")
            self.send_header("Cache-Control", "no-store")  # #78
            self.send_header("Referrer-Policy", "no-referrer")  # #78
            self.send_header("Content-Security-Policy", "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'")  # #78：页面全是内联脚本/样式，须放行 unsafe-inline
            self.end_headers()
            if not getattr(self, "_head_only", False):
                self.wfile.write(raw)
            return
        _dash_parts = urllib.parse.urlsplit(self.path)
        if _dash_parts.path == "/api/dashboard":
            if not self.authed():
                return self.reply_json(401, {"ok": False, "error": "Unauthorized"})
            # CUE §2：前端把当前访问地址（origin+BASE_PATH）当 pub 带来，二维码按它拼可信域名；
            # 缺失/非法时 collect_dashboard 内部回退到直连 URL
            _pub = (urllib.parse.parse_qs(_dash_parts.query).get("pub") or [""])[0]
            return self.reply_json(200, {"ok": True, **collect_dashboard(_pub)})
        if self.path.startswith("/sub/"):
            # F1：订阅分发，免登录，token 在路径里；token 不对返回 404
            parts = urllib.parse.urlsplit(self.path)
            token = parts.path[len("/sub/"):].strip("/")
            stored = get_or_create_sub_token()
            if not stored or not token or not hmac.compare_digest(token, stored):
                return self.reply_json(404, {"ok": False, "error": "Not Found"})
            fmt = (urllib.parse.parse_qs(parts.query).get("format") or ["plain"])[0]
            if fmt not in ("sing-box", "mihomo", "plain"):
                fmt = "plain"
            ctype, fname, body = build_sub_content(fmt)
            # 审计日志只记 token 前 8 位，绝不记完整 token
            audit_log("sub-access", f"format={fmt} token={token[:8]}...", self.client_address[0])
            self.send_response(200)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            if fname:
                self.send_header("Content-Disposition", f'attachment; filename="{fname}"')
            self.end_headers()
            if not getattr(self, "_head_only", False):
                self.wfile.write(body)
            return
        if self.path == "/api/traffic" or self.path.startswith("/api/traffic?"):
            if not self.authed():
                return self.reply_json(401, {"ok": False, "error": "Unauthorized"})
            qs = urllib.parse.parse_qs(urllib.parse.urlsplit(self.path).query)
            _range = (qs.get("range") or [""])[0] or None
            _from = (qs.get("from") or [""])[0] or None
            return self.reply_json(200, traffic_snapshot(_range, _from))
        if self.path.startswith("/api/sub/qr"):
            if not self.authed():
                return self.reply_json(401, {"ok": False, "error": "Unauthorized"})
            qs = urllib.parse.parse_qs(urllib.parse.urlsplit(self.path).query)
            data = (qs.get("data") or [""])[0]
            if not data or len(data) > 512:
                return self.reply_json(400, {"ok": False, "error": "二维码内容为空或过长（最多 512 字符）"})
            try:
                svg = qr_svg(data)
            except ValueError as exc:
                return self.reply_json(400, {"ok": False, "error": str(exc)})
            return self.reply_json(200, {"ok": True, "svg": svg})
        if self.path == "/api/cert/discover":
            if not self.authed():
                return self.reply_json(401, {"ok": False, "error": "Unauthorized"})
            return self.reply_json(200, {"ok": True, "certs": discover_certs()})
        if self.path.startswith("/api/cert/issue/status"):
            if not self.authed():
                return self.reply_json(401, {"ok": False, "error": "Unauthorized"})
            qs = urllib.parse.parse_qs(urllib.parse.urlsplit(self.path).query)
            job = get_cert_issue_status((qs.get("job_id") or [""])[0])
            if not job:
                return self.reply_json(404, {"ok": False, "error": "任务不存在或已清理"})
            return self.reply_json(200, {"ok": True, **job})
        self.reply_json(404, {"ok": False, "error": "Not Found"})

    def do_POST(self):
        self._norm_path()
        if self.headers.get("X-Requested-With") != "LgwBoxPanel":
            return self.reply_json(403, {"ok": False, "error": "Forbidden CSRF check"})

        ip = self.client_address[0]
        if self.path == "/api/login":
            # M6：外层 try/except——null 字段等异常不再直接断连接，返回 400 JSON 并记审计
            try:
                # 全局令牌桶（#63）：全站登录尝试过频时先挡掉，防分布式撞库拖垮面板
                if not _global_login_allowed():
                    audit_log("login-blocked-global", "全局登录限流", ip)
                    return self.reply_json(429, {"ok": False, "error": "全局登录请求过于频繁，请稍后再试"})
                # 按 IP 限流，读改写加锁（#17）
                with _LOGIN_LOCK:
                    now = time.time()
                    hist = [t for t in _login_fails.get(ip, []) if now - t < LOGIN_WINDOW]
                    _login_fails[ip] = hist
                    limited = len(hist) >= LOGIN_MAX_RETRY
                if limited:
                    audit_log("login-blocked-ip", "单 IP 登录限流", ip)
                    return self.reply_json(429, {"ok": False, "error": "登录尝试过多，请 15 分钟后再试"})

                b = self.body_json()
                auth = load_auth()
                # M6：null 字段防护——JSON null 会让 hmac.compare_digest 抛 TypeError
                u_ok = hmac.compare_digest(str(b.get("username") or ""), auth["username"])
                p_ok = hmac.compare_digest(pbkdf2_hash(str(b.get("password") or ""), auth["salt"]), auth["password_hash"])
                if u_ok and p_ok:
                    with _LOGIN_LOCK:
                        _login_fails.pop(ip, None)
                    audit_log("login-ok", f"用户 {auth['username']} 登录成功", ip)
                    tk = sign_session(auth["username"], auth["secret_key"], auth.get("session_epoch", 0))
                    _secure = "; Secure" if ACTIVE_SSL_CTX is not None else ""
                    # L3：Cookie 作用域收到自定义访问路径内，不再 Path=/（多应用同域时互不串 cookie）
                    _ck_path = get_panel_base_path() or "/"
                    ck = f"lgw_box_token={tk}; HttpOnly{_secure}; SameSite=Strict; Path={_ck_path}; Max-Age={SESSION_TTL}"
                    return self.reply_json(200, {"ok": True}, {"Set-Cookie": ck})

                with _LOGIN_LOCK:
                    _login_fails.setdefault(ip, []).append(time.time())
                audit_log("login-fail", "用户名或密码不正确", ip)
                return self.reply_json(401, {"ok": False, "error": "用户名或密码不正确"})
            except Exception as exc:
                audit_log("login-error", f"登录处理异常: {exc}", ip)
                return self.reply_json(400, {"ok": False, "error": "登录请求无效"})


        if self.path == "/api/logout":
            # L7：未登录时 logout 返回 401，不再无条件清 cookie（未登录的请求本就没有可清的会话）
            if not self.authed():
                return self.reply_json(401, {"ok": False, "error": "Unauthorized"})
            # 锁定 #1：logout 让已复制的 token 立即失效——session_epoch+1 并落盘，
            # 之后所有旧 epoch 的 token 一律 401（只清浏览器 Cookie 拦不住已复制的 token）。
            # 读-改-写持 _CONFIG_LOCK，避免两次 logout 并发丢一次 +1。
            with _CONFIG_LOCK:
                _auth = load_auth()
                _auth["session_epoch"] = int(_auth.get("session_epoch", 0)) + 1
                _save_auth(_auth)
            audit_log("logout", "用户退出登录，旧会话已吊销", ip)
            _secure = "; Secure" if ACTIVE_SSL_CTX is not None else ""
            # L3：清 cookie 的 Path 须与登录时一致，否则浏览器不清旧 token
            _ck_path = get_panel_base_path() or "/"
            ck = f"lgw_box_token=deleted; HttpOnly{_secure}; SameSite=Strict; Path={_ck_path}; Max-Age=0"
            return self.reply_json(200, {"ok": True}, {"Set-Cookie": ck})

        if not self.authed():
            return self.reply_json(401, {"ok": False, "error": "Unauthorized"})

        if self.path == "/api/traffic/clear":
            # _traffic_clear 内部自己加 _TRAFFIC_LOCK，这里不再包一层（Lock 不可重入）
            _traffic_clear()
            audit_log("traffic-clear", "清空流量累计记录（当日/当月/总计/按日账本/分入站）", ip)
            return self.reply_json(200, {"ok": True, "message": "流量累计记录已清空（当日/当月/总计和按日账本均已归零；实时速率与 sing-box 核心计数不受影响）"})

        if self.path == "/api/service/restart":
            with _CONFIG_LOCK:
                ok, msg = merge_and_validate()
                if not ok:
                    return self.reply_json(400, {"ok": False, "error": msg})
                ok_s, err_s = _restart_singbox_verified()
            audit_log("service-restart", "手动合并并重启" if ok_s else f"重启失败: {err_s}", ip)
            return self.reply_json(200 if ok_s else 500, {"ok": ok_s, "message": "分片合并校验通过，sing-box 已重启", "error": err_s})

        if self.path == "/api/mode/set":
            b = self.body_json()
            use_https = b.get("use_https")
            if not isinstance(use_https, bool):
                return self.reply_json(400, {"ok": False, "error": "use_https 须为 true/false"})
            # 锁定 #2：设置变更也持全局配置锁（写 auth.json 的读-改-写不能与改密码/改路径并发）
            with _CONFIG_LOCK:
                ok, msg = set_panel_mode(use_https)
            audit_log("mode-set", f"切换为 {'HTTPS' if use_https else 'HTTP'}: {msg}", ip)
            return self.reply_json(200 if ok else 500, {"ok": ok, "message": msg, "error": msg})

        if self.path == "/api/mode/get":
            return self.reply_json(200, {"ok": True, **get_panel_mode()})

        if self.path == "/api/password/change":
            b = self.body_json()
            # 锁定 #2：改密码是 auth.json 读-改-写（含 session_epoch+1），须持锁防并发丢更新
            with _CONFIG_LOCK:
                ok, msg = change_admin_password(b.get("old_password", ""), b.get("new_password", ""),
                                                b.get("new_username"))
            audit_log("password-change", f"改密码 ok={ok}", ip)
            return self.reply_json(200 if ok else 400, {"ok": ok, "message": msg, "error": msg})

        if self.path == "/api/settings/get":
            bbr = get_bbr_status()
            mode = get_panel_mode()
            try:
                _uname = load_auth().get("username", "admin")
            except Exception:
                _uname = "admin"
            # P1-6：先确保 token 存在（首次调用会创建并记时间），再读有效期信息；
            # 顺序反了会导致首次返回 created/days_left 为 None
            _sub_prefix = get_or_create_sub_token()[:8]
            _tok_info = sub_token_info()
            return self.reply_json(200, {"ok": True, "port": mode["port"], "use_https": mode["use_https"],
                                         "bbr_enabled": bbr["enabled"], "bbr_current": bbr["current"],
                                         "username": _uname, "base_path": get_panel_base_path(),
                                         "sub_token_prefix": _sub_prefix,
                                         "sub_token_created": _tok_info["created"],
                                         "sub_token_days_left": _tok_info["days_left"],
                                         "sub_token_rotate_enabled": _tok_info["rotate_enabled"],
                                         "sub_token_ttl_days": _tok_info["ttl_days"]})

        if self.path == "/api/settings/base_path":
            b = self.body_json()
            with _CONFIG_LOCK:
                ok, msg = set_panel_base_path(b.get("base_path", ""))
            audit_log("settings-base-path", f"改访问路径 ok={ok}: {msg[:80]}", ip)
            return self.reply_json(200 if ok else 400, {"ok": ok, "message": msg, "error": msg,
                                                        "base_path": get_panel_base_path()})

        if self.path == "/api/settings/port":
            b = self.body_json()
            with _CONFIG_LOCK:
                ok, msg = set_panel_port(b.get("port"))
            audit_log("settings-port", f"改端口 ok={ok}: {msg[:80]}", ip)
            _new_port = None
            if ok:
                try:
                    _new_port = get_panel_mode()["port"]
                except Exception:
                    _new_port = None
            return self.reply_json(200 if ok else 400, {"ok": ok, "message": msg, "error": msg, "port": _new_port})

        if self.path == "/api/settings/bbr":
            b = self.body_json()
            if not isinstance(b.get("enabled"), bool):
                return self.reply_json(400, {"ok": False, "error": "enabled 须为 true/false"})
            with _CONFIG_LOCK:
                ok, msg = set_bbr(b["enabled"])
            audit_log("settings-bbr", f"BBR {'开' if b['enabled'] else '关'} ok={ok}: {msg[:80]}", ip)
            return self.reply_json(200 if ok else 400, {"ok": ok, "message": msg, "error": msg})

        if self.path == "/api/settings/sub_token":
            # 订阅 token 轮换开关 + 有效期天数：只传的字段才改（缺字段 = 不动该项）；
            # ttl_days 须为 1~3650 的整数，rotate_enabled 须为 bool
            b = self.body_json()
            with _CONFIG_LOCK:
                ok, msg = set_sub_token_settings(b.get("rotate_enabled"), b.get("ttl_days"))
            audit_log("settings-sub-token", f"轮换开关/有效期 ok={ok}: {msg[:80]}", ip)
            _tok_info = sub_token_info()
            return self.reply_json(200 if ok else 400, {"ok": ok, "message": msg, "error": msg,
                                                        "sub_token_rotate_enabled": _tok_info["rotate_enabled"],
                                                        "sub_token_ttl_days": _tok_info["ttl_days"],
                                                        "sub_token_created": _tok_info["created"],
                                                        "sub_token_days_left": _tok_info["days_left"]})

        if self.path == "/api/cert/update":
            b = self.body_json()
            with _CONFIG_LOCK:
                ok, msg = verify_and_apply_cert(b)
            audit_log("cert-update", f"mode={b.get('mode')} ok={ok}: {msg}", ip)
            return self.reply_json(200 if ok else 400, {"ok": ok, "message": msg, "error": msg})

        if self.path == "/api/cert/apply-nodes":
            b = self.body_json()
            nodes = b.get("apply_nodes") or []
            with _CONFIG_LOCK:
                ok, msg = apply_current_cert_to_nodes(nodes)
            audit_log("cert-apply-nodes", f"nodes={len(nodes)} ok={ok}: {msg}", ip)
            return self.reply_json(200 if ok else 400, {"ok": ok, "message": msg, "error": msg})

        if self.path == "/api/cert/issue":
            b = self.body_json()
            ok, res = start_cert_issue(b.get("domain", ""), b.get("apply_nodes") or [],
                                       b.get("cf_token", "") or "", b.get("email", "") or "")
            if ok:
                # 注意：审计日志只记域名与验证方式，绝不记 Token/邮箱值
                _mode = "DNS-01" if (b.get("cf_token") or "").strip() else "HTTP-01"
                audit_log("cert-issue-start", f"域名 {b.get('domain', '')} 开始自动签发（{_mode}）", ip)
                return self.reply_json(200, {"ok": True, "job_id": res, "message": "签发任务已启动"})
            return self.reply_json(400, {"ok": False, "error": res})

        if self.path == "/api/nodes/quick_create":
            b = self.body_json()
            ok, msg, extra = quick_deploy_node(b)
            audit_log("node-create", f"proto={b.get('proto')} ok={ok}: {msg}", ip)
            resp = {"ok": ok, "message": msg, "error": msg}
            resp.update(extra or {})
            # F11：确认请求不是错误，用 200 返回，前端弹确认框
            status = 200 if (ok or (extra and extra.get("confirm_required"))) else 400
            return self.reply_json(status, resp)

        if self.path == "/api/node/edit":
            b = self.body_json()
            with _CONFIG_LOCK:
                ok, msg = edit_inbound_node(b)
            audit_log("node-edit", f"file={b.get('file')} ok={ok}: {msg}", ip)
            return self.reply_json(200 if ok else 400, {"ok": ok, "message": msg, "error": msg})

        if self.path == "/api/node/toggle":
            b = self.body_json()
            with _CONFIG_LOCK:
                ok, msg = toggle_inbound_node(b)
            audit_log("node-toggle", f"file={b.get('file')} enabled={b.get('enabled')} ok={ok}: {msg}", ip)
            return self.reply_json(200 if ok else 400, {"ok": ok, "message": msg, "error": msg})

        if self.path == "/api/node/meta":
            b = self.body_json()
            with _CONFIG_LOCK:
                ok, msg = set_inbound_meta(b)
            audit_log("node-meta", f"file={b.get('file')} ok={ok}: {msg}", ip)
            return self.reply_json(200 if ok else 400, {"ok": ok, "message": msg, "error": msg})

        if self.path == "/api/sub/rotate":
            # 锁定 #2：rotate 是 auth.json 读-改-写，须持锁
            with _CONFIG_LOCK:
                tok = rotate_sub_token()
            audit_log("sub-rotate", f"订阅 token 已重置，新 token 前 8 位 {tok[:8]}", ip)
            _tok_info = sub_token_info()
            return self.reply_json(200, {"ok": True, "urls": sub_urls(tok), "token_prefix": tok[:8],
                                         # P1-6：新 token 的创建时间与剩余天数
                                         "sub_token_created": _tok_info["created"],
                                         "sub_token_days_left": _tok_info["days_left"],
                                         "sub_token_rotate_enabled": _tok_info["rotate_enabled"],
                                         "sub_token_ttl_days": _tok_info["ttl_days"],
                                         "message": "订阅 token 已重置，旧订阅链接立即失效，请重新复制新链接。"})

        if self.path == "/api/relay/add":
            b = self.body_json()
            with _CONFIG_LOCK:
                ok, msg = add_relay(b)
            audit_log("relay-add", f"tag={b.get('tag')} ok={ok}: {msg}", ip)
            return self.reply_json(200 if ok else 400, {"ok": ok, "message": msg, "error": msg})

        if self.path == "/api/relay/delete":
            b = self.body_json()
            with _CONFIG_LOCK:
                ok, msg = delete_relay(b)
            audit_log("relay-delete", f"tag={b.get('tag')} ok={ok}", ip)
            return self.reply_json(200 if ok else 400, {"ok": ok, "message": msg, "error": msg})

        if self.path == "/api/relay/toggle":
            b = self.body_json()
            with _CONFIG_LOCK:
                ok, msg = toggle_relay(b)
            audit_log("relay-toggle", f"tag={b.get('tag')} enabled={b.get('enabled')} ok={ok}", ip)
            return self.reply_json(200 if ok else 400, {"ok": ok, "message": msg, "error": msg})

        if self.path == "/api/users/rotate":
            b = self.body_json()
            with _CONFIG_LOCK:
                ok, msg = mutate_users("rotate", b)
            audit_log("user-rotate", f"prefix={b.get('prefix') or b.get('name')} scope={b.get('scope')} ok={ok}", ip)
            return self.reply_json(200 if ok else 400, {"ok": ok, "message": msg, "error": msg})

        if self.path == "/api/nodes/delete":
            b = self.body_json()
            with _CONFIG_LOCK:
                ok, msg = delete_inbound_node(b)
            audit_log("node-delete", f"file={b.get('file')} ok={ok}: {msg}", ip)
            return self.reply_json(200 if ok else 400, {"ok": ok, "message": msg, "error": msg})

        if self.path in ("/api/users/add", "/api/users/delete"):
            act = "add" if self.path.endswith("/add") else "delete"
            b = self.body_json()
            with _CONFIG_LOCK:
                ok, msg = mutate_users(act, b)
            audit_log(f"user-{act}", f"name={b.get('name') or b.get('prefix')} ok={ok}: {msg}", ip)
            return self.reply_json(200 if ok else 400, {"ok": ok, "message": msg, "error": msg})

        self.reply_json(404, {"ok": False, "error": "Not Found"})


def main():
    global ACTIVE_SSL_CTX
    ap = argparse.ArgumentParser()
    ap.add_argument("--port", type=int, default=None,
                    help="监听端口（不传则用 auth.json 里保存的端口，默认 2012）")
    ap.add_argument("--init-user", type=str, default=None)
    ap.add_argument("--init-pass", type=str, default=None)
    ap.add_argument("--init-pass-stdin", action="store_true",
                    help="从 stdin 读取管理员密码（#59：避免密码出现在进程参数中，可被同机用户从 ps 读到）")
    ap.add_argument("--init-only", action="store_true")
    ap.add_argument("--http", dest="http", action="store_true",
                    help="以 HTTP 明文模式启动面板（仅监听 127.0.0.1，局域网/内网使用）")
    ap.add_argument("--https", dest="https", action="store_true",
                    help="以 HTTPS 加密模式启动面板（默认，公网推荐）")
    args = ap.parse_args()

    _mode = None
    if args.http:
        _mode = False
    elif args.https:
        _mode = True
    # 密码来源优先级：--init-pass argv > --init-pass-stdin > LGW_PANEL_PASSWORD 环境变量 > LGW_INIT_PASS 环境变量（#59；LGW_INIT_PASS 是 03_panel.sh 重置密码时用的同名约定，空值表示随机生成）
    init_pass = args.init_pass
    if init_pass is None and args.init_pass_stdin:
        init_pass = sys.stdin.readline().rstrip("\n") or None
    if init_pass is None:
        init_pass = os.environ.get("LGW_PANEL_PASSWORD") or os.environ.get("LGW_INIT_PASS") or None
    init_security(args.init_user, init_pass, args.port, use_https=_mode)
    # P1-4：全新安装（--init-only）也要生成续期钩子；正常启动时同样确保钩子存在
    # （旧版钩子无 v2 标记时顺带升级，见 _ensure_reload_cert_hook）。
    _ensure_reload_cert_hook()
    if args.init_only:
        return

    auth = load_auth()
    port = args.port or auth.get("port", 2012)
    use_https = auth.get("use_https", True)
    if _mode is not None:
        use_https = _mode
    if use_https:
        ACTIVE_SSL_CTX = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ACTIVE_SSL_CTX.minimum_version = ssl.TLSVersion.TLSv1_2
        ACTIVE_SSL_CTX.load_cert_chain(certfile=str(CERT_FILE), keyfile=str(KEY_FILE))
        httpd = ReusableHTTPSServer(("0.0.0.0", port), Handler)
        # 不再包监听 socket：包监听 socket 时握手发生在主线程 accept() 里，
        # 一个没完成握手的半开连接就能堵住整个面板（2026-11-30 D4 实测）。
        # 监听 socket 保持明文 TCP，TLS 握手改在每连接自己的线程里做
        # （ReusableHTTPSServer.process_request_thread，10 秒握手超时）。
        httpd.tls_context = ACTIVE_SSL_CTX
        print(f"[lgw-box Panel] HTTPS listening on 0.0.0.0:{port}")
    else:
        # HTTP 明文模式只监听本机（#72）：密码明文传输，公网暴露等于送口令；远程访问请用 SSH 隧道或切回 HTTPS
        ACTIVE_SSL_CTX = None
        httpd = ReusableHTTPSServer(("127.0.0.1", port), Handler)
        print(f"[lgw-box Panel] HTTP (plain) listening on 127.0.0.1:{port} - 仅本机访问，远程请用 SSH 隧道或切回 HTTPS")
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
