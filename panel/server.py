#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
lgw-box Lightweight HTTPS Web Panel for sing-box
- Zero third-party dependencies (Python 3 Standard Library only)
- PBKDF2-HMAC-SHA256 auth + HttpOnly/Secure signed cookies + CSRF & brute-force protection
- Zero-downtime SSL certificate hot-reload (Upload file / Paste PEM / Server file path)
- Built-in Novice Guide (Protocol recommendations & Domain vs. No-Domain advice)
- Full read/write compatibility with CLI (`lgw`) fragment configs
"""

import argparse
import base64
import hashlib
import hmac
import http.cookies
import json
import os
import platform
import re
import secrets
import shutil
import ssl
import subprocess
import tarfile
import tempfile
import time
import urllib.parse
import urllib.request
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
LOGIN_WINDOW = 300
LOGIN_MAX_RETRY = 5
USER_NAME_RE = re.compile(r"^[A-Za-z0-9_]{1,32}$")

_login_fails = {}
_pbk_cache = {}
ACTIVE_SSL_CTX = None

PROTO_SUFFIX_MAP = {
    "02_VLESS_TCP_inbounds.json": ("vless", "VLESS_TLS_Vision", True),
    "04_trojan_TCP_inbounds.json": ("trojan", "Trojan_TLS", False),
    "06_hysteria2_inbounds.json": ("hysteria2", "Hysteria2", False),
    "07_VLESS_vision_reality_inbounds.json": ("vless", "Reality_Vision", True),
    "09_tuic_inbounds.json": ("tuic", "TUIC_v5", False),
    "13_anytls_inbounds.json": ("anytls", "AnyTLS", False),
}


class ReusableHTTPSServer(ThreadingHTTPServer):
    allow_reuse_address = True
    daemon_threads = True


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


def pbkdf2_hash(password: str, salt_hex: str) -> str:
    return hashlib.pbkdf2_hmac(
        "sha256", password.encode("utf-8"), bytes.fromhex(salt_hex), 200_000
    ).hex()


def generate_self_signed_cert():
    PANEL_DIR.mkdir(parents=True, exist_ok=True)
    subprocess.run(
        [
            "openssl", "req", "-x509", "-newkey", "ec",
            "-pkeyopt", "ec_paramgen_curve:prime256v1",
            "-days", "3650", "-nodes",
            "-keyout", str(KEY_FILE),
            "-out", str(CERT_FILE),
            "-subj", "/CN=www.bing.com",
        ],
        check=True,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    os.chmod(CERT_FILE, 0o644)
    os.chmod(KEY_FILE, 0o600)
    CERT_META_FILE.write_text(
        json.dumps({"mode": "self-signed", "source": "内置 ECDSA 自签名证书（免域名安全加密模式）"}, ensure_ascii=False),
        encoding="utf-8",
    )


def inspect_cert_info() -> dict:
    src = "内置自签名证书"
    if CERT_META_FILE.is_file():
        try:
            src = json.loads(CERT_META_FILE.read_text(encoding="utf-8")).get("source", src)
        except Exception:
            pass
    if not CERT_FILE.is_file():
        return {"source": src, "subject": "-", "expires": "-"}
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
        return {"source": src, "subject": subj, "expires": exp}
    except Exception:
        return {"source": src, "subject": "未知", "expires": "未知"}


def verify_and_apply_cert(payload: dict) -> tuple[bool, str]:
    mode = payload.get("mode", "path")
    if mode == "reset_self":
        generate_self_signed_cert()
        if ACTIVE_SSL_CTX is not None:
            ACTIVE_SSL_CTX.load_cert_chain(certfile=str(CERT_FILE), keyfile=str(KEY_FILE))
        return True, "已恢复为内置 10 年期 ECDSA 自签名加密证书！"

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
        elif mode == "pem":
            c_pem = (payload.get("cert_pem") or "").strip()
            k_pem = (payload.get("key_pem") or "").strip()
            if "BEGIN CERTIFICATE" not in c_pem or "PRIVATE KEY" not in k_pem:
                return False, "PEM 内容不完整（需包含 BEGIN CERTIFICATE 与 PRIVATE KEY）"
            tc.write_text(c_pem + "\n", encoding="utf-8")
            tk.write_text(k_pem + "\n", encoding="utf-8")
            label = "网页上传自定义 PEM 证书"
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
        CERT_META_FILE.write_text(json.dumps({"mode": mode, "source": label}, ensure_ascii=False), encoding="utf-8")

    if ACTIVE_SSL_CTX is not None:
        ACTIVE_SSL_CTX.load_cert_chain(certfile=str(CERT_FILE), keyfile=str(KEY_FILE))
    return True, "证书与私钥配对校验通过，已零停机热加载生效！通过对应域名访问即可显示绿锁。"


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
        salt = secrets.token_hex(16)
        auth_obj = {
            "username": uname,
            "salt": salt,
            "password_hash": pbkdf2_hash(raw_pwd, salt),
            "secret_key": secrets.token_hex(32),
            "port": effective_port,
            "use_https": saved_https if use_https is None else bool(use_https),
        }
        AUTH_FILE.write_text(json.dumps(auth_obj, indent=2), encoding="utf-8")
        os.chmod(AUTH_FILE, 0o600)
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
    elif use_https is not None:
        # 仅切换 HTTP/HTTPS 模式，不动账号密码
        try:
            _auth = json.loads(AUTH_FILE.read_text(encoding="utf-8"))
            _auth["use_https"] = bool(use_https)
            AUTH_FILE.write_text(json.dumps(_auth, indent=2), encoding="utf-8")
            os.chmod(AUTH_FILE, 0o600)
            _scheme = "https" if use_https else "http"
            print(f" [lgw-box Web Panel] 访问模式已切换为 {_scheme.upper()}，地址：{_scheme}://{get_public_ip()}:{_auth.get('port', 2012)}/")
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
                    CERT_META_FILE.write_text(
                        json.dumps({"mode": "auto-tls", "source": f"自动复用域名证书 ({c.name})"}, ensure_ascii=False),
                        encoding="utf-8",
                    )
                    reused = True
                    break
        if not reused:
            generate_self_signed_cert()


def load_auth() -> dict:
    return json.loads(AUTH_FILE.read_text(encoding="utf-8"))


def set_panel_mode(use_https: bool) -> tuple[bool, str]:
    """切换面板 HTTP/HTTPS 模式并重启面板服务生效。"""
    try:
        auth = load_auth()
    except Exception as exc:
        return False, f"读取鉴权配置失败：{exc}"
    auth["use_https"] = bool(use_https)
    try:
        AUTH_FILE.write_text(json.dumps(auth, indent=2), encoding="utf-8")
        os.chmod(AUTH_FILE, 0o600)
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

    import threading
    threading.Thread(target=_restart, daemon=True).start()
    return True, f"已切换为 {mode} 模式，面板正在重启，请稍候用 {scheme}://服务器IP:{port}/ 重新打开；若 10 秒后仍打不开，请在终端执行 systemctl restart lgw-box-panel。"


def get_panel_mode() -> dict:
    try:
        auth = load_auth()
    except Exception:
        return {"use_https": True, "port": 2012}
    return {"use_https": bool(auth.get("use_https", True)), "port": auth.get("port", 2012)}


def sign_session(username: str, secret: str) -> str:
    exp = int(time.time()) + SESSION_TTL
    msg = f"{username}|{exp}"
    sig = hmac.new(secret.encode(), msg.encode(), hashlib.sha256).hexdigest()
    return base64.urlsafe_b64encode(f"{msg}|{sig}".encode()).decode()


def verify_session(token: str, secret: str) -> bool:
    if not token:
        return False
    try:
        raw = base64.urlsafe_b64decode(token.encode()).decode()
        username, exp_s, sig = raw.split("|", 2)
        if int(exp_s) < int(time.time()):
            return False
        exp_sig = hmac.new(secret.encode(), f"{username}|{exp_s}".encode(), hashlib.sha256).hexdigest()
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
            tag = json.loads(resp.read().decode("utf-8"))["tag_name"]
        url = f"https://github.com/SagerNet/sing-box/releases/download/{tag}/sing-box-{tag.lstrip('v')}-{arch}.tar.gz"

        with tempfile.TemporaryDirectory() as tmpd:
            tgz = Path(tmpd) / "sb.tar.gz"
            urllib.request.urlretrieve(url, str(tgz))
            with tarfile.open(tgz, "r:gz") as tf:
                for m in tf.getmembers():
                    if m.name.endswith("/sing-box") and m.isfile():
                        fobj = tf.extractfile(m)
                        if fobj:
                            SB_BIN.write_bytes(fobj.read())
                            os.chmod(SB_BIN, 0o755)
                            break

        if not SB_BIN.is_file():
            return False, "解压 sing-box 二进制失败"

        if shutil.which("systemctl"):
            svc = Path("/etc/systemd/system/sing-box.service")
            if not svc.is_file():
                svc.write_text(
                    "[Unit]\nDescription=sing-box service\nAfter=network.target nss-lookup.target\n\n"
                    "[Service]\nUser=root\nWorkingDirectory=/root\n"
                    "CapabilityBoundingSet=CAP_NET_ADMIN CAP_NET_BIND_SERVICE CAP_DAC_READ_SEARCH\n"
                    "AmbientCapabilities=CAP_NET_ADMIN CAP_NET_BIND_SERVICE CAP_DAC_READ_SEARCH\n"
                    f"ExecStart={SB_BIN} run -c {SB_RUNTIME_JSON}\n"
                    "Restart=on-failure\nRestartSec=3\nLimitNOFILE=infinity\n\n"
                    "[Install]\nWantedBy=multi-user.target\n",
                    encoding="utf-8",
                )
                subprocess.run(["systemctl", "daemon-reload"], check=False)
                subprocess.run(["systemctl", "enable", "sing-box.service"], check=False)
        elif Path("/etc/alpine-release").is_file():
            init_p = Path("/etc/init.d/sing-box")
            init_p.write_text(
                "#!/sbin/openrc-run\ndescription=\"sing-box\"\n"
                f"command=\"{SB_BIN}\"\ncommand_args=\"run -c {SB_RUNTIME_JSON}\"\n"
                "command_background=true\npidfile=\"/var/run/sing-box.pid\"\n",
                encoding="utf-8",
            )
            os.chmod(init_p, 0o755)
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


def is_singbox_active() -> bool:
    if shutil.which("systemctl"):
        r = subprocess.run(["systemctl", "is-active", "sing-box"], capture_output=True, text=True, timeout=4)
        if r.stdout.strip() == "active":
            return True
    return subprocess.run(["pgrep", "-f", "sing-box"], capture_output=True).returncode == 0


def ensure_base_fragment():
    SB_FRAG_DIR.mkdir(parents=True, exist_ok=True)
    base_f = SB_FRAG_DIR / "00_base.json"
    if not base_f.is_file():
        base_doc = {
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
        base_f.write_text(json.dumps(base_doc, indent=2) + "\n", encoding="utf-8")


def merge_and_validate() -> tuple[bool, str]:
    sb = find_sb_bin()
    if not os.path.isfile(sb) and not shutil.which(sb):
        return False, "尚未安装 sing-box，请先点击一键部署节点"

    ensure_base_fragment()
    SB_WORK_DIR.mkdir(parents=True, exist_ok=True)
    tmp_cfg = SB_WORK_DIR / "config.tmp_check.json"
    tmp_cfg.unlink(missing_ok=True)

    m = subprocess.run([sb, "merge", tmp_cfg.name, "-C", str(SB_FRAG_DIR), "-D", str(SB_WORK_DIR)], cwd=str(SB_WORK_DIR), capture_output=True, text=True, timeout=15)
    if m.returncode != 0 or not tmp_cfg.is_file():
        tmp_cfg.unlink(missing_ok=True)
        return False, f"合并分片失败: {(m.stderr or m.stdout).strip()}"

    c = subprocess.run([sb, "check", "-c", str(tmp_cfg), "-D", str(SB_WORK_DIR)], cwd=str(SB_WORK_DIR), capture_output=True, text=True, timeout=15)
    if c.returncode != 0:
        tmp_cfg.unlink(missing_ok=True)
        return False, f"sing-box 配置语法校验未通过: {(c.stderr or c.stdout).strip()}"

    os.replace(tmp_cfg, SB_RUNTIME_JSON)
    return True, "OK"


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
                    return [
                        ((u.get("name") or u.get("username") or "default").split("-", 1)[0], u.get("uuid") or u.get("password") or uuid_v4())
                        for u in users
                    ]
            except Exception:
                continue
    return [("default", uuid_v4())]


def quick_deploy_node(payload: dict) -> tuple[bool, str]:
    proto = payload.get("proto", "")
    ok_sb, sb_or_err = ensure_singbox_installed()
    if not ok_sb:
        return False, sb_or_err

    SB_FRAG_DIR.mkdir(parents=True, exist_ok=True)
    base_users = get_base_users()

    if proto == "reality":
        target_name = "07_VLESS_vision_reality_inbounds.json"
        ok_p, port, err_p = parse_int(payload.get("port"), secrets.randbelow(15000) + 20000, 1, 65535, "端口号")
        if not ok_p:
            return False, err_p
        conflict = check_port_conflict(port, target_name)
        if conflict:
            return False, conflict

        sni = (payload.get("sni") or "addons.mozilla.org").strip()
        if not sni or "/" in sni or " " in sni:
            return False, "伪装域名 SNI 格式不合法（如 addons.mozilla.org）"

        kp = subprocess.check_output([sb_or_err, "generate", "reality-keypair"], text=True, timeout=5)
        priv_k = next((ln.split()[-1].strip() for ln in kp.splitlines() if "PrivateKey" in ln), "")
        pub_k = next((ln.split()[-1].strip() for ln in kp.splitlines() if "PublicKey" in ln), "")
        if not priv_k or not pub_k:
            return False, "生成 Reality 密钥失败"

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
                    "users": [{"name": f"{p}-Reality_Vision", "uuid": c, "flow": "xtls-rprx-vision"} for p, c in base_users],
                    "tls": {
                        "enabled": True,
                        "server_name": sni,
                        "reality": {
                            "enabled": True,
                            "handshake": {"server": sni, "server_port": 443},
                            "private_key": priv_k,
                            "short_id": ["", "6ba85179e30d4fc2"],
                        },
                    },
                }
            ]
        }
        target_f.write_text(json.dumps(doc, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        open_firewall_port(port, "tcp")

    elif proto == "hysteria2":
        target_name = "06_hysteria2_inbounds.json"
        ok_p, port, err_p = parse_int(payload.get("port"), secrets.randbelow(15000) + 30000, 1, 65535, "UDP 端口")
        if not ok_p:
            return False, err_p
        conflict = check_port_conflict(port, target_name)
        if conflict:
            return False, conflict
        ok_d, down_mbps, err_d = parse_int(payload.get("down_mbps"), 300, 10, 10000, "下行带宽")
        if not ok_d:
            return False, err_d
        ok_u, up_mbps, err_u = parse_int(payload.get("up_mbps"), 100, 10, 10000, "上行带宽")
        if not ok_u:
            return False, err_u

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
        target_f.write_text(json.dumps(doc, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        open_firewall_port(port, "udp")
        open_firewall_port(port, "tcp")
    else:
        return False, "未知协议类型"

    ok, msg = merge_and_validate()
    if not ok:
        if old_raw is None:
            target_f.unlink(missing_ok=True)
        else:
            target_f.write_bytes(old_raw)
        # Reality 分支同时回滚 reality_key，避免公钥与回滚后的配置脱节
        if proto == "reality":
            if _rk_old is None:
                _rk_f.unlink(missing_ok=True)
            else:
                _rk_f.write_bytes(_rk_old)
        return False, f"配置预检失败，已回滚：{msg}"

    ok_svc, svc_err = control_singbox("restart")
    if not ok_svc:
        return False, f"重启 sing-box 失败：{svc_err}"
    p_label = f"TCP {port}" if proto == "reality" else f"UDP {port}"
    return True, f"节点部署成功！请确认云服务商后台防火墙/安全组已放行 {p_label} 端口。"


def delete_inbound_node(payload: dict) -> tuple[bool, str]:
    fname = Path(payload.get("file", "")).name
    if not fname.endswith("inbounds.json"):
        return False, "非法文件名"
    target = (SB_FRAG_DIR / fname).resolve()
    if target.parent != SB_FRAG_DIR.resolve() or not target.is_file():
        return False, "节点文件不存在"

    remaining = [f for f in SB_FRAG_DIR.glob("*inbounds.json") if f.name != fname]
    bak = target.read_bytes()
    target.unlink()

    if not remaining:
        control_singbox("stop")
        SB_RUNTIME_JSON.unlink(missing_ok=True)
        return True, f"已删除节点 [{fname}] 并停止 sing-box 服务"

    ok, msg = merge_and_validate()
    if not ok:
        target.write_bytes(bak)
        return False, f"删除后校验异常，已恢复：{msg}"
    control_singbox("restart")
    return True, f"已删除节点 [{fname}] 并平滑重启 sing-box"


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
    is_self_cert = ("panel/cert.pem" in cert_p) or ("self_cert" in cert_p) or sni in ("www.bing.com", "lgw-box.local", "")

    host = public_ip if (is_reality or is_self_cert) else sni
    if ":" in host and not host.startswith("["):
        host = f"[{host}]"

    uname = user.get("name") or user.get("username") or "default"
    remark = urllib.parse.quote(uname)

    if proto == "vless":
        uid = user.get("uuid", "")
        flow = user.get("flow", "")
        if is_reality:
            pbk = get_reality_pbk(reality.get("private_key", ""))
            sids = reality.get("short_id") or [""]
            sid = next((x for x in sids if x), "6ba85179e30d4fc2")
            return f"vless://{uid}@{host}:{port}?encryption=none&security=reality&type=tcp&sni={sni}&fp=chrome&pbk={pbk}&sid={sid}&flow={flow}#{remark}"
        _ws_path = ""
        if net == "ws":
            _p = (transport.get("path") or "").strip()
            if _p:
                _ws_path = "&path=" + urllib.parse.quote(_p, safe="/")
        return f"vless://{uid}@{host}:{port}?encryption=none&security=tls&type={net}&sni={sni}&fp=chrome&flow={flow}{_ws_path}#{remark}"

    if proto == "hysteria2":
        pwd = urllib.parse.quote(user.get("password", ""))
        ins = "1" if is_self_cert else "0"
        peer = sni or "www.bing.com"
        return f"hysteria2://{pwd}@{host}:{port}?peer={peer}&insecure={ins}&sni={peer}&alpn=h3#{remark}"

    if proto == "tuic":
        uid = user.get("uuid", "")
        pwd = urllib.parse.quote(user.get("password", ""))
        cc = inbound.get("congestion_control", "bbr")
        ins = "1" if is_self_cert else "0"
        return f"tuic://{uid}:{pwd}@{host}:{port}?congestion_control={cc}&alpn=h3&sni={sni}&udp_relay_mode=native&allow_insecure={ins}#{remark}"

    if proto == "trojan":
        pwd = urllib.parse.quote(user.get("password", ""))
        ins = "1" if is_self_cert else "0"
        return f"trojan://{pwd}@{host}:{port}?security=tls&sni={sni}&allowInsecure={ins}&fp=chrome#{remark}"

    if proto == "anytls":
        pwd = urllib.parse.quote(user.get("password", ""))
        ins = "1" if is_self_cert else "0"
        return f"anytls://{pwd}@{host}:{port}?peer={sni}&insecure={ins}&sni={sni}#{remark}"

    return ""


def collect_dashboard() -> dict:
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
                tls = ib.get("tls", {})
                sec = "reality" if tls.get("reality", {}).get("enabled") else ("tls" if tls.get("enabled") else "none")
                users = []
                for u in ib.get("users", []):
                    uname = u.get("name") or u.get("username") or "default"
                    users.append({
                        "name": uname,
                        "prefix": uname.split("-", 1)[0],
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
                    "sni": tls.get("server_name", ""),
                    "up_mbps": ib.get("down_mbps"),
                    "down_mbps": ib.get("up_mbps"),
                    "users": users,
                })

    _mode = get_panel_mode()
    return {
        "status": {
            "active": active,
            "version": ver,
            "bbr": f"{bbr} (Socket缓冲 {rmem})",
            "public_ip": pub_ip,
            "load": f"{load[0]:.2f} / {load[1]:.2f} / {load[2]:.2f}",
            "frag_dir": str(SB_FRAG_DIR),
            "use_https": _mode["use_https"],
            "panel_port": _mode["port"],
        },
        "cert": inspect_cert_info(),
        "inbounds": inbounds,
    }


def make_user_obj(fname: str, proto: str, prefix: str, cred: str, existing: list) -> dict:
    _, suffix, vision = PROTO_SUFFIX_MAP.get(fname, (proto, proto, False))
    full = f"{prefix}-{suffix}"
    if proto == "vless":
        flow = "xtls-rprx-vision" if vision else (existing[0].get("flow", "") if existing else "")
        return {"name": full, "uuid": cred, **({"flow": flow} if flow else {})}
    if proto in ("hysteria2", "trojan", "anytls"):
        return {"name": full, "password": cred}
    if proto == "tuic":
        return {"name": full, "uuid": cred, "password": cred}
    return {"name": full, "uuid": cred}


def mutate_users(action: str, payload: dict) -> tuple[bool, str]:
    files = sorted(SB_FRAG_DIR.glob("*inbounds.json")) if SB_FRAG_DIR.is_dir() else []
    if not files:
        return False, "当前还没有任何节点，请先在上方点击「一键部署」创建节点"

    backups = {f: f.read_bytes() for f in files}
    try:
        if action == "add":
            name = (payload.get("name") or "").strip()
            if not USER_NAME_RE.match(name):
                return False, "用户名仅限 1~32 位英文字母、数字或下划线（如 phone、pad_1）"
            cred = (payload.get("uuid") or "").strip() or uuid_v4()

            added = 0
            for f in files:
                doc = json.loads(backups[f].decode("utf-8"))
                ib = doc["inbounds"][0]
                users = ib.setdefault("users", [])
                if any((u.get("name") or "").split("-", 1)[0] == name for u in users):
                    continue
                users.append(make_user_obj(f.name, ib.get("type", ""), name, cred, users))
                f.write_text(json.dumps(doc, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
                added += 1
            if added == 0:
                return False, f"用户 '{name}' 已存在"

        elif action == "delete":
            pfx = (payload.get("prefix") or "").strip()
            cred = (payload.get("credential") or "").strip()
            for f in files:
                doc = json.loads(backups[f].decode("utf-8"))
                ib = doc["inbounds"][0]
                users = ib.get("users", [])
                filtered = [
                    u for u in users
                    if not ((pfx and (u.get("name") or "").split("-", 1)[0] == pfx) or (cred and (u.get("uuid") == cred or u.get("password") == cred)))
                ]
                # 只有真正会把该节点删空时才拒绝；要删的用户不在此节点时不拦
                if users and len(filtered) == 0:
                    for bf, raw in backups.items():
                        bf.write_bytes(raw)
                    return False, f"节点 [{f.name}] 至少需保留 1 个用户，禁止删空"
                ib["users"] = filtered
                f.write_text(json.dumps(doc, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        else:
            return False, "未知操作"

        ok, msg = merge_and_validate()
        if not ok:
            for bf, raw in backups.items():
                bf.write_bytes(raw)
            return False, f"配置预检失败，已自动回滚：{msg}"

        ok_s, err_s = control_singbox("restart")
        if not ok_s:
            for bf, raw in backups.items():
                bf.write_bytes(raw)
            merge_and_validate()
            control_singbox("restart")
            return False, f"重启异常，已自动回滚：{err_s}"
        return True, "已同步所有协议节点并平滑重启 sing-box！"
    except Exception as exc:
        for bf, raw in backups.items():
            bf.write_bytes(raw)
        return False, f"操作异常已回滚：{exc}"


HTML_PAGE = """<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>lgw-box · sing-box 网页管理面板</title>
<style>
:root{--bg:#0b1120;--panel:#162032;--border:#293548;--text:#f1f5f9;--sub:#94a3b8;--pri:#38bdf8;--ok:#22c55e;--warn:#f59e0b;--err:#ef4444;}
*{box-sizing:border-box;margin:0;padding:0;font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif;}
body{background:var(--bg);color:var(--text);padding:20px;min-height:100vh;line-height:1.5;}
.wrap{max-width:1160px;margin:0 auto;}
.card{background:var(--panel);border:1px solid var(--border);border-radius:12px;padding:18px 20px;margin-bottom:18px;}
.flex{display:flex;align-items:center;justify-content:space-between;gap:12px;flex-wrap:wrap;}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(220px,1fr));gap:12px;margin-top:14px;}
.guide-grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(310px,1fr));gap:14px;margin-top:14px;}
.guide-box{background:#0f172a;border:1px solid var(--border);border-radius:10px;padding:14px;}
.guide-box h3{font-size:14px;margin-bottom:6px;color:var(--pri);}
.guide-box p{font-size:12.5px;color:var(--sub);line-height:1.6;}
.stat{background:#0f172a;border:1px solid var(--border);border-radius:9px;padding:13px;}
.stat .k{font-size:12px;color:var(--sub);margin-bottom:5px;}
.stat .v{font-size:14px;font-weight:600;}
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
th,td{padding:10px 8px;border-bottom:1px solid var(--border);text-align:left;}
th{color:var(--sub);font-weight:500;}
code{background:#0f172a;padding:3px 6px;border-radius:4px;font-size:12px;word-break:break-all;}
details summary{cursor:pointer;font-weight:600;font-size:15px;user-select:none;}
.hidden{display:none!important;}
#loginBox{max-width:390px;margin:95px auto;}
.toast{position:fixed;right:20px;bottom:20px;background:#0284c7;color:#fff;padding:11px 16px;border-radius:8px;font-size:13px;z-index:99;max-width:430px;box-shadow:0 8px 24px rgba(0,0,0,.4);}
</style>
</head>
<body>
<div id="loginBox" class="card hidden">
  <h2 style="font-size:18px;margin-bottom:6px;">lgw-box · 节点管理台登录</h2>
  <p style="font-size:12px;color:var(--sub);margin-bottom:14px;">SSH 终端输入 <code>lgw</code> 选择 1 → 3 可随时重置密码</p>
  <div style="display:flex;flex-direction:column;gap:12px;">
    <input id="uIn" placeholder="管理员用户名 (默认 admin)" autocomplete="username">
    <input id="pIn" type="password" placeholder="管理员密码" autocomplete="current-password">
    <button class="b-pri" onclick="login()" id="loginBtn">安全登录</button>
    <div id="lErr" style="color:var(--err);font-size:13px;"></div>
  </div>
</div>

<div id="mainBox" class="wrap hidden">
  <div class="card">
    <div class="flex">
      <div>
        <h1 style="font-size:20px;">lgw-box · sing-box 轻量管理面板</h1>
        <div style="font-size:12px;color:var(--sub);margin-top:4px;" id="dirInfo"></div>
      </div>
      <div class="flex">
        <button class="b-ok" onclick="copyAllBase64()">一键复制整机 Base64 订阅</button>
        <button class="b-pri" onclick="restartSvc()">合并并重启 sing-box</button>
        <button class="b-sec" id="modeBtn" onclick="togglePanelMode()">切换为 HTTP</button>
        <button class="b-sec" onclick="logout()">退出登录</button>
      </div>
    </div>
    <div class="grid">
      <div class="stat"><div class="k">sing-box 状态</div><div class="v" id="vState">-</div></div>
      <div class="stat"><div class="k">核心版本</div><div class="v" id="vVer">-</div></div>
      <div class="stat"><div class="k">拥塞控制 & 缓冲</div><div class="v" id="vBbr">-</div></div>
      <div class="stat"><div class="k">VPS 公网 IP / 负载</div><div class="v" id="vIp">-</div></div>
      <div class="stat"><div class="k">面板访问模式</div><div class="v" id="vMode">-</div></div>
    </div>
  </div>

  <div class="card">
    <details id="guideDetails" open>
      <summary>新手必读部署指南：协议推荐原因 & 到底要不要绑域名？（附一键建节点）</summary>
      <div class="guide-grid">
        <div class="guide-box">
          <h3>1. 主力首选：VLESS + Reality + Vision <span class="tag tag-ok">强烈推荐 · 免域名</span></h3>
          <p><strong>推荐原因：</strong>目前抗封锁与隐蔽性最强。借用 Mozilla/微软/苹果等大厂网站完成真实 TLS 握手，<strong>无需买域名、无需签发证书、永不过期</strong>，握手延迟极低，适合一切线路做日常主力。</p>
          <div style="display:flex;gap:8px;margin-top:10px;">
            <input id="rPort" placeholder="端口(留空随机)" style="width:125px;">
            <input id="rSni" value="addons.mozilla.org" placeholder="伪装域名 SNI">
            <button class="b-pri" onclick="quickCreate('reality')">一键部署 Reality</button>
          </div>
        </div>
        <div class="guide-box">
          <h3>2. 跨洋速度档：Hysteria2 <span class="tag tag-warn">高延迟提速 · 免域名可用</span></h3>
          <p><strong>推荐原因：</strong>基于 QUIC/UDP 协议，专为<strong>美西跨洋高延迟（如洛杉矶）或晚高峰高丢包线路</strong>设计，单连接即可跑满本地家宽。自用直接采用内置自签证书即可；带宽请按实际家宽填写。</p>
          <div style="display:flex;gap:8px;margin-top:10px;">
            <input id="hPort" placeholder="UDP端口(随机)" style="width:125px;">
            <input id="hDown" value="300" placeholder="下行Mbps" style="width:95px;">
            <button class="b-pri" onclick="quickCreate('hysteria2')">一键部署 HY2</button>
          </div>
        </div>
        <div class="guide-box">
          <h3>3. 到底需不需要绑定自己的域名？</h3>
          <p>
            • <strong>90% 个人自用建议【不绑域名】</strong>：省钱、免开 80 端口验证、不会因 90 天续签失败断网，更不会在公开 SSL 证书透明度日志（CT Log）中暴露你的 VPS IP。<br>
            • <strong>何时才绑域名？</strong>① 多机经常换 IP（改 DNS 免改客户端）；② 想消除本面板首次打开的自签提示（建议用闲置域名申请 <code>*.xxx</code> 通配符证书在下方替换，切勿使用正规主站域名）。<br>
            • <strong>为何没有 VMess？</strong>VMess 开销大且特征陈旧易被识别封端口，已淘汰。
          </p>
        </div>
      </div>
    </details>
  </div>

  <div class="card">
    <details>
      <summary>面板 SSL 证书设置（上传 / 替换自定义证书路径 · 零停机切换浏览器绿锁）</summary>
      <div style="margin-top:12px;font-size:13px;color:var(--sub);background:#0f172a;padding:10px 14px;border-radius:8px;border:1px solid var(--border);">
        当前生效证书：<strong style="color:var(--text);" id="cSource">-</strong> | 主体：<code id="cSubj">-</code> | 到期：<code id="cExp">-</code>
      </div>
      <div class="guide-grid" style="margin-top:12px;">
        <div class="guide-box">
          <h3>方式 A：填写服务器已有证书文件路径</h3>
          <p style="margin-bottom:8px;">适合已通过 <code>lgw</code> 菜单、acme.sh 或 1Panel 签好证书的用户：</p>
          <div style="display:flex;flex-direction:column;gap:8px;">
            <input id="certPathIn" placeholder="证书公钥路径，如 /etc/lgw-box/tls/sub.example.com.crt">
            <input id="keyPathIn" placeholder="证书私钥路径，如 /etc/lgw-box/tls/sub.example.com.key">
            <div style="display:flex;gap:8px;">
              <button class="b-pri" onclick="applyCertPath()">校验并应用路径证书</button>
              <button class="b-sec" onclick="resetSelfCert()">恢复默认自签证书</button>
            </div>
          </div>
        </div>
        <div class="guide-box">
          <h3>方式 B：选择本地证书文件上传 / 粘贴 PEM 内容</h3>
          <div style="display:flex;gap:8px;margin-bottom:8px;font-size:12px;color:var(--sub);align-items:center;">
            <span>选择文件：</span>
            <input type="file" accept=".crt,.pem,.cer" onchange="readLocalFile(this,'certPemIn')" style="padding:4px;">
            <input type="file" accept=".key,.pem" onchange="readLocalFile(this,'keyPemIn')" style="padding:4px;">
          </div>
          <div style="display:flex;flex-direction:column;gap:8px;">
            <textarea id="certPemIn" rows="2" placeholder="粘贴证书全文 (-----BEGIN CERTIFICATE----- ...)"></textarea>
            <textarea id="keyPemIn" rows="2" placeholder="粘贴私钥全文（PEM 格式）"></textarea>
            <button class="b-pri" onclick="applyCertPem()">校验并上传替换证书</button>
          </div>
        </div>
      </div>
    </details>
  </div>

  <div class="card">
    <div class="flex">
      <div>
        <strong style="font-size:15px;">多协议同步用户管理（与 SSH 终端 `lgw` 命令实时互通）</strong>
        <div style="font-size:12px;color:var(--sub);margin-top:3px;">仅限字母/数字/下划线，添加后自动同步写入当前全部协议节点</div>
      </div>
      <div style="display:flex;gap:8px;flex-wrap:wrap;">
        <input id="gName" placeholder="用户名 (如 phone / pad_1)" style="width:205px;">
        <input id="gUuid" placeholder="自定义 UUID/密码 (留空随机)" style="width:225px;">
        <button class="b-pri" onclick="addGlobalUser()">+ 新增用户</button>
      </div>
    </div>
  </div>

  <div id="ibList"></div>
</div>
<div id="toast" class="toast hidden"></div>

<script>
let allUris=[];
function msg(t){const el=document.getElementById('toast');el.textContent=t;el.classList.remove('hidden');clearTimeout(window._tm);window._tm=setTimeout(()=>el.classList.add('hidden'),3600);}
function esc(s){return String(s??'').replace(/[&<>"']/g,m=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[m]));}
function escJs(s){return String(s??'').replace(/\\/g,'\\\\').replace(/'/g,"\\'");}
async function req(url,opt={}){
  const hdrs=Object.assign({'Content-Type':'application/json','X-Requested-With':'LgwBoxPanel'},opt.headers||{});
  const r=await fetch(url,Object.assign({},opt,{headers:hdrs}));
  if(r.status===401){document.getElementById('mainBox').classList.add('hidden');document.getElementById('loginBox').classList.remove('hidden');throw new Error('401');}
  return r.json();
}
async function login(){
  const username=document.getElementById('uIn').value.trim();
  const password=document.getElementById('pIn').value;
  const r=await fetch('/api/login',{method:'POST',headers:{'Content-Type':'application/json','X-Requested-With':'LgwBoxPanel'},body:JSON.stringify({username,password})});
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
  const b64=btoa(unescape(encodeURIComponent(allUris.join('\n'))));
  await cp(b64,'已复制整机 Base64 订阅！打开 v2rayN / FlClash / Karing / Shadowrocket 直接粘贴导入即可');
}
function readLocalFile(input,targetId){
  const f=input.files&&input.files[0];
  if(!f)return;
  const reader=new FileReader();
  reader.onload=e=>{document.getElementById(targetId).value=e.target.result.trim();msg('已读取文件: '+f.name);};
  reader.readAsText(f);
}
async function applyCertPath(){
  const cert_path=document.getElementById('certPathIn').value.trim();
  const key_path=document.getElementById('keyPathIn').value.trim();
  if(!cert_path||!key_path)return msg('请完整填写证书与私钥的服务器绝对路径');
  const r=await req('/api/cert/update',{method:'POST',body:JSON.stringify({mode:'path',cert_path,key_path})});
  msg(r.message||r.error);
  if(r.ok)refresh();
}
async function applyCertPem(){
  const cert_pem=document.getElementById('certPemIn').value.trim();
  const key_pem=document.getElementById('keyPemIn').value.trim();
  if(!cert_pem||!key_pem)return msg('请先选择文件或粘贴完整的证书与私钥 PEM 内容');
  const r=await req('/api/cert/update',{method:'POST',body:JSON.stringify({mode:'pem',cert_pem,key_pem})});
  msg(r.message||r.error);
  if(r.ok){document.getElementById('certPemIn').value='';document.getElementById('keyPemIn').value='';refresh();}
}
async function resetSelfCert(){
  if(!confirm('确定恢复为内置的 10 年期 ECDSA 自签名证书吗？'))return;
  const r=await req('/api/cert/update',{method:'POST',body:JSON.stringify({mode:'reset_self'})});
  msg(r.message||r.error);
  if(r.ok)refresh();
}
async function quickCreate(proto){
  msg('正在部署节点（首次若未安装 sing-box 会自动拉取官方核心，约需 3~10 秒）...');
  const body=proto==='reality'
    ?{proto,port:document.getElementById('rPort').value.trim(),sni:document.getElementById('rSni').value.trim()||'addons.mozilla.org'}
    :{proto,port:document.getElementById('hPort').value.trim(),down_mbps:document.getElementById('hDown').value.trim()||'300',up_mbps:'100'};
  const r=await req('/api/nodes/quick_create',{method:'POST',body:JSON.stringify(body)});
  msg(r.message||r.error);
  if(r.ok)refresh();
}
async function delNode(file,tag){
  if(!confirm('确定删除整个协议节点 ['+tag+'] ('+file+') 吗？'))return;
  const r=await req('/api/nodes/delete',{method:'POST',body:JSON.stringify({file})});
  msg(r.message||r.error);
  if(r.ok)refresh();
}
async function refresh(){
  try{
    const d=await req('/api/dashboard');
    document.getElementById('loginBox').classList.add('hidden');
    document.getElementById('mainBox').classList.remove('hidden');
    const s=d.status;
    document.getElementById('dirInfo').textContent='配置分片目录: '+s.frag_dir+' | 终端快捷调出命令: lgw';
    document.getElementById('vState').innerHTML=s.active?'<span class="tag tag-ok">运行中 (Active)</span>':'<span class="tag tag-err">未运行</span>';
    document.getElementById('vVer').textContent=s.version;
    document.getElementById('vBbr').textContent=s.bbr;
    document.getElementById('vIp').textContent=s.public_ip+' ('+s.load+')';
    const _https = s.use_https !== false;
    document.getElementById('vMode').innerHTML=_https?'<span class="tag tag-ok">HTTPS 加密</span>':'<span class="tag tag-warn">HTTP 明文（仅局域网）</span>';
    document.getElementById('modeBtn').textContent=_https?'切换为 HTTP':'切换为 HTTPS';
    window._panelUseHttps=_https;
    window._panelPort=s.panel_port||2012;

    if(d.cert){
      document.getElementById('cSource').textContent=d.cert.source;
      document.getElementById('cSubj').textContent=d.cert.subject;
      document.getElementById('cExp').textContent=d.cert.expires;
    }
    if(d.inbounds&&d.inbounds.length){document.getElementById('guideDetails').open=false;}

    allUris=[];
    const box=document.getElementById('ibList');
    box.innerHTML='';
    if(!d.inbounds.length){
      box.innerHTML='<div class="card" style="color:var(--sub);line-height:1.8;">当前还没有任何节点。<strong>零基础新手请直接点击上方「一键部署 Reality」按钮</strong>，3 秒即可生成免域名抗封锁节点！</div>';
      return;
    }
    d.inbounds.forEach(ib=>{
      ib.users.forEach(u=>{if(u.uri)allUris.push(u.uri);});
      const speedTxt=(ib.up_mbps||ib.down_mbps)?` | 速率档: ↑${ib.up_mbps}M / ↓${ib.down_mbps}M`:'';
      const fwProto=(ib.type==='hysteria2'||ib.type==='tuic')?'UDP':'TCP';
      const rows=ib.users.map(u=>`
        <tr>
          <td><strong>${esc(u.name)}</strong></td>
          <td><code>${esc(u.credential)}</code></td>
          <td>
            ${u.uri?`<button class="b-sec" onclick="cp('${escJs(u.uri)}','节点链接已复制，可直接导入客户端！')">复制节点链接</button>`:'-'}
            <button class="b-del" style="margin-left:6px;" onclick="delUser('${escJs(u.prefix)}','${escJs(u.credential)}')">删除用户</button>
          </td>
        </tr>`).join('');
      const el=document.createElement('div');
      el.className='card';
      el.innerHTML=`
        <div class="flex">
          <div>
            <span class="tag tag-proto">${esc(ib.type)}</span>
            <strong style="margin-left:8px;font-size:16px;">${esc(ib.tag)}</strong>
            <span style="color:var(--sub);font-size:12px;margin-left:10px;">云安全组需放行: <strong>${fwProto} ${ib.port}</strong> | 安全: ${esc(ib.security)} ${ib.sni?'('+esc(ib.sni)+')':''}${speedTxt}</span>
          </div>
          <button class="b-sec" style="color:var(--err);" onclick="delNode('${escJs(ib.file)}','${escJs(ib.tag)}')">删除此协议节点</button>
        </div>
        <table>
          <thead><tr><th>用户名称</th><th>UUID / 密码</th><th style="width:220px;">操作</th></tr></thead>
          <tbody>${rows}</tbody>
        </table>`;
      box.appendChild(el);
    });
  }catch(e){}
}
async function addGlobalUser(){
  const name=document.getElementById('gName').value.trim();
  const uuid=document.getElementById('gUuid').value.trim();
  if(!name)return msg('请先填写新用户名（如 phone）');
  const r=await req('/api/users/add',{method:'POST',body:JSON.stringify({name,uuid})});
  msg(r.message||r.error);
  if(r.ok){document.getElementById('gName').value='';document.getElementById('gUuid').value='';refresh();}
}
async function delUser(prefix,credential){
  if(!confirm('确认从所有节点中同步删除用户 ['+prefix+'] 吗？'))return;
  const r=await req('/api/users/delete',{method:'POST',body:JSON.stringify({prefix,credential})});
  msg(r.message||r.error);
  if(r.ok)refresh();
}
async function restartSvc(){
  const r=await req('/api/service/restart',{method:'POST'});
  msg(r.message||r.error);
  setTimeout(refresh,800);
}
async function togglePanelMode(){
  const cur = window._panelUseHttps !== false;
  const target = !cur;
  if(!confirm('确定要把面板切换为 '+(target?'HTTPS 加密':'HTTP 明文')+' 模式吗？切换后面板将重启，地址会变成 '+(target?'https':'http')+'://服务器IP:'+(window._panelPort||2012)+'/，请用新地址重新打开。')) return;
  const r=await req('/api/mode/set',{method:'POST',body:JSON.stringify({use_https:target})});
  msg(r.message||r.error);
  if(r.ok){
    const scheme = target?'https':'http';
    const port = window._panelPort||2012;
    setTimeout(()=>{ location.href = scheme+'://'+location.hostname+':'+port+'/'; }, 2500);
  }
}
document.getElementById('pIn').addEventListener('keydown',e=>{if(e.key==='Enter')login();});
document.getElementById('loginBtn').textContent = location.protocol==='https:' ? '安全登录 (HTTPS)' : '安全登录 (HTTP 明文)';
refresh();
</script>
</body>
</html>
"""


class Handler(BaseHTTPRequestHandler):
    def log_message(self, fmt, *args):
        return

    def reply_json(self, status: int, data: dict, headers: dict = None):
        raw = json.dumps(data, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(raw)))
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        if headers:
            for k, v in headers.items():
                self.send_header(k, v)
        self.end_headers()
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
        return bool(m and verify_session(m.value, load_auth()["secret_key"]))

    def do_GET(self):
        if self.path == "/" or self.path.startswith("/index.html"):
            raw = HTML_PAGE.encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(raw)))
            self.send_header("X-Frame-Options", "DENY")
            self.end_headers()
            self.wfile.write(raw)
            return
        if self.path == "/api/dashboard":
            if not self.authed():
                return self.reply_json(401, {"ok": False, "error": "Unauthorized"})
            return self.reply_json(200, {"ok": True, **collect_dashboard()})
        self.reply_json(404, {"ok": False, "error": "Not Found"})

    def do_POST(self):
        if self.headers.get("X-Requested-With") != "LgwBoxPanel":
            return self.reply_json(403, {"ok": False, "error": "Forbidden CSRF check"})

        ip = self.client_address[0]
        if self.path == "/api/login":
            now = time.time()
            hist = [t for t in _login_fails.get(ip, []) if now - t < LOGIN_WINDOW]
            _login_fails[ip] = hist
            if len(hist) >= LOGIN_MAX_RETRY:
                return self.reply_json(429, {"ok": False, "error": "登录尝试过多，请 5 分钟后再试"})

            b = self.body_json()
            auth = load_auth()
            u_ok = hmac.compare_digest(b.get("username", ""), auth["username"])
            p_ok = hmac.compare_digest(pbkdf2_hash(b.get("password", ""), auth["salt"]), auth["password_hash"])
            if u_ok and p_ok:
                _login_fails.pop(ip, None)
                tk = sign_session(auth["username"], auth["secret_key"])
                _secure = "; Secure" if ACTIVE_SSL_CTX is not None else ""
                ck = f"lgw_box_token={tk}; HttpOnly{_secure}; SameSite=Strict; Path=/; Max-Age={SESSION_TTL}"
                return self.reply_json(200, {"ok": True}, {"Set-Cookie": ck})

            hist.append(now)
            return self.reply_json(401, {"ok": False, "error": "用户名或密码不正确"})

        if self.path == "/api/logout":
            _secure = "; Secure" if ACTIVE_SSL_CTX is not None else ""
            ck = f"lgw_box_token=deleted; HttpOnly{_secure}; SameSite=Strict; Path=/; Max-Age=0"
            return self.reply_json(200, {"ok": True}, {"Set-Cookie": ck})

        if not self.authed():
            return self.reply_json(401, {"ok": False, "error": "Unauthorized"})

        if self.path == "/api/service/restart":
            ok, msg = merge_and_validate()
            if not ok:
                return self.reply_json(400, {"ok": False, "error": msg})
            ok_s, err_s = control_singbox("restart")
            return self.reply_json(200 if ok_s else 500, {"ok": ok_s, "message": "分片合并校验通过，sing-box 已重启", "error": err_s})

        if self.path == "/api/mode/set":
            b = self.body_json()
            use_https = b.get("use_https")
            if not isinstance(use_https, bool):
                return self.reply_json(400, {"ok": False, "error": "use_https 须为 true/false"})
            ok, msg = set_panel_mode(use_https)
            return self.reply_json(200 if ok else 500, {"ok": ok, "message": msg, "error": msg})

        if self.path == "/api/mode/get":
            return self.reply_json(200, {"ok": True, **get_panel_mode()})

        if self.path == "/api/cert/update":
            ok, msg = verify_and_apply_cert(self.body_json())
            return self.reply_json(200 if ok else 400, {"ok": ok, "message": msg, "error": msg})

        if self.path == "/api/nodes/quick_create":
            ok, msg = quick_deploy_node(self.body_json())
            return self.reply_json(200 if ok else 400, {"ok": ok, "message": msg, "error": msg})

        if self.path == "/api/nodes/delete":
            ok, msg = delete_inbound_node(self.body_json())
            return self.reply_json(200 if ok else 400, {"ok": ok, "message": msg, "error": msg})

        if self.path in ("/api/users/add", "/api/users/delete"):
            act = "add" if self.path.endswith("/add") else "delete"
            ok, msg = mutate_users(act, self.body_json())
            return self.reply_json(200 if ok else 400, {"ok": ok, "message": msg, "error": msg})

        self.reply_json(404, {"ok": False, "error": "Not Found"})


def main():
    global ACTIVE_SSL_CTX
    ap = argparse.ArgumentParser()
    ap.add_argument("--port", type=int, default=None,
                    help="监听端口（不传则用 auth.json 里保存的端口，默认 2012）")
    ap.add_argument("--init-user", type=str, default=None)
    ap.add_argument("--init-pass", type=str, default=None)
    ap.add_argument("--init-only", action="store_true")
    ap.add_argument("--http", dest="http", action="store_true",
                    help="以 HTTP 明文模式启动面板（局域网/内网使用）")
    ap.add_argument("--https", dest="https", action="store_true",
                    help="以 HTTPS 加密模式启动面板（默认，公网推荐）")
    args = ap.parse_args()

    _mode = None
    if args.http:
        _mode = False
    elif args.https:
        _mode = True
    init_security(args.init_user, args.init_pass, args.port, use_https=_mode)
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
        httpd.socket = ACTIVE_SSL_CTX.wrap_socket(httpd.socket, server_side=True)
        print(f"[lgw-box Panel] HTTPS listening on 0.0.0.0:{port}")
    else:
        ACTIVE_SSL_CTX = None
        httpd = ReusableHTTPSServer(("0.0.0.0", port), Handler)
        print(f"[lgw-box Panel] HTTP (plain) listening on 0.0.0.0:{port} - 仅建议局域网/内网使用")
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
