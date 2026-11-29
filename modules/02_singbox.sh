#!/usr/bin/env bash
# lgw-box Module 02: sing-box Core Lifecycle, Protocols, Users & Subscriptions

install_or_upgrade_singbox() {
    ensure_base_tools
    local force="${1:-false}"
    if [[ -x "${SB_BIN}" && "${force}" != "true" ]]; then
        return 0
    fi

    msg_info "---> 正在获取最新官方稳定版 sing-box (${SB_ARCH})..."
    local tag ver url tmp_tgz
    tag="$(curl -fsSL https://api.github.com/repos/SagerNet/sing-box/releases/latest | jq -r '.tag_name')"
    if [[ -z "${tag}" || "${tag}" == "null" ]]; then
        msg_err "获取 sing-box 版本号失败，请检查服务器访问 GitHub 网络。"
        return 1
    fi
    ver="${tag#v}"
    url="https://github.com/SagerNet/sing-box/releases/download/${tag}/sing-box-${ver}-${SB_ARCH}.tar.gz"
    tmp_tgz="/tmp/sing-box-${ver}.tar.gz"

    curl -fL "${url}" -o "${tmp_tgz}"
    mkdir -p "${SB_DIR}"
    tar -xzf "${tmp_tgz}" -C /tmp
    mv -f "/tmp/sing-box-${ver}-${SB_ARCH}/sing-box" "${SB_BIN}"
    chmod 755 "${SB_BIN}"
    rm -rf "${tmp_tgz}" "/tmp/sing-box-${ver}-${SB_ARCH}"

    if [[ "${RELEASE}" == "alpine" ]]; then
        cat > /etc/init.d/sing-box <<EOF
#!/sbin/openrc-run
description="sing-box service"
command="${SB_BIN}"
command_args="run -c ${SB_CONF_DIR}/config.json"
command_background=true
pidfile="/var/run/sing-box.pid"
EOF
        chmod 755 /etc/init.d/sing-box
        rc-update add sing-box default >/dev/null 2>&1 || true
    else
        cat > /etc/systemd/system/sing-box.service <<EOF
[Unit]
Description=sing-box service
After=network.target nss-lookup.target

[Service]
User=root
WorkingDirectory=/root
CapabilityBoundingSet=CAP_NET_ADMIN CAP_NET_BIND_SERVICE CAP_DAC_READ_SEARCH
AmbientCapabilities=CAP_NET_ADMIN CAP_NET_BIND_SERVICE CAP_DAC_READ_SEARCH
ExecStart=${SB_BIN} run -c ${SB_CONF_DIR}/config.json
Restart=on-failure
RestartSec=3
LimitNOFILE=infinity

[Install]
WantedBy=multi-user.target
EOF
        systemctl daemon-reload
        systemctl enable sing-box.service >/dev/null 2>&1 || true
    fi
    msg_ok " ---> sing-box ${tag} 安装就绪！"
}

ensure_sb_base_json() {
    mkdir -p "${SB_FRAG_DIR}"
    if [[ ! -f "${SB_FRAG_DIR}/00_base.json" ]]; then
        cat > "${SB_FRAG_DIR}/00_base.json" <<'EOF'
{
  "log": {
    "level": "warn",
    "timestamp": true
  },
  "dns": {
    "servers": [
      {
        "tag": "local",
        "type": "local"
      }
    ]
  },
  "outbounds": [
    {
      "type": "direct",
      "tag": "direct"
    }
  ],
  "route": {
    "default_domain_resolver": "local",
    "rules": [
      {
        "action": "sniff",
        "timeout": "1s"
      },
      {
        "protocol": "dns",
        "action": "hijack-dns"
      }
    ]
  }
}
EOF
    fi
}

rebuild_and_restart_singbox() {
    ensure_sb_base_json
    local tmp_out="${SB_CONF_DIR}/config.tmp.json"
    rm -f "${tmp_out}"
    if ! "${SB_BIN}" merge config.tmp.json -C "${SB_FRAG_DIR}" -D "${SB_CONF_DIR}"; then
        rm -f "${tmp_out}"
        msg_err " ---> sing-box 分片合并失败！"
        return 1
    fi
    if ! "${SB_BIN}" check -c "${tmp_out}" -D "${SB_CONF_DIR}"; then
        rm -f "${tmp_out}"
        msg_err " ---> sing-box 配置校验未通过！"
        return 1
    fi
    mv -f "${tmp_out}" "${SB_CONF_DIR}/config.json"

    if [[ "${RELEASE}" == "alpine" ]]; then
        rc-service sing-box restart
    else
        systemctl restart sing-box
    fi
    msg_ok " ---> 配置校验通过，sing-box 服务已重启生效！"
}

pick_tls_material() {
    # 输出: cert_path|key_path|sni
    local crt
    crt="$(find "${TLS_DIR}" -maxdepth 1 -name '*.crt' -size +0c 2>/dev/null | sort | head -n 1 || true)"
    if [[ -n "${crt}" ]]; then
        local dom
        dom="$(basename "${crt}" .crt)"
        if [[ -s "${TLS_DIR}/${dom}.key" ]]; then
            echo "${crt}|${TLS_DIR}/${dom}.key|${dom}"
            return 0
        fi
    fi
    ensure_self_signed_cert
    echo "${PANEL_DIR}/cert.pem|${PANEL_DIR}/key.pem|www.bing.com"
}

get_first_user_seed() {
    local f
    f="$(find "${SB_FRAG_DIR}" -maxdepth 1 -name '*inbounds.json' 2>/dev/null | sort | head -n 1 || true)"
    if [[ -n "${f}" ]]; then
        local u pfx cred
        u="$(jq -r '.inbounds[0].users[0].name // "default"' "${f}")"
        pfx="${u%%-*}"
        cred="$(jq -r '.inbounds[0].users[0].uuid // .inbounds[0].users[0].password // empty' "${f}")"
        [[ -n "${cred}" ]] && { echo "${pfx}|${cred}"; return 0; }
    fi
    echo "default|$("${SB_BIN}" generate uuid)"
}

deploy_reality_cli() {
    install_or_upgrade_singbox
    msg_info "\n================ 部署 VLESS + Reality + Vision (免域名主力推荐) ================"
    read -r -p "请输入 TCP 监听端口 [回车随机 20000-35000]: " port
    port="${port:-$((RANDOM % 15000 + 20000))}"
    read -r -p "请输入借用握手的伪装域名 SNI [回车默认 addons.mozilla.org]: " sni
    sni="${sni:-addons.mozilla.org}"

    local kp priv pub seed pfx cred
    kp="$("${SB_BIN}" generate reality-keypair)"
    priv="$(echo "${kp}" | awk '/PrivateKey/{print $2}')"
    pub="$(echo "${kp}" | awk '/PublicKey/{print $2}')"
    echo "publicKey:${pub}" > "${SB_FRAG_DIR}/reality_key"

    IFS='|' read -r pfx cred <<< "$(get_first_user_seed)"

    cat > "${SB_FRAG_DIR}/07_VLESS_vision_reality_inbounds.json" <<EOF
{
  "inbounds": [
    {
      "type": "vless",
      "tag": "VLESS-Reality",
      "listen": "::",
      "listen_port": ${port},
      "tcp_fast_open": true,
      "tcp_multi_path": true,
      "users": [
        {
          "name": "${pfx}-Reality_Vision",
          "uuid": "${cred}",
          "flow": "xtls-rprx-vision"
        }
      ],
      "tls": {
        "enabled": true,
        "server_name": "${sni}",
        "reality": {
          "enabled": true,
          "handshake": {
            "server": "${sni}",
            "server_port": 443
          },
          "private_key": "${priv}",
          "short_id": [
            "",
            "6ba85179e30d4fc2"
          ]
        }
      }
    }
  ]
}
EOF
    allow_port "${port}" tcp
    rebuild_and_restart_singbox
    msg_warn "重要提醒：请确认云服务商后台防火墙/安全组已放行 TCP ${port} 端口！"
    show_accounts_cli
}

deploy_hysteria2_cli() {
    install_or_upgrade_singbox
    msg_info "\n================ 部署 Hysteria2 跨洋速度档 (UDP 高速抗丢包) ================"
    read -r -p "请输入 UDP 监听端口 [回车随机 30000-45000]: " port
    port="${port:-$((RANDOM % 15000 + 30000))}"
    read -r -p "请输入本地宽带下行峰值 Mbps [回车默认 300]: " down_mbps
    down_mbps="${down_mbps:-300}"
    read -r -p "请输入本地宽带上行峰值 Mbps [回车默认 100]: " up_mbps
    up_mbps="${up_mbps:-100}"

    local c_path k_path sni pfx cred
    IFS='|' read -r c_path k_path sni <<< "$(pick_tls_material)"
    IFS='|' read -r pfx cred <<< "$(get_first_user_seed)"

    cat > "${SB_FRAG_DIR}/06_hysteria2_inbounds.json" <<EOF
{
  "inbounds": [
    {
      "type": "hysteria2",
      "tag": "Hysteria2-Speed",
      "listen": "::",
      "listen_port": ${port},
      "up_mbps": ${down_mbps},
      "down_mbps": ${up_mbps},
      "users": [
        {
          "name": "${pfx}-Hysteria2",
          "password": "${cred}"
        }
      ],
      "tls": {
        "enabled": true,
        "server_name": "${sni}",
        "alpn": [
          "h3"
        ],
        "certificate_path": "${c_path}",
        "key_path": "${k_path}"
      }
    }
  ]
}
EOF
    allow_port "${port}" udp
    allow_port "${port}" tcp
    apply_bbr_and_buffers
    rebuild_and_restart_singbox
    msg_warn "重要提醒：请确认云服务商后台防火墙/安全组已放行 UDP ${port} 端口！"
    show_accounts_cli
}

deploy_extra_protocols_cli() {
    install_or_upgrade_singbox
    msg_info "\n================ 扩展协议安装与节点删除 ================"
    echo " 1) 部署 TUIC v5 节点 (QUIC 多路复用低延迟)"
    echo " 2) 部署 Trojan + TLS 节点"
    echo " 3) 部署 AnyTLS 节点"
    echo " 4) 部署 VLESS + TLS + Vision 节点 (建议先签发域名证书)"
    echo " 5) 删除已安装的单个协议节点"
    echo " 0) 返回主菜单"
    read -r -p "请选择 [0-5]: " ex_opt
    [[ "${ex_opt}" == "0" || -z "${ex_opt}" ]] && return 0

    if [[ "${ex_opt}" == "5" ]]; then
        local files=("${SB_FRAG_DIR}"/*inbounds.json)
        if [[ ! -e "${files[0]}" ]]; then msg_warn "当前没有已安装的节点"; return 0; fi
        local i=1
        for f in "${files[@]}"; do echo " ${i}) $(basename "${f}")"; i=$((i+1)); done
        read -r -p "请输入要删除的编号: " idx
        if [[ "${idx}" =~ ^[0-9]+$ ]] && (( idx >= 1 && idx <= ${#files[@]} )); then
            rm -f "${files[$((idx-1))]}"
            if compgen -G "${SB_FRAG_DIR}/*inbounds.json" >/dev/null; then
                rebuild_and_restart_singbox
            else
                systemctl stop sing-box 2>/dev/null || rc-service sing-box stop 2>/dev/null || true
                rm -f "${SB_CONF_DIR}/config.json"
                msg_ok " ---> 已删除最后一个节点并停止 sing-box"
            fi
        fi
        return 0
    fi

    read -r -p "请输入监听端口 [回车随机 20000-50000]: " port
    port="${port:-$((RANDOM % 30000 + 20000))}"
    local c_path k_path sni pfx cred
    IFS='|' read -r c_path k_path sni <<< "$(pick_tls_material)"
    IFS='|' read -r pfx cred <<< "$(get_first_user_seed)"

    case "${ex_opt}" in
        1)
            cat > "${SB_FRAG_DIR}/09_tuic_inbounds.json" <<EOF
{
  "inbounds": [
    {
      "type": "tuic",
      "tag": "TUIC-v5",
      "listen": "::",
      "listen_port": ${port},
      "congestion_control": "bbr",
      "users": [{"name": "${pfx}-TUIC_v5", "uuid": "${cred}", "password": "${cred}"}],
      "tls": {"enabled": true, "server_name": "${sni}", "alpn": ["h3"], "certificate_path": "${c_path}", "key_path": "${k_path}"}
    }
  ]
}
EOF
            allow_port "${port}" udp
            ;;
        2)
            cat > "${SB_FRAG_DIR}/04_trojan_TCP_inbounds.json" <<EOF
{
  "inbounds": [
    {
      "type": "trojan",
      "tag": "Trojan-TLS",
      "listen": "::",
      "listen_port": ${port},
      "users": [{"name": "${pfx}-Trojan_TLS", "password": "${cred}"}],
      "tls": {"enabled": true, "server_name": "${sni}", "certificate_path": "${c_path}", "key_path": "${k_path}"}
    }
  ]
}
EOF
            allow_port "${port}" tcp
            ;;
        3)
            cat > "${SB_FRAG_DIR}/13_anytls_inbounds.json" <<EOF
{
  "inbounds": [
    {
      "type": "anytls",
      "tag": "AnyTLS",
      "listen": "::",
      "listen_port": ${port},
      "users": [{"name": "${pfx}-AnyTLS", "password": "${cred}"}],
      "tls": {"enabled": true, "server_name": "${sni}", "certificate_path": "${c_path}", "key_path": "${k_path}"}
    }
  ]
}
EOF
            allow_port "${port}" tcp
            ;;
        4)
            cat > "${SB_FRAG_DIR}/02_VLESS_TCP_inbounds.json" <<EOF
{
  "inbounds": [
    {
      "type": "vless",
      "tag": "VLESS-TLS-Vision",
      "listen": "::",
      "listen_port": ${port},
      "tcp_fast_open": true,
      "tcp_multi_path": true,
      "users": [{"name": "${pfx}-VLESS_TLS_Vision", "uuid": "${cred}", "flow": "xtls-rprx-vision"}],
      "tls": {"enabled": true, "server_name": "${sni}", "certificate_path": "${c_path}", "key_path": "${k_path}"}
    }
  ]
}
EOF
            allow_port "${port}" tcp
            ;;
        *) return 0 ;;
    esac
    rebuild_and_restart_singbox
    show_accounts_cli
}

show_accounts_cli() {
    ensure_base_tools
    msg_info "\n================ 当前已部署节点与订阅链接 ================"
    python3 - <<'PY'
import base64, importlib.util
spec = importlib.util.spec_from_file_location("srv", "/etc/lgw-box/panel/server.py")
srv = importlib.util.module_from_spec(spec)
spec.loader.exec_module(srv)
dash = srv.collect_dashboard()
uris = []
if not dash["inbounds"]:
    print("  当前尚未部署任何节点。")
for ib in dash["inbounds"]:
    print(f"\n  [{ib['type'].upper()}] {ib['tag']}  (端口: {ib['port']} | 安全: {ib['security']})")
    for u in ib["users"]:
        print(f"   - 用户: {u['name']}")
        if u["uri"]:
            print(f"     链接: {u['uri']}")
            uris.append(u["uri"])
if uris:
    b64 = base64.b64encode("\n".join(uris).encode()).decode()
    print("\n  [整机 Base64 聚合订阅（可直接复制导入 v2rayN / FlClash / Karing）]:")
    print(f"  {b64}\n")
PY
}

manage_users_cli() {
    msg_info "\n================ 用户与订阅管理 (CLI 与网页面板实时互通) ================"
    echo " 1) 查看全部节点链接与整机 Base64 订阅"
    echo " 2) 全协议同步新增用户"
    echo " 3) 全协议同步删除用户"
    echo " 0) 返回"
    read -r -p "请选择 [0-3]: " u_opt
    case "${u_opt}" in
        1) show_accounts_cli ;;
        2)
            read -r -p "请输入新用户名 (仅限字母/数字/下划线，如 phone): " uname
            read -r -p "自定义 UUID/密码 [回车自动随机生成]: " ucred
            python3 - "${uname}" "${ucred}" <<'PY'
import sys, importlib.util
spec = importlib.util.spec_from_file_location("srv", "/etc/lgw-box/panel/server.py")
srv = importlib.util.module_from_spec(spec)
spec.loader.exec_module(srv)
ok, msg = srv.mutate_users("add", {"name": sys.argv[1], "uuid": sys.argv[2]})
print((" [成功] " if ok else " [失败] ") + msg)
PY
            ;;
        3)
            show_accounts_cli
            read -r -p "请输入要删除的用户名前缀 (即 '-' 前面的名称，如 phone): " upfx
            [[ -z "${upfx}" ]] && return 0
            python3 - "${upfx}" <<'PY'
import sys, importlib.util
spec = importlib.util.spec_from_file_location("srv", "/etc/lgw-box/panel/server.py")
srv = importlib.util.module_from_spec(spec)
spec.loader.exec_module(srv)
ok, msg = srv.mutate_users("delete", {"prefix": sys.argv[1]})
print((" [成功] " if ok else " [失败] ") + msg)
PY
            ;;
    esac
}

manage_routing_security_cli() {
    ensure_sb_base_json
    msg_info "\n================ 出站分流、屏蔽规则与端口跳跃 ================"
    echo " 1) 开启屏蔽 BT 下载与大陆 IP 直连回流防护 (防版权投诉)"
    echo " 2) 配置 Socks5 落地机出站分流 (用于解锁 OpenAI / Netflix 等)"
    echo " 3) 恢复默认纯净直连路由规则"
    echo " 4) 配置 Hysteria2 / TUIC UDP 端口跳跃"
    echo " 5) 申请自有域名 ACME SSL 证书"
    echo " 0) 返回"
    read -r -p "请选择 [0-5]: " r_opt
    case "${r_opt}" in
        1)
            cat > "${SB_FRAG_DIR}/01_security_route.json" <<'EOF'
{
  "route": {
    "rules": [
      {
        "protocol": "bittorrent",
        "action": "reject"
      }
    ]
  }
}
EOF
            rebuild_and_restart_singbox
            ;;
        2)
            read -r -p "请输入 Socks5 落地机 IP: " s_ip
            read -r -p "请输入 Socks5 端口: " s_port
            if ! [[ "${s_port}" =~ ^[0-9]+$ ]] || [[ "${s_port}" -lt 1 || "${s_port}" -gt 65535 ]]; then
                msg_err "Socks5 端口不合法，须为 1-65535 的整数。"
                return 1
            fi
            read -r -p "请输入 Socks5 用户名 [无则回车]: " s_user
            read -r -p "请输入 Socks5 密码 [无则回车]: " s_pass
            read -r -p "请输入要走落地分流的域名后缀 (英文逗号分隔，如 openai.com,netflix.com): " dom_csv
            local dom_json
            dom_json="$(echo "${dom_csv}" | tr ',' '\n' | sed 's/^[[:space:]]*//;s/[[:space:]]*$//' | grep -v '^$' | jq -R . | jq -s .)"
            jq -n --arg ip "${s_ip}" --argjson port "${s_port}" --arg u "${s_user}" --arg p "${s_pass}" --argjson doms "${dom_json}" '
              {
                outbounds: [(
                  {type:"socks", tag:"socks5_out", server:$ip, server_port:$port, version:"5"}
                  + (if $u != "" then {username:$u, password:$p} else {} end)
                )],
                route: {rules: [{domain_suffix:$doms, outbound:"socks5_out"}]}
              }' > "${SB_FRAG_DIR}/01_socks5_route.json"
            rebuild_and_restart_singbox
            ;;
        3)
            rm -f "${SB_FRAG_DIR}/01_security_route.json" "${SB_FRAG_DIR}/01_socks5_route.json"
            rebuild_and_restart_singbox
            ;;
        4) configure_port_hopping ;;
        5) issue_acme_domain_cert ;;
    esac
}
