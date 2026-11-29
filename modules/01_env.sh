#!/usr/bin/env bash
# lgw-box Module 01: OS Detection, Dependencies, Firewall, BBR+Buffers & ACME TLS

VA_DIR="/etc/lgw-box"
SB_DIR="${VA_DIR}/sing-box"
SB_BIN="${SB_DIR}/sing-box"
SB_CONF_DIR="${SB_DIR}/conf"
SB_FRAG_DIR="${SB_CONF_DIR}/config"
TLS_DIR="${VA_DIR}/tls"
PANEL_DIR="${VA_DIR}/panel"

msg_info() { echo -e "\033[1;36m$1\033[0m"; }
msg_ok()   { echo -e "\033[32m$1\033[0m"; }
msg_warn() { echo -e "\033[33m$1\033[0m"; }
msg_err()  { echo -e "\033[31m$1\033[0m"; }

check_root_and_os() {
    if [[ "$(id -u)" -ne 0 ]]; then
        msg_err "错误：请使用 root 用户运行本脚本（可执行 sudo -i 切换）！"
        exit 1
    fi

    RELEASE=""
    if [[ -f /etc/os-release ]]; then
        # shellcheck source=/dev/null
        . /etc/os-release
        case "${ID:-}" in
            debian|kali|raspbian) RELEASE="debian"; PKG_INSTALL="apt-get install -y"; PKG_UPDATE="apt-get update -y" ;;
            ubuntu|linuxmint)     RELEASE="ubuntu"; PKG_INSTALL="apt-get install -y"; PKG_UPDATE="apt-get update -y" ;;
            centos|rhel|rocky|almalinux|fedora)
                RELEASE="centos"
                if command -v dnf >/dev/null 2>&1; then PKG_INSTALL="dnf install -y"; PKG_UPDATE="dnf makecache"; else PKG_INSTALL="yum install -y"; PKG_UPDATE="yum makecache"; fi
                ;;
            alpine) RELEASE="alpine"; PKG_INSTALL="apk add --no-cache"; PKG_UPDATE="apk update" ;;
        esac
    fi

    if [[ -z "${RELEASE}" ]]; then
        msg_err "暂不支持当前操作系统，建议使用 Debian 11+ / Ubuntu 20.04+ / Rocky / Alpine。"
        exit 1
    fi

    case "$(uname -m)" in
        x86_64|amd64)   SB_ARCH="linux-amd64" ;;
        aarch64|arm64)  SB_ARCH="linux-arm64" ;;
        *) msg_err "不支持的 CPU 架构: $(uname -m)"; exit 1 ;;
    esac
}

ensure_base_tools() {
    mkdir -p "${SB_FRAG_DIR}" "${TLS_DIR}" "${PANEL_DIR}"
    local missing=0
    for cmd in curl tar jq openssl python3; do
        command -v "${cmd}" >/dev/null 2>&1 || missing=1
    done
    if [[ "${missing}" -eq 1 ]]; then
        msg_info "---> 正在安装基础运行工具 (curl / tar / jq / openssl / python3)..."
        ${PKG_UPDATE} >/dev/null 2>&1 || true
        ${PKG_INSTALL} curl tar jq openssl python3 ca-certificates socat cron >/dev/null 2>&1 || \
        ${PKG_INSTALL} curl tar jq openssl python3 ca-certificates socat >/dev/null 2>&1
    fi
}

get_public_ip() {
    local ip=""
    ip="$(curl -s -4 -m 3 https://api.ipify.org || true)"
    [[ -z "${ip}" ]] && ip="$(curl -s -4 -m 3 http://www.cloudflare.com/cdn-cgi/trace | awk -F= '/^ip=/{print $2}' || true)"
    [[ -z "${ip}" ]] && ip="$(curl -s -6 -m 3 https://api64.ipify.org || true)"
    echo "${ip:-YOUR_SERVER_IP}"
}

allow_port() {
    local port="$1"
    local proto="${2:-tcp}"
    if command -v ufw >/dev/null 2>&1 && ufw status 2>/dev/null | grep -q "Status: active"; then
        ufw allow "${port}/${proto}" >/dev/null 2>&1 || true
    elif command -v firewall-cmd >/dev/null 2>&1 && systemctl is-active --quiet firewalld 2>/dev/null; then
        firewall-cmd --zone=public --add-port="${port}/${proto}" --permanent >/dev/null 2>&1 || true
        firewall-cmd --reload >/dev/null 2>&1 || true
    fi
}

ensure_self_signed_cert() {
    if [[ ! -f "${PANEL_DIR}/cert.pem" || ! -f "${PANEL_DIR}/key.pem" ]]; then
        mkdir -p "${PANEL_DIR}"
        openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -days 3650 -nodes \
            -keyout "${PANEL_DIR}/key.pem" -out "${PANEL_DIR}/cert.pem" \
            -subj "/CN=www.bing.com" >/dev/null 2>&1
        chmod 644 "${PANEL_DIR}/cert.pem"
        chmod 600 "${PANEL_DIR}/key.pem"
    fi
}

apply_bbr_and_buffers() {
    local conf="/etc/sysctl.d/99-lgw-box-singbox.conf"
    msg_info "\n---> 正在写入内核 BBR + FQ 拥塞控制与 32MB TCP/UDP 高速缓冲..."
    mkdir -p /etc/sysctl.d
    cat > "${conf}" <<'EOF'
net.core.default_qdisc = fq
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
EOF
    sysctl --system >/dev/null 2>&1 || sysctl -p "${conf}" >/dev/null 2>&1 || true
    msg_ok " ---> 调优已生效！当前拥塞算法: $(sysctl -n net.ipv4.tcp_congestion_control 2>/dev/null) | 最大缓冲: $(sysctl -n net.core.rmem_max 2>/dev/null) bytes"
}

issue_acme_domain_cert() {
    ensure_base_tools
    msg_info "\n================ 申请自有域名 ACME SSL 证书 ================"
    msg_warn "提示：日常使用 Reality 或免域名 Hysteria2 无需申请证书；仅绑定自有域名时使用。"
    read -r -p "请输入已解析到本机的域名 (如 sub.example.com): " domain
    [[ -z "${domain}" ]] && { msg_err "域名不能为空"; return 1; }

    if [[ ! -f "$HOME/.acme.sh/acme.sh" ]]; then
        msg_info "---> 正在安装 acme.sh..."
        curl -fsSL https://get.acme.sh | sh -s email="admin@${domain}" >/dev/null 2>&1
    fi

    echo " 1) 80 端口 HTTP 验证 (需云安全组放行 TCP 80 端口且关闭 CF 小云朵)"
    echo " 2) Cloudflare DNS API 验证 (支持通配符证书 *.example.com，无需开 80 端口)"
    read -r -p "请选择验证方式 [1-2，默认 1]: " acme_mode

    mkdir -p "${TLS_DIR}"
    if [[ "${acme_mode}" == "2" ]]; then
        read -r -p "请输入 Cloudflare API Token: " cf_token
        [[ -z "${cf_token}" ]] && { msg_err "Token 不能为空"; return 1; }
        CF_Token="${cf_token}" "$HOME/.acme.sh/acme.sh" --issue --dns dns_cf -d "${domain}" -k ec-256 --server letsencrypt
    else
        allow_port 80 tcp
        "$HOME/.acme.sh/acme.sh" --issue -d "${domain}" --standalone -k ec-256 --server letsencrypt
    fi

    "$HOME/.acme.sh/acme.sh" --installcert -d "${domain}" \
        --fullchainpath "${TLS_DIR}/${domain}.crt" \
        --keypath "${TLS_DIR}/${domain}.key" --ecc
    chmod 600 "${TLS_DIR}/${domain}.key"
    msg_ok " ---> 域名证书签发成功：${TLS_DIR}/${domain}.crt"
}

configure_port_hopping() {
    if ! command -v iptables >/dev/null 2>&1; then
        msg_err "未检测到 iptables，无法配置端口跳跃。"
        return 1
    fi
    msg_info "\n================ Hysteria2 / TUIC UDP 端口跳跃 ================"
    echo " 1) 添加 UDP 端口跳跃转发 (应对运营商对单 UDP 端口 QoS 限速)"
    echo " 2) 清除已有端口跳跃规则"
    read -r -p "请选择 [1-2]: " ph_opt
    if [[ "${ph_opt}" == "1" ]]; then
        read -r -p "请输入节点实际监听的 UDP 端口 (如 30443): " dst_port
        read -r -p "请输入跳跃起始端口 [默认 30000]: " s_port
        read -r -p "请输入跳跃结束端口 [默认 31000]: " e_port
        s_port="${s_port:-30000}"
        e_port="${e_port:-31000}"
        for _p in "${dst_port}" "${s_port}" "${e_port}"; do
            if ! [[ "${_p}" =~ ^[0-9]+$ ]] || [[ "${_p}" -lt 1 || "${_p}" -gt 65535 ]]; then
                msg_err "端口不合法：${_p}，须为 1-65535 的整数。"
                return 1
            fi
        done
        if [[ "${s_port}" -gt "${e_port}" ]]; then
            msg_err "起始端口 ${s_port} 不能大于结束端口 ${e_port}。"
            return 1
        fi
        iptables -t nat -A PREROUTING -p udp --dport "${s_port}:${e_port}" -m comment --comment "lgw_box_hopping" -j DNAT --to-destination ":${dst_port}"
        allow_port "${s_port}:${e_port}" udp
        msg_ok " ---> 已添加 UDP 端口跳跃: ${s_port}-${e_port} -> ${dst_port}"
    elif [[ "${ph_opt}" == "2" ]]; then
        while iptables -t nat -L PREROUTING --line-numbers | grep -q "lgw_box_hopping"; do
            local ln_num
            ln_num="$(iptables -t nat -L PREROUTING --line-numbers | awk '/lgw_box_hopping/{print $1; exit}')"
            iptables -t nat -D PREROUTING "${ln_num}"
        done
        msg_ok " ---> 已清除所有 lgw-box 端口跳跃规则"
    fi
}
