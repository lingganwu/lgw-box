#!/usr/bin/env bash
# lgw-box Module 01: OS Detection, Dependencies, Firewall, BBR+Buffers & ACME TLS

VA_DIR="/etc/lgw-box"
SB_DIR="${VA_DIR}/sing-box"
# SB_BIN/SB_ARCH are consumed by modules/02_singbox.sh (sourced together by install.sh)
# shellcheck disable=SC2034
SB_BIN="${SB_DIR}/sing-box"
SB_CONF_DIR="${SB_DIR}/conf"
SB_FRAG_DIR="${SB_CONF_DIR}/config"
TLS_DIR="${VA_DIR}/tls"
PANEL_DIR="${VA_DIR}/panel"

msg_info() { echo -e "\033[1;36m$1\033[0m"; }
msg_ok()   { echo -e "\033[32m$1\033[0m"; }
msg_warn() { echo -e "\033[33m$1\033[0m"; }
msg_err()  { echo -e "\033[31m$1\033[0m"; }

# 版本比较：version_ge A B，A >= B 返回 0（纯 bash，不依赖 sort -V）
version_ge() {
    local a="$1" b="$2"
    local -a av bv
    IFS='.' read -r -a av <<< "${a}"
    IFS='.' read -r -a bv <<< "${b}"
    local i
    for i in 0 1 2; do
        local x="${av[$i]:-0}" y="${bv[$i]:-0}"
        x="${x%%[^0-9]*}"; y="${y%%[^0-9]*}"
        x="${x:-0}"; y="${y:-0}"
        if (( 10#${x} > 10#${y} )); then return 0; fi
        if (( 10#${x} < 10#${y} )); then return 1; fi
    done
    return 0
}

# 端口校验（#5）：1-65535 的整数；合法返回 0，否则打印错误返回 1
validate_port() {
    local p="${1:-}"
    if ! [[ "${p}" =~ ^[0-9]+$ ]] || [[ "${p}" -lt 1 || "${p}" -gt 65535 ]]; then
        msg_err "端口不合法：${p}，须为 1-65535 的整数。"
        return 1
    fi
    # Cue-4：9090 是 clash_api 保留口，面板/节点都不能占（占了 clash_api 绑不上，流量统计断掉）
    if [[ "${p}" == "9090" ]]; then
        msg_err "端口 9090 已被 clash_api 占用，请换一个端口。"
        return 1
    fi
    return 0
}

# Cue-4：节点端口校验 = validate_port + 排除面板端口（auth.json 已存端口，未存时默认 2012）。
# 节点占了面板口，面板重启就绑不上；面板口本身的校验走 validate_port（重部署同端口必须放行）。
validate_node_port() {
    local p="${1:-}"
    validate_port "${p}" || return 1
    local panel_port=2012
    if [[ -f "/etc/lgw-box/panel/auth.json" ]]; then
        panel_port="$(python3 -c 'import json;print(json.load(open("/etc/lgw-box/panel/auth.json")).get("port",2012))' 2>/dev/null || echo 2012)"
    fi
    if [[ "${p}" == "${panel_port}" ]]; then
        msg_err "端口 ${p} 是面板端口（${panel_port}），节点不能占用，请换一个端口。"
        return 1
    fi
    return 0
}

# SNI 校验（#55）：域名格式；合法返回 0，否则返回 1
# 拒绝纯 IP（Reality 要求目标站支持 TLS1.3 且国内可直连，IP 当 SNI 无意义）
validate_sni() {
    local s="${1:-}"
    if [[ "${s}" =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
        return 1
    fi
    if [[ "${s}" =~ ^[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?)+$ ]]; then
        return 0
    fi
    return 1
}

# F12: 端口监听检测（ss → netstat → /proc/net/* 兜底）；返回 0=在监听，1=未监听
# proto: tcp|udp|both（默认 tcp）
port_listening() {
    local port="$1" proto="${2:-tcp}"
    local hex
    hex="$(printf '%04X' "${port}")"
    if command -v ss >/dev/null 2>&1; then
        if [[ "${proto}" == "udp" ]]; then
            ss -lnu 2>/dev/null | grep -q ":${port}[[:space:]]" && return 0
        elif [[ "${proto}" == "both" ]]; then
            ss -lntu 2>/dev/null | grep -q ":${port}[[:space:]]" && return 0
        else
            ss -lnt 2>/dev/null | grep -q ":${port}[[:space:]]" && return 0
        fi
        return 1
    fi
    if command -v netstat >/dev/null 2>&1; then
        if [[ "${proto}" == "udp" ]]; then
            netstat -lnu 2>/dev/null | grep -q ":${port}[[:space:]]" && return 0
        elif [[ "${proto}" == "both" ]]; then
            netstat -lntu 2>/dev/null | grep -q ":${port}[[:space:]]" && return 0
        else
            netstat -lnt 2>/dev/null | grep -q ":${port}[[:space:]]" && return 0
        fi
        return 1
    fi
    # /proc/net 兜底：TCP 看 state 0A（LISTEN），UDP 只要绑定即算监听
    local f
    if [[ "${proto}" != "udp" ]]; then
        for f in /proc/net/tcp /proc/net/tcp6; do
            [[ -r "${f}" ]] || continue
            awk -v p=":${hex}" '$2 ~ p"$" && $4 == "0A" {found=1} END {exit !found}' "${f}" 2>/dev/null && return 0
        done
    fi
    if [[ "${proto}" != "tcp" ]]; then
        for f in /proc/net/udp /proc/net/udp6; do
            [[ -r "${f}" ]] || continue
            awk -v p=":${hex}" '$2 ~ p"$" {found=1} END {exit !found}' "${f}" 2>/dev/null && return 0
        done
    fi
    return 1
}

# F12: 查占用端口的进程（ss -p）；输出如 sing-box(PID 1234)，查不到返回 1
port_listener_info() {
    local port="$1" proto="${2:-tcp}"
    command -v ss >/dev/null 2>&1 || return 1
    local line m pname pid
    if [[ "${proto}" == "udp" ]]; then
        line="$(ss -lnup 2>/dev/null | grep ":${port}[[:space:]]" | head -n 1 || true)"
    else
        line="$(ss -lntp 2>/dev/null | grep ":${port}[[:space:]]" | head -n 1 || true)"
    fi
    [[ -z "${line}" ]] && return 1
    m="$(printf '%s' "${line}" | grep -oE '"[^"]+",pid=[0-9]+' | head -n 1 || true)"
    [[ -z "${m}" ]] && return 1
    pname="$(printf '%s' "${m}" | cut -d'"' -f2)"
    pid="$(printf '%s' "${m}" | grep -oE '[0-9]+$')"
    echo "${pname}(PID ${pid})"
    return 0
}

# F12: 系统进程端口占用检测；被占用时报错返回 1，空闲返回 0
check_port_system() {
    local port="$1" proto="${2:-tcp}"
    if port_listening "${port}" "${proto}"; then
        local who
        who="$(port_listener_info "${port}" "${proto}" 2>/dev/null || true)"
        if [[ -n "${who}" ]]; then
            msg_err "端口 ${port} 已被系统进程占用（${who}），请换一个端口。"
        else
            msg_err "端口 ${port} 已被系统进程占用，请换一个端口。"
        fi
        return 1
    fi
    return 0
}

# GitHub 镜像前缀（#37）：install.sh 已定义时不再重复定义
if ! declare -F github_url >/dev/null 2>&1; then
github_url() {
    local u="$1"
    local proxy="${GH_PROXY:-${GH_MIRROR:-}}"
    if [[ -n "${proxy}" ]]; then
        proxy="${proxy%/}"
        echo "${proxy}/${u}"
    else
        echo "${u}"
    fi
}
fi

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

    # #75: 版本下限校验（README 宣称 Debian 11+ / Ubuntu 20.04+，之前只看 ID 不看版本）
    local min_ver=""
    case "${RELEASE}" in
        debian) min_ver="11" ;;
        ubuntu) min_ver="20.04" ;;
        centos) min_ver="8" ;;
    esac
    if [[ -n "${min_ver}" ]]; then
        local cur_ver="${VERSION_ID:-0}"
        if ! version_ge "${cur_ver}" "${min_ver}"; then
            msg_err "当前系统版本 ${ID:-未知} ${cur_ver} 低于最低要求（${RELEASE} ${min_ver}+），请升级系统后重试。"
            exit 1
        fi
    fi

    # SB_ARCH is consumed by modules/02_singbox.sh
    # shellcheck disable=SC2034
    case "$(uname -m)" in
        x86_64|amd64)   SB_ARCH="linux-amd64" ;;
        aarch64|arm64)  SB_ARCH="linux-arm64" ;;
        *) msg_err "不支持的 CPU 架构: $(uname -m)"; exit 1 ;;
    esac
}

ensure_base_tools() {
    mkdir -p "${SB_FRAG_DIR}" "${TLS_DIR}" "${PANEL_DIR}"
    # #19: 凭证目录收紧为 700（分片/证书/面板目录）
    chmod 700 "${SB_FRAG_DIR}" "${TLS_DIR}" "${PANEL_DIR}" "${SB_CONF_DIR}" 2>/dev/null || true
    local missing=0
    for cmd in curl tar jq openssl python3; do
        command -v "${cmd}" >/dev/null 2>&1 || missing=1
    done
    if [[ "${missing}" -eq 1 ]]; then
        msg_info "---> 正在安装基础运行工具 (curl / tar / jq / openssl / python3)..."
        ${PKG_UPDATE} >/dev/null 2>&1 || true
        # #80: cron 包名按系统区分（Alpine 没有 cron 包，用 dcron；busybox 自带 crond 时不装）
        local cron_pkg="cron"
        if [[ "${RELEASE}" == "alpine" ]]; then
            if command -v crond >/dev/null 2>&1; then
                cron_pkg=""
            else
                cron_pkg="dcron"
            fi
        fi
        if [[ -n "${cron_pkg}" ]]; then
            ${PKG_INSTALL} curl tar jq openssl python3 ca-certificates socat "${cron_pkg}" >/dev/null 2>&1 || \
            ${PKG_INSTALL} curl tar jq openssl python3 ca-certificates socat >/dev/null 2>&1
        else
            ${PKG_INSTALL} curl tar jq openssl python3 ca-certificates socat >/dev/null 2>&1
        fi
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
    # 返回真实状态（#29）：0 = 已放行或无防火墙管理器可管；1 = 管理器存在但命令失败
    local port="$1"
    local proto="${2:-tcp}"
    if command -v ufw >/dev/null 2>&1 && ufw status 2>/dev/null | grep -q "Status: active"; then
        ufw allow "${port}/${proto}" >/dev/null 2>&1
        return $?
    elif command -v firewall-cmd >/dev/null 2>&1 && systemctl is-active --quiet firewalld 2>/dev/null; then
        firewall-cmd --zone=public --add-port="${port}/${proto}" --permanent >/dev/null 2>&1 || return 1
        firewall-cmd --reload >/dev/null 2>&1
        return $?
    fi
    # F10: ufw/firewalld 都不存在时，兜底 iptables / nftables（只加规则，不建表建链，不动默认策略）
    if command -v iptables >/dev/null 2>&1; then
        if iptables -C INPUT -p "${proto}" --dport "${port}" -j ACCEPT >/dev/null 2>&1; then
            return 0
        fi
        iptables -I INPUT -p "${proto}" --dport "${port}" -j ACCEPT >/dev/null 2>&1
        return $?
    fi
    if command -v nft >/dev/null 2>&1; then
        local nft_port="${port//:/-}"
        # 无任何规则集 = 未启用 nft 防火墙，无需放行
        if [[ -z "$(nft list ruleset 2>/dev/null)" ]]; then
            return 0
        fi
        # 只往已有的 filter input 链里加规则；没有可用链时返回失败，让调用方明说（不静默建链，避免绕过现有防火墙）
        local -a chain_spec=()
        if nft list chain inet filter input >/dev/null 2>&1; then
            chain_spec=(inet filter input)
        elif nft list chain ip filter input >/dev/null 2>&1; then
            chain_spec=(ip filter input)
        else
            return 1
        fi
        if nft list chain "${chain_spec[@]}" 2>/dev/null | grep -q "${proto} dport ${nft_port} accept"; then
            return 0
        fi
        nft add rule "${chain_spec[@]}" "${proto}" dport "${nft_port}" accept >/dev/null 2>&1
        return $?
    fi
    return 0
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
    # #28: 查实际应用结果再报成功，不再无条件打印「调优已生效」
    local cur_cc cur_rmem
    cur_cc="$(sysctl -n net.ipv4.tcp_congestion_control 2>/dev/null || true)"
    cur_rmem="$(sysctl -n net.core.rmem_max 2>/dev/null || true)"
    if [[ "${cur_cc}" == "bbr" && "${cur_rmem}" == "33554432" ]]; then
        msg_ok " ---> 调优已生效！当前拥塞算法: ${cur_cc} | 最大缓冲: ${cur_rmem} bytes"
        return 0
    fi
    msg_warn " ---> 调优未完全生效（当前拥塞算法: ${cur_cc:-未知}，最大缓冲: ${cur_rmem:-未知}）。"
    msg_warn "     可能原因：内核不支持 BBR（需 Linux 4.9+）或容器环境限制；请检查内核版本后重试。"
    return 1
}

issue_acme_domain_cert() {
    ensure_base_tools
    msg_info "\n================ 申请自有域名 ACME SSL 证书 ================"
    msg_warn "提示：日常使用 Reality 或免域名 Hysteria2 无需申请证书；仅绑定自有域名时使用。"
    read -r -p "请输入已解析到本机的域名 (如 sub.example.com): " domain
    [[ -z "${domain}" ]] && { msg_err "域名不能为空"; return 1; }

    if [[ ! -f "$HOME/.acme.sh/acme.sh" ]]; then
        msg_info "---> 正在安装 acme.sh..."
        # 2026-11-30：注册邮箱随机写（别处一键申请 Let's Encrypt 都是随机邮箱），
        # 格式 lgw-<16 位随机十六进制>@<域名>；用户填 *.example.com（要签通配符证书，
        # DNS-01）时，拼邮箱前先去掉 "*."，通配符绝不进邮箱（否则存下 admin@*.xxx，
        # 之后 Let's Encrypt 注册账号直接报 invalidContact（400））。证书本身仍可用通配符域名签。
        local email_domain="${domain#\*.}"
        local rand_hex
        rand_hex="$(openssl rand -hex 8 2>/dev/null || head -c 8 /dev/urandom | od -An -tx1 | tr -d ' \n')"
        # P1-3（T20261130-027）：不再 curl|sh 裸装 get.acme.sh。改走 codeload 拉取
        # 固定版本 acme.sh 3.1.7（commit 5567d7fe7298fd37aca53194885ba444c6678669，
        # 2026-11-19），按 commit SHA 校验 tarball 顶层目录（与 P1-1 同款绑定），
        # 再本地执行 --install；失败即停。git 不在基础工具集里，故不用 git clone。
        local acme_tag="3.1.7"
        local acme_sha="5567d7fe7298fd37aca53194885ba444c6678669"
        local acme_tmp acme_tgz acme_top
        acme_tmp="$(mktemp -d "/tmp/lgw-box-acme-XXXXXX")"
        if [[ -z "${acme_tmp}" || ! -d "${acme_tmp}" ]]; then
            msg_err "创建临时目录失败。"
            return 1
        fi
        acme_tgz="${acme_tmp}/acme.sh.tar.gz"
        if ! curl -fsSL "$(github_url "https://codeload.github.com/acmesh-official/acme.sh/tar.gz/${acme_sha}")" -o "${acme_tgz}"; then
            msg_err "下载 acme.sh ${acme_tag} 失败，请检查服务器访问 GitHub 的网络。"
            rm -rf "${acme_tmp}"
            return 1
        fi
        acme_top="$(tar -tzf "${acme_tgz}" 2>/dev/null | head -n 1 || true)"
        if [[ "${acme_top}" != "acme.sh-${acme_sha}/" ]]; then
            msg_err "acme.sh 安装包校验失败：tarball 顶层目录不是 acme.sh-${acme_sha}/（实际 ${acme_top:-空}），已停止安装。"
            rm -rf "${acme_tmp}"
            return 1
        fi
        if ! tar -xzf "${acme_tgz}" -C "${acme_tmp}" --strip-components=1; then
            msg_err "解压 acme.sh 失败，安装包可能已损坏。"
            rm -rf "${acme_tmp}"
            return 1
        fi
        if ! (cd "${acme_tmp}" && ./acme.sh --install --accountemail "lgw-${rand_hex}@${email_domain}" >"${acme_tmp}/install.log" 2>&1); then
            msg_err "安装 acme.sh 失败："
            tail -n 10 "${acme_tmp}/install.log" 2>/dev/null || true
            rm -rf "${acme_tmp}"
            return 1
        fi
        rm -rf "${acme_tmp}"
    fi

    echo " 1) 80 端口 HTTP 验证 (需云安全组放行 TCP 80 端口且关闭 CF 小云朵)"
    echo " 2) Cloudflare DNS API 验证 (支持通配符证书 *.example.com，无需开 80 端口)"
    read -r -p "请选择验证方式 [1-2，默认 1]: " acme_mode

    mkdir -p "${TLS_DIR}"
    if [[ "${acme_mode}" == "2" ]]; then
        # #13: Token 输入不回显
        read -r -s -p "请输入 Cloudflare API Token: " cf_token
        echo ""
        [[ -z "${cf_token}" ]] && { msg_err "Token 不能为空"; return 1; }
        # #22: 每步查退出码，失败即停并报错
        if ! CF_Token="${cf_token}" "$HOME/.acme.sh/acme.sh" --issue --dns dns_cf -d "${domain}" -k ec-256 --server letsencrypt; then
            msg_err "ACME 签发失败：请检查域名解析是否生效、Cloudflare Token 权限是否足够（需 Zone:DNS:Edit）。"
            return 1
        fi
    else
        allow_port 80 tcp
        if ! "$HOME/.acme.sh/acme.sh" --issue -d "${domain}" --standalone -k ec-256 --server letsencrypt; then
            msg_err "ACME 签发失败：请检查 80 端口是否放行、域名是否解析到本机。"
            return 1
        fi
    fi

    # #61: 续期钩子——证书内联进 config.json，续期后必须重建配置并重启 sing-box 否则旧证书继续生效
    # L5：钩子里的路径改走 ${VA_DIR} 派生（安装目录变了钩子也跟着走）；VA_DIR 一行安装时写死，
    # 其余三行运行时从 VA_DIR 派生，不再写死 /etc/lgw-box
    # P1-4：钩子加面板证书同步（v2，与 panel/server.py _ensure_reload_cert_hook 同款逻辑）——
    # 面板当前证书来自外部域名证书文件时，续期后同步新证书到面板并重启面板，否则面板一直用旧证书。
    {
        printf '#!/usr/bin/env bash\n# lgw-box reload-cert hook v2 (panel-cert-sync)\n# lgw-box ACME 续期钩子：重新合并分片并重启 sing-box（证书已内联进 config.json，必须重建才生效）；若面板当前证书来自外部域名证书文件，同步新证书到面板并重启面板。\nVA_DIR="%s"\n' "${VA_DIR}"
        cat <<'EOS'
SB_BIN="${VA_DIR}/sing-box/sing-box"
SB_CONF_DIR="${VA_DIR}/sing-box/conf"
SB_FRAG_DIR="${SB_CONF_DIR}/config"
PANEL_DIR="${VA_DIR}/panel"
set -e
# P1-4：面板证书同步（cert_meta.json 的 cert_path/key_path 指出面板当前证书的外部源；
# 自签/PEM 上传无外部源，跳过）。新旧一致时不重启面板；同步失败不影响下面的 sing-box 重建。
if command -v python3 >/dev/null 2>&1 && [ -f "${PANEL_DIR}/cert_meta.json" ]; then
    SRC_CRT="$(python3 -c "import json;print(json.load(open('${PANEL_DIR}/cert_meta.json')).get('cert_path') or '')" 2>/dev/null || true)"
    SRC_KEY="$(python3 -c "import json;print(json.load(open('${PANEL_DIR}/cert_meta.json')).get('key_path') or '')" 2>/dev/null || true)"
    if [ -n "${SRC_CRT}" ] && [ -f "${SRC_CRT}" ] && [ -n "${SRC_KEY}" ] && [ -f "${SRC_KEY}" ]; then
        if ! cmp -s "${SRC_CRT}" "${PANEL_DIR}/cert.pem" || ! cmp -s "${SRC_KEY}" "${PANEL_DIR}/key.pem"; then
            if cp "${SRC_CRT}" "${PANEL_DIR}/cert.pem" && cp "${SRC_KEY}" "${PANEL_DIR}/key.pem"; then
                chmod 644 "${PANEL_DIR}/cert.pem"
                chmod 600 "${PANEL_DIR}/key.pem"
                if command -v systemctl >/dev/null 2>&1 && systemctl is-active --quiet lgw-box-panel 2>/dev/null; then
                    systemctl restart lgw-box-panel || true
                elif command -v rc-service >/dev/null 2>&1; then
                    rc-service lgw-box-panel restart || true
                fi
            fi
        fi
    fi
fi
"${SB_BIN}" merge config.tmp.json -C "${SB_FRAG_DIR}" -D "${SB_CONF_DIR}"
"${SB_BIN}" check -c "${SB_CONF_DIR}/config.tmp.json" -D "${SB_CONF_DIR}"
mv -f "${SB_CONF_DIR}/config.tmp.json" "${SB_CONF_DIR}/config.json"
chmod 600 "${SB_CONF_DIR}/config.json"
if command -v systemctl >/dev/null 2>&1 && systemctl is-active --quiet sing-box 2>/dev/null; then
    systemctl restart sing-box
elif command -v rc-service >/dev/null 2>&1; then
    rc-service sing-box restart
fi
EOS
    } > "${VA_DIR}/reload-cert.sh"
    chmod 755 "${VA_DIR}/reload-cert.sh"

    if ! "$HOME/.acme.sh/acme.sh" --installcert -d "${domain}" \
        --fullchainpath "${TLS_DIR}/${domain}.crt" \
        --keypath "${TLS_DIR}/${domain}.key" --ecc \
        --reloadcmd "${VA_DIR}/reload-cert.sh"; then
        msg_err "安装证书失败：--installcert 未成功，请检查 acme.sh 输出。"
        return 1
    fi
    # #22: 校验生成的证书存在且可读，不再无条件报成功
    if [[ ! -s "${TLS_DIR}/${domain}.crt" ]] || ! openssl x509 -in "${TLS_DIR}/${domain}.crt" -noout >/dev/null 2>&1; then
        msg_err "证书文件未生成或无法读取，签发未成功。"
        return 1
    fi
    chmod 600 "${TLS_DIR}/${domain}.key"
    msg_ok " ---> 域名证书签发成功：${TLS_DIR}/${domain}.crt"
    msg_info "下一步：证书已可用于新节点（部署时会自动选用）；已有节点需重新部署才会用上新证书；续期后会自动重建配置并重启 sing-box。"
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
        # #29: 查 iptables 返回码再报成功；防火墙放行也查，失败要明说
        if ! iptables -t nat -A PREROUTING -p udp --dport "${s_port}:${e_port}" -m comment --comment "lgw_box_hopping" -j DNAT --to-destination ":${dst_port}"; then
            msg_err "添加端口跳跃规则失败，请确认 iptables 可用且有权限。"
            return 1
        fi
        if ! allow_port "${s_port}:${e_port}" udp; then
            msg_warn "端口跳跃规则已添加，但防火墙放行失败，请手动放行 UDP ${s_port}-${e_port}。"
        fi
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
