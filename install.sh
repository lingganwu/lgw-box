#!/usr/bin/env bash
# lgw-box — Clean Modern sing-box Manager & Zero-Dependency HTTPS Web Panel
# Global CLI Shortcut: `lgw` | Supports single-line `curl | bash` remote bootstrap.
set -uo pipefail
export LANG=en_US.UTF-8

REPO_SLUG="${REPO_SLUG:-lingganwu/lgw-box}"
REPO_BRANCH="${REPO_BRANCH:-master}"
INSTALL_HOME="/etc/lgw-box"

bootstrap_if_needed() {
    local src="${BASH_SOURCE[0]:-}"
    if [[ -n "${src}" && -f "${src}" ]]; then
        local dir
        dir="$(cd "$(dirname "$(readlink -f "${src}" 2>/dev/null || echo "${src}")")" && pwd)"
        if [[ -d "${dir}/modules" && -f "${dir}/panel/server.py" ]]; then
            if [[ "${dir}" != "${INSTALL_HOME}" ]]; then
                mkdir -p "${INSTALL_HOME}/modules" "${INSTALL_HOME}/panel" "${INSTALL_HOME}/documents"
                cp -f "${dir}/install.sh" "${INSTALL_HOME}/install.sh"
                cp -rf "${dir}/modules/"*.sh "${INSTALL_HOME}/modules/"
                cp -f "${dir}/panel/server.py" "${INSTALL_HOME}/panel/server.py"
                [[ -f "${dir}/documents/sing-box.json" ]] && cp -f "${dir}/documents/sing-box.json" "${INSTALL_HOME}/documents/sing-box.json"
                chmod 755 "${INSTALL_HOME}/install.sh" "${INSTALL_HOME}"/modules/*.sh "${INSTALL_HOME}/panel/server.py"
            fi
            ln -sf "${INSTALL_HOME}/install.sh" /usr/bin/lgw 2>/dev/null || true
            echo "${INSTALL_HOME}"
            return 0
        fi
    fi

    if [[ ! -d "${INSTALL_HOME}/modules" || ! -f "${INSTALL_HOME}/panel/server.py" ]]; then
        echo "---> 首次在线运行，正在拉取 lgw-box 组件 (${REPO_SLUG}@${REPO_BRANCH})..." >&2
        mkdir -p "${INSTALL_HOME}"
        if ! command -v curl >/dev/null 2>&1 || ! command -v tar >/dev/null 2>&1; then
            if command -v apt-get >/dev/null 2>&1; then apt-get update -y >/dev/null && apt-get install -y curl tar ca-certificates >/dev/null
            elif command -v dnf >/dev/null 2>&1; then dnf install -y curl tar ca-certificates >/dev/null
            elif command -v yum >/dev/null 2>&1; then yum install -y curl tar ca-certificates >/dev/null
            elif command -v apk >/dev/null 2>&1; then apk add --no-cache curl tar ca-certificates >/dev/null; fi
        fi
        curl -fsSL "https://codeload.github.com/${REPO_SLUG}/tar.gz/refs/heads/${REPO_BRANCH}" | tar -xz -C "${INSTALL_HOME}" --strip-components=1
        chmod 755 "${INSTALL_HOME}/install.sh" "${INSTALL_HOME}"/modules/*.sh "${INSTALL_HOME}/panel/server.py"
    fi
    ln -sf "${INSTALL_HOME}/install.sh" /usr/bin/lgw 2>/dev/null || true
    echo "${INSTALL_HOME}"
}

BASE_DIR="$(bootstrap_if_needed)"
for mod in "${BASE_DIR}"/modules/[0-9][0-9]_*.sh; do
    # shellcheck source=/dev/null
    source "${mod}"
done

check_root_and_os

main_menu() {
    while true; do
        local sb_st="未运行" panel_st="未启用"
        if systemctl is-active --quiet sing-box 2>/dev/null || pgrep -f "sing-box" >/dev/null 2>&1; then sb_st="运行中"; fi
        if systemctl is-active --quiet lgw-box-panel 2>/dev/null || rc-service lgw-box-panel status >/dev/null 2>&1; then panel_st="运行中"; fi

        echo -e "\n\033[31m==============================================================\033[0m"
        echo -e "\033[1;36m lgw-box · sing-box 轻量管理套件 (CLI 终端与 HTTPS 网页双端互通)\033[0m"
        echo -e "\033[32m 快捷命令: [lgw]  |  sing-box: [${sb_st}]  |  网页面板: [${panel_st}]\033[0m"
        echo -e "\033[31m--------------------------------------------------------------\033[0m"
        echo -e " 小白提示：日常自用无需买域名！直接装 [2. Reality] 即可稳用；"
        echo -e " 跨洋高延迟线路可加装 [3. Hysteria2]；喜欢网页可视化直接装 [1]。"
        echo -e "\033[31m==============================================================\033[0m"
        echo -e "\033[32m 1. [网页管理面板] 安装 / 管理 HTTP/HTTPS 网页控制台 (含一键建节点 & 自定义证书)\033[0m"
        echo -e "\033[33m 2. [默认主力推荐] 一键部署 VLESS + Reality + Vision (免域名/抗封锁最强)\033[0m"
        echo -e "\033[33m 3. [跨洋高速档位] 一键部署 Hysteria2 速度档 (免域名可用/UDP抗丢包满速)\033[0m"
        echo -e "\033[33m 4. [扩展协议管理] 部署 TUIC v5 / Trojan / AnyTLS 或删除单个节点\033[0m"
        echo -e "\033[33m 5. [用户与订阅]   查看分享链接 / 全节点增删用户 / 导出 Base64 聚合订阅\033[0m"
        echo -e "\033[33m 6. [网络内核调优] 一键开启 BBR + FQ 并放大 32MB TCP/UDP 缓冲区\033[0m"
        echo -e "\033[33m 7. [证书与分流]   申请域名证书 / Socks5 落地分流 / 端口跳跃 / 屏蔽 BT\033[0m"
        echo -e "\033[33m 8. [运维与指南]   新手选型必读 / 升级核心 / 更新脚本 / 彻底卸载\033[0m"
        echo -e "\033[33m 0. 退出\033[0m"
        echo -e "\033[31m==============================================================\033[0m"
        read -r -p "请选择 [0-8]: " opt
        case "${opt}" in
            1) manage_panel_menu ;;
            2) deploy_reality_cli ;;
            3) deploy_hysteria2_cli ;;
            4) deploy_extra_protocols_cli ;;
            5) manage_users_cli ;;
            6) apply_bbr_and_buffers ;;
            7) manage_routing_security_cli ;;
            8)
                echo " 1) 新手选型与域名必读指南   2) 升级 sing-box 核心   3) 查看运行日志   4) 在线更新 lgw-box   5) 彻底卸载"
                read -r -p "请选择 [1-5]: " m_sub
                case "${m_sub}" in
                    1) show_novice_guide_cli ;;
                    2) install_or_upgrade_singbox true && rebuild_and_restart_singbox ;;
                    3) journalctl -u sing-box -n 40 --no-pager 2>/dev/null || true ;;
                    4) update_lgw_box_suite ;;
                    5) uninstall_all_lgw_box ;;
                esac
                ;;
            0) exit 0 ;;
            *) msg_err "输入无效，请重新输入" ;;
        esac
    done
}

main_menu
