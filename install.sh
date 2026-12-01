#!/usr/bin/env bash
# lgw-box — Clean Modern sing-box Manager & Zero-Dependency HTTPS Web Panel
# Global CLI Shortcut: `lgw` | Supports single-line `curl | bash` remote bootstrap.
set -euo pipefail
# 凭证文件默认权限收紧（#19）：本 shell 创建的文件默认 600，避免 UUID/密码被同机其他用户读到
umask 077
export LANG=en_US.UTF-8

REPO_SLUG="${REPO_SLUG:-lingganwu/lgw-box}"
REPO_BRANCH="${REPO_BRANCH:-master}"
INSTALL_HOME="/etc/lgw-box"

# GitHub 镜像前缀（#37）：GH_PROXY / GH_MIRROR 环境变量，如 https://ghproxy.com
# 未设置时返回原地址；设置后所有 GitHub 下载走镜像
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

# 兼容的路径解析（#81）：优先 realpath，其次 readlink -f，最后 cd+pwd 兜底
# 解决 Alpine/BusyBox 下 readlink -f 行为差异
resolve_path() {
    local p="$1"
    if command -v realpath >/dev/null 2>&1; then
        realpath "${p}" 2>/dev/null || echo "${p}"
    elif readlink -f "${p}" >/dev/null 2>&1; then
        readlink -f "${p}"
    else
        local d b
        d="$(cd "$(dirname "${p}")" 2>/dev/null && pwd)" || { echo "${p}"; return 0; }
        b="$(basename "${p}")"
        echo "${d}/${b}"
    fi
}

bootstrap_if_needed() {
    local src="${BASH_SOURCE[0]:-}"
    if [[ -n "${src}" && -f "${src}" ]]; then
        local dir
        dir="$(cd "$(dirname "$(resolve_path "${src}")")" && pwd)"
        if [[ -d "${dir}/modules" && -f "${dir}/panel/server.py" ]]; then
            if [[ "${dir}" != "${INSTALL_HOME}" ]]; then
                mkdir -p "${INSTALL_HOME}/modules" "${INSTALL_HOME}/panel" "${INSTALL_HOME}/documents"
                cp -f "${dir}/install.sh" "${INSTALL_HOME}/install.sh"
                # #52: 先清空旧模块再拷，避免上游删除的模块文件残留
                rm -f "${INSTALL_HOME}"/modules/[0-9][0-9]_*.sh
                cp -rf "${dir}/modules/"*.sh "${INSTALL_HOME}/modules/"
                cp -f "${dir}/panel/server.py" "${INSTALL_HOME}/panel/server.py"
                [[ -f "${dir}/documents/sing-box.json" ]] && cp -f "${dir}/documents/sing-box.json" "${INSTALL_HOME}/documents/sing-box.json"
                # 第 12-1 项：本地克隆分支也要拷 VERSION，否则菜单读不到语义版本
                [[ -f "${dir}/VERSION" ]] && cp -f "${dir}/VERSION" "${INSTALL_HOME}/VERSION"
                chmod 755 "${INSTALL_HOME}/install.sh" "${INSTALL_HOME}"/modules/*.sh "${INSTALL_HOME}/panel/server.py"
                touch "${INSTALL_HOME}/.first-run"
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
        # P1-1（T20261130-027）：首次拉取先验后装。先向 API 取分支 HEAD 的 commit SHA，
        # 按该 SHA 拉取 codeload tarball，解压前核对顶层目录名是 <仓库名>-<SHA>
        # （codeload 生成规则），对不上即拒绝；tar -tzf 同时校验 gzip CRC。
        # 拿不到 SHA 时不装（不静默装未校验的包）。
        local _sha _tarball _top_dir _repo_name
        _sha="$(curl -fsSL "$(github_url "https://api.github.com/repos/${REPO_SLUG}/commits/heads/${REPO_BRANCH}")" 2>/dev/null | grep -o '"sha": "[a-f0-9]*"' | head -n 1 | cut -d'"' -f4 || true)"
        if [[ -z "${_sha}" ]]; then
            echo "错误：无法获取上游 commit SHA，无法校验安装包，已停止安装。" >&2
            exit 1
        fi
        _repo_name="${REPO_SLUG##*/}"
        _tarball="${INSTALL_HOME}/lgw-box.tar.gz"
        # #6: 下载失败即停，不继续执行空菜单；失败提示给出镜像出路（#37）
        if ! curl -fsSL "$(github_url "https://codeload.github.com/${REPO_SLUG}/tar.gz/${_sha}")" -o "${_tarball}"; then
            echo "错误：下载 lgw-box 组件失败，请检查服务器访问 GitHub 的网络。" >&2
            echo "国内 VPS 可设置镜像后重试，例如：export GH_PROXY=https://ghproxy.com" >&2
            rm -f "${_tarball}"
            exit 1
        fi
        _top_dir="$(tar -tzf "${_tarball}" 2>/dev/null | head -n 1 || true)"
        if [[ "${_top_dir}" != "${_repo_name}-${_sha}/" ]]; then
            echo "错误：安装包校验失败：tarball 顶层目录不是 ${_repo_name}-${_sha}/（实际 ${_top_dir:-空}），与 API 公布的 commit 不符，已停止安装。" >&2
            rm -f "${_tarball}"
            exit 1
        fi
        if ! tar -xzf "${_tarball}" -C "${INSTALL_HOME}" --strip-components=1; then
            echo "错误：安装包解压失败，安装包可能已损坏。" >&2
            rm -f "${_tarball}"
            exit 1
        fi
        rm -f "${_tarball}"
        chmod 755 "${INSTALL_HOME}/install.sh" "${INSTALL_HOME}"/modules/*.sh "${INSTALL_HOME}/panel/server.py"
        # #44: 首次安装写版本文件（commit sha 是上面已校验的 SHA）
        printf '%s %s\n' "${_sha}" "$(date '+%Y-%m-%d %H:%M:%S')" > "${INSTALL_HOME}/.version" 2>/dev/null || true
        touch "${INSTALL_HOME}/.first-run"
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

# #47: 首次装完（刚拉取过文件）且尚未部署任何节点时，打印 3 行上手路径再进菜单
if [[ -f "${INSTALL_HOME}/.first-run" ]]; then
    rm -f "${INSTALL_HOME}/.first-run"
    if ! compgen -G "${SB_FRAG_DIR}/"*inbounds.json >/dev/null 2>&1; then
        echo ""
        msg_ok "安装完成！接下来推荐这样上手："
        echo "  1) 选 2 一键部署协议 → 选 1 一键全装十一协议（免域名主力 + 跨洋提速一次到位）"
        echo "  2) 选 1 安装网页管理面板（手机可视化管理）"
        echo "  3) 只想装一个协议：选 2 → 选 2 装 Reality，或选 3 装 Hysteria2"
    fi
fi

main_menu() {
    # 版本显示：只显示 VERSION 文件的语义版本（如 1.1.0），不拼 sha；
    # VERSION 缺失时显示“未知”。
    # （.version 仍由更新脚本写，用于比对 sha 判断是否最新，只是菜单不显示它。）
    local cur_ver="未知"
    if [[ -f "${INSTALL_HOME}/VERSION" ]]; then
        cur_ver="$(head -n 1 "${INSTALL_HOME}/VERSION" 2>/dev/null | tr -d ' \t\r\n')"
        [[ -n "${cur_ver}" ]] || cur_ver="未知"
    fi
    while true; do
        local sb_st="未运行" panel_st="未启用"
        if systemctl is-active --quiet sing-box 2>/dev/null || pgrep -x sing-box >/dev/null 2>&1; then sb_st="运行中"; fi
        if systemctl is-active --quiet lgw-box-panel 2>/dev/null || rc-service lgw-box-panel status >/dev/null 2>&1; then panel_st="运行中"; fi

        echo -e "\n\033[31m==============================================================\033[0m"
        echo -e "\033[1;36m lgw-box · sing-box 轻量管理套件 (CLI 终端与 HTTPS 网页双端互通)\033[0m"
        echo -e "\033[32m 快捷命令: [lgw]  |  版本: ${cur_ver}  |  sing-box: [${sb_st}]  |  网页面板: [${panel_st}]\033[0m"
        echo -e "\033[31m--------------------------------------------------------------\033[0m"
        echo -e " 小白提示：日常自用无需买域名！选 [2. 一键部署协议] → 选 1 全装十一协议即可稳用；"
        echo -e " 只想装一个也行（选 2 装 Reality、选 3 装 Hysteria2）；喜欢网页可视化直接装 [1]。"
        echo -e "\033[31m==============================================================\033[0m"
        echo -e "\033[32m 1. [网页管理面板] 安装 / 管理 HTTP/HTTPS 网页控制台 (含一键建节点 & 自定义证书)\033[0m"
        echo -e "\033[33m 2. [一键部署协议] 一键全装十一协议 / 只装 VLESS + Reality / 只装 Hysteria2\033[0m"
        echo -e "\033[33m 3. [扩展协议管理] 部署 TUIC / Trojan / AnyTLS / SS2022 / VMess / SS经典 / VLESS-WS / Naive / ShadowTLS 或删除单个节点\033[0m"
        echo -e "\033[33m 4. [用户与订阅]   查看分享链接 / 全节点增删用户 / 导出 Base64 聚合订阅\033[0m"
        echo -e "\033[33m 5. [网络内核调优] 一键开启 BBR + FQ 并放大 32MB TCP/UDP 缓冲区\033[0m"
        echo -e "\033[33m 6. [证书与分流]   申请域名证书 / Socks5 落地分流 / 端口跳跃 / 屏蔽 BT\033[0m"
        echo -e "\033[33m 7. [运维与指南]   新手选型必读 / 升级核心 / 更新脚本 / 彻底卸载\033[0m"
        echo -e "\033[33m 8. [节点编辑]     修改已部署节点的端口 / SNI / 带宽（不断流）\033[0m"
        echo -e "\033[33m 0. 退出\033[0m"
        echo -e "\033[31m==============================================================\033[0m"
        # B5（华为云部署实测 T20261129-031）：stdin 遇 EOF 时 read 返回非零，
        # 不加判断会在 while true 里无限刷菜单；直接干净退出。
        read -r -p "请选择 [0-8]: " opt || { echo; msg_info "输入已结束，退出。"; exit 0; }
        # 菜单动作加 || true：set -e 下某个动作失败只回菜单，不直接杀掉整个 CLI（#4）
        case "${opt}" in
            1) manage_panel_menu || true ;;
            2) deploy_protocols_menu || true ;;
            3) deploy_extra_protocols_cli || true ;;
            4) manage_users_cli || true ;;
            5) apply_bbr_and_buffers || true ;;
            6) manage_routing_security_cli || true ;;
            7)
                echo " 1) 新手选型与域名必读指南   2) 升级 sing-box 核心   3) 查看运行日志   4) 在线更新 lgw-box   5) 彻底卸载"
                # B5 同上：子菜单 read 遇 EOF 也直接退出，不回主菜单再刷一次
                read -r -p "请选择 [1-5]: " m_sub || { echo; msg_info "输入已结束，退出。"; exit 0; }
                case "${m_sub}" in
                    1) show_novice_guide_cli || true ;;
                    2) install_or_upgrade_singbox true && rebuild_and_restart_singbox || true ;;
                    3) journalctl -u sing-box -n 40 --no-pager 2>/dev/null || true ;;
                    4) update_lgw_box_suite || true ;;
                    5) uninstall_all_lgw_box || true ;;
                esac
                ;;
            8) edit_node_cli || true ;;
            0) exit 0 ;;
            *) msg_err "输入无效，请重新输入" ;;
        esac
    done
}

# 一键部署协议子菜单（主菜单 2）：1 全装十一协议，2 只装 Reality，3 只装 Hysteria2
deploy_protocols_menu() {
    echo " 1) 一键部署全部协议（11 协议一次装完，回车即默认）"
    echo " 2) [默认主力推荐] 一键部署 VLESS + Reality + Vision（免域名、在常见检测下抗封锁较好）"
    echo " 3) [跨洋高速档位] 一键部署 Hysteria2 速度档（免域名可用/UDP抗丢包满速）"
    echo " 0) 返回主菜单"
    # B5 同上：子菜单 read 遇 EOF 也直接退出，不回主菜单再刷一次
    read -r -p "请选择 [0-3]: " d_opt || { echo; msg_info "输入已结束，退出。"; exit 0; }
    case "${d_opt}" in
        1) deploy_all_protocols_cli || true ;;
        2) deploy_reality_cli || true ;;
        3) deploy_hysteria2_cli || true ;;
        0) return 0 ;;
        *) msg_err "输入无效，请重新输入" ;;
    esac
}

main_menu
