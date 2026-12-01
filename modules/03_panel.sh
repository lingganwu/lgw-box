#!/usr/bin/env bash
# lgw-box Module 03: HTTPS Web Panel Service, Custom SSL & Self-Updater

PANEL_SVC="/etc/systemd/system/lgw-box-panel.service"

deploy_web_panel() {
    ensure_base_tools
    # #34: 端口只留一个来源——显式传参优先，否则读 auth.json 已存端口，都没有才用 2012
    # （之前菜单固定传 2012，服务端口变了、记录端口没变，两边分叉导致面板失联）
    local port=""
    if [[ -n "${1:-}" ]]; then
        port="$1"
    elif [[ -f "${PANEL_DIR}/auth.json" ]]; then
        port="$(python3 -c 'import json;print(json.load(open("/etc/lgw-box/panel/auth.json")).get("port",2012))' 2>/dev/null || echo 2012)"
    else
        port=2012
    fi
    validate_port "${port}" || return 1
    local root_dir
    root_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

    mkdir -p "${PANEL_DIR}"
    chmod 700 "${PANEL_DIR}"
    if [[ -f "${root_dir}/panel/server.py" && "${root_dir}/panel/server.py" != "${PANEL_DIR}/server.py" ]]; then
        cp -f "${root_dir}/panel/server.py" "${PANEL_DIR}/server.py"
    fi
    chmod 755 "${PANEL_DIR}/server.py"

    # #36: 初始化失败不再报「已启动」——查返回码、查 auth.json 是否生成
    if ! python3 "${PANEL_DIR}/server.py" --port "${port}" --init-only; then
        msg_err "面板初始化失败（python3 server.py --init-only 返回非 0），面板未启动。"
        msg_err "可能原因：Python 版本过低（需 3.9+，Ubuntu 20.04 默认 3.8 请升级，python3 --version 查看）、端口 ${port} 被占用、python3 未装好。"
        return 1
    fi
    if [[ ! -f "${PANEL_DIR}/auth.json" ]]; then
        msg_err "面板初始化后未生成 ${PANEL_DIR}/auth.json，启动已停止。"
        return 1
    fi
    allow_port "${port}" tcp || msg_warn "防火墙放行 TCP ${port} 失败，请手动放行。"

    if [[ "${RELEASE}" == "alpine" ]]; then
        cat > /etc/init.d/lgw-box-panel <<EOF
#!/sbin/openrc-run
description="lgw-box HTTPS Web Panel"
command="/usr/bin/python3"
command_args="${PANEL_DIR}/server.py --port ${port}"
command_background=true
pidfile="/var/run/lgw-box-panel.pid"
EOF
        chmod 755 /etc/init.d/lgw-box-panel
        rc-update add lgw-box-panel default >/dev/null 2>&1 || true
        if ! rc-service lgw-box-panel restart; then
            msg_err "面板服务启动失败。"
            rc-service lgw-box-panel status 2>&1 | head -n 20
            msg_err "出路：升级 Python 到 3.9+（python3 --version 查看）；换个端口重装；确认端口未被占用。"
            return 1
        fi
        if ! rc-service lgw-box-panel status >/dev/null 2>&1; then
            msg_err "面板服务未能进入运行状态。"
            rc-service lgw-box-panel status 2>&1 | head -n 20
            return 1
        fi
    else
        cat > "${PANEL_SVC}" <<EOF
[Unit]
Description=lgw-box Lightweight HTTPS Web Panel for sing-box
After=network.target

[Service]
Type=simple
User=root
Environment="VA_BASE_DIR=${VA_DIR}"
ExecStart=/usr/bin/env python3 ${PANEL_DIR}/server.py --port ${port}
Restart=on-failure
RestartSec=3
LimitNOFILE=65535

[Install]
WantedBy=multi-user.target
EOF
        systemctl daemon-reload
        if ! systemctl enable --now lgw-box-panel.service >/dev/null 2>&1; then
            msg_err "面板服务启用失败。"
            journalctl -u lgw-box-panel -n 20 --no-pager 2>/dev/null || true
            msg_err "出路：升级 Python 到 3.9+（python3 --version 查看）；换个端口重装；确认端口未被占用。"
            return 1
        fi
        if ! systemctl restart lgw-box-panel.service >/dev/null 2>&1; then
            msg_err "面板服务重启失败。"
            journalctl -u lgw-box-panel -n 20 --no-pager 2>/dev/null || true
            return 1
        fi
        # #36: 确认服务确实进入 active，否则打印 journalctl 原文
        if ! systemctl is-active --quiet lgw-box-panel.service; then
            msg_err "面板服务未能进入 active 状态，最近日志："
            journalctl -u lgw-box-panel -n 20 --no-pager 2>/dev/null || true
            msg_err "出路：升级 Python 到 3.9+（python3 --version 查看）；换个端口重装；确认端口未被占用。"
            return 1
        fi
    fi
    msg_ok " ---> lgw-box HTTPS 网页管理面板已启动！(监听端口: TCP ${port})"
    # 面板只走端口 + 路径直连（https://服务器IP:端口/路径），不经任何反代。
    # （2026-11-30 老板定：不要 Caddy 反代、不装看守、不搞复杂。）
}

replace_panel_cert_cli() {
    msg_info "\n--- 替换网页管理面板自定义 SSL 证书路径 ---"
    msg_warn "提示：网页端面板也支持直接选择本地证书文件上传，应用后重启生效。"
    read -r -p "请输入证书公钥完整路径 (.crt / .pem): " c_path
    read -r -p "请输入证书私钥完整路径 (.key / .pem): " k_path
    python3 - "${c_path}" "${k_path}" <<'PY'
import sys, importlib.util
spec = importlib.util.spec_from_file_location("srv", "/etc/lgw-box/panel/server.py")
srv = importlib.util.module_from_spec(spec)
spec.loader.exec_module(srv)
ok, msg = srv.verify_and_apply_cert({"mode": "path", "cert_path": sys.argv[1], "key_path": sys.argv[2]})
print((" [成功] " if ok else " [失败] ") + msg)
sys.exit(0 if ok else 1)
PY
    if [[ $? -eq 0 ]]; then
        systemctl restart lgw-box-panel.service 2>/dev/null || rc-service lgw-box-panel restart 2>/dev/null || true
    fi
}

toggle_panel_mode_cli() {
    msg_info "\n--- 面板 HTTP / HTTPS 模式切换 ---"
    local cur_mode cur_port
    cur_mode="$(python3 -c 'import json;print("HTTPS" if json.load(open("/etc/lgw-box/panel/auth.json")).get("use_https", True) else "HTTP")' 2>/dev/null || echo HTTPS)"
    cur_port="$(python3 -c 'import json;print(json.load(open("/etc/lgw-box/panel/auth.json")).get("port",2012))' 2>/dev/null || echo 2012)"
    echo " 当前模式：${cur_mode}（端口 ${cur_port}）"
    echo " HTTPS：加密传输，公网使用推荐，首次打开需点自签警告继续。"
    echo " HTTP：明文传输，免证书警告，仅建议局域网/内网使用，公网勿用。"
    if [[ "${cur_mode}" == "HTTPS" ]]; then
        read -r -p "切换为 HTTP 明文模式？[y/N]: " _yn
        [[ "${_yn}" != "y" && "${_yn}" != "Y" ]] && return 0
        python3 "${PANEL_DIR}/server.py" --port "${cur_port}" --http --init-only
        systemctl restart lgw-box-panel.service 2>/dev/null || rc-service lgw-box-panel restart 2>/dev/null || true
        msg_ok " ---> 已切换为 HTTP 模式，请用 http://服务器IP:${cur_port}/ 打开面板。"
    else
        read -r -p "切换回 HTTPS 加密模式？[Y/n]: " _yn
        [[ "${_yn}" == "n" || "${_yn}" == "N" ]] && return 0
        python3 "${PANEL_DIR}/server.py" --port "${cur_port}" --https --init-only
        systemctl restart lgw-box-panel.service 2>/dev/null || rc-service lgw-box-panel restart 2>/dev/null || true
        msg_ok " ---> 已切换为 HTTPS 模式，请用 https://服务器IP:${cur_port}/ 打开面板。"
    fi
}

manage_panel_menu() {
    msg_info "\n================== lgw-box 网页管理面板 (HTTP/HTTPS) =================="
    echo " 1) 安装 / 更新并启动面板 (默认 2012 端口，免域名自签加密)"
    echo " 2) 自定义端口部署面板"
    echo " 3) 重置面板管理员用户名与密码"
    echo " 4) 替换面板自定义 SSL 证书路径 (开启浏览器绿锁)"
    echo " 5) 查看面板运行状态"
    echo " 6) 停止并卸载网页管理面板 (不影响 sing-box 节点)"
    echo " 7) 切换面板 HTTP / HTTPS 模式"
    echo " 0) 返回主菜单"
    read -r -p "请选择 [0-7]: " p_opt
    case "${p_opt}" in
        1) deploy_web_panel ;;
        2) read -r -p "请输入 HTTPS 监听端口 [1024-65535]: " c_port; deploy_web_panel "${c_port:-2012}" ;;
        3)
            read -r -p "请输入新管理员用户名 [回车默认 admin]: " n_user
            read -r -s -p "请输入新密码 [回车随机生成高强度密码]: " n_pass
            echo ""
            # #76: 弱密码警告（不拦截，按用户输入的设置）
            if [[ -n "${n_pass}" ]]; then
                local _weak=""
                [[ "${#n_pass}" -lt 12 ]] && _weak="长度不足 12 位"
                if ! [[ "${n_pass}" =~ [A-Za-z] ]] || ! [[ "${n_pass}" =~ [0-9] ]]; then
                    _weak="${_weak:+${_weak}、}缺少字母与数字组合"
                fi
                if [[ -n "${_weak}" ]]; then
                    msg_warn "密码强度较弱（${_weak}），建议 12 位以上字母+数字组合；已按你输入的密码设置。"
                fi
            fi
            local cur_port
            cur_port="$(python3 -c 'import json;print(json.load(open("/etc/lgw-box/panel/auth.json")).get("port",2012))' 2>/dev/null || echo 2012)"
            # #59: 密码不走 --init-pass argv（同机用户可从 ps 读到），改走环境变量 LGW_INIT_PASS
            # 约定：server.py 收到 LGW_INIT_PASS 时用它作 --init-pass 的值，空值表示随机生成
            LGW_INIT_PASS="${n_pass}" python3 "${PANEL_DIR}/server.py" --port "${cur_port}" --init-user "${n_user:-admin}" --init-only
            systemctl restart lgw-box-panel.service 2>/dev/null || rc-service lgw-box-panel restart 2>/dev/null || true
            ;;
        4) replace_panel_cert_cli ;;
        5) systemctl status lgw-box-panel.service --no-pager 2>/dev/null || rc-service lgw-box-panel status 2>/dev/null || true ;;
        6)
            systemctl disable --now lgw-box-panel.service 2>/dev/null || rc-service lgw-box-panel stop 2>/dev/null || true
            rm -f "${PANEL_SVC}" /etc/init.d/lgw-box-panel
            systemctl daemon-reload 2>/dev/null || true
            msg_ok " ---> 面板服务已卸载，sing-box 节点保持完好。"
            ;;
        7) toggle_panel_mode_cli ;;
    esac
}

show_novice_guide_cli() {
    msg_info "\n================ 零基础小白必读：协议选型与域名指南 ================"
    msg_ok "【一、协议推荐及原因】"
    echo " 1. 首选主力：VLESS + Reality + Vision（主菜单选 2 → 再选 2，不需要域名！）"
    echo "    原因：借用 Mozilla/微软/苹果等大厂真实网站完成 TLS 握手，无证书续期烦恼，在常见检测下抗封锁较好。"
    echo " 2. 跨洋提速：Hysteria2 速度档（主菜单选 2 → 再选 3，默认不需要域名！）"
    echo "    原因：基于 QUIC/UDP 强力抗丢包，美西（如洛杉矶）高延迟或晚高峰提速首选（在 VPS 出口带宽与线路条件允许时，单连接可接近跑满本地家宽）。"
    echo " 3. 备选扩展：TUIC v5 / Trojan / AnyTLS（主菜单选 3）"
    echo "    原因：适合多协议备用；老旧易被识别的 VMess 协议已从本套件彻底淘汰。"
    echo ""
    msg_ok "【二、到底需不需要买域名 / 绑域名？】"
    echo " • 90% 个人自用 -> 【完全不需要买域名、也不需要绑域名】！"
    echo "   免开 80 端口验证、不会因 90 天续期失败断网，更不会在公开 SSL 证书日志里暴露服务器 IP。"
    echo " • 只有两种情况才建议绑域名："
    echo "   ① 多台机器经常更换 IP（客户端填域名，换 IP 改 DNS 解析即可免改客户端）；"
    echo "   ② 想消除网页管理面板首次打开的自签提示（建议用闲置域名通配符证书在面板内热替换）。"
    echo ""
    msg_ok "【三、装完连不上？99% 是云服务商后台防火墙没放行！】"
    echo "   请务必在云厂商网页后台「安全组 / Firewall」放行：面板 TCP 端口、Reality 的 TCP 端口、HY2 的 UDP 端口！"
    read -r -p "按回车键返回主菜单..." _
}

# #45: 从备份目录还原 install.sh / modules / server.py（更新失败时自动还原用）
restore_lgw_box_backup() {
    local bak_d="$1"
    [[ -d "${bak_d}" ]] || return 1
    cp -f "${bak_d}/install.sh" "${VA_DIR}/install.sh" 2>/dev/null || true
    rm -f "${VA_DIR}"/modules/[0-9][0-9]_*.sh
    cp -rf "${bak_d}/modules/"*.sh "${VA_DIR}/modules/" 2>/dev/null || true
    cp -f "${bak_d}/server.py" "${PANEL_DIR}/server.py" 2>/dev/null || true
    # #44b（第 12-2 项）：同时恢复 .version / VERSION；备份里没有（更新前就不存在）
    # 时删掉，避免回滚后旧代码配新版本号、下次更新误判“已是最新”
    if [[ -f "${bak_d}/.version" ]]; then
        cp -f "${bak_d}/.version" "${VA_DIR}/.version" 2>/dev/null || true
    else
        rm -f "${VA_DIR}/.version"
    fi
    if [[ -f "${bak_d}/VERSION" ]]; then
        cp -f "${bak_d}/VERSION" "${VA_DIR}/VERSION" 2>/dev/null || true
    else
        rm -f "${VA_DIR}/VERSION"
    fi
    chmod 755 "${VA_DIR}/install.sh" "${VA_DIR}"/modules/*.sh "${PANEL_DIR}/server.py" 2>/dev/null || true
}

update_lgw_box_suite() {
    local slug="${REPO_SLUG:-lingganwu/lgw-box}"
    local branch="${REPO_BRANCH:-master}"
    # #15: 随机临时目录，不再用可预测的 /tmp/lgw_box_up_$$
    local tmp_d
    tmp_d="$(mktemp -d "/tmp/lgw-box-up-XXXXXX")"
    if [[ -z "${tmp_d}" || ! -d "${tmp_d}" ]]; then
        msg_err "创建临时目录失败。"
        return 1
    fi
    local bak_d
    bak_d="${VA_DIR}/.backup/$(date +%Y%m%d-%H%M%S)"
    msg_info "\n---> 正在从 GitHub (${slug}@${branch}) 在线更新 lgw-box..."
    # #44: 更新前后对比 sha，相同提示已是最新
    # （2026-11-30 教训：GH_PROXY 镜像会缓存 API 响应，刚推的新提交查不到，
    #  误判“已是最新”。加 Cache-Control: no-cache + 时间戳破缓存，强制取新鲜 sha。）
    local new_sha old_sha
    new_sha="$(curl -fsSL -H "Cache-Control: no-cache" "$(github_url "https://api.github.com/repos/${slug}/commits/heads/${branch}?t=$(date +%s)")" 2>/dev/null | grep -o '"sha": "[a-f0-9]*"' | head -n 1 | cut -d'"' -f4 || true)"
    old_sha="$(awk '{print $1}' "${VA_DIR}/.version" 2>/dev/null || true)"
    if [[ -n "${new_sha}" && -n "${old_sha}" && "${new_sha}" == "${old_sha}" ]]; then
        msg_ok " ---> 已是最新版本（${new_sha:0:12}），无需更新。"
        rm -rf "${tmp_d}"
        return 0
    fi
    # P1-1（T20261130-027）：更新包先验后装，失败即停。codeload tarball 没有官方公布的
    # SHA256，改用 API 公布的 commit SHA 绑定：按 new_sha 拉取，解压前核对 tarball
    # 顶层目录名必须是 <仓库名>-<new_sha>（codeload 生成规则），对不上即拒绝；
    # tar -tzf 同时校验 gzip CRC。拿不到 new_sha 时不更新（不静默装未校验的包）。
    # （仓库目前不发 GitHub Release，release 资产 digest 暂无从取用；切 release
    #  后可再升级为 asset digest 校验。）
    if [[ -z "${new_sha}" ]]; then
        msg_err " ---> 无法获取上游 commit SHA，无法校验更新包，已停止更新。"
        rm -rf "${tmp_d}"
        return 1
    fi
    local _repo_name _tarball _top_dir
    _repo_name="${slug##*/}"
    _tarball="${tmp_d}/lgw-box.tar.gz"
    # #37: 下载走镜像前缀，失败提示给出镜像出路
    if ! curl -fsSL "$(github_url "https://codeload.github.com/${slug}/tar.gz/${new_sha}")" -o "${_tarball}"; then
        msg_err " ---> 拉取更新失败，请检查服务器访问 GitHub 的网络连接。"
        msg_warn "国内 VPS 可设置镜像后重试，例如：export GH_PROXY=https://ghproxy.com"
        rm -rf "${tmp_d}"
        return 1
    fi
    _top_dir="$(tar -tzf "${_tarball}" 2>/dev/null | head -n 1 || true)"
    if [[ "${_top_dir}" != "${_repo_name}-${new_sha}/" ]]; then
        msg_err " ---> 更新包校验失败：tarball 顶层目录不是 ${_repo_name}-${new_sha}/（实际 ${_top_dir:-空}），与 API 公布的 commit 不符，已停止更新。"
        rm -rf "${tmp_d}"
        return 1
    fi
    if ! tar -xzf "${_tarball}" -C "${tmp_d}" --strip-components=1; then
        msg_err " ---> 更新包解压失败，安装包可能已损坏，已停止更新。"
        rm -rf "${tmp_d}"
        return 1
    fi
    # #45: 落地前预检——bash -n + python3 -m py_compile，有错就取消，不动现有文件
    if ! bash -n "${tmp_d}/install.sh"; then
        msg_err " ---> 更新包预检失败：install.sh 语法错误，已取消更新。"
        rm -rf "${tmp_d}"
        return 1
    fi
    local _m
    for _m in "${tmp_d}"/modules/[0-9][0-9]_*.sh; do
        [[ -e "${_m}" ]] || continue
        if ! bash -n "${_m}"; then
            msg_err " ---> 更新包预检失败：$(basename "${_m}") 语法错误，已取消更新。"
            rm -rf "${tmp_d}"
            return 1
        fi
    done
    if ! python3 -m py_compile "${tmp_d}/panel/server.py"; then
        msg_err " ---> 更新包预检失败：panel/server.py 编译错误，已取消更新。"
        rm -rf "${tmp_d}"
        return 1
    fi
    # #45: 先备份到 /etc/lgw-box/.backup/时间戳
    mkdir -p "${bak_d}"
    cp -f "${VA_DIR}/install.sh" "${bak_d}/" 2>/dev/null || true
    cp -rf "${VA_DIR}/modules" "${bak_d}/" 2>/dev/null || true
    cp -f "${PANEL_DIR}/server.py" "${bak_d}/" 2>/dev/null || true
    # #44b（第 12-2 项）：.version / VERSION 也备份（存在才拷），回滚时一并恢复
    [[ -f "${VA_DIR}/.version" ]] && cp -f "${VA_DIR}/.version" "${bak_d}/" 2>/dev/null || true
    [[ -f "${VA_DIR}/VERSION" ]] && cp -f "${VA_DIR}/VERSION" "${bak_d}/" 2>/dev/null || true
    msg_info " ---> 已备份当前版本到 ${bak_d}"
    # #52: 更新前清空 modules 再拷，避免上游删除的模块文件残留
    rm -f "${VA_DIR}"/modules/[0-9][0-9]_*.sh
    cp -f "${tmp_d}/install.sh" "${VA_DIR}/install.sh"
    cp -rf "${tmp_d}/modules/"*.sh "${VA_DIR}/modules/"
    cp -f "${tmp_d}/panel/server.py" "${PANEL_DIR}/server.py"
    [[ -f "${tmp_d}/documents/sing-box.json" ]] && cp -f "${tmp_d}/documents/sing-box.json" "${VA_DIR}/documents/sing-box.json"
    # 版本号：把仓库 VERSION 文件也拷过来，菜单优先用它显示（不依赖 GitHub API 取 sha）
    [[ -f "${tmp_d}/VERSION" ]] && cp -f "${tmp_d}/VERSION" "${VA_DIR}/VERSION"
    chmod 755 "${VA_DIR}/install.sh" "${VA_DIR}"/modules/*.sh "${PANEL_DIR}/server.py"
    ln -sf "${VA_DIR}/install.sh" /usr/bin/lgw
    # #44b（第 12-2 项）：.version 不在这里写，移到全部重启校验成功后；
    # 之前写在这里会导致回滚后旧代码配新 sha，下次更新误判“已是最新”
    # 重启面板（仅当之前在运行时才重启；未装面板不算失败）；失败则自动还原（#45）
    local panel_ok=0
    if [[ "${RELEASE}" == "alpine" ]]; then
        if rc-service lgw-box-panel status >/dev/null 2>&1; then
            rc-service lgw-box-panel restart >/dev/null 2>&1 || panel_ok=1
        fi
    else
        if systemctl is-active --quiet lgw-box-panel.service 2>/dev/null; then
            systemctl restart lgw-box-panel.service >/dev/null 2>&1 || panel_ok=1
        fi
    fi
    if [[ "${panel_ok}" -ne 0 ]]; then
        msg_err " ---> 面板重启失败，正在从 ${bak_d} 自动还原..."
        restore_lgw_box_backup "${bak_d}"
        if [[ "${RELEASE}" == "alpine" ]]; then
            rc-service lgw-box-panel restart >/dev/null 2>&1 || true
        else
            systemctl restart lgw-box-panel.service >/dev/null 2>&1 || true
        fi
        rm -rf "${tmp_d}"
        msg_err " ---> 更新已还原到旧版本，请检查新版本兼容性后再试。"
        return 1
    fi
    # #77: 更新后按需重启 sing-box 并做 check（有配置才重启），记录新旧版本
    local sb_old_ver sb_new_ver
    sb_old_ver="$("${SB_BIN}" version 2>/dev/null | head -n 1 || true)"
    if [[ -x "${SB_BIN}" && -f "${SB_CONF_DIR}/config.json" ]]; then
        if rebuild_and_restart_singbox; then
            sb_new_ver="$("${SB_BIN}" version 2>/dev/null | head -n 1 || true)"
            msg_info " ---> sing-box 已重启并校验通过（${sb_old_ver:-未知} → ${sb_new_ver:-未知}）。"
        else
            msg_err " ---> sing-box 重启失败，正在从 ${bak_d} 自动还原..."
            restore_lgw_box_backup "${bak_d}"
            rebuild_and_restart_singbox || true
            if [[ "${RELEASE}" == "alpine" ]]; then
                rc-service lgw-box-panel restart >/dev/null 2>&1 || true
            else
                systemctl restart lgw-box-panel.service >/dev/null 2>&1 || true
            fi
            rm -rf "${tmp_d}"
            msg_err " ---> 更新已还原到旧版本，请检查新版本兼容性后再试。"
            return 1
        fi
    fi
    rm -rf "${tmp_d}"
    # #44b（第 12-2 项）：版本号只在全部重启校验成功后才写（commit sha + 时间）
    printf '%s %s\n' "${new_sha:-unknown}" "$(date '+%Y-%m-%d %H:%M:%S')" > "${VA_DIR}/.version"
    if [[ -n "${old_sha}" && -n "${new_sha}" ]]; then
        msg_ok " ---> 更新完成（${old_sha:0:12} → ${new_sha:0:12}，现有节点与面板登录密码无损保留）！请重新输入 lgw。"
    else
        msg_ok " ---> 更新完成（现有节点与面板登录密码无损保留）！请重新输入 lgw。"
    fi
    exit 0
}

uninstall_all_lgw_box() {
    # #46: 卸载前列清单、要求输入 DELETE、提示先导出订阅
    msg_warn "\n================ 彻底卸载 lgw-box ================"
    echo "以下内容将被全部删除，且无法恢复："
    echo "  - sing-box 服务与全部节点配置（${SB_CONF_DIR}）"
    echo "  - 网页管理面板与登录账号（${PANEL_DIR}）"
    echo "  - 全部用户订阅链接（删除后所有客户端立即断线）"
    echo "  - 系统调优文件 /etc/sysctl.d/99-lgw-box-singbox.conf"
    echo "  - iptables 端口跳跃规则、防火墙放行规则（iptables/ufw/firewalld/nft）"
    echo "  - ACME 证书工具 ~/.acme.sh 及其定时续期任务"
    echo "  - 安装目录 ${VA_DIR} 与命令 /usr/bin/lgw"
    echo ""
    msg_warn "如需保留订阅，请先取消：主菜单 5 → 1 导出订阅并保存好。"
    read -r -p "确认卸载请输入 DELETE（输入其他内容取消）: " yn
    [[ "${yn}" != "DELETE" ]] && { msg_info "已取消卸载。"; return 0; }
    # 卸载前先收集待清理的端口（分片还在时才能读到）
    local _ports=() _f _p _panel_port
    for _f in "${SB_FRAG_DIR}"/*inbounds.json; do
        [[ -e "${_f}" ]] || continue
        while IFS= read -r _p; do
            [[ -n "${_p}" ]] && _ports+=("${_p}")
        done < <(jq -r '.inbounds[]?.listen_port // empty' "${_f}" 2>/dev/null)
    done
    _panel_port="$(python3 -c 'import json;print(json.load(open("/etc/lgw-box/panel/auth.json")).get("port",2012))' 2>/dev/null || echo "")"
    [[ -n "${_panel_port}" ]] && _ports+=("${_panel_port}")
    # 去重
    local _uniq=() _seen _q
    for _p in "${_ports[@]}"; do
        _seen=0
        for _q in "${_uniq[@]}"; do [[ "${_q}" == "${_p}" ]] && _seen=1 && break; done
        [[ "${_seen}" -eq 0 ]] && _uniq+=("${_p}")
    done
    _ports=("${_uniq[@]}")

    systemctl disable --now sing-box.service lgw-box-panel.service 2>/dev/null || true
    rc-service sing-box stop 2>/dev/null || true
    rc-service lgw-box-panel stop 2>/dev/null || true
    rm -f /etc/systemd/system/sing-box.service /etc/systemd/system/lgw-box-panel.service /etc/init.d/sing-box /etc/init.d/lgw-box-panel
    systemctl daemon-reload 2>/dev/null || true
    # #9: 4 类残留逐项清理并回显
    # ① sysctl BBR 调优文件
    if [[ -f /etc/sysctl.d/99-lgw-box-singbox.conf ]]; then
        rm -f /etc/sysctl.d/99-lgw-box-singbox.conf
        sysctl --system >/dev/null 2>&1 || true
        msg_ok "  [1/4] 已删除 BBR 调优文件并刷新 sysctl"
    else
        msg_info "  [1/4] 无 BBR 调优文件，跳过"
    fi
    # ② iptables 端口跳跃规则
    if command -v iptables >/dev/null 2>&1; then
        while iptables -t nat -L PREROUTING --line-numbers 2>/dev/null | grep -q "lgw_box_hopping"; do
            local ln_num
            ln_num="$(iptables -t nat -L PREROUTING --line-numbers 2>/dev/null | awk '/lgw_box_hopping/{print $1; exit}')"
            [[ -n "${ln_num}" ]] || break
            iptables -t nat -D PREROUTING "${ln_num}" 2>/dev/null || break
        done
        msg_ok "  [2/4] 已清理 iptables 端口跳跃规则"
    else
        msg_info "  [2/4] 未检测到 iptables，跳过"
    fi
    # ③ .acme.sh 及其 cron
    if [[ -d "$HOME/.acme.sh" ]]; then
        "$HOME/.acme.sh/acme.sh" --uninstall >/dev/null 2>&1 || true
        rm -rf "$HOME/.acme.sh"
        msg_ok "  [3/4] 已删除 acme.sh 及其定时续期任务"
    else
        msg_info "  [3/4] 未安装 acme.sh，跳过"
    fi
    # ④ 防火墙放行规则（按上面收集的端口反删；ufw/firewalld/nft 三者独立检查——
    # 防火墙可能中途换过，残留可能来自任意一种；nft 与 01_env.sh allow_port 的
    # nft 兜底对应：inet/ip filter input 链里的 "<proto> dport <port> accept"，按端口 + handle 反删）
    local _fw_names=()
    if [[ "${#_ports[@]}" -gt 0 ]] && command -v ufw >/dev/null 2>&1 && ufw status 2>/dev/null | grep -q "Status: active"; then
        for _p in "${_ports[@]}"; do
            ufw --force delete allow "${_p}/tcp" >/dev/null 2>&1 || true
            ufw --force delete allow "${_p}/udp" >/dev/null 2>&1 || true
        done
        _fw_names+=("ufw")
    fi
    if [[ "${#_ports[@]}" -gt 0 ]] && command -v firewall-cmd >/dev/null 2>&1 && systemctl is-active --quiet firewalld 2>/dev/null; then
        for _p in "${_ports[@]}"; do
            firewall-cmd --zone=public --remove-port="${_p}/tcp" --permanent >/dev/null 2>&1 || true
            firewall-cmd --zone=public --remove-port="${_p}/udp" --permanent >/dev/null 2>&1 || true
        done
        firewall-cmd --reload >/dev/null 2>&1 || true
        _fw_names+=("firewalld")
    fi
    if [[ "${#_ports[@]}" -gt 0 ]] && command -v nft >/dev/null 2>&1 && [[ -n "$(nft list ruleset 2>/dev/null)" ]]; then
        local _nft_del=0 _family _nft_port _proto _line _h
        local -a _cs=()
        for _family in inet ip; do
            _cs=("${_family}" filter input)
            nft list chain "${_cs[@]}" >/dev/null 2>&1 || continue
            for _p in "${_ports[@]}"; do
                _nft_port="${_p//:/-}"
                for _proto in tcp udp; do
                    while IFS= read -r _line; do
                        _h="$(printf '%s' "${_line}" | sed -n 's/.*handle \([0-9][0-9]*\).*/\1/p')"
                        [[ -n "${_h}" ]] || continue
                        if nft delete rule "${_cs[@]}" handle "${_h}" >/dev/null 2>&1; then
                            _nft_del=1
                        fi
                    done < <(nft -a list chain "${_cs[@]}" 2>/dev/null | grep -F "${_proto} dport ${_nft_port} accept" || true)
                done
            done
        done
        if [[ "${_nft_del}" -eq 1 ]]; then
            _fw_names+=("nftables")
        fi
    fi
    # iptables INPUT 放行规则（01_env.sh allow_port 的 iptables 兜底：-I INPUT -p proto
    # --dport port -j ACCEPT，无 comment 标记；按端口 + 协议精确匹配反删，只删与
    # allow_port 写法完全一致的规则；allow_port 写前先查 -C，故每组最多一条，循环删是兜底）
    if [[ "${#_ports[@]}" -gt 0 ]] && command -v iptables >/dev/null 2>&1; then
        local _ipt_del=0 _proto
        for _p in "${_ports[@]}"; do
            for _proto in tcp udp; do
                while iptables -C INPUT -p "${_proto}" --dport "${_p}" -j ACCEPT >/dev/null 2>&1; do
                    iptables -D INPUT -p "${_proto}" --dport "${_p}" -j ACCEPT >/dev/null 2>&1 || break
                    _ipt_del=1
                done
            done
        done
        [[ "${_ipt_del}" -eq 1 ]] && _fw_names+=("iptables")
    fi
    if [[ "${#_fw_names[@]}" -gt 0 ]]; then
        msg_ok "  [4/4] 已清理防火墙放行规则（${_fw_names[*]}，端口：${_ports[*]}）"
    else
        msg_info "  [4/4] 未检测到启用的防火墙或无待清理端口，跳过"
    fi
    rm -rf "${VA_DIR}" /usr/bin/lgw /usr/sbin/lgw
    msg_ok " ---> lgw-box 管理套件与全部组件已彻底卸载干净。"
    exit 0
}
