#!/usr/bin/env bash
# lgw-box Module 03: HTTPS Web Panel Service, Custom SSL & Self-Updater

PANEL_SVC="/etc/systemd/system/lgw-box-panel.service"

deploy_web_panel() {
    ensure_base_tools
    local port="${1:-2012}"
    local root_dir
    root_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

    mkdir -p "${PANEL_DIR}"
    chmod 700 "${PANEL_DIR}"
    if [[ -f "${root_dir}/panel/server.py" && "${root_dir}/panel/server.py" != "${PANEL_DIR}/server.py" ]]; then
        cp -f "${root_dir}/panel/server.py" "${PANEL_DIR}/server.py"
    fi
    chmod 755 "${PANEL_DIR}/server.py"

    python3 "${PANEL_DIR}/server.py" --port "${port}" --init-only
    allow_port "${port}" tcp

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
        rc-service lgw-box-panel restart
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
        systemctl enable --now lgw-box-panel.service >/dev/null 2>&1
        systemctl restart lgw-box-panel.service
    fi
    msg_ok " ---> lgw-box HTTPS 网页管理面板已启动！(监听端口: TCP ${port})"
}

replace_panel_cert_cli() {
    msg_info "\n--- 替换网页管理面板自定义 SSL 证书路径 ---"
    msg_warn "提示：网页端面板也支持直接选择本地证书文件上传热切换。"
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
        1) deploy_web_panel 2012 ;;
        2) read -r -p "请输入 HTTPS 监听端口 [1024-65535]: " c_port; deploy_web_panel "${c_port:-2012}" ;;
        3)
            read -r -p "请输入新管理员用户名 [回车默认 admin]: " n_user
            read -r -s -p "请输入新密码 [回车随机生成高强度密码]: " n_pass
            echo ""
            local cur_port
            cur_port="$(python3 -c 'import json;print(json.load(open("/etc/lgw-box/panel/auth.json")).get("port",2012))' 2>/dev/null || echo 2012)"
            python3 "${PANEL_DIR}/server.py" --port "${cur_port}" --init-user "${n_user:-admin}" --init-pass "${n_pass}" --init-only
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
    echo " 1. 首选主力：VLESS + Reality + Vision（主菜单选 2，不需要域名！）"
    echo "    原因：借用 Mozilla/微软/苹果等大厂真实网站完成 TLS 握手，无证书续期烦恼，抗封锁最强。"
    echo " 2. 跨洋提速：Hysteria2 速度档（主菜单选 3，默认不需要域名！）"
    echo "    原因：基于 QUIC/UDP 强力抗丢包，美西（如洛杉矶）高延迟或晚高峰跑满家宽首选。"
    echo " 3. 备选扩展：TUIC v5 / Trojan / AnyTLS（主菜单选 4）"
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

update_lgw_box_suite() {
    local slug="${REPO_SLUG:-lingganwu/lgw-box}"
    local branch="${REPO_BRANCH:-master}"
    local tmp_d="/tmp/lgw_box_up_$$"
    msg_info "\n---> 正在从 GitHub (${slug}@${branch}) 在线更新 lgw-box..."
    rm -rf "${tmp_d}" && mkdir -p "${tmp_d}"
    if curl -fsSL "https://codeload.github.com/${slug}/tar.gz/refs/heads/${branch}" | tar -xz -C "${tmp_d}" --strip-components=1; then
        cp -f "${tmp_d}/install.sh" "${VA_DIR}/install.sh"
        cp -rf "${tmp_d}/modules/"*.sh "${VA_DIR}/modules/"
        cp -f "${tmp_d}/panel/server.py" "${PANEL_DIR}/server.py"
        [[ -f "${tmp_d}/documents/sing-box.json" ]] && cp -f "${tmp_d}/documents/sing-box.json" "${VA_DIR}/documents/sing-box.json"
        chmod 755 "${VA_DIR}/install.sh" "${VA_DIR}"/modules/*.sh "${PANEL_DIR}/server.py"
        ln -sf "${VA_DIR}/install.sh" /usr/bin/lgw
        systemctl is-active --quiet lgw-box-panel.service 2>/dev/null && systemctl restart lgw-box-panel.service
        rm -rf "${tmp_d}"
        msg_ok " ---> 更新完成（现有节点与面板登录密码无损保留）！请重新输入 lgw。"
        exit 0
    else
        rm -rf "${tmp_d}"
        msg_err " ---> 拉取更新失败，请检查服务器访问 GitHub 的网络连接。"
    fi
}

uninstall_all_lgw_box() {
    read -r -p "确定彻底卸载 sing-box、网页管理面板及全部节点配置吗？[y/N]: " yn
    [[ "${yn}" != "y" && "${yn}" != "Y" ]] && return 0
    systemctl disable --now sing-box.service lgw-box-panel.service 2>/dev/null || true
    rc-service sing-box stop 2>/dev/null || true
    rc-service lgw-box-panel stop 2>/dev/null || true
    rm -f /etc/systemd/system/sing-box.service /etc/systemd/system/lgw-box-panel.service /etc/init.d/sing-box /etc/init.d/lgw-box-panel
    systemctl daemon-reload 2>/dev/null || true
    rm -rf "${VA_DIR}" /usr/bin/lgw /usr/sbin/lgw
    msg_ok " ---> lgw-box 管理套件与全部组件已彻底卸载干净。"
    exit 0
}
