#!/usr/bin/env bash
# lgw-box Module 02: sing-box Core Lifecycle, Protocols, Users & Subscriptions

# install.sh calls this with 'true' (force); other callers omit the arg
# shellcheck disable=SC2120
install_or_upgrade_singbox() {
    ensure_base_tools
    local force="${1:-false}"
    if [[ -x "${SB_BIN}" && "${force}" != "true" ]]; then
        # #57: 版本锁定——已装二进制也要校验 >= 1.12（本套件配置需 1.12+，旧版 merge 报 unknown field）
        local cur_ver
        cur_ver="$("${SB_BIN}" version 2>/dev/null | head -n 1 | awk '{print $3}' | sed 's/^v//')"
        if [[ -n "${cur_ver}" ]] && version_ge "${cur_ver}" "1.12.0"; then
            return 0
        fi
        msg_warn "当前 sing-box 版本为 ${cur_ver:-未知}，低于最低要求 1.12（本套件配置需 1.12+ 才能正常工作）。"
        read -r -p "是否现在升级到最新版？[Y/n]: " _up
        if [[ "${_up}" == "n" || "${_up}" == "N" ]]; then
            msg_err "已取消：旧版本 sing-box 无法保证配置正常工作。"
            return 1
        fi
        # 落到下面的下载流程
    fi

    msg_info "---> 正在获取最新官方稳定版 sing-box (${SB_ARCH})..."
    local rel_json tag ver url tmp_d tmp_tgz
    # #7: 随机临时目录，避免 /tmp 固定名竞态；#37: API 地址走镜像前缀
    tmp_d="$(mktemp -d "/tmp/lgw-box-sb-XXXXXX")"
    if [[ -z "${tmp_d}" || ! -d "${tmp_d}" ]]; then
        msg_err "创建临时目录失败。"
        return 1
    fi
    rel_json="$(curl -fsSL "$(github_url "https://api.github.com/repos/SagerNet/sing-box/releases/latest")" 2>/dev/null || true)"
    tag="$(echo "${rel_json}" | jq -r '.tag_name // empty' 2>/dev/null || true)"
    if [[ -z "${tag}" || "${tag}" == "null" ]]; then
        msg_err "获取 sing-box 版本号失败，请检查服务器访问 GitHub 网络。"
        msg_warn "国内 VPS 可设置镜像后重试，例如：export GH_PROXY=https://ghproxy.com"
        rm -rf "${tmp_d}"
        return 1
    fi
    ver="${tag#v}"
    url="$(github_url "https://github.com/SagerNet/sing-box/releases/download/${tag}/sing-box-${ver}-${SB_ARCH}.tar.gz")"
    tmp_tgz="${tmp_d}/sing-box-${ver}-${SB_ARCH}.tar.gz"

    # #20: 每步查退出码，失败即停，不输出成功提示
    if ! curl -fL "${url}" -o "${tmp_tgz}"; then
        msg_err "下载 sing-box 失败（${url}），请检查网络或设置 GH_PROXY 镜像后重试。"
        rm -rf "${tmp_d}"
        return 1
    fi
    # P0-3/P1-2（T20261130-027）：校验策略统一为三级，失败即停、绝不无校验安装。
    # 1) release assets 里的 checksums/sha256 文件（官方若恢复发布）；
    # 2) GitHub release API 自带的 asset digest 字段（"sha256:..."，实测 v1.14.6
    #    的 linux-amd64 包自带）；3) 两者都没有 → 明确报错拒绝安装。
    # （旧逻辑在 1) 缺失时只警告后继续装；checksums.txt 停发后等于长期无校验安装。）
    local sum_asset sum_url expect_sum actual_sum verified sb_digest
    verified=0
    actual_sum="$(sha256sum "${tmp_tgz}" | awk '{print $1}')"
    sb_digest="$(echo "${rel_json}" | jq -r --arg f "sing-box-${ver}-${SB_ARCH}.tar.gz" '.assets[]? | select(.name == $f) | .digest // empty' 2>/dev/null | head -n 1 || true)"
    sum_asset="$(echo "${rel_json}" | jq -r '.assets[]? | select(.name | test("checksum|sha256"; "i")) | .name' 2>/dev/null | head -n 1 || true)"
    if [[ -n "${sum_asset}" ]]; then
        sum_url="$(github_url "https://github.com/SagerNet/sing-box/releases/download/${tag}/${sum_asset}")"
        if curl -fsSL "${sum_url}" -o "${tmp_d}/checksums.txt" 2>/dev/null; then
            expect_sum="$(grep -F "sing-box-${ver}-${SB_ARCH}.tar.gz" "${tmp_d}/checksums.txt" 2>/dev/null | awk '{print $1}' | head -n 1 || true)"
            if [[ -n "${expect_sum}" ]]; then
                if [[ "${actual_sum}" != "${expect_sum}" ]]; then
                    msg_err "sing-box 二进制 SHA256 校验失败！期望 ${expect_sum}，实际 ${actual_sum}，已停止安装。"
                    rm -rf "${tmp_d}"
                    return 1
                fi
                msg_ok " ---> SHA256 校验通过（官方 checksums 文件）。"
                verified=1
            fi
        fi
    fi
    if [[ "${verified}" -eq 0 && -n "${sb_digest}" ]]; then
        # digest 形如 sha256:<hex>；非 sha256 算法暂无法比对，落到下面的拒绝分支
        if [[ "${sb_digest}" == sha256:* ]]; then
            if [[ "${actual_sum}" == "${sb_digest#sha256:}" ]]; then
                msg_ok " ---> SHA256 校验通过（GitHub release API asset digest）。"
                verified=1
            else
                msg_err "sing-box 二进制 SHA256 校验失败！期望 ${sb_digest#sha256:}（GitHub release API），实际 ${actual_sum}，已停止安装。"
                rm -rf "${tmp_d}"
                return 1
            fi
        fi
    fi
    if [[ "${verified}" -eq 0 ]]; then
        msg_err "无法校验 sing-box 安装包完整性：官方 release 既未提供 checksums 文件，release API 也未返回该安装包的 sha256 digest，已拒绝安装（请稍后重试或检查 GitHub 访问）。"
        rm -rf "${tmp_d}"
        return 1
    fi
    mkdir -p "${SB_DIR}" || { msg_err "创建目录 ${SB_DIR} 失败"; rm -rf "${tmp_d}"; return 1; }
    if ! tar -xzf "${tmp_tgz}" -C "${tmp_d}"; then
        msg_err "解压 sing-box 失败，安装包可能已损坏。"
        rm -rf "${tmp_d}"
        return 1
    fi
    if ! mv -f "${tmp_d}/sing-box-${ver}-${SB_ARCH}/sing-box" "${SB_BIN}"; then
        msg_err "移动 sing-box 二进制失败。"
        rm -rf "${tmp_d}"
        return 1
    fi
    if ! chmod 755 "${SB_BIN}"; then
        msg_err "授权 sing-box 二进制失败。"
        rm -rf "${tmp_d}"
        return 1
    fi
    rm -rf "${tmp_d}"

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
    # F3+F4：00_base.json 每次调用都确保包含默认防滥用规则（25 端口、私有 IP）+
    # SRS 规则集 + 国内外分离 DNS；已有文件做加法合并（按 tag 去重），不删用户手动补充项；
    # 缺失文件从种子生成。final/strategy/resolver 只在缺失时补默认值，不覆盖用户自定义。
    # P0 流量统计（T20261129-033）：同时确保 experimental.clash_api.external_controller
    # 为 127.0.0.1:9090，面板流量统计靠它出数据；只定这一个字段，不动 secret/default_mode
    #（面板端自己会补，互不覆盖）。
    command -v jq >/dev/null 2>&1 || { msg_err "缺少 jq，无法生成基础配置。"; return 1; }
    local u_cn u_ncn u_ipcn u_ippriv
    u_cn="$(github_url "https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/sing/geo/geosite/cn.srs")"
    u_ncn="$(github_url "https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/sing/geo/geosite/geolocation-!cn.srs")"
    u_ipcn="$(github_url "https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/sing/geo/geoip/cn.srs")"
    u_ippriv="$(github_url "https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/sing/geo/geoip/private.srs")"
    local seed='{"log":{"level":"warn","timestamp":true},"dns":{"servers":[{"tag":"local","type":"local"}]},"outbounds":[{"type":"direct","tag":"direct"}],"route":{"default_domain_resolver":"local","rules":[{"action":"sniff","timeout":"1s"},{"protocol":"dns","action":"hijack-dns"}]}}'
    local src_json
    if [[ -f "${SB_FRAG_DIR}/00_base.json" ]]; then
        src_json="$(cat "${SB_FRAG_DIR}/00_base.json")"
    else
        src_json="${seed}"
    fi
    local upgraded
    if ! upgraded="$(printf '%s' "${src_json}" | jq --arg u_cn "${u_cn}" --arg u_ncn "${u_ncn}" --arg u_ipcn "${u_ipcn}" --arg u_ippriv "${u_ippriv}" '
def upsert($arr; $item; $key): [$arr[] | select(.[$key] != $item[$key])] + [$item];
.dns.servers = upsert(.dns.servers // []; {tag:"local", type:"local"}; "tag")
| .dns.servers = upsert(.dns.servers; {tag:"dns_direct", type:"udp", server:"223.5.5.5"}; "tag")
| .dns.servers = upsert(.dns.servers; {tag:"dns_proxy", type:"https", server:"1.1.1.1", server_port:443, path:"/dns-query"}; "tag")
| .dns.servers = upsert(.dns.servers; {tag:"dns_fakeip", type:"fakeip", inet4_range:"198.18.0.0/15", inet6_range:"fc00::/18"}; "tag")
| .dns.rules = upsert(.dns.rules // []; {action:"route", rule_set:"geosite-cn", server:"dns_direct"}; "rule_set")
| .dns.rules = upsert(.dns.rules; {action:"route", rule_set:"geosite-geolocation-!cn", server:"dns_fakeip"}; "rule_set")
| .dns.strategy //= "prefer_ipv4"
| .dns.final //= "dns_proxy"
| .route.rule_set = upsert(.route.rule_set // []; {tag:"geosite-cn", type:"remote", format:"binary", url:$u_cn, http_client:"direct-client", update_interval:"1d"}; "tag")
| .route.rule_set = upsert(.route.rule_set; {tag:"geosite-geolocation-!cn", type:"remote", format:"binary", url:$u_ncn, http_client:"direct-client", update_interval:"1d"}; "tag")
| .route.rule_set = upsert(.route.rule_set; {tag:"geoip-cn", type:"remote", format:"binary", url:$u_ipcn, http_client:"direct-client", update_interval:"1d"}; "tag")
| .route.rule_set = upsert(.route.rule_set; {tag:"geoip-private", type:"remote", format:"binary", url:$u_ippriv, http_client:"direct-client", update_interval:"1d"}; "tag")
| .route.default_domain_resolver //= "local"
| .http_clients = upsert(.http_clients // []; {tag:"direct-client"}; "tag")
| .route.default_http_client //= "direct-client"
| .route.rules = (if ([.route.rules[]? | select(.port == 25 and .action == "reject")] | length) == 0 then (.route.rules // []) + [{port:25, action:"reject"}] else .route.rules end)
| .route.rules = (if ([.route.rules[]? | select(.ip_is_private == true and .action == "reject")] | length) == 0 then .route.rules + [{ip_is_private:true, action:"reject"}] else .route.rules end)
| .experimental.clash_api.external_controller = "127.0.0.1:9090"
')"; then
        msg_err "基础配置 00_base.json 升级失败（jq 处理出错），保持原文件不变。"
        return 1
    fi
    printf '%s' "${upgraded}" > "${SB_FRAG_DIR}/00_base.json"
    # #19: 基础分片含 DNS/路由配置，收紧为 600
    chmod 600 "${SB_FRAG_DIR}/00_base.json" 2>/dev/null || true
}

# 协议 → 监听协议（F7/F12 共用）：tcp|udp|both
proto_for_type() {
    case "${1:-}" in
        hysteria2|tuic) echo "udp" ;;
        shadowsocks) echo "both" ;;
        *) echo "tcp" ;;
    esac
}

# F12: 分片内部端口冲突检测（面板端口 + 其他节点分片）；ignore 为要排除的分片路径（重部署同文件时）
check_port_fragment() {
    local port="$1" ignore="${2:-}"
    local panel_port
    panel_port="$(python3 -c 'import json,sys;print(json.load(open(sys.argv[1])).get("port",2012))' "${PANEL_DIR}/auth.json" 2>/dev/null || echo "")"
    if [[ -n "${panel_port}" && "${port}" == "${panel_port}" ]]; then
        msg_err "端口 ${port} 已被网页管理面板占用，请换一个端口。"
        return 1
    fi
    local f ports one
    for f in "${SB_FRAG_DIR}"/*inbounds.json; do
        [[ -e "${f}" ]] || continue
        [[ -n "${ignore}" && "${f}" == "${ignore}" ]] && continue
        ports="$(jq -r '.inbounds[]?.listen_port // empty' "${f}" 2>/dev/null)"
        [[ -z "${ports}" ]] && continue
        while IFS= read -r one; do
            if [[ -n "${one}" && "${one}" == "${port}" ]]; then
                msg_err "端口 ${port} 已被节点 [$(basename "${f}")] 占用，请换一个端口。"
                return 1
            fi
        done <<< "${ports}"
    done
    return 0
}

# F11: 写同协议分片前确认——存在时打印现有端口与用户数，拒绝则取消（不删旧文件）
# extra_note: 补充说明（如 Reality 密钥轮换提醒）；用户数不会被清空（部署会带入全部已有用户），故不写「清空用户」
confirm_overwrite() {
    local frag="$1" label="$2" extra_note="${3:-}"
    [[ -f "${frag}" ]] || return 0
    local old_port old_users warn
    old_port="$(jq -r '.inbounds[0].listen_port // "未知"' "${frag}" 2>/dev/null)"
    old_users="$(jq -r '[.inbounds[]?.users[]?] | length' "${frag}" 2>/dev/null)"
    warn="已存在 ${label} 节点（端口：${old_port}，用户数：${old_users:-0}），重新部署将覆盖该节点配置"
    [[ -n "${extra_note}" ]] && warn="${warn}（${extra_note}）"
    read -r -p "${warn}，确认吗？(y/N): " _yn
    if [[ "${_yn}" != "y" && "${_yn}" != "Y" ]]; then
        msg_info "已取消部署，旧节点保持不变。"
        return 1
    fi
    return 0
}

# F7: 部署后健康检查——服务 active + 端口监听；失败不回滚（节点已部署），但必须明说
# 返回 0=健康，1=有问题
check_node_health() {
    local port="$1" proto="${2:-tcp}"
    local ok=1
    if [[ "${RELEASE}" == "alpine" ]]; then
        if rc-service sing-box status >/dev/null 2>&1; then
            msg_ok "  健康检查：sing-box 服务运行中。"
        else
            msg_err "  健康检查失败：sing-box 服务未运行！请执行 rc-service sing-box status 查看原因。"
            ok=0
        fi
    else
        if systemctl is-active --quiet sing-box 2>/dev/null; then
            msg_ok "  健康检查：sing-box 服务 active。"
        else
            msg_err "  健康检查失败：sing-box 服务未进入 active！请执行 journalctl -u sing-box -n 30 查看原因。"
            ok=0
        fi
    fi
    if port_listening "${port}" "${proto}"; then
        msg_ok "  健康检查：端口 ${port}/${proto} 已在监听。"
    else
        msg_err "  健康检查失败：sing-box 已启动但端口 ${port}/${proto} 未监听！可能原因：配置未生效 / 端口被其他进程占用。请检查 ${SB_CONF_DIR}/config.json 与端口占用（ss -lntu）。"
        ok=0
    fi
    [[ "${ok}" -eq 1 ]]
}

# 原地改分片 JSON：jq 成功才覆盖，失败保留原文件（F8/F9 共用）
jq_update_inplace() {
    local frag="$1"; shift
    local tmp="${frag}.tmp"
    if jq "$@" "${frag}" > "${tmp}" 2>/dev/null; then
        mv -f "${tmp}" "${frag}"
        chmod 600 "${frag}"
        return 0
    fi
    rm -f "${tmp}"
    return 1
}

# F8/F9 共用：列出节点分片供选择；选中路径写入 PICKED_FRAG，返回 0；取消/无效返回 1
pick_fragment_cli() {
    local prompt="${1:-请选择节点}"
    local files=("${SB_FRAG_DIR}"/*inbounds.json)
    if [[ ! -e "${files[0]}" ]]; then msg_warn "当前没有已安装的节点"; return 1; fi
    local i=1 f t tag p
    for f in "${files[@]}"; do
        t="$(jq -r '.inbounds[0].type // "?"' "${f}" 2>/dev/null)"
        tag="$(jq -r '.inbounds[0].tag // "?"' "${f}" 2>/dev/null)"
        p="$(jq -r '.inbounds[0].listen_port // "?"' "${f}" 2>/dev/null)"
        echo " ${i}) [${t}] ${tag}（端口：${p}）— $(basename "${f}")"
        i=$((i+1))
    done
    local idx
    read -r -p "${prompt}（输入编号，回车取消）: " idx
    [[ -z "${idx}" ]] && return 1
    if ! [[ "${idx}" =~ ^[0-9]+$ ]] || (( idx < 1 || idx > ${#files[@]} )); then
        msg_err "编号无效。"
        return 1
    fi
    PICKED_FRAG="${files[$((idx-1))]}"
    return 0
}

# F9 共用：从分片首个用户推导名字后缀（如 Reality_Vision）；无用户时按类型+标签给默认后缀
fragment_name_suffix() {
    local frag="$1"
    local s
    s="$(jq -r '.inbounds[0].users[0].name // empty' "${frag}" 2>/dev/null)"
    if [[ -n "${s}" && "${s}" == *"-"* ]]; then
        echo "${s#*-}"
        return 0
    fi
    local t tag
    t="$(jq -r '.inbounds[0].type // empty' "${frag}" 2>/dev/null)"
    tag="$(jq -r '.inbounds[0].tag // empty' "${frag}" 2>/dev/null)"
    case "${t}" in
        vless)
            if [[ "${tag}" == "VLESS-WS" ]]; then echo "VLESS_WS";
            elif [[ "${tag}" == *"TLS"* ]]; then echo "VLESS_TLS_Vision"; else echo "Reality_Vision"; fi ;;
        hysteria2) echo "Hysteria2" ;;
        tuic) echo "TUIC_v5" ;;
        trojan) echo "Trojan_TLS" ;;
        anytls) echo "AnyTLS" ;;
        vmess) echo "VMess" ;;
        naive) echo "Naive" ;;
        shadowtls) echo "ShadowTLS" ;;
        shadowsocks)
            # 第三批：SS 经典分片回退后缀与 SS2022 不同，按文件名区分
            if [[ "$(basename "${frag}")" == "15_shadowsocks_classic_inbounds.json" ]]; then echo "Shadowsocks_Classic"; else echo "Shadowsocks_2022"; fi ;;
        *) echo "User" ;;
    esac
}

rebuild_and_restart_singbox() {
    ensure_sb_base_json
    local tmp_out="${SB_CONF_DIR}/config.tmp.json"
    rm -f "${tmp_out}"
    # 节点停用（面板 node_meta.json，见 panel/server.py _load_node_meta）：只合并不含
    # 已停用分片的临时目录；与面板 merge_and_validate 同一规则，停用的不进合并配置。
    # 无元数据文件时行为不变；python3 不可用时不过滤（退回全量合并）。
    local merge_dir="${SB_FRAG_DIR}"
    local tmp_merge=""
    if [[ -f "${VA_DIR}/panel/node_meta.json" ]]; then
        tmp_merge="$(mktemp -d)"
        local disabled
        disabled="$(python3 -c "import json; d=json.load(open('${VA_DIR}/panel/node_meta.json')); print(' '.join(k for k,v in d.items() if isinstance(v,dict) and v.get('enabled') is False))" 2>/dev/null || true)"
        for f in "${SB_FRAG_DIR}"/*.json; do
            [[ -e "$f" ]] || continue
            local base
            base="$(basename "$f")"
            if [[ "$base" == *inbounds.json ]] && [[ " $disabled " == *" $base "* ]]; then
                continue
            fi
            cp -f "$f" "${tmp_merge}/"
        done
        merge_dir="${tmp_merge}"
    fi
    if ! "${SB_BIN}" merge config.tmp.json -C "${merge_dir}" -D "${SB_CONF_DIR}"; then
        rm -f "${tmp_out}"
        [[ -n "$tmp_merge" ]] && rm -rf "$tmp_merge"
        msg_err " ---> sing-box 分片合并失败！"
        return 1
    fi
    if ! "${SB_BIN}" check -c "${tmp_out}" -D "${SB_CONF_DIR}"; then
        rm -f "${tmp_out}"
        [[ -n "$tmp_merge" ]] && rm -rf "$tmp_merge"
        msg_err " ---> sing-box 配置校验未通过！"
        return 1
    fi
    [[ -n "$tmp_merge" ]] && rm -rf "$tmp_merge"
    mv -f "${tmp_out}" "${SB_CONF_DIR}/config.json"
    # #19: 合并后的 config.json 含全部私钥与凭据（merge 会内联证书），收紧为 600
    chmod 600 "${SB_CONF_DIR}/config.json" 2>/dev/null || true

    # #31: 查 systemctl restart 退出码，失败报错不报成功；再确认服务确实活着
    local restart_ok=0
    if [[ "${RELEASE}" == "alpine" ]]; then
        rc-service sing-box restart >/dev/null 2>&1 || restart_ok=1
    else
        systemctl restart sing-box >/dev/null 2>&1 || restart_ok=1
    fi
    if [[ "${restart_ok}" -ne 0 ]]; then
        msg_err " ---> sing-box 服务重启失败！配置已保存但未生效，请检查端口占用或执行 journalctl -u sing-box -n 30 查看原因。"
        return 1
    fi
    if [[ "${RELEASE}" == "alpine" ]]; then
        rc-service sing-box status >/dev/null 2>&1 || { msg_err " ---> sing-box 重启后未进入运行状态，请检查日志。"; return 1; }
    else
        systemctl is-active --quiet sing-box || { msg_err " ---> sing-box 重启后未进入 active 状态，请执行 journalctl -u sing-box -n 30 查看原因。"; return 1; }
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
            # #74: 通配符证书的文件名干不能直接当 SNI（客户端不能填 *.example.com）
            if [[ "${dom}" == *\** ]]; then
                local san_dom
                san_dom="$(openssl x509 -in "${crt}" -noout -ext subjectAltName 2>/dev/null | grep -o 'DNS:[^,]*' | grep -v '\*' | head -n 1 | cut -d: -f2 || true)"
                if [[ -n "${san_dom}" ]]; then
                    echo "${crt}|${TLS_DIR}/${dom}.key|${san_dom}"
                    return 0
                fi
                # SAN 里没有可用域名：让用户显式填 SNI（提示走 stderr，避免污染命令替换的输出）
                msg_warn "证书 ${dom} 是通配符证书，无法直接用作 SNI。" >&2
                read -r -p "请为节点输入一个具体域名作为 SNI（如 sub.example.com）: " san_dom
                [[ -z "${san_dom}" ]] && { msg_err "SNI 不能为空" >&2; return 1; }
                echo "${crt}|${TLS_DIR}/${dom}.key|${san_dom}"
                return 0
            fi
            echo "${crt}|${TLS_DIR}/${dom}.key|${dom}"
            return 0
        fi
    fi
    ensure_self_signed_cert
    echo "${PANEL_DIR}/cert.pem|${PANEL_DIR}/key.pem|www.bing.com"
}

# 收集全部已有用户（#32，按名称前缀去重），输出 JSON 数组 [{prefix, uuid, password}]
# 无用户时输出 []；供新建协议节点带入全部用户（不再只取第一个）
collect_all_users() {
    local files=("${SB_FRAG_DIR}"/*inbounds.json)
    [[ -e "${files[0]}" ]] || { echo '[]'; return 0; }
    # Cue-5：旧逻辑 split("-")[0] 取首段 + unique_by(.prefix) 会把 phone-1/phone-2 全压成
    # phone，新协议只复制到第一个用户。改成按协议后缀剥离取基名（与面板 _strip_proto_suffix
    # 同规则），再按基名去重；无已知后缀时保留全名，绝不首段截取。
    jq -s -c '
      def strip_suffix:
        (.name // .username // "default") as $n
        | (["VLESS_TLS_Vision","Reality_Vision","Hysteria2","TUIC_v5","Trojan_TLS","AnyTLS","Shadowsocks_2022","Shadowsocks2022","VMess","Shadowsocks_Classic","VLESS_WS","Naive","ShadowTLS","User"]
           | map(. as $suf | select($n | endswith("-" + $suf)) | $suf) | first) as $s
        | if $s and (($n | length) - ($s | length) - 1) > 0
          then $n[0:(($n | length) - ($s | length) - 1)] else $n end;
      [.[].inbounds[]?.users[]? | {prefix: strip_suffix, uuid: (.uuid // ""), password: (.password // "")}]
      | unique_by(.prefix) | map(select(.uuid != "" or .password != ""))' "${files[@]}" 2>/dev/null || echo '[]'
}

# 确保拿到用户列表 JSON：已有用户全量收集，无用户时生成一个 default
# 并补全缺失的凭据：缺 uuid 的生成新 UUID（密码不能当 UUID 用，sing-box 会校验格式）；
# 缺 password 的用 uuid 顶替（密码无格式要求）
ensure_users_json() {
    local users_json
    users_json="$(collect_all_users)"
    if [[ "${users_json}" == "[]" ]]; then
        local cred
        cred="$("${SB_BIN}" generate uuid 2>/dev/null || true)"
        if [[ -z "${cred}" ]]; then
            msg_err "生成 UUID 失败。"
            return 1
        fi
        users_json="$(jq -n -c --arg c "${cred}" '[{prefix: "default", uuid: $c, password: $c}]')"
    else
        local i n new_uuid u p uu
        n="$(echo "${users_json}" | jq 'length')"
        for ((i=0; i<n; i++)); do
            u="$(echo "${users_json}" | jq -r ".[$i].uuid")"
            if [[ -z "${u}" ]]; then
                new_uuid="$("${SB_BIN}" generate uuid 2>/dev/null || true)"
                if [[ -z "${new_uuid}" ]]; then
                    msg_err "生成 UUID 失败。"
                    return 1
                fi
                users_json="$(echo "${users_json}" | jq -c --argjson i "${i}" --arg u "${new_uuid}" '.[$i].uuid = $u')"
            fi
            p="$(echo "${users_json}" | jq -r ".[$i].password")"
            if [[ -z "${p}" ]]; then
                uu="$(echo "${users_json}" | jq -r ".[$i].uuid")"
                users_json="$(echo "${users_json}" | jq -c --argjson i "${i}" --arg p "${uu}" '.[$i].password = $p')"
            fi
        done
    fi
    echo "${users_json}"
}

# 在 [lo,hi] 随机挑一个未被分片/系统/面板占用的端口（最多试 50 次），输出端口号。
# ignore：要忽略的分片文件（覆盖重部署时，旧分片的端口不算占用）。
_pick_free_port() {
    local lo="$1" hi="$2" proto="${3:-tcp}" ignore="${4:-}"
    local i p
    for ((i=0; i<50; i++)); do
        p=$((RANDOM % (hi - lo + 1) + lo))
        validate_node_port "${p}" >/dev/null 2>&1 || continue
        check_port_fragment "${p}" "${ignore}" >/dev/null 2>&1 || continue
        check_port_system "${p}" "${proto}" >/dev/null 2>&1 || continue
        echo "${p}"
        return 0
    done
    return 1
}

# 提示输入端口，默认值是已预校验的空闲随机端口（显示在提示里），回车即用默认；
# 输入非法/被占时报错并重问（默认值不变，除非默认本身被占则重挑一个）。
# 输出最终端口号。ignore：要忽略的分片文件（覆盖重部署时）。
# 注意：本函数经 $() 调用，stdout 只输出端口号，其余提示/报错一律走 stderr。
_prompt_port() {
    local label="$1" lo="$2" hi="$3" proto="$4" ignore="${5:-}"
    local def p
    def="$(_pick_free_port "${lo}" "${hi}" "${proto}" "${ignore}")" || { msg_err "无法在 ${lo}-${hi} 找到空闲端口。" >&2; return 1; }
    while true; do
        read -r -p "请输入 ${label} 监听端口 [回车默认 ${def}]: " p
        p="${p:-${def}}"
        if validate_node_port "${p}" >&2 && check_port_fragment "${p}" "${ignore}" >&2 && check_port_system "${p}" "${proto}" >&2; then
            echo "${p}"
            return 0
        fi
        msg_warn "端口 ${p} 不可用，请重新输入。" >&2
        # 若默认端口本身已被占，重挑一个默认再问
        if [[ "${p}" == "${def}" ]]; then
            def="$(_pick_free_port "${lo}" "${hi}" "${proto}" "${ignore}")" || { msg_err "无法在 ${lo}-${hi} 找到空闲端口。" >&2; return 1; }
        fi
    done
}

# 非交互核心：写 VLESS Reality 分片（端口与 SNI 由调用方传入，已校验）。
# 供 deploy_reality_cli（交互）与 deploy_all_protocols_cli（一键全装）共用，jq 模板只此一处。
_write_reality_fragment() {
    local port="$1" sni="$2"
    local kp priv pub short_id users_json frag_json
    kp="$("${SB_BIN}" generate reality-keypair 2>/dev/null || true)"
    priv="$(echo "${kp}" | awk '/PrivateKey/{print $2}')"
    pub="$(echo "${kp}" | awk '/PublicKey/{print $2}')"
    if [[ -z "${priv}" || -z "${pub}" ]]; then
        msg_err "生成 Reality 密钥对失败。"
        return 1
    fi
    # #55: short_id 每次安装随机生成 8 字节 hex，不再全安装共用固定值
    short_id="$(openssl rand -hex 8 2>/dev/null || head -c 8 /dev/urandom | od -An -tx1 | tr -d ' \n')"
    echo "publicKey:${pub}" > "${SB_FRAG_DIR}/reality_key"
    chmod 600 "${SB_FRAG_DIR}/reality_key"
    users_json="$(ensure_users_json)" || return 1
    # #3: jq --arg/--argjson 生成 JSON，SNI/密码含引号或反斜杠也不会破坏结构
    if ! frag_json="$(jq -n --argjson port "${port}" --arg sni "${sni}" --arg priv "${priv}" \
        --arg sid "${short_id}" --argjson users "${users_json}" '
    {
      "inbounds": [
        {
          "type": "vless",
          "tag": "VLESS-Reality",
          "listen": "::",
          "listen_port": $port,
          "tcp_fast_open": true,
          "tcp_multi_path": true,
          "users": [$users[] | {name: (.prefix + "-Reality_Vision"), uuid: (if .uuid != "" then .uuid else .password end), flow: "xtls-rprx-vision"}],
          "tls": {
            "enabled": true,
            "server_name": $sni,
            "reality": {
              "enabled": true,
              "handshake": {"server": $sni, "server_port": 443},
              "private_key": $priv,
              "short_id": ["", $sid]
            }
          }
        }
      ]
    }')"; then
        msg_err "生成 Reality 配置失败。"
        return 1
    fi
    printf '%s' "${frag_json}" > "${SB_FRAG_DIR}/07_VLESS_vision_reality_inbounds.json"
    chmod 600 "${SB_FRAG_DIR}/07_VLESS_vision_reality_inbounds.json"
    allow_port "${port}" tcp || msg_warn "防火墙放行 TCP ${port} 失败，请手动放行。"
    return 0
}

# 非交互核心：写 Hysteria2 分片（端口与带宽由调用方传入，已校验）。
# 注意 up/down 映射保持原样（老板裁决 hy2 不用改）：提示语是客户端视角
# （家宽下行/上行），字段是服务端视角（up_mbps=服务端上行=客户端下行），
# 故 up_mbps 取 down_mbps、down_mbps 取 up_mbps，此处是有意的视角换算，不是写反。
_write_hysteria2_fragment() {
    local port="$1" down_mbps="$2" up_mbps="$3"
    local c_path k_path sni users_json frag_json
    IFS='|' read -r c_path k_path sni <<< "$(pick_tls_material)"
    [[ -n "${sni}" ]] || { msg_err "未获取到有效的 TLS 材料。"; return 1; }
    users_json="$(ensure_users_json)" || return 1
    if ! frag_json="$(jq -n --argjson port "${port}" \
        --argjson up_mbps "${down_mbps}" --argjson down_mbps "${up_mbps}" \
        --arg sni "${sni}" --arg cpath "${c_path}" --arg kpath "${k_path}" \
        --argjson users "${users_json}" '
    {
      "inbounds": [
        {
          "type": "hysteria2",
          "tag": "Hysteria2-Speed",
          "listen": "::",
          "listen_port": $port,
          "up_mbps": $up_mbps,
          "down_mbps": $down_mbps,
          "users": [$users[] | {name: (.prefix + "-Hysteria2"), password: (if .password != "" then .password else .uuid end)}],
          "tls": {
            "enabled": true,
            "server_name": $sni,
            "alpn": ["h3"],
            "certificate_path": $cpath,
            "key_path": $kpath
          }
        }
      ]
    }')"; then
        msg_err "生成 Hysteria2 配置失败。"
        return 1
    fi
    printf '%s' "${frag_json}" > "${SB_FRAG_DIR}/06_hysteria2_inbounds.json"
    chmod 600 "${SB_FRAG_DIR}/06_hysteria2_inbounds.json"
    allow_port "${port}" udp || msg_warn "防火墙放行 UDP ${port} 失败，请手动放行。"
    allow_port "${port}" tcp || msg_warn "防火墙放行 TCP ${port} 失败，请手动放行。"
    return 0
}

# 非交互核心：写 Shadowsocks 2022 分片（端口由调用方传入，已校验）。
# 供 deploy_shadowsocks2022_cli（交互）与 deploy_all_protocols_cli（一键全装）共用，jq 模板只此一处。
_write_ss2022_fragment() {
    local port="$1"
    local users_json ss_users_json frag_json
    users_json="$(ensure_users_json)" || return 1
    ss_users_json="$(build_ss_users_json "${users_json}")"
    # 1.14 要求：2022-blake3 入站必须有顶层 password（PSK），只有 users[].password
    # 时 initialize 报 missing psk；取首个用户的密钥（ensure_users_json 保证非空）。
    if ! frag_json="$(jq -n --argjson port "${port}" --argjson users "${ss_users_json}" '
    {"inbounds": [{"type": "shadowsocks", "tag": "Shadowsocks-2022", "listen": "::", "listen_port": $port,
      "method": "2022-blake3-aes-128-gcm",
      "password": $users[0].password,
      "users": $users}]}')"; then
        msg_err "生成 Shadowsocks 2022 配置失败。"
        return 1
    fi
    printf '%s' "${frag_json}" > "${SB_FRAG_DIR}/08_shadowsocks_inbounds.json"
    chmod 600 "${SB_FRAG_DIR}/08_shadowsocks_inbounds.json"
    allow_port "${port}" tcp || msg_warn "防火墙放行 TCP ${port} 失败，请手动放行。"
    allow_port "${port}" udp || msg_warn "防火墙放行 UDP ${port} 失败，请手动放行。"
    return 0
}

# 第三批：写 VMess 分片（端口由调用方传入，已校验）。
# 供 deploy_extra_protocols_cli（交互）与 deploy_all_protocols_cli（一键全装）共用。
_write_vmess_fragment() {
    local port="$1"
    local users_json frag_json
    users_json="$(ensure_users_json)" || return 1
    if ! frag_json="$(jq -n --argjson port "${port}" --argjson users "${users_json}" '
    {"inbounds": [{"type": "vmess", "tag": "VMess", "listen": "::", "listen_port": $port,
      "users": [$users[] | {name: (.prefix + "-VMess"), uuid: (if .uuid != "" then .uuid else .password end), alterId: 0}]}]}')"; then
        msg_err "生成 VMess 配置失败。"
        return 1
    fi
    printf '%s' "${frag_json}" > "${SB_FRAG_DIR}/14_vmess_inbounds.json"
    chmod 600 "${SB_FRAG_DIR}/14_vmess_inbounds.json"
    allow_port "${port}" tcp || msg_warn "防火墙放行 TCP ${port} 失败，请手动放行。"
    return 0
}

# 第三批：写 Shadowsocks 经典分片（aes-128-gcm，普通密码；与 SS2022 分开的独立节点）。
# 供 deploy_extra_protocols_cli（交互）与 deploy_all_protocols_cli（一键全装）共用。
_write_ssclassic_fragment() {
    local port="$1"
    local users_json frag_json
    users_json="$(ensure_users_json)" || return 1
    if ! frag_json="$(jq -n --argjson port "${port}" --argjson users "${users_json}" '
    {"inbounds": [{"type": "shadowsocks", "tag": "Shadowsocks-Classic", "listen": "::", "listen_port": $port,
      "method": "aes-128-gcm",
      "password": $users[0].password,
      "users": [$users[] | {name: (.prefix + "-Shadowsocks_Classic"), password: (if .password != "" then .password else .uuid end)}]}]}')"; then
        msg_err "生成 Shadowsocks 经典配置失败。"
        return 1
    fi
    printf '%s' "${frag_json}" > "${SB_FRAG_DIR}/15_shadowsocks_classic_inbounds.json"
    chmod 600 "${SB_FRAG_DIR}/15_shadowsocks_classic_inbounds.json"
    allow_port "${port}" tcp || msg_warn "防火墙放行 TCP ${port} 失败，请手动放行。"
    allow_port "${port}" udp || msg_warn "防火墙放行 UDP ${port} 失败，请手动放行。"
    return 0
}

# 第三批：写 ShadowTLS v3 分片（端口与握手域名由调用方传入，已校验）。
# 双层结构：外层 shadowtls（detour 到内层）+ 仅监听 127.0.0.1 的内层 SS；
# 内外两层用同一用户凭据（ensure_users_json 的 password/uuid），内层端口随机、不与任何
# 已有分片端口冲突。供 deploy_extra_protocols_cli（交互）与 deploy_all_protocols_cli 共用。
_write_shadowtls_fragment() {
    local port="$1" hs="${2:-www.bing.com}"
    local users_json frag_json inner_port
    users_json="$(ensure_users_json)" || return 1
    inner_port=""
    local i cand
    for ((i=0; i<10; i++)); do
        cand="$(_pick_free_port 40000 49999 tcp "${SB_FRAG_DIR}/18_shadowtls_inbounds.json" 2>/dev/null || true)"
        [[ -n "${cand}" && "${cand}" != "${port}" ]] && { inner_port="${cand}"; break; }
    done
    [[ -n "${inner_port}" ]] || { msg_err "内层端口随机分配失败（40000-49999 均被占用）。"; return 1; }
    if ! frag_json="$(jq -n --argjson port "${port}" --argjson iport "${inner_port}" --arg hs "${hs}" \
        --argjson users "${users_json}" '
    {"inbounds": [
      {"type": "shadowtls", "tag": "ShadowTLS", "listen": "::", "listen_port": $port, "version": 3,
       "users": [$users[] | {name: (.prefix + "-ShadowTLS"), password: (if .password != "" then .password else .uuid end)}],
       "handshake": {"server": $hs, "server_port": 443}, "detour": "ShadowTLS-SS"},
      {"type": "shadowsocks", "tag": "ShadowTLS-SS", "listen": "127.0.0.1", "listen_port": $iport,
       "method": "aes-128-gcm", "password": $users[0].password,
       "users": [$users[] | {name: (.prefix + "-ShadowTLS"), password: (if .password != "" then .password else .uuid end)}]}
    ]}')"; then
        msg_err "生成 ShadowTLS 配置失败。"
        return 1
    fi
    printf '%s' "${frag_json}" > "${SB_FRAG_DIR}/18_shadowtls_inbounds.json"
    chmod 600 "${SB_FRAG_DIR}/18_shadowtls_inbounds.json"
    allow_port "${port}" tcp || msg_warn "防火墙放行 TCP ${port} 失败，请手动放行。"
    return 0
}

# 非交互核心：写 TUIC / Trojan / AnyTLS / VLESS-TLS / VLESS-WS / Naive 分片
# （协议与端口由调用方传入，已校验）。
# 供 deploy_extra_protocols_cli（交互）与 deploy_all_protocols_cli（一键全装）共用，jq 模板只此一处。
# proto 取值：tuic / trojan / anytls / vless-tls / vless-ws / naive。
# vless-ws 的 WS 路径由第 3 参数传入（空则随机）；naive 不需要额外参数。
_write_tls_proto_fragment() {
    local proto="$1" port="$2"
    local target_frag target_proto
    case "${proto}" in
        tuic) target_frag="09_tuic_inbounds.json"; target_proto="udp" ;;
        trojan) target_frag="04_trojan_TCP_inbounds.json"; target_proto="tcp" ;;
        anytls) target_frag="13_anytls_inbounds.json"; target_proto="tcp" ;;
        vless-tls) target_frag="02_VLESS_TCP_inbounds.json"; target_proto="tcp" ;;
        vless-ws) target_frag="16_vless_ws_inbounds.json"; target_proto="tcp" ;;
        naive) target_frag="17_naive_inbounds.json"; target_proto="tcp" ;;
        *) msg_err "未知协议：${proto}"; return 1 ;;
    esac
    local c_path k_path sni users_json frag_json
    IFS='|' read -r c_path k_path sni <<< "$(pick_tls_material)"
    [[ -n "${sni}" ]] || { msg_err "未获取到有效的 TLS 材料。"; return 1; }
    users_json="$(ensure_users_json)" || return 1
    # #3: 以下四种协议一律 jq --arg/--argjson 生成，不再 heredoc 插变量
    case "${proto}" in
        tuic)
            if ! frag_json="$(jq -n --argjson port "${port}" --arg sni "${sni}" \
                --arg cpath "${c_path}" --arg kpath "${k_path}" --argjson users "${users_json}" '
            {"inbounds": [{"type": "tuic", "tag": "TUIC-v5", "listen": "::", "listen_port": $port,
              "congestion_control": "bbr",
              "users": [$users[] | {name: (.prefix + "-TUIC_v5"), uuid: (if .uuid != "" then .uuid else .password end), password: (if .password != "" then .password else .uuid end)}],
              "tls": {"enabled": true, "server_name": $sni, "alpn": ["h3"], "certificate_path": $cpath, "key_path": $kpath}}]}')"; then
                msg_err "生成 TUIC 配置失败。"; return 1
            fi
            ;;
        trojan)
            if ! frag_json="$(jq -n --argjson port "${port}" --arg sni "${sni}" \
                --arg cpath "${c_path}" --arg kpath "${k_path}" --argjson users "${users_json}" '
            {"inbounds": [{"type": "trojan", "tag": "Trojan-TLS", "listen": "::", "listen_port": $port,
              "users": [$users[] | {name: (.prefix + "-Trojan_TLS"), password: (if .password != "" then .password else .uuid end)}],
              "tls": {"enabled": true, "server_name": $sni, "certificate_path": $cpath, "key_path": $kpath}}]}')"; then
                msg_err "生成 Trojan 配置失败。"; return 1
            fi
            ;;
        anytls)
            if ! frag_json="$(jq -n --argjson port "${port}" --arg sni "${sni}" \
                --arg cpath "${c_path}" --arg kpath "${k_path}" --argjson users "${users_json}" '
            {"inbounds": [{"type": "anytls", "tag": "AnyTLS", "listen": "::", "listen_port": $port,
              "users": [$users[] | {name: (.prefix + "-AnyTLS"), password: (if .password != "" then .password else .uuid end)}],
              "tls": {"enabled": true, "server_name": $sni, "certificate_path": $cpath, "key_path": $kpath}}]}')"; then
                msg_err "生成 AnyTLS 配置失败。"; return 1
            fi
            ;;
        vless-tls)
            if ! frag_json="$(jq -n --argjson port "${port}" --arg sni "${sni}" \
                --arg cpath "${c_path}" --arg kpath "${k_path}" --argjson users "${users_json}" '
            {"inbounds": [{"type": "vless", "tag": "VLESS-TLS-Vision", "listen": "::", "listen_port": $port,
              "tcp_fast_open": true, "tcp_multi_path": true,
              "users": [$users[] | {name: (.prefix + "-VLESS_TLS_Vision"), uuid: (if .uuid != "" then .uuid else .password end), flow: "xtls-rprx-vision"}],
              "tls": {"enabled": true, "server_name": $sni, "certificate_path": $cpath, "key_path": $kpath}}]}')"; then
                msg_err "生成 VLESS-TLS 配置失败。"; return 1
            fi
            ;;
        vless-ws)
            # 第三批：VLESS + WebSocket + TLS。WS 用户无 flow（vision 只用于 TCP 直连）；
            # 路径由第 3 参数传入，空则随机生成 8 位 hex。
            local ws_path="${3:-}"
            if [[ -z "${ws_path}" ]]; then
                ws_path="/$(openssl rand -hex 4 2>/dev/null || head -c 4 /dev/urandom | od -An -tx1 | tr -d ' \n')"
            fi
            [[ "${ws_path}" != /* ]] && ws_path="/${ws_path}"
            if ! frag_json="$(jq -n --argjson port "${port}" --arg sni "${sni}" \
                --arg cpath "${c_path}" --arg kpath "${k_path}" --arg wpath "${ws_path}" --argjson users "${users_json}" '
            {"inbounds": [{"type": "vless", "tag": "VLESS-WS", "listen": "::", "listen_port": $port,
              "users": [$users[] | {name: (.prefix + "-VLESS_WS"), uuid: (if .uuid != "" then .uuid else .password end)}],
              "tls": {"enabled": true, "server_name": $sni, "certificate_path": $cpath, "key_path": $kpath},
              "transport": {"type": "ws", "path": $wpath}}]}')"; then
                msg_err "生成 VLESS-WS 配置失败。"; return 1
            fi
            ;;
        naive)
            # 第三批：NaiveProxy（username + password，走 TLS；network tcp）。
            # 注意：sing-box 1.14.6 的 naive 用户结构没有 name 字段，多写会导致
            # sing-box check 报 unknown field "name"；身份识别用 username。
            if ! frag_json="$(jq -n --argjson port "${port}" --arg sni "${sni}" \
                --arg cpath "${c_path}" --arg kpath "${k_path}" --argjson users "${users_json}" '
            {"inbounds": [{"type": "naive", "tag": "Naive", "listen": "::", "listen_port": $port,
              "users": [$users[] | {username: .prefix, password: (if .password != "" then .password else .uuid end)}],
              "tls": {"enabled": true, "server_name": $sni, "certificate_path": $cpath, "key_path": $kpath},
              "network": "tcp"}]}')"; then
                msg_err "生成 Naive 配置失败。"; return 1
            fi
            ;;
    esac
    printf '%s' "${frag_json}" > "${SB_FRAG_DIR}/${target_frag}"
    chmod 600 "${SB_FRAG_DIR}/${target_frag}"
    allow_port "${port}" "${target_proto}" || msg_warn "防火墙放行 ${target_proto^^} ${port} 失败，请手动放行。"
    return 0
}

# 一键部署全部协议（子菜单 1）：VLESS Reality、Hysteria2、Shadowsocks 2022、
# TUIC v5、Trojan、AnyTLS、VMess、Shadowsocks 经典、VLESS-WS、Naive、ShadowTLS，十一协议一次装完。
# 交互：每项都提示用户填（端口/SNI/带宽），每个提示都带默认值，回车即默认；
# 已部署的协议先问是否覆盖（confirm_overwrite），拒绝则跳过并注明。
# 只做一次合并 + 一次重启；某协议失败只报出来并继续其余，最后汇总成功/失败；
# 失败的协议不留残缺分片（核心写失败时不落盘，旧分片保持原样），合并只含完整分片。
deploy_all_protocols_cli() {
    install_or_upgrade_singbox
    apply_bbr_and_buffers || true
    msg_info "\n================ 一键部署全部协议（11 协议一次装完） ================"
    msg_info "每项都会提示，默认值已填好，直接回车即用默认；想改再敲值。"
    local -a _names=() _ports=() _stats=()
    local _ok=0 _fail=0 _skip=0
    local _frag _port _sni _down _up _rc _label
    # 小结记录：名字 | 端口 | 状态（已部署/已跳过/失败）
    _rec() { _names+=("$1"); _ports+=("$2"); _stats+=("$3"); }
    # 某协议失败时记一笔并继续（不中断其余协议）
    _fail_rec() { _rec "$1" "$2" "失败：$3"; _fail=$((_fail+1)); }

    # ---- 1) VLESS Reality（TCP 20000-29999，SNI 默认 addons.mozilla.org）----
    _label="VLESS-Reality"; _frag="${SB_FRAG_DIR}/07_VLESS_vision_reality_inbounds.json"
    local _do_it=1
    if [[ -f "${_frag}" ]]; then
        if ! confirm_overwrite "${_frag}" "VLESS-Reality" "密钥会轮换，客户端需重新导入订阅"; then
            _rec "${_label}" "$(jq -r '.inbounds[0].listen_port // "未知"' "${_frag}" 2>/dev/null)" "已部署，跳过"; _skip=$((_skip+1)); _do_it=0
        fi
    fi
    if [[ "${_do_it}" -eq 1 ]]; then
        _port="$(_prompt_port "VLESS Reality TCP" 20000 29999 tcp "${_frag}")" || { _fail_rec "${_label}" "-" "端口无效"; _port=""; }
        if [[ -n "${_port}" ]]; then
            read -r -p "请输入 VLESS Reality 伪装域名 SNI [回车默认 addons.mozilla.org]: " _sni
            _sni="${_sni:-addons.mozilla.org}"
            if ! validate_sni "${_sni}"; then
                msg_warn "SNI 格式不正确：${_sni}。可用候选：addons.mozilla.org、www.microsoft.com、www.apple.com。"
                read -r -p "请重新输入 SNI [回车用默认 addons.mozilla.org]: " _sni
                _sni="${_sni:-addons.mozilla.org}"
            fi
            if validate_sni "${_sni}" && _write_reality_fragment "${_port}" "${_sni}"; then
                _rec "${_label}" "${_port}" "已部署"; _ok=$((_ok+1))
            else
                _fail_rec "${_label}" "${_port}" "SNI 无效或写入分片失败"
            fi
        fi
    fi

    # ---- 2) Hysteria2（UDP 30000-39999，带宽默认 300/100；up/down 映射冻结不动）----
    _label="Hysteria2"; _frag="${SB_FRAG_DIR}/06_hysteria2_inbounds.json"
    _do_it=1
    if [[ -f "${_frag}" ]]; then
        if ! confirm_overwrite "${_frag}" "Hysteria2"; then
            _rec "${_label}" "$(jq -r '.inbounds[0].listen_port // "未知"' "${_frag}" 2>/dev/null)" "已部署，跳过"; _skip=$((_skip+1)); _do_it=0
        fi
    fi
    if [[ "${_do_it}" -eq 1 ]]; then
        _port="$(_prompt_port "Hysteria2 UDP" 30000 39999 udp "${_frag}")" || { _fail_rec "${_label}" "-" "端口无效"; _port=""; }
        if [[ -n "${_port}" ]]; then
            read -r -p "请输入本地宽带下行峰值 Mbps [回车默认 300]: " _down; _down="${_down:-300}"
            read -r -p "请输入本地宽带上行峰值 Mbps [回车默认 100]: " _up; _up="${_up:-100}"
            if [[ "${_down}" =~ ^[0-9]+$ && "${_up}" =~ ^[0-9]+$ && "${_down}" -ge 1 && "${_up}" -ge 1 ]] && _write_hysteria2_fragment "${_port}" "${_down}" "${_up}"; then
                _rec "${_label}" "${_port}" "已部署"; _ok=$((_ok+1))
            else
                _fail_rec "${_label}" "${_port}" "带宽无效或写入分片失败"
            fi
        fi
    fi

    # ---- 3) Shadowsocks 2022（TCP+UDP 40000-49999）----
    _label="Shadowsocks-2022"; _frag="${SB_FRAG_DIR}/08_shadowsocks_inbounds.json"
    _do_it=1
    if [[ -f "${_frag}" ]]; then
        if ! confirm_overwrite "${_frag}" "Shadowsocks 2022"; then
            _rec "${_label}" "$(jq -r '.inbounds[0].listen_port // "未知"' "${_frag}" 2>/dev/null)" "已部署，跳过"; _skip=$((_skip+1)); _do_it=0
        fi
    fi
    if [[ "${_do_it}" -eq 1 ]]; then
        _port="$(_prompt_port "Shadowsocks 2022" 40000 49999 both "${_frag}")" || { _fail_rec "${_label}" "-" "端口无效"; _port=""; }
        if [[ -n "${_port}" ]]; then
            if _write_ss2022_fragment "${_port}"; then _rec "${_label}" "${_port}" "已部署"; _ok=$((_ok+1)); else _fail_rec "${_label}" "${_port}" "写入分片失败"; fi
        fi
    fi

    # ---- 4/5/6) TUIC v5（UDP）、Trojan（TCP）、AnyTLS（TCP，各 40000-49999）----
    local _proto _frag2
    for _proto in tuic trojan anytls; do
        case "${_proto}" in
            tuic) _label="TUIC-v5"; _frag2="${SB_FRAG_DIR}/09_tuic_inbounds.json" ;;
            trojan) _label="Trojan-TLS"; _frag2="${SB_FRAG_DIR}/04_trojan_TCP_inbounds.json" ;;
            anytls) _label="AnyTLS"; _frag2="${SB_FRAG_DIR}/13_anytls_inbounds.json" ;;
        esac
        if [[ -f "${_frag2}" ]]; then
            if ! confirm_overwrite "${_frag2}" "${_label}"; then
                _rec "${_label}" "$(jq -r '.inbounds[0].listen_port // "未知"' "${_frag2}" 2>/dev/null)" "已部署，跳过"; _skip=$((_skip+1)); continue
            fi
        fi
        local _pp="tcp"; [[ "${_proto}" == "tuic" ]] && _pp="udp"
        _port="$(_prompt_port "${_label}" 40000 49999 "${_pp}" "${_frag2}")" || { _fail_rec "${_label}" "-" "端口无效"; continue; }
        if _write_tls_proto_fragment "${_proto}" "${_port}"; then _rec "${_label}" "${_port}" "已部署"; _ok=$((_ok+1)); else _fail_rec "${_label}" "${_port}" "写入分片失败"; fi
    done

    # ---- 7) VMess（TCP 40000-49999）----
    _label="VMess"; _frag="${SB_FRAG_DIR}/14_vmess_inbounds.json"
    _do_it=1
    if [[ -f "${_frag}" ]]; then
        if ! confirm_overwrite "${_frag}" "VMess"; then
            _rec "${_label}" "$(jq -r '.inbounds[0].listen_port // "未知"' "${_frag}" 2>/dev/null)" "已部署，跳过"; _skip=$((_skip+1)); _do_it=0
        fi
    fi
    if [[ "${_do_it}" -eq 1 ]]; then
        _port="$(_prompt_port "VMess TCP" 40000 49999 tcp "${_frag}")" || { _fail_rec "${_label}" "-" "端口无效"; _port=""; }
        if [[ -n "${_port}" ]]; then
            if _write_vmess_fragment "${_port}"; then _rec "${_label}" "${_port}" "已部署"; _ok=$((_ok+1)); else _fail_rec "${_label}" "${_port}" "写入分片失败"; fi
        fi
    fi

    # ---- 8) Shadowsocks 经典（TCP+UDP 40000-49999，aes-128-gcm）----
    _label="Shadowsocks-经典"; _frag="${SB_FRAG_DIR}/15_shadowsocks_classic_inbounds.json"
    _do_it=1
    if [[ -f "${_frag}" ]]; then
        if ! confirm_overwrite "${_frag}" "Shadowsocks 经典"; then
            _rec "${_label}" "$(jq -r '.inbounds[0].listen_port // "未知"' "${_frag}" 2>/dev/null)" "已部署，跳过"; _skip=$((_skip+1)); _do_it=0
        fi
    fi
    if [[ "${_do_it}" -eq 1 ]]; then
        _port="$(_prompt_port "Shadowsocks 经典" 40000 49999 both "${_frag}")" || { _fail_rec "${_label}" "-" "端口无效"; _port=""; }
        if [[ -n "${_port}" ]]; then
            if _write_ssclassic_fragment "${_port}"; then _rec "${_label}" "${_port}" "已部署"; _ok=$((_ok+1)); else _fail_rec "${_label}" "${_port}" "写入分片失败"; fi
        fi
    fi

    # ---- 9) VLESS + WebSocket + TLS（TCP 40000-49999，WS 路径默认随机）----
    _label="VLESS-WS"; _frag="${SB_FRAG_DIR}/16_vless_ws_inbounds.json"
    _do_it=1
    if [[ -f "${_frag}" ]]; then
        if ! confirm_overwrite "${_frag}" "VLESS-WS"; then
            _rec "${_label}" "$(jq -r '.inbounds[0].listen_port // "未知"' "${_frag}" 2>/dev/null)" "已部署，跳过"; _skip=$((_skip+1)); _do_it=0
        fi
    fi
    if [[ "${_do_it}" -eq 1 ]]; then
        _port="$(_prompt_port "VLESS-WS TCP" 40000 49999 tcp "${_frag}")" || { _fail_rec "${_label}" "-" "端口无效"; _port=""; }
        if [[ -n "${_port}" ]]; then
            read -r -p "请输入 WebSocket 路径 [回车随机，如 /a1b2c3d4]: " _ws_path
            _ws_path="${_ws_path:-}"
            if _write_tls_proto_fragment "vless-ws" "${_port}" "${_ws_path}"; then _rec "${_label}" "${_port}" "已部署"; _ok=$((_ok+1)); else _fail_rec "${_label}" "${_port}" "写入分片失败"; fi
        fi
    fi

    # ---- 10) NaiveProxy（TCP 40000-49999）----
    _label="Naive"; _frag="${SB_FRAG_DIR}/17_naive_inbounds.json"
    _do_it=1
    if [[ -f "${_frag}" ]]; then
        if ! confirm_overwrite "${_frag}" "Naive"; then
            _rec "${_label}" "$(jq -r '.inbounds[0].listen_port // "未知"' "${_frag}" 2>/dev/null)" "已部署，跳过"; _skip=$((_skip+1)); _do_it=0
        fi
    fi
    if [[ "${_do_it}" -eq 1 ]]; then
        _port="$(_prompt_port "Naive TCP" 40000 49999 tcp "${_frag}")" || { _fail_rec "${_label}" "-" "端口无效"; _port=""; }
        if [[ -n "${_port}" ]]; then
            if _write_tls_proto_fragment "naive" "${_port}"; then _rec "${_label}" "${_port}" "已部署"; _ok=$((_ok+1)); else _fail_rec "${_label}" "${_port}" "写入分片失败"; fi
        fi
    fi

    # ---- 11) ShadowTLS v3（TCP 40000-49999，握手域名默认 www.bing.com）----
    _label="ShadowTLS"; _frag="${SB_FRAG_DIR}/18_shadowtls_inbounds.json"
    _do_it=1
    if [[ -f "${_frag}" ]]; then
        if ! confirm_overwrite "${_frag}" "ShadowTLS"; then
            _rec "${_label}" "$(jq -r '.inbounds[0].listen_port // "未知"' "${_frag}" 2>/dev/null)" "已部署，跳过"; _skip=$((_skip+1)); _do_it=0
        fi
    fi
    if [[ "${_do_it}" -eq 1 ]]; then
        _port="$(_prompt_port "ShadowTLS TCP" 40000 49999 tcp "${_frag}")" || { _fail_rec "${_label}" "-" "端口无效"; _port=""; }
        if [[ -n "${_port}" ]]; then
            read -r -p "请输入 ShadowTLS 握手域名 [回车默认 www.bing.com]: " _hs
            _hs="${_hs:-www.bing.com}"
            if ! validate_sni "${_hs}"; then
                msg_warn "握手域名格式不正确：${_hs}，改用默认 www.bing.com。"
                _hs="www.bing.com"
            fi
            if _write_shadowtls_fragment "${_port}" "${_hs}"; then _rec "${_label}" "${_port}" "已部署"; _ok=$((_ok+1)); else _fail_rec "${_label}" "${_port}" "写入分片失败"; fi
        fi
    fi

    # ---- 汇总 + 一次合并重启 ----
    msg_info "\n================ 部署汇总 ================"
    local i
    for ((i=0; i<${#_names[@]}; i++)); do
        echo "  ${_names[$i]}：端口 ${_ports[$i]}，${_stats[$i]}"
    done
    echo "  合计：成功 ${_ok} 个，跳过 ${_skip} 个，失败 ${_fail} 个"
    if [[ "${_ok}" -eq 0 ]]; then
        [[ "${_fail}" -gt 0 ]] && { msg_err "全部失败或无新部署，未做合并重启。"; return 1; }
        msg_info "没有新部署的协议，无需合并重启。"
        show_accounts_cli
        return 0
    fi
    if ! rebuild_and_restart_singbox; then
        msg_err "合并或重启失败：分片已写入但未生效，请检查端口占用或执行 journalctl -u sing-box -n 30 查看原因。"
        return 1
    fi
    # 健康检查（失败只警告，不改已部署状态）
    for ((i=0; i<${#_names[@]}; i++)); do
        [[ "${_stats[$i]}" == "已部署" ]] || continue
        local _hp="tcp"; [[ "${_names[$i]}" == "Hysteria2" || "${_names[$i]}" == "TUIC-v5" ]] && _hp="udp"; [[ "${_names[$i]}" == "Shadowsocks-2022" || "${_names[$i]}" == "Shadowsocks-经典" ]] && _hp="both"
        check_node_health "${_ports[$i]}" "${_hp}" || msg_warn "${_names[$i]}（端口 ${_ports[$i]}）健康检查未通过，请按上面提示排查后再使用。"
    done
    msg_warn "重要提醒：请确认云服务商后台防火墙/安全组已放行上述端口！"
    show_accounts_cli
    [[ "${_fail}" -gt 0 ]] && return 1
    return 0
}

deploy_reality_cli() {
    install_or_upgrade_singbox
    msg_info "\n================ 部署 VLESS + Reality + Vision (免域名主力推荐) ================"
    read -r -p "请输入 TCP 监听端口 [回车随机 20000-29999]: " port
    port="${port:-$((RANDOM % 10000 + 20000))}"
    validate_node_port "${port}" || return 1
    # F12: 分片内冲突 + 系统进程占用都查
    check_port_fragment "${port}" "${SB_FRAG_DIR}/07_VLESS_vision_reality_inbounds.json" || return 1
    check_port_system "${port}" tcp || return 1
    read -r -p "请输入借用握手的伪装域名 SNI [回车默认 addons.mozilla.org]: " sni
    sni="${sni:-addons.mozilla.org}"
    # #55: SNI 加域名格式校验，不合法时给候选再问一次
    if ! validate_sni "${sni}"; then
        msg_warn "SNI 格式不正确：${sni}。可用候选：addons.mozilla.org、www.microsoft.com、www.apple.com。"
        read -r -p "请重新输入 SNI [回车用默认 addons.mozilla.org]: " sni
        sni="${sni:-addons.mozilla.org}"
        if ! validate_sni "${sni}"; then
            msg_err "SNI 仍不正确，已取消部署。"
            return 1
        fi
    fi
    # F11: 覆盖前确认（Reality 重部署会轮换密钥，客户端需重新导入订阅）
    confirm_overwrite "${SB_FRAG_DIR}/07_VLESS_vision_reality_inbounds.json" "VLESS-Reality" "密钥会轮换，客户端需重新导入订阅" || return 0

    _write_reality_fragment "${port}" "${sni}" || return 1
    rebuild_and_restart_singbox || return 1
    # F7: 部署后健康检查（失败不回滚，但必须明说）
    check_node_health "${port}" tcp || msg_warn "节点已写入配置但健康检查未通过，请按上面提示排查后再使用。"
    msg_warn "重要提醒：请确认云服务商后台防火墙/安全组已放行 TCP ${port} 端口！"
    show_accounts_cli
}

deploy_hysteria2_cli() {
    install_or_upgrade_singbox
    msg_info "\n================ 部署 Hysteria2 跨洋速度档 (UDP 高速抗丢包) ================"
    read -r -p "请输入 UDP 监听端口 [回车随机 30000-39999]: " port
    port="${port:-$((RANDOM % 10000 + 30000))}"
    validate_node_port "${port}" || return 1
    # F12: 分片内冲突 + 系统进程占用都查
    check_port_fragment "${port}" "${SB_FRAG_DIR}/06_hysteria2_inbounds.json" || return 1
    check_port_system "${port}" udp || return 1
    read -r -p "请输入本地宽带下行峰值 Mbps [回车默认 300]: " down_mbps
    down_mbps="${down_mbps:-300}"
    read -r -p "请输入本地宽带上行峰值 Mbps [回车默认 100]: " up_mbps
    up_mbps="${up_mbps:-100}"
    if ! [[ "${down_mbps}" =~ ^[0-9]+$ ]] || ! [[ "${up_mbps}" =~ ^[0-9]+$ ]] || [[ "${down_mbps}" -lt 1 || "${up_mbps}" -lt 1 ]]; then
        msg_err "带宽须为正整数 Mbps。"
        return 1
    fi
    # F11: 覆盖前确认
    confirm_overwrite "${SB_FRAG_DIR}/06_hysteria2_inbounds.json" "Hysteria2" || return 0

    _write_hysteria2_fragment "${port}" "${down_mbps}" "${up_mbps}" || return 1
    apply_bbr_and_buffers || true
    rebuild_and_restart_singbox || return 1
    # F7: 部署后健康检查（失败不回滚，但必须明说）
    check_node_health "${port}" udp || msg_warn "节点已写入配置但健康检查未通过，请按上面提示排查后再使用。"
    msg_warn "重要提醒：请确认云服务商后台防火墙/安全组已放行 UDP ${port} 端口！"
    # #48: 部署后提醒端口跳跃
    msg_info "提示：晚高峰 UDP 限速可执行 lgw 再选 6 再选 4 开启 UDP 端口跳跃。"
    show_accounts_cli
}

# F2: 为 SS2022 构建每用户独立密钥数组（输入 users_json，输出 [{name, password}]）
# 复用已有合法 16 字节 base64 密钥（重部署时客户端不用换链接），否则重新生成。
# 注意：2022-blake3-aes-128-gcm 的密钥必须是 16 字节（openssl rand -base64 16）；
# 32 字节是 aes-256-gcm 的规格，UUID 之类任意字符串也不能直接当 2022 密钥用。
build_ss_users_json() {
    local users_json="$1"
    local ss_users_json="[]"
    local i n prefix cur_pass ss_pass dec_len
    n="$(echo "${users_json}" | jq 'length')"
    for ((i=0; i<n; i++)); do
        prefix="$(echo "${users_json}" | jq -r ".[$i].prefix")"
        cur_pass="$(echo "${users_json}" | jq -r ".[$i].password")"
        ss_pass=""
        dec_len="$(printf '%s' "${cur_pass}" | base64 -d 2>/dev/null | wc -c | tr -d ' ' || true)"
        if [[ "${dec_len}" == "16" ]]; then
            ss_pass="${cur_pass}"
        else
            ss_pass="$(openssl rand -base64 16 2>/dev/null || head -c 16 /dev/urandom | base64 | tr -d '\n')"
        fi
        ss_users_json="$(echo "${ss_users_json}" | jq -c --arg p "${prefix}" --arg pw "${ss_pass}" '. + [{name: ($p + "-Shadowsocks_2022"), password: $pw}]')"
    done
    echo "${ss_users_json}"
}

# F2: 部署 Shadowsocks 2022（2022-blake3-aes-128-gcm；每用户独立密钥；作链式代理/中转落地）
deploy_shadowsocks2022_cli() {
    install_or_upgrade_singbox
    msg_info "\n================ 部署 Shadowsocks 2022 节点 ================"
    msg_info "加密方法：2022-blake3-aes-128-gcm（每用户独立 16 字节密钥）"
    read -r -p "请输入监听端口 [回车随机 40000-49999]: " port
    port="${port:-$((RANDOM % 10000 + 40000))}"
    validate_node_port "${port}" || return 1
    # F12: 分片内冲突 + 系统进程占用都查
    check_port_fragment "${port}" "${SB_FRAG_DIR}/08_shadowsocks_inbounds.json" || return 1
    check_port_system "${port}" both || return 1
    # F11: 覆盖前确认
    confirm_overwrite "${SB_FRAG_DIR}/08_shadowsocks_inbounds.json" "Shadowsocks 2022" || return 0

    _write_ss2022_fragment "${port}" || return 1
    rebuild_and_restart_singbox || return 1
    # F7: 部署后健康检查（失败不回滚，但必须明说）
    check_node_health "${port}" both || msg_warn "节点已写入配置但健康检查未通过，请按上面提示排查后再使用。"
    show_accounts_cli
}

deploy_extra_protocols_cli() {
    install_or_upgrade_singbox
    msg_info "\n================ 扩展协议安装与节点删除 ================"
    echo " 1) 部署 TUIC v5 节点 (QUIC 多路复用低延迟)"
    echo " 2) 部署 Trojan + TLS 节点"
    echo " 3) 部署 AnyTLS 节点"
    echo " 4) 部署 VLESS + TLS + Vision 节点 (建议先签发域名证书)"
    echo " 5) 部署 Shadowsocks 2022 节点 (2022-blake3-aes-128-gcm)"
    echo " 6) 删除已安装的单个协议节点"
    echo " 7) 部署 VMess 节点 (UUID 体系，老客户端兼容)"
    echo " 8) 部署 Shadowsocks 经典节点 (aes-128-gcm，通用 SS 客户端)"
    echo " 9) 部署 VLESS + WebSocket + TLS 节点 (可走 CDN、标准 443)"
    echo "10) 部署 NaiveProxy 节点 (HTTP/2 代理，抗主动探测)"
    echo "11) 部署 ShadowTLS v3 节点 (伪装正常 TLS 握手)"
    echo " 0) 返回主菜单"
    read -r -p "请选择 [0-11]: " ex_opt
    [[ "${ex_opt}" == "0" || -z "${ex_opt}" ]] && return 0

    # F2: SS2022 走独立部署函数
    if [[ "${ex_opt}" == "5" ]]; then
        deploy_shadowsocks2022_cli
        return $?
    fi

    if [[ "${ex_opt}" == "6" ]]; then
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
                # #21: 删最后节点后同时禁用服务，避免重启后因配置缺失反复启动失败
                if [[ "${RELEASE}" == "alpine" ]]; then
                    rc-service sing-box stop 2>/dev/null || true
                    rc-update del sing-box default 2>/dev/null || true
                else
                    systemctl disable --now sing-box.service 2>/dev/null || systemctl stop sing-box.service 2>/dev/null || true
                fi
                rm -f "${SB_CONF_DIR}/config.json"
                msg_ok " ---> 已删除最后一个节点并停止、禁用 sing-box"
            fi
        fi
        return 0
    fi

    read -r -p "请输入监听端口 [回车随机 40000-49999]: " port
    port="${port:-$((RANDOM % 10000 + 40000))}"
    validate_node_port "${port}" || return 1
    # F12: 目标分片 + 监听协议按选项映射；分片内冲突 + 系统进程占用都查
    local target_frag target_proto target_label
    case "${ex_opt}" in
        1) target_frag="09_tuic_inbounds.json"; target_proto="udp"; target_label="TUIC v5" ;;
        2) target_frag="04_trojan_TCP_inbounds.json"; target_proto="tcp"; target_label="Trojan" ;;
        3) target_frag="13_anytls_inbounds.json"; target_proto="tcp"; target_label="AnyTLS" ;;
        4) target_frag="02_VLESS_TCP_inbounds.json"; target_proto="tcp"; target_label="VLESS-TLS" ;;
        7) target_frag="14_vmess_inbounds.json"; target_proto="tcp"; target_label="VMess" ;;
        8) target_frag="15_shadowsocks_classic_inbounds.json"; target_proto="both"; target_label="Shadowsocks 经典" ;;
        9) target_frag="16_vless_ws_inbounds.json"; target_proto="tcp"; target_label="VLESS-WS" ;;
        10) target_frag="17_naive_inbounds.json"; target_proto="tcp"; target_label="Naive" ;;
        11) target_frag="18_shadowtls_inbounds.json"; target_proto="tcp"; target_label="ShadowTLS" ;;
        *) return 0 ;;
    esac
    check_port_fragment "${port}" "${SB_FRAG_DIR}/${target_frag}" || return 1
    check_port_system "${port}" "${target_proto}" || return 1
    # F11: 覆盖前确认
    confirm_overwrite "${SB_FRAG_DIR}/${target_frag}" "${target_label}" || return 0
    # 第三批：VMess / SS 经典 / ShadowTLS 走各自的 writer；VLESS-WS / Naive 走通用 TLS writer
    if [[ "${ex_opt}" == "7" ]]; then
        _write_vmess_fragment "${port}" || return 1
    elif [[ "${ex_opt}" == "8" ]]; then
        _write_ssclassic_fragment "${port}" || return 1
    elif [[ "${ex_opt}" == "11" ]]; then
        local _hs
        read -r -p "请输入 ShadowTLS 握手域名 [回车默认 www.bing.com]: " _hs
        _hs="${_hs:-www.bing.com}"
        if ! validate_sni "${_hs}"; then msg_warn "握手域名格式不正确：${_hs}，改用默认 www.bing.com。"; _hs="www.bing.com"; fi
        _write_shadowtls_fragment "${port}" "${_hs}" || return 1
    else
        local _proto _ws_path
        case "${ex_opt}" in
            1) _proto="tuic" ;;
            2) _proto="trojan" ;;
            3) _proto="anytls" ;;
            4) _proto="vless-tls" ;;
            9) _proto="vless-ws" ;;
            10) _proto="naive" ;;
            *) return 0 ;;
        esac
        if [[ "${_proto}" == "vless-ws" ]]; then
            read -r -p "请输入 WebSocket 路径 [回车随机，如 /a1b2c3d4]: " _ws_path
            _ws_path="${_ws_path:-}"
            _write_tls_proto_fragment "${_proto}" "${port}" "${_ws_path}" || return 1
        else
            _write_tls_proto_fragment "${_proto}" "${port}" || return 1
        fi
    fi
    rebuild_and_restart_singbox || return 1
    # F7: 部署后健康检查（失败不回滚，但必须明说）
    check_node_health "${port}" "${target_proto}" || msg_warn "节点已写入配置但健康检查未通过，请按上面提示排查后再使用。"
    show_accounts_cli
}

# F2: SS2022 链接行（label\turi），供打印与二维码共用；panel build_uri 不覆盖 shadowsocks
ss_uri_lines() {
    local filter_prefix="${1:-}"
    local frag="${SB_FRAG_DIR}/08_shadowsocks_inbounds.json"
    [[ -f "${frag}" ]] || return 0
    local host port method srv_pass
    host="$(get_public_ip)"
    port="$(jq -r '.inbounds[0].listen_port // empty' "${frag}" 2>/dev/null)"
    method="$(jq -r '.inbounds[0].method // empty' "${frag}" 2>/dev/null)"
    # H2：分片顶层 password 是服务端 PSK，users[].password 是用户密钥
    srv_pass="$(jq -r '.inbounds[0].password // empty' "${frag}" 2>/dev/null)"
    [[ -z "${port}" || -z "${method}" ]] && return 0
    local u name pass userinfo uri
    while IFS= read -r u; do
        name="$(echo "${u}" | jq -r '.name // empty')"
        [[ -z "${name}" ]] && continue
        [[ -n "${filter_prefix}" ]] && [[ "${name}" != "${filter_prefix}-"* ]] && continue
        pass="$(echo "${u}" | jq -r '.password // empty')"
        [[ -z "${pass}" ]] && continue
        # H2：多用户 SS-2022 客户端密码须是 <serverPSK>:<userPSK>（仅当两者都存在且不等）
        if [[ -n "${srv_pass}" && "${srv_pass}" != "${pass}" ]]; then pass="${srv_pass}:${pass}"; fi
        # ss://BASE64URL(method:password)@host:port#remark（无填充）
        userinfo="$(printf '%s:%s' "${method}" "${pass}" | base64 | tr -d '\n' | tr '+/' '-_' | tr -d '=')"
        uri="ss://${userinfo}@${host}:${port}#$(printf '%s' "${name}" | jq -sRr @uri)"
        printf 'shadowsocks/%s\t%s\n' "${name}" "${uri}"
    done < <(jq -c '.inbounds[0].users[]?' "${frag}" 2>/dev/null)
    return 0
}

# F2: 打印 Shadowsocks 2022 链接（show_accounts_cli 末尾调用，panel 不生成 ss://）
print_ss_links() {
    local filter_prefix="${1:-}"
    local frag="${SB_FRAG_DIR}/08_shadowsocks_inbounds.json"
    [[ -f "${frag}" ]] || return 0
    local lines method port
    lines="$(ss_uri_lines "${filter_prefix}")"
    [[ -z "${lines}" ]] && return 0
    method="$(jq -r '.inbounds[0].method // empty' "${frag}" 2>/dev/null)"
    port="$(jq -r '.inbounds[0].listen_port // empty' "${frag}" 2>/dev/null)"
    msg_info "  [SHADOWSOCKS] Shadowsocks-2022（${method}，端口：${port}）"
    local label uri name
    while IFS=$'\t' read -r label uri; do
        [[ -z "${uri}" ]] && continue
        name="${label#shadowsocks/}"
        echo "   - 用户：${name}"
        echo "     链接：${uri}"
    done <<< "${lines}"
}

# F1: 终端二维码——为每个节点链接打印 qrencode 二维码；仅用户主动查看链接时调用
# 未安装 qrencode 时只提示一次安装方法，不阻塞主流程
show_qr_codes_cli() {
    local filter_prefix="${1:-}"
    if ! command -v qrencode >/dev/null 2>&1; then
        msg_warn "  未安装 qrencode，无法显示二维码。安装后重试：Debian/Ubuntu 执行 apt install qrencode；Alpine 执行 apk add qrencode。"
        return 0
    fi
    local qr_list
    qr_list="$(python3 - "${filter_prefix}" <<'PY' 2>/dev/null || true
import sys, importlib.util
spec = importlib.util.spec_from_file_location("srv", "/etc/lgw-box/panel/server.py")
srv = importlib.util.module_from_spec(spec)
spec.loader.exec_module(srv)
dash = srv.collect_dashboard()
flt = sys.argv[1] if len(sys.argv) > 1 else ""
for ib in dash["inbounds"]:
    for u in ib["users"]:
        if flt and not (u["name"] == flt or u["name"].startswith(flt + "-")):
            continue
        if u["uri"]:
            print(f"{ib['type']}/{u['name']}\t{u['uri']}")
PY
)"
    # SS2022 链接 panel 不生成，CLI 侧补进二维码列表
    local ss_lines
    ss_lines="$(ss_uri_lines "${filter_prefix}")"
    if [[ -n "${ss_lines}" ]]; then
        if [[ -n "${qr_list}" ]]; then
            qr_list="${qr_list}"$'\n'"${ss_lines}"
        else
            qr_list="${ss_lines}"
        fi
    fi
    [[ -z "${qr_list}" ]] && return 0
    msg_info "\n  [二维码：手机扫码直接导入]"
    local label uri
    while IFS=$'\t' read -r label uri; do
        [[ -z "${uri}" ]] && continue
        echo "  ${label}:"
        qrencode -t ANSIUTF8 "${uri}" || msg_warn "  二维码生成失败：${label}"
    done <<< "${qr_list}"
}

show_accounts_cli() {
    # 可选参数：只显示指定用户前缀的链接与订阅（#39，加用户后直接打印该用户）
    # 第二参数为 "qr" 时显示二维码（F1：仅用户主动查看链接时传，部署成功提示不传，不刷屏）
    local filter_prefix="${1:-}"
    local show_qr="${2:-}"
    ensure_base_tools
    if [[ -n "${filter_prefix}" ]]; then
        msg_info "\n================ 用户 ${filter_prefix} 的节点与订阅链接 ================"
    else
        msg_info "\n================ 当前已部署节点与订阅链接 ================"
    fi
    python3 - "${filter_prefix}" "${PANEL_DIR}" <<'PY' || true
import base64, importlib.util, sys
spec = importlib.util.spec_from_file_location("srv", sys.argv[2] + "/server.py")
srv = importlib.util.module_from_spec(spec)
spec.loader.exec_module(srv)
dash = srv.collect_dashboard()
flt = sys.argv[1] if len(sys.argv) > 1 else ""
uris = []
if not dash["inbounds"]:
    print("  当前尚未部署任何节点。")
for ib in dash["inbounds"]:
    users = ib["users"]
    if flt:
        users = [u for u in users if u["name"] == flt or u["name"].startswith(flt + "-")]
    if not users:
        continue
    print(f"\n  [{ib['type'].upper()}] {ib['tag']}  (端口: {ib['port']} | 安全: {ib['security']})")
    for u in users:
        print(f"   - 用户: {u['name']}")
        if u["uri"]:
            print(f"     链接: {u['uri']}")
            uris.append(u["uri"])
if uris:
    b64 = base64.b64encode("\n".join(uris).encode()).decode()
    if flt:
        print("\n  [该用户 Base64 聚合订阅（可直接复制导入 v2rayN / FlClash / Karing）]:")
    else:
        print("\n  [整机 Base64 聚合订阅（可直接复制导入 v2rayN / FlClash / Karing）]:")
    print(f"  {b64}\n")
elif flt:
    print(f"  未找到用户 {flt} 的链接。")
PY
    # F1: 二维码（仅主动查看链接时显示）
    if [[ "${show_qr}" == "qr" ]]; then
        show_qr_codes_cli "${filter_prefix}"
    fi
    # F2: Shadowsocks 2022 链接（panel 不生成 ss://，CLI 侧补）
    print_ss_links "${filter_prefix}"
}

# F8: 编辑已有节点——读分片改字段（端口/SNI/带宽），不删重建、不轮换密钥、不改用户
edit_node_cli() {
    msg_info "\n================ 编辑已有节点（改字段不断流） ================"
    msg_info "只改选中字段：不删重建、不轮换 Reality 密钥、不改动任何用户。"
    pick_fragment_cli "请选择要编辑的节点" || return 0
    local frag="${PICKED_FRAG}"
    local ftype
    ftype="$(jq -r '.inbounds[0].type' "${frag}")"
    # --- 端口 ---
    local cur_port new_port
    cur_port="$(jq -r '.inbounds[0].listen_port' "${frag}")"
    read -r -p "端口 [当前 ${cur_port}]，回车保持，输入新值修改: " new_port
    if [[ -n "${new_port}" && "${new_port}" != "${cur_port}" ]]; then
        validate_node_port "${new_port}" || return 1
        check_port_fragment "${new_port}" "${frag}" || return 1
        check_port_system "${new_port}" "$(proto_for_type "${ftype}")" || return 1
        jq_update_inplace "${frag}" --argjson p "${new_port}" '.inbounds[0].listen_port = $p' || { msg_err "修改端口失败。"; return 1; }
        msg_ok "  端口已改为 ${new_port}。"
    fi
    # --- SNI（TLS 类协议）---
    if jq -e '.inbounds[0].tls.server_name' "${frag}" >/dev/null 2>&1; then
        local cur_sni new_sni
        cur_sni="$(jq -r '.inbounds[0].tls.server_name' "${frag}")"
        read -r -p "SNI [当前 ${cur_sni}]，回车保持，输入新值修改: " new_sni
        if [[ -n "${new_sni}" && "${new_sni}" != "${cur_sni}" ]]; then
            validate_sni "${new_sni}" || { msg_err "SNI 格式不正确。"; return 1; }
            if [[ "${ftype}" == "vless" ]] && jq -e '.inbounds[0].tls.reality.enabled == true' "${frag}" >/dev/null 2>&1; then
                # Reality：SNI 与密钥无关，只改 server_name 与 handshake.server，不动 private_key
                jq_update_inplace "${frag}" --arg s "${new_sni}" \
                    '.inbounds[0].tls.server_name = $s | .inbounds[0].tls.reality.handshake.server = $s' \
                    || { msg_err "修改 SNI 失败。"; return 1; }
            else
                jq_update_inplace "${frag}" --arg s "${new_sni}" \
                    '.inbounds[0].tls.server_name = $s' \
                    || { msg_err "修改 SNI 失败。"; return 1; }
            fi
            msg_ok "  SNI 已改为 ${new_sni}。"
        fi
    fi
    # --- WS 路径（VLESS-WS）---
    if [[ "${ftype}" == "vless" ]] && [[ "$(jq -r '.inbounds[0].transport.type // "tcp"' "${frag}")" == "ws" ]]; then
        local cur_path new_path
        cur_path="$(jq -r '.inbounds[0].transport.path // "/"' "${frag}")"
        read -r -p "WS 路径 [当前 ${cur_path}]，回车保持，输入新值修改: " new_path
        if [[ -n "${new_path}" && "${new_path}" != "${cur_path}" ]]; then
            [[ "${new_path}" != /* ]] && new_path="/${new_path}"
            if [[ "${new_path}" == *" "* || "${new_path}" == *"?"* || "${new_path}" == *"#"* ]]; then
                msg_err "WS 路径格式不正确（以 / 开头，不含空格与 ?#）。"
                return 1
            fi
            jq_update_inplace "${frag}" --arg p "${new_path}" '.inbounds[0].transport.path = $p' \
                || { msg_err "修改 WS 路径失败。"; return 1; }
            msg_ok "  WS 路径已改为 ${new_path}。"
        fi
    fi
    # --- 握手域名（ShadowTLS：无 TLS 字段，改 handshake.server）---
    if [[ "${ftype}" == "shadowtls" ]]; then
        local cur_hs new_hs
        cur_hs="$(jq -r '.inbounds[0].handshake.server // "www.bing.com"' "${frag}")"
        read -r -p "握手域名 [当前 ${cur_hs}]，回车保持，输入新值修改: " new_hs
        if [[ -n "${new_hs}" && "${new_hs}" != "${cur_hs}" ]]; then
            validate_sni "${new_hs}" || { msg_err "握手域名格式不正确。"; return 1; }
            jq_update_inplace "${frag}" --arg s "${new_hs}" '.inbounds[0].handshake.server = $s' \
                || { msg_err "修改握手域名失败。"; return 1; }
            msg_ok "  握手域名已改为 ${new_hs}。"
        fi
    fi
    # --- 带宽（HY2；存储字段是服务端视角，显示/输入用客户端视角，映射关系不变）---
    if [[ "${ftype}" == "hysteria2" ]]; then
        local cur_down cur_up new_down new_up
        cur_down="$(jq -r '.inbounds[0].up_mbps' "${frag}")"
        cur_up="$(jq -r '.inbounds[0].down_mbps' "${frag}")"
        read -r -p "下行带宽 Mbps [当前 ${cur_down}]，回车保持: " new_down
        read -r -p "上行带宽 Mbps [当前 ${cur_up}]，回车保持: " new_up
        new_down="${new_down:-${cur_down}}"
        new_up="${new_up:-${cur_up}}"
        if [[ "${new_down}" != "${cur_down}" || "${new_up}" != "${cur_up}" ]]; then
            if ! [[ "${new_down}" =~ ^[0-9]+$ ]] || ! [[ "${new_up}" =~ ^[0-9]+$ ]] || [[ "${new_down}" -lt 1 || "${new_up}" -lt 1 ]]; then
                msg_err "带宽须为正整数 Mbps。"
                return 1
            fi
            # 与部署时一致：up_mbps 字段存客户端下行，down_mbps 字段存客户端上行
            jq_update_inplace "${frag}" --argjson up "${new_down}" --argjson down "${new_up}" \
                '.inbounds[0].up_mbps = $up | .inbounds[0].down_mbps = $down' \
                || { msg_err "修改带宽失败。"; return 1; }
            msg_ok "  带宽已改为下行 ${new_down} / 上行 ${new_up} Mbps。"
        fi
    fi
    rebuild_and_restart_singbox || return 1
    local final_port
    final_port="$(jq -r '.inbounds[0].listen_port' "${frag}")"
    check_node_health "${final_port}" "$(proto_for_type "${ftype}")" || msg_warn "节点已保存但健康检查未通过，请按上面提示排查。"
    msg_ok " ---> 节点编辑完成（未轮换密钥、未改动用户）。"
}

# F9: 改用户密钥——只改指定协议分片，不动其他协议
change_user_credential_cli() {
    local prefixes
    prefixes="$(collect_all_users | jq -r '.[].prefix' 2>/dev/null)"
    [[ -z "${prefixes}" ]] && { msg_warn "当前没有任何用户。"; return 0; }
    echo "可选用户："
    local i=1 p
    while IFS= read -r p; do echo " ${i}) ${p}"; i=$((i+1)); done <<< "${prefixes}"
    local idx
    read -r -p "请选择用户编号（回车取消）: " idx
    [[ -z "${idx}" ]] && return 0
    local count prefix
    count="$(echo "${prefixes}" | wc -l | tr -d ' ')"
    if ! [[ "${idx}" =~ ^[0-9]+$ ]] || (( idx < 1 || idx > count )); then msg_err "编号无效。"; return 1; fi
    prefix="$(echo "${prefixes}" | sed -n "${idx}p")"
    echo "改密钥范围：0) 全部协议（每个协议都换新凭据）  1) 只改一个协议"
    read -r -p "请选择 [0-1，默认 1]: " scope
    scope="${scope:-1}"
    local targets=()
    if [[ "${scope}" == "0" ]]; then
        local f
        for f in "${SB_FRAG_DIR}"/*inbounds.json; do [[ -e "${f}" ]] && targets+=("${f}"); done
    else
        pick_fragment_cli "请选择要改密钥的协议节点" || return 0
        targets=("${PICKED_FRAG}")
    fi
    local frag ftype new_cred
    for frag in "${targets[@]}"; do
        if ! jq -e --arg p "${prefix}" '[.inbounds[]?.users[]? | select(((.name // .username // "") | startswith($p + "-")) or ((.username // "") == $p))] | length > 0' "${frag}" >/dev/null 2>&1; then
            msg_warn "节点 [$(basename "${frag}")] 里没有用户 ${prefix}，跳过。"
            continue
        fi
        ftype="$(jq -r '.inbounds[0].type' "${frag}")"
        if [[ "${ftype}" == "vless" || "${ftype}" == "vmess" ]]; then
            new_cred="$("${SB_BIN}" generate uuid 2>/dev/null || true)"
            [[ -z "${new_cred}" ]] && { msg_err "生成 UUID 失败。"; return 1; }
            jq_update_inplace "${frag}" --arg p "${prefix}" --arg u "${new_cred}" \
                '(.inbounds[].users[] | select(((.name // .username // "") | startswith($p + "-")) or ((.username // "") == $p))).uuid = $u' \
                || { msg_err "修改凭据失败：$(basename "${frag}")"; return 1; }
        elif [[ "${ftype}" == "shadowsocks" ]]; then
            # 第三批：SS 经典换普通密码（UUID 串），只有 SS2022 才换 16 字节密钥
            if [[ "$(basename "${frag}")" == "15_shadowsocks_classic_inbounds.json" ]]; then
                new_cred="$("${SB_BIN}" generate uuid 2>/dev/null || true)"
                [[ -z "${new_cred}" ]] && { msg_err "生成 UUID 失败。"; return 1; }
            else
                new_cred="$(openssl rand -base64 16 2>/dev/null || head -c 16 /dev/urandom | base64 | tr -d '\n')"
            fi
            jq_update_inplace "${frag}" --arg p "${prefix}" --arg pw "${new_cred}" \
                '(.inbounds[].users[] | select(((.name // .username // "") | startswith($p + "-")) or ((.username // "") == $p))).password = $pw' \
                || { msg_err "修改凭据失败：$(basename "${frag}")"; return 1; }
        elif [[ "${ftype}" == "tuic" ]]; then
            # TUIC 用 uuid+password 双凭据：只换密码，uuid 不动
            new_cred="$(openssl rand -base64 16 2>/dev/null || true)"
            [[ -z "${new_cred}" ]] && new_cred="$("${SB_BIN}" generate uuid 2>/dev/null || true)"
            jq_update_inplace "${frag}" --arg p "${prefix}" --arg pw "${new_cred}" \
                '(.inbounds[].users[] | select(((.name // .username // "") | startswith($p + "-")) or ((.username // "") == $p))).password = $pw' \
                || { msg_err "修改凭据失败：$(basename "${frag}")"; return 1; }
        else
            # HY2 / Trojan / AnyTLS：密码即凭据，换新 UUID 当密码（与部署时约定一致）
            new_cred="$("${SB_BIN}" generate uuid 2>/dev/null || true)"
            [[ -z "${new_cred}" ]] && { msg_err "生成 UUID 失败。"; return 1; }
            jq_update_inplace "${frag}" --arg p "${prefix}" --arg pw "${new_cred}" \
                '(.inbounds[].users[] | select(((.name // .username // "") | startswith($p + "-")) or ((.username // "") == $p))).password = $pw' \
                || { msg_err "修改凭据失败：$(basename "${frag}")"; return 1; }
        fi
        msg_ok "  已更换用户 ${prefix} 在 [$(basename "${frag}")] 的凭据。"
    done
    rebuild_and_restart_singbox || return 1
    show_accounts_cli "${prefix}" "qr"
}

# F9: 按协议加用户——只进指定协议分片，不自动同步到其他协议
add_user_single_proto_cli() {
    pick_fragment_cli "请选择要加用户的协议节点" || return 0
    local frag="${PICKED_FRAG}"
    local ftype tag suffix
    ftype="$(jq -r '.inbounds[0].type' "${frag}")"
    tag="$(jq -r '.inbounds[0].tag' "${frag}")"
    suffix="$(fragment_name_suffix "${frag}")"
    read -r -p "请输入新用户名（仅字母/数字/下划线，如 phone）: " uname
    [[ -z "${uname}" ]] && { msg_err "用户名不能为空。"; return 1; }
    if ! [[ "${uname}" =~ ^[A-Za-z0-9_]+$ ]]; then
        msg_err "用户名只允许字母、数字、下划线。"
        return 1
    fi
    if jq -e --arg p "${uname}" '[.inbounds[]?.users[]? | select(((.name // .username // "") | startswith($p + "-")) or ((.username // "") == $p))] | length > 0' "${frag}" >/dev/null 2>&1; then
        msg_err "用户 ${uname} 已在该协议存在。"
        return 1
    fi
    local uuid pass user_obj
    uuid="$("${SB_BIN}" generate uuid 2>/dev/null || true)"
    [[ -z "${uuid}" ]] && { msg_err "生成 UUID 失败。"; return 1; }
    # 按该分片已有用户的形状补新用户
    if [[ "${ftype}" == "shadowsocks" ]]; then
        # 第三批：SS 经典用普通密码（UUID 串），只有 SS2022 才用 16 字节密钥
        if [[ "$(basename "${frag}")" == "15_shadowsocks_classic_inbounds.json" ]]; then
            user_obj="$(jq -n -c --arg n "${uname}-${suffix}" --arg pw "${uuid}" '{name:$n, password:$pw}')"
        else
            pass="$(openssl rand -base64 16 2>/dev/null || head -c 16 /dev/urandom | base64 | tr -d '\n')"
            user_obj="$(jq -n -c --arg n "${uname}-${suffix}" --arg pw "${pass}" '{name:$n, password:$pw}')"
        fi
    elif [[ "${ftype}" == "vless" ]]; then
        # 第三批：VLESS-WS 用户无 flow（vision 只用于 TCP 直连），其余 vless 照旧
        if [[ "$(jq -r '.inbounds[0].transport.type // "tcp"' "${frag}" 2>/dev/null)" == "ws" ]]; then
            user_obj="$(jq -n -c --arg n "${uname}-${suffix}" --arg u "${uuid}" '{name:$n, uuid:$u}')"
        else
            user_obj="$(jq -n -c --arg n "${uname}-${suffix}" --arg u "${uuid}" '{name:$n, uuid:$u, flow:"xtls-rprx-vision"}')"
        fi
    elif [[ "${ftype}" == "vmess" ]]; then
        user_obj="$(jq -n -c --arg n "${uname}-${suffix}" --arg u "${uuid}" '{name:$n, uuid:$u, alterId: 0}')"
    elif [[ "${ftype}" == "naive" ]]; then
        # 第三批：naive 用户结构没有 name 字段（sing-box 1.14.6 只认 username+password），身份即 username
        user_obj="$(jq -n -c --arg u "${uname}" --arg pw "${uuid}" '{username:$u, password:$pw}')"
    elif [[ "${ftype}" == "tuic" ]]; then
        user_obj="$(jq -n -c --arg n "${uname}-${suffix}" --arg u "${uuid}" --arg pw "${uuid}" '{name:$n, uuid:$u, password:$pw}')"
    else
        user_obj="$(jq -n -c --arg n "${uname}-${suffix}" --arg pw "${uuid}" '{name:$n, password:$pw}')"
    fi
    if ! jq_update_inplace "${frag}" --argjson u "${user_obj}" '.inbounds[0].users += [$u]'; then
        msg_err "写入用户失败。"
        return 1
    fi
    # 第三批：ShadowTLS 分片还要把新用户同步进内层 SS（内外用同一凭据），否则新用户连不上
    if [[ "${ftype}" == "shadowtls" ]]; then
        jq_update_inplace "${frag}" --argjson u "${user_obj}" '.inbounds[1].users += [$u]' || { msg_err "同步内层 SS 用户失败。"; return 1; }
    fi
    msg_warn "注意：用户 ${uname} 仅在 [${tag}] 协议可用，未同步到其他协议。"
    rebuild_and_restart_singbox || return 1
    show_accounts_cli "${uname}" "qr"
}

manage_users_cli() {
    msg_info "\n================ 用户与订阅管理 (CLI 与网页面板实时互通) ================"
    echo " 1) 查看全部节点链接与整机 Base64 订阅"
    echo " 2) 全协议同步新增用户"
    echo " 3) 全协议同步删除用户"
    echo " 4) 改用户密钥（只改指定协议，不断其他协议）"
    echo " 5) 按协议加用户（只进指定协议）"
    echo " 0) 返回"
    read -r -p "请选择 [0-5]: " u_opt
    case "${u_opt}" in
        1) show_accounts_cli "" "qr" ;;
        2)
            read -r -p "请输入新用户名 (仅限字母/数字/下划线，如 phone): " uname
            read -r -p "自定义 UUID/密码 [回车自动随机生成]: " ucred
            # #39: 加成功后直接打印该用户的全部协议链接 + Base64
            local _add_out
            _add_out="$(python3 - "${uname}" "${ucred}" <<'PY' || true
import sys, importlib.util
spec = importlib.util.spec_from_file_location("srv", "/etc/lgw-box/panel/server.py")
srv = importlib.util.module_from_spec(spec)
spec.loader.exec_module(srv)
ok, msg = srv.mutate_users("add", {"name": sys.argv[1], "uuid": sys.argv[2]})
print((" [成功] " if ok else " [失败] ") + msg)
PY
)"
            echo "${_add_out}"
            if [[ "${_add_out}" == *" [成功] "* ]]; then
                show_accounts_cli "${uname}" "qr"
            fi
            ;;
        3)
            show_accounts_cli
            read -r -p "请输入要删除的用户名前缀 (即 '-' 前面的名称，如 phone): " upfx
            [[ -z "${upfx}" ]] && return 0
            local _del_out
            _del_out="$(python3 - "${upfx}" <<'PY' || true
import sys, importlib.util
spec = importlib.util.spec_from_file_location("srv", "/etc/lgw-box/panel/server.py")
srv = importlib.util.module_from_spec(spec)
spec.loader.exec_module(srv)
ok, msg = srv.mutate_users("delete", {"prefix": sys.argv[1]})
print((" [成功] " if ok else " [失败] ") + msg)
PY
)"
            echo "${_del_out}"
            # #40: 删最后一个用户被拒时，给出下一步
            if [[ "${_del_out}" == *" [失败] "* && "${_del_out}" == *"至少"* ]]; then
                msg_warn "提示：该节点仅剩此用户，无法直接删除。请先为该节点加一个用户（选 2），或删除整个节点（主菜单 3 → 6）。"
            fi
            ;;
        4) change_user_credential_cli ;;
        5) add_user_single_proto_cli ;;
    esac
}

manage_routing_security_cli() {
    ensure_sb_base_json
    msg_info "\n================ 出站分流、屏蔽规则与端口跳跃 ================"
    msg_info "默认防护（始终开启，写在 00_base.json，不会被下面的「恢复默认」删掉）：25 端口出站拒绝、私有 IP 出站拒绝。"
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
            chmod 600 "${SB_FRAG_DIR}/01_security_route.json" 2>/dev/null || true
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
            # #26: Socks5 密码输入不回显
            read -r -s -p "请输入 Socks5 密码 [无则回车]: " s_pass
            echo ""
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
            chmod 600 "${SB_FRAG_DIR}/01_socks5_route.json" 2>/dev/null || true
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
