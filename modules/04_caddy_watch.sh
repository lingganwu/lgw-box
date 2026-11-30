#!/usr/bin/env bash
# lgw-box Module 04: Caddy reverse-proxy watcher — keep Caddy panel route in sync
# with the panel's custom access path (base_path in auth.json).
#
# 背景：面板支持自定义访问路径 base_path（auth.json），但 Caddy 的路由写在它自己
# 的配置文件里。面板改路径后 Caddy 不知道，新路径会 404（走到工作池 Java 应用），
# 旧路径的接口也断（老板 2026-11-30 就因此把面板改坏了）。本看守解决这个问题：
#   面板改 base_path / 端口 → 看守读 auth.json → 重写 Caddy 面板路由片段 → reload Caddy。
# 另外，片段里还带一条 Let's Encrypt HTTP-01 挑战路由：面板用 acme.sh webroot
# 模式签发证书时，挑战文件写到 <安装目录>/acme-webroot；没有这条路由，Caddy
# 会把 /.well-known/acme-challenge/ 请求 404 掉，签发失败（老板 2026-11-30
# 在 pay.lgwu.de 上实测撞到）。有这条路由，签发自动通，不用再手动改 Caddy。
#
# 设计要点：
#   - 看守只写自己的片段文件（默认 /etc/caddy/lgw-box-panel.caddyfile），绝不改主
#     Caddyfile；主 Caddyfile 只需一次手动加 import（放域名 site 块里）。这样
#     “只动面板自己的路由”是结构保证，不动 /muse/、网站等其他路由。
#   - 只读 auth.json 的 base_path / port / use_https 三个字段，绝不读密码/token/secret_key。
#   - base_path 校验与面板 server.py 的 _valid_base_path 同规则；非法就拒绝，不动 Caddy。
#   - 片段先写临时文件、校验通过再原子替换；reload 失败自动还原旧片段。
#   - 幂等：路由没变就不 reload、不写日志刷屏。
#   - 本文件既是 install.sh 的 source 模块（只定义函数），也是独立可执行脚本
#     （systemd/cron 直接调它，见底部 main guard）。
#   - 不要碰 HY2 上下行映射（本文件与 HY2 无关）。

# ---- 可覆盖的路径/默认值（standalone 运行时不依赖 01_env.sh；测试可 export 覆盖）----
CW_HOME="${VA_DIR:-/etc/lgw-box}"
CW_PANEL_DIR="${LGW_PANEL_DIR:-${CW_HOME}/panel}"
CW_AUTH_FILE="${CW_PANEL_DIR}/auth.json"
CW_TRIGGER="${CW_PANEL_DIR}/.caddy-watch-trigger"
CW_SCRIPT="${CW_HOME}/caddy-watch.sh"
CW_CONF="${CW_HOME}/caddy-watch.conf"
CW_STATE="${CW_HOME}/caddy-watch.state"
CW_LOG="${CW_HOME}/caddy-watch.log"
CW_DEFAULT_PATH="/lgw-panel"
CW_SNIPPET_DEFAULT="/etc/caddy/lgw-box-panel.caddyfile"
# 调度器目录（默认真系统路径；测试时 export 覆盖，指向假根）
CW_SYSTEMD_DIR="${LGW_SYSTEMD_DIR:-/etc/systemd/system}"
CW_SYSTEMD_RUN_DIR="${LGW_SYSTEMD_RUN_DIR:-/run/systemd/system}"
CW_CRON_DIR="${LGW_CRON_DIR:-/etc/cron.d}"

# ---- 日志：写日志文件；stdout 是终端时也回显（systemd/cron 下只写文件，不刷 journal/邮件）----
_cw_log() {
    local msg="$1"
    local line
    line="$(date '+%Y-%m-%d %H:%M:%S') [caddy-watch] ${msg}"
    { echo "${line}" >> "${CW_LOG}" 2>/dev/null || true; }
    if [[ -t 1 ]]; then
        echo "${line}"
    fi
}

# ---- 读配置（caddy-watch.conf）：只取已知 KEY，不 source 整个文件（防注入）----
_cw_conf_get() {
    local key="$1" default="$2"
    local val=""
    if [[ -f "${CW_CONF}" ]]; then
        val="$(grep -E "^${key}=" "${CW_CONF}" 2>/dev/null | tail -n 1 | cut -d= -f2- || true)"
    fi
    if [[ -n "${val}" ]]; then
        printf '%s' "${val}"
    else
        printf '%s' "${default}"
    fi
}

# ---- 只读 auth.json 的三个字段（base_path / port / use_https），绝不读密码/token ----
# 输出三行：base_path / port / use_https(true|false)；读不到返回非零
_cw_read_auth() {
    python3 - "${CW_AUTH_FILE}" <<'PY'
import json, sys
try:
    d = json.load(open(sys.argv[1], encoding="utf-8"))
except Exception:
    sys.exit(1)
bp = d.get("base_path") or ""
if not isinstance(bp, str):
    bp = ""
# 行结构保护：base_path 不应含控制字符，先清掉换行/制表符（校验阶段会再拒绝非法值）
bp = bp.replace("\n", "").replace("\r", "").replace("\t", "")
port = d.get("port", 2012)
try:
    port = int(port)
except Exception:
    port = 2012
if not (1 <= port <= 65535):
    port = 2012
use_https = d.get("use_https", True)
print(bp)
print(port)
print("true" if use_https else "false")
PY
}

# ---- base_path 校验：与 panel/server.py 的 _valid_base_path 同规则 ----
# 入参 $1：原始 base_path；输出规范化后的路径（"" 表示默认/未配置），非法返回 1
_cw_valid_base_path() {
    local v="$1"
    # 去首尾空白
    v="${v#"${v%%[![:space:]]*}"}"
    v="${v%"${v##*[![:space:]]}"}"
    # 去尾斜杠（"/" 本身 → ""）
    while [[ "$v" == */ ]]; do v="${v%/}"; done
    if [[ -z "$v" ]]; then printf '%s' ""; return 0; fi
    if [[ "${#v}" -gt 64 ]]; then return 1; fi
    if [[ "$v" != /* ]]; then return 1; fi
    if [[ "$v" == *//* ]]; then return 1; fi
    if [[ "$v" == *..* ]]; then return 1; fi
    local re='^/[A-Za-z0-9._-]+(/[A-Za-z0-9._-]+)*$'
    if ! [[ "$v" =~ $re ]]; then return 1; fi
    if [[ "$v" == "/api" || "$v" == "/sub" || "$v" == /api/* || "$v" == /sub/* ]]; then return 1; fi
    printf '%s' "$v"
    return 0
}

# ---- 渲染 Caddy 片段到 $5 ----
# $1=route_path（已校验，非空） $2=port $3=use_https(true|false)
# $4=upstream_host $5=outfile $6=snippet_path（只写进注释） $7=acme_webroot
# （面板 acme.sh webroot 模式的挑战文件目录，默认 <安装目录>/acme-webroot）
_cw_render_snippet() {
    local route_path="$1" port="$2" use_https="$3" upstream_host="$4" outfile="$5" snippet_path="$6" webroot="${7:-${CW_HOME}/acme-webroot}"
    local upstream
    if [[ "$use_https" == "true" ]]; then
        upstream="https://${upstream_host}:${port}"
    else
        upstream="http://${upstream_host}:${port}"
    fi
    {
        echo "# lgw-box panel route — auto-managed by lgw-box caddy-watch (modules/04_caddy_watch.sh)."
        echo "# DO NOT EDIT MANUALLY — regenerated from panel auth.json (base_path/port/use_https)."
        echo "# To use it, add this line ONCE inside your domain site block in the main Caddyfile:"
        echo "#     import ${snippet_path}"
        echo "# Then reload Caddy: caddy reload   (or: systemctl reload caddy)"
        echo "# Current panel route: ${route_path}  (upstream ${upstream})"
        echo ""
        echo "# Let's Encrypt HTTP-01 challenge: the panel's acme.sh webroot mode writes"
        echo "# challenge files to ${webroot}; without this route Caddy 404s them and"
        echo "# certificate issuance fails. Placed first; no overlap with panel routes."
        echo "@lgw_acme_challenge path /.well-known/acme-challenge/*"
        echo "handle @lgw_acme_challenge {"
        echo "    root * ${webroot}"
        echo "    file_server"
        echo "}"
        echo ""
        echo "@lgw_panel_base path ${route_path} ${route_path}/*"
        echo "@lgw_panel_api path /api/* /sub/*"
        echo "handle @lgw_panel_base {"
        echo "    reverse_proxy ${upstream} {"
        if [[ "$use_https" == "true" ]]; then
            echo "        transport http {"
            echo "            tls_insecure_skip_verify"
            echo "        }"
        fi
        echo "    }"
        echo "}"
        echo "handle @lgw_panel_api {"
        echo "    reverse_proxy ${upstream} {"
        if [[ "$use_https" == "true" ]]; then
            echo "        transport http {"
            echo "            tls_insecure_skip_verify"
            echo "        }"
        fi
        echo "    }"
        echo "}"
    } > "$outfile"
}

# ---- 探测主 Caddyfile 路径：systemd 单元 ExecStart 优先，其次常见位置 ----
_cw_detect_main_config() {
    local p
    if command -v systemctl >/dev/null 2>&1; then
        p="$(systemctl cat caddy.service 2>/dev/null | grep -oE '\-\-config[ =][^[:space:]]+' | head -n 1 | sed -E 's/^--config[ =]//')"
        if [[ -n "$p" && -f "$p" ]]; then printf '%s' "$p"; return 0; fi
    fi
    for p in /etc/caddy/Caddyfile /etc/caddy/caddyfile /usr/local/etc/caddy/Caddyfile /opt/caddy/Caddyfile; do
        if [[ -f "$p" ]]; then printf '%s' "$p"; return 0; fi
    done
    return 1
}

# ---- 探测 Caddy 是否存在（任一信号即算）----
_cw_caddy_detected() {
    if command -v caddy >/dev/null 2>&1; then return 0; fi
    if command -v systemctl >/dev/null 2>&1 && systemctl list-unit-files --no-legend 2>/dev/null | grep -q '^caddy\.service'; then return 0; fi
    if pgrep -x caddy >/dev/null 2>&1; then return 0; fi
    if _cw_detect_main_config >/dev/null 2>&1; then return 0; fi
    return 1
}

# ---- reload Caddy：systemd 优先，其次 caddy reload；Caddy 不在则跳过（返回 0）----
# $1=main_config（可为空）；失败返回 1（调用方负责还原旧片段）
_cw_reload_caddy() {
    local main_config="$1"
    local custom_cmd
    custom_cmd="$(_cw_conf_get LGW_CADDY_RELOAD_CMD "")"
    if [[ -n "$custom_cmd" ]]; then
        # 配置文件是 root 专属（/etc/lgw-box 700 + conf 600），内容可信；仅支持整条命令
        if bash -c "$custom_cmd" >/dev/null 2>&1; then return 0; else return 1; fi
    fi
    if command -v systemctl >/dev/null 2>&1 && systemctl is-active --quiet caddy.service 2>/dev/null; then
        if systemctl reload caddy.service >/dev/null 2>&1; then return 0; else return 1; fi
    fi
    if command -v caddy >/dev/null 2>&1; then
        if [[ -n "$main_config" ]]; then
            if [[ "$main_config" == *Caddyfile || "$main_config" == *caddyfile ]]; then
                if caddy reload --config "$main_config" --adapter caddyfile >/dev/null 2>&1; then return 0; else return 1; fi
            else
                if caddy reload --config "$main_config" >/dev/null 2>&1; then return 0; else return 1; fi
            fi
        fi
        if caddy reload >/dev/null 2>&1; then return 0; else return 1; fi
    fi
    # Caddy 不在：片段已更新，下次手动 reload 即生效，不算失败
    _cw_log "Caddy 未在运行（无 systemd 服务且无 caddy 命令），片段已更新，待下次手动 reload 生效"
    return 0
}

# ---- 校验主配置（片段替换后）：已知主配置且有 caddy 命令时才做；失败返回 1 ----
_cw_validate_main() {
    local main_config="$1"
    if [[ -z "$main_config" ]] || ! command -v caddy >/dev/null 2>&1; then return 0; fi
    if [[ "$main_config" == *Caddyfile || "$main_config" == *caddyfile ]]; then
        caddy validate --config "$main_config" --adapter caddyfile >/dev/null 2>&1
    else
        caddy validate --config "$main_config" >/dev/null 2>&1
    fi
}

# ---- 核心同步：读 auth.json → 校验 → 渲染片段 → 有变化才替换+校验+reload ----
# 返回 0=成功/无变化/跳过，1=失败（已还原旧片段）
caddy_watch_sync() {
    local snippet main_config upstream_host log_file
    snippet="$(_cw_conf_get LGW_CADDY_SNIPPET "${CW_SNIPPET_DEFAULT}")"
    main_config="$(_cw_conf_get LGW_CADDY_MAIN_CONFIG "")"
    upstream_host="$(_cw_conf_get LGW_CADDY_UPSTREAM_HOST "127.0.0.1")"
    log_file="$(_cw_conf_get LGW_CADDY_LOG "${CW_LOG}")"
    CW_LOG="$log_file"

    local triggered=0
    [[ -f "${CW_TRIGGER}" ]] && triggered=1

    # 1) 读 auth.json（只读三个字段）
    local auth_out
    if ! auth_out="$(_cw_read_auth 2>/dev/null)"; then
        _cw_log "面板 auth.json 不可读（${CW_AUTH_FILE}），跳过本次同步"
        return 0
    fi
    local base_path port use_https
    base_path="$(printf '%s' "$auth_out" | sed -n '1p')"
    port="$(printf '%s' "$auth_out" | sed -n '2p')"
    use_https="$(printf '%s' "$auth_out" | sed -n '3p')"

    # 2) 校验 base_path（非法就拒绝，不动 Caddy；只在值变了时才记一次错误，避免定时刷屏）
    local norm last_invalid_file last_invalid
    last_invalid_file="${CW_HOME}/caddy-watch.last-invalid"
    if ! norm="$(_cw_valid_base_path "$base_path")"; then
        last_invalid=""
        [[ -f "$last_invalid_file" ]] && last_invalid="$(cat "$last_invalid_file" 2>/dev/null || true)"
        if [[ "$last_invalid" != "$base_path" ]]; then
            _cw_log "base_path 非法（'${base_path}'），已拒绝，Caddy 路由保持不变"
            printf '%s' "$base_path" > "$last_invalid_file" 2>/dev/null || true
        fi
        return 0
    fi
    # 合法值出现后，清除旧的非法记录
    rm -f "$last_invalid_file" 2>/dev/null || true

    # 3) 计算期望路由与上游（base_path 为空 = 默认 /lgw-panel）
    local route_path="$norm"
    [[ -z "$route_path" ]] && route_path="${CW_DEFAULT_PATH}"

    # 4) 渲染到临时文件，做内容健全检查（模板 + 已校验路径，防生成坏配置）
    local tmp_snippet
    tmp_snippet="$(mktemp "${CW_HOME}/.caddy-snippet-XXXXXX")" || { _cw_log "创建临时文件失败"; return 1; }
    _cw_render_snippet "$route_path" "$port" "$use_https" "$upstream_host" "$tmp_snippet" "$snippet" "${CW_HOME}/acme-webroot"
    if ! grep -qF "path ${route_path} ${route_path}/*" "$tmp_snippet" \
        || ! grep -qF "${upstream_host}:${port}" "$tmp_snippet" \
        || ! grep -qF "path /api/* /sub/*" "$tmp_snippet" \
        || ! grep -qF "path /.well-known/acme-challenge/*" "$tmp_snippet" \
        || ! grep -qF "root * ${CW_HOME}/acme-webroot" "$tmp_snippet"; then
        _cw_log "生成的片段内容异常，放弃本次同步（模板检查未通过）"
        rm -f "$tmp_snippet"
        return 1
    fi

    # 5) 与现有片段比对，无变化则直接退出（不 reload、不刷屏）
    if [[ -f "$snippet" ]] && cmp -s "$tmp_snippet" "$snippet"; then
        rm -f "$tmp_snippet"
        if [[ "$triggered" -eq 1 ]]; then
            rm -f "${CW_TRIGGER}" 2>/dev/null || true
            _cw_log "收到面板改路径触发，Caddy 路由无变化（仍为 ${route_path}），无需 reload"
        fi
        return 0
    fi

    # 6) 有变化：备份旧片段 → 原子替换 → 校验主配置 → reload；任一步失败都还原
    local bak_snippet=""
    if [[ -f "$snippet" ]]; then
        bak_snippet="${snippet}.bak"
        cp -f "$snippet" "$bak_snippet" 2>/dev/null || true
    fi
    mkdir -p "$(dirname "$snippet")" 2>/dev/null || true
    if ! mv -f "$tmp_snippet" "$snippet"; then
        _cw_log "片段写入失败（${snippet}），放弃本次同步"
        rm -f "$tmp_snippet"
        return 1
    fi
    chmod 644 "$snippet" 2>/dev/null || true
    if [[ -z "$main_config" ]]; then
        main_config="$(_cw_detect_main_config 2>/dev/null || true)"
    fi
    if ! _cw_validate_main "$main_config"; then
        _cw_log "主 Caddy 配置校验失败，已还原旧片段，未 reload"
        if [[ -n "$bak_snippet" && -f "$bak_snippet" ]]; then cp -f "$bak_snippet" "$snippet"; else rm -f "$snippet"; fi
        return 1
    fi
    if ! _cw_reload_caddy "$main_config"; then
        _cw_log "Caddy reload 失败，已还原旧片段"
        if [[ -n "$bak_snippet" && -f "$bak_snippet" ]]; then cp -f "$bak_snippet" "$snippet"; else rm -f "$snippet"; fi
        return 1
    fi
    # 7) 成功：写状态、清触发标记
    {
        printf 'last_base_path=%s\n' "$norm"
        printf 'last_route=%s\n' "$route_path"
        printf 'last_port=%s\n' "$port"
        printf 'last_use_https=%s\n' "$use_https"
        printf 'last_snippet_sha256=%s\n' "$(sha256sum "$snippet" 2>/dev/null | awk '{print $1}')"
        printf 'last_sync=%s\n' "$(date '+%Y-%m-%d %H:%M:%S')"
    } > "${CW_STATE}" 2>/dev/null || true
    rm -f "${CW_TRIGGER}" 2>/dev/null || true
    if [[ "$triggered" -eq 1 ]]; then
        local _scheme="http"
        [[ "$use_https" == "true" ]] && _scheme="https"
        _cw_log "面板改路径触发：Caddy 路由已同步为 ${route_path}（上游 ${_scheme}://${upstream_host}:${port}），reload 成功"
    else
        _cw_log "Caddy 路由已同步为 ${route_path}（上游端口 ${port}，HTTPS=${use_https}），reload 成功"
    fi
    return 0
}

# ---- 安装看守：检测 Caddy → 拷脚本 → 写配置 → 装调度 → 跑一轮 → 提示 import ----
# 幂等；任何一步失败只警告，绝不让面板安装因此失败（调用方再包一层 || true）
caddy_watch_install() {
    local root_dir="${1:-}"
    if [[ -z "$root_dir" ]]; then
        root_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd 2>/dev/null || echo "${CW_HOME}")"
    fi
    local src="${root_dir}/modules/04_caddy_watch.sh"
    [[ -f "$src" ]] || src="${BASH_SOURCE[0]}"

    if ! _cw_caddy_detected; then
        echo "  [Caddy 看守] 未检测到 Caddy（无 caddy 命令/服务/配置文件），跳过看守安装；"
        echo "  面板本身不受影响。装好 Caddy 后，重新执行一次面板安装即可补装看守。"
        return 0
    fi

    # 拷稳定路径（调度器调它，不直接调 modules，避免在线更新替换 modules 瞬间扑空）
    mkdir -p "${CW_HOME}"
    if ! cp -f "$src" "${CW_SCRIPT}"; then
        echo "  [Caddy 看守] 警告：看守脚本复制失败，跳过看守安装。"
        return 0
    fi
    chmod 755 "${CW_SCRIPT}"

    # 配置文件：不存在才写默认，已存在的不覆盖（保留用户自定义）
    if [[ ! -f "${CW_CONF}" ]]; then
        local detected_main=""
        detected_main="$(_cw_detect_main_config 2>/dev/null || true)"
        cat > "${CW_CONF}" <<EOF
# lgw-box Caddy 看守配置（caddy-watch.conf）
# 看守只读面板 auth.json 的 base_path / port / use_https，绝不读密码/token。
# 片段文件：看守只写这一个文件，绝不改主 Caddyfile。
LGW_CADDY_SNIPPET=${CW_SNIPPET_DEFAULT}
# 主 Caddyfile 路径（留空 = 每次自动探测；已知就填上，校验/reload 更可靠）
LGW_CADDY_MAIN_CONFIG=${detected_main}
# 面板上游地址（默认 127.0.0.1；面板在 Docker 且 Caddy 在宿主机时，
# 若 127.0.0.1:端口 不通，改成面板容器的内网 IP，如 172.19.0.1）
LGW_CADDY_UPSTREAM_HOST=127.0.0.1
# 自定义 reload 命令（留空 = 自动探测：systemctl reload caddy → caddy reload；
# Caddy 在 Docker 里时可填如：docker exec caddy caddy reload）
LGW_CADDY_RELOAD_CMD=
# 日志文件
LGW_CADDY_LOG=${CW_LOG}
EOF
        chmod 600 "${CW_CONF}"
    fi

    # 调度：systemd 优先（timer 5 分钟兜底 + path 单元监听 marker 立即触发），fallback cron
    local sched=""
    if [[ -d "${CW_SYSTEMD_RUN_DIR}" ]] && command -v systemctl >/dev/null 2>&1; then
        cat > "${CW_SYSTEMD_DIR}/lgw-box-caddy-watch.service" <<EOF
[Unit]
Description=lgw-box Caddy reverse-proxy watcher (sync panel route)
After=network.target
Wants=lgw-box-panel.service

[Service]
Type=oneshot
ExecStart=${CW_SCRIPT} sync
EOF
        cat > "${CW_SYSTEMD_DIR}/lgw-box-caddy-watch.timer" <<EOF
[Unit]
Description=Run lgw-box Caddy watcher every 5 minutes

[Timer]
OnBootSec=1min
OnUnitActiveSec=5min
Persistent=true

[Install]
WantedBy=timers.target
EOF
        cat > "${CW_SYSTEMD_DIR}/lgw-box-caddy-watch.path" <<EOF
[Unit]
Description=Watch for panel base_path changes (trigger Caddy watcher)

[Path]
PathChanged=${CW_TRIGGER}

[Install]
WantedBy=multi-user.target
EOF
        systemctl daemon-reload 2>/dev/null || true
        systemctl enable --now lgw-box-caddy-watch.timer >/dev/null 2>&1 || true
        systemctl enable --now lgw-box-caddy-watch.path >/dev/null 2>&1 || true
        sched="systemd（timer 每 5 分钟 + path 单元监听面板改路径立即触发）"
    elif [[ -d "${CW_CRON_DIR}" ]] && command -v crontab >/dev/null 2>&1; then
        printf '# lgw-box Caddy watcher — sync panel route to Caddy (every 2 minutes)\n*/2 * * * * root %s sync >> %s 2>&1\n' "${CW_SCRIPT}" "${CW_LOG}" > "${CW_CRON_DIR}/lgw-box-caddy-watch"
        chmod 644 "${CW_CRON_DIR}/lgw-box-caddy-watch"
        sched="cron（每 2 分钟）"
    else
        echo "  [Caddy 看守] 警告：无 systemd 且无 cron，调度器未装；可手动定时执行 ${CW_SCRIPT} sync。"
    fi

    # 跑一轮，生成初始片段
    "${CW_SCRIPT}" sync || true

    # 一次性提示：主 Caddyfile 必须 import 片段（看守绝不自己改主配置）
    local main_config snippet
    snippet="$(_cw_conf_get LGW_CADDY_SNIPPET "${CW_SNIPPET_DEFAULT}")"
    main_config="$(_cw_conf_get LGW_CADDY_MAIN_CONFIG "")"
    [[ -z "$main_config" ]] && main_config="$(_cw_detect_main_config 2>/dev/null || true)"
    echo "  [Caddy 看守] 已安装（调度：${sched:-未装调度器}；片段：${snippet}）。"
    if [[ -n "$main_config" ]] && grep -qF "import ${snippet}" "$main_config" 2>/dev/null; then
        echo "  [Caddy 看守] 主 Caddyfile（${main_config}）已 import 片段，改路径后自动同步。"
    else
        echo "  [Caddy 看守] 还差一步（只需做一次）：在主 Caddyfile 的域名 site 块里加一行："
        echo "      import ${snippet}"
        echo "  然后 reload 一次 Caddy。此后面板里改访问路径/端口，Caddy 路由自动跟随，无需再手动改配置。"
        [[ -n "$main_config" ]] && echo "  （主 Caddyfile 疑似在：${main_config}）"
    fi
    return 0
}

# ---- 卸载看守：停调度、删脚本/状态/标记，片段清空并 reload Caddy 恢复默认 ----
# 配置文件保留（重装时保留用户自定义）；片段不直接删（主 Caddyfile 若还 import 它，
# 删了会导致下次 reload 失败），而是替换成纯注释，reload 后即无面板路由。
caddy_watch_uninstall() {
    local snippet
    snippet="$(_cw_conf_get LGW_CADDY_SNIPPET "${CW_SNIPPET_DEFAULT}")"
    if command -v systemctl >/dev/null 2>&1; then
        systemctl disable --now lgw-box-caddy-watch.timer lgw-box-caddy-watch.path lgw-box-caddy-watch.service >/dev/null 2>&1 || true
        rm -f "${CW_SYSTEMD_DIR}/lgw-box-caddy-watch.timer" "${CW_SYSTEMD_DIR}/lgw-box-caddy-watch.path" "${CW_SYSTEMD_DIR}/lgw-box-caddy-watch.service"
        systemctl daemon-reload >/dev/null 2>&1 || true
    fi
    rm -f "${CW_CRON_DIR}/lgw-box-caddy-watch"
    rm -f "${CW_SCRIPT}" "${CW_STATE}" "${CW_TRIGGER}" "${CW_HOME}/caddy-watch.last-invalid"
    if [[ -n "$snippet" ]]; then
        mkdir -p "$(dirname "$snippet")" 2>/dev/null || true
        {
            echo "# lgw-box panel route — caddy-watch 已卸载，本片段已清空，无面板路由。"
            echo "# 如不再需要，请从主 Caddyfile 里删掉 import ${snippet} 这一行。"
        } > "${snippet}" 2>/dev/null || true
        local main_config=""
        main_config="$(_cw_conf_get LGW_CADDY_MAIN_CONFIG "")"
        [[ -z "$main_config" ]] && main_config="$(_cw_detect_main_config 2>/dev/null || true)"
        _cw_reload_caddy "$main_config" >/dev/null 2>&1 || true
    fi
    echo "  [Caddy 看守] 已清理（调度/脚本/状态已删；片段已清空并 reload，Caddy 路由恢复默认）。"
    echo "  如主 Caddyfile 里还有 import ${snippet} 这一行，可顺手删掉。"
    return 0
}

# ---- 状态查看：装了没、上次同步、当前路由、主配置是否 import ----
caddy_watch_status() {
    local snippet main_config
    snippet="$(_cw_conf_get LGW_CADDY_SNIPPET "${CW_SNIPPET_DEFAULT}")"
    main_config="$(_cw_conf_get LGW_CADDY_MAIN_CONFIG "")"
    [[ -z "$main_config" ]] && main_config="$(_cw_detect_main_config 2>/dev/null || true)"
    echo "Caddy 看守状态："
    echo "  脚本：${CW_SCRIPT}（$([[ -x "${CW_SCRIPT}" ]] && echo 已安装 || echo 未安装)）"
    if command -v systemctl >/dev/null 2>&1; then
        echo "  systemd timer：$(systemctl is-enabled lgw-box-caddy-watch.timer 2>/dev/null || echo 未安装)"
        echo "  systemd path：$(systemctl is-enabled lgw-box-caddy-watch.path 2>/dev/null || echo 未安装)"
    fi
    [[ -f "${CW_CRON_DIR}/lgw-box-caddy-watch" ]] && echo "  cron：已安装（${CW_CRON_DIR}/lgw-box-caddy-watch）"
    echo "  片段：${snippet}（$([[ -f "$snippet" ]] && echo 已生成 || echo 未生成)）"
    if [[ -n "$main_config" ]]; then
        if grep -qF "import ${snippet}" "$main_config" 2>/dev/null; then
            echo "  主 Caddyfile：${main_config}（已 import 片段）"
        else
            echo "  主 Caddyfile：${main_config}（未 import 片段，需手动加一行 import ${snippet}）"
        fi
    else
        echo "  主 Caddyfile：未探测到"
    fi
    if [[ -f "${CW_STATE}" ]]; then
        echo "  上次同步："
        sed 's/^/    /' "${CW_STATE}"
    fi
    return 0
}

# ---- 独立执行入口（source 时不执行）----
caddy_watch_main() {
    local cmd="${1:-sync}"
    case "$cmd" in
        sync) caddy_watch_sync ;;
        install) caddy_watch_install "${2:-}" ;;
        uninstall) caddy_watch_uninstall ;;
        status) caddy_watch_status ;;
        *)
            echo "用法：$(basename "$0") {sync|install|uninstall|status}" >&2
            return 1
            ;;
    esac
}

if [[ "${BASH_SOURCE[0]}" == "${0}" ]]; then
    caddy_watch_main "$@"
    exit $?
fi
