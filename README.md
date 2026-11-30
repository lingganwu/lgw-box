# lgw-box · sing-box 零基础友好管理套件（CLI + 轻量 HTTPS 网页控制台）

干净、纯粹、零历史包袱的 `sing-box` 服务端部署与管理套件。内置**零第三方依赖的 3X-UI 风格 HTTPS 网页管理面板**，SSH 终端快捷命令 **`lgw`** 与网页端实时双向互通，**不用买域名也能在 1 分钟内搭好抗封锁高速节点**。

---

## 一、零基础小白必读：协议怎么选？到底要不要买域名？

### 1. 协议推荐及原因

| 协议名称 | 推荐定位 | 需要域名吗 | 推荐原因与适用场景 |
|:--- |:--- |:--- |:--- |
| **VLESS + Reality + Vision** | **主力首选（必装）** | **不需要** | 借用 Mozilla / 微软 / 苹果等大厂真实网站完成 TLS 握手，消除自建特征，无证书过期问题，在常见检测下抗封锁能力较好，适合多数日常线路。 |
| **Hysteria2（速度档）** | **跨洋高延迟提速** | **默认不需要** | 基于 QUIC/UDP 抗丢包协议，专为美西（如洛杉矶）高延迟或晚高峰丢包线路设计，在 VPS 出口带宽与线路条件允许时，单连接可接近跑满本地家宽。 |
| **TUIC v5 / Trojan / AnyTLS** | **多协议备用扩展** | **按需可选** | 适合有特定客户端偏好的备用场景（老旧易被识别封端口的 `VMess` 协议已从本仓库彻底移除）。 |

### 2. 绑域名 vs 不绑域名怎么选？

- **90% 个人自用强烈建议**：省钱、免开 80 端口验证、不会因 90 天证书续期失败断网，更不会在公开的 SSL 证书透明度日志（CT Log）中暴露你的 VPS IP。
- **什么时候才值得绑域名？**
1. 手里有多台机器且经常更换 IP（客户端填域名，换 IP 时改 DNS 解析即可免改客户端配置）；
2. 想消除网页管理面板首次打开时的浏览器自签提示（推荐用闲置边缘域名申请 `*.xxx` 通配符证书，在面板「SSL 证书设置」中直接选择文件上传或填入服务器路径，即可**零停机热切换绿锁**，切勿使用正规业务主站域名）。

---

## 二、3 步极速部署（支持 Debian 11+ / Ubuntu 20.04+ / Rocky / CentOS / Alpine）

**第 1 步：SSH 登录 VPS（Root 用户）执行一键安装命令**

```bash
bash <(curl -fsSL https://raw.githubusercontent.com/lingganwu/lgw-box/master/install.sh)
```

**第 2 步：终端输入 `lgw` 调出管理菜单**

```bash
lgw
```

**第 3 步：按菜单提示部署节点**

- 想用网页可视化：选 `1` 安装 HTTPS 网页管理面板（默认端口 2012，终端会打印随机生成的管理员账号密码），浏览器打开 `https://服务器IP:2012`（首次自签证书点“高级 -> 继续前往”；自签证书无法验证服务器身份，公网使用建议上传受信任证书，或把面板限制在内网/VPN 后访问），点击“一键部署 Reality”。
- 想直接装主力节点：选 `2` 一键部署 VLESS + Reality + Vision。
- 跨洋高延迟线路：选 `3` 一键部署 Hysteria2 速度档。
- 网络调优：选 `6` 一键开启 BBR + FQ 与 32MB TCP/UDP 高速缓冲区。

---

## 三、网页管理面板（HTTPS/HTTP 可切换，默认端口 2012）

纯 Python3 标准库实现，**零第三方依赖**，首次启动自动生成自签名 ECDSA 证书。

**HTTP / HTTPS 开关：**

- 默认 **HTTPS 加密模式**（公网使用推荐）：首次启动自动生成 10 年期自签名证书，浏览器首次打开点“高级 → 继续前往”即可；想消除警告可在面板内上传自己的证书。自签证书无法验证服务器身份，点“继续前往”前请确认地址栏是自己的 VPS IP；公网使用建议上传受信任证书，或把面板限制在内网/VPN 后访问。
- **HTTP 明文模式**（仅局域网/内网使用）：不想点证书警告、只在内网用时可切换。切换方法二选一：
  - 网页端：登录面板后点右上角「切换为 HTTP」按钮，面板自动重启并跳转到 `http://` 地址；
  - 终端：输入 `lgw` → `1` → `7` 切换 HTTP / HTTPS 模式。
- 切换后地址跟着变：HTTPS 用 `https://服务器IP:2012/`，HTTP 用 `http://服务器IP:2012/`。公网使用请务必切回 HTTPS，明文传输会被中间人窃听密码。

**面板能做的事：**

- 查看节点状态、用户/节点列表、服务运行状态
- 新增 / 删除用户（全协议同步增删，自动处理 sing-box 分片配置与合并校验）
- 删除单个协议节点
- 重启 sing-box 服务
- 查看订阅链接、一键复制 Base64 聚合订阅
- 小白一键建节点：全新空机器登录面板点一下，后台自动下载 sing-box 核心、配好服务并生成节点
- 面板一键部署节点：VLESS Reality、Hysteria2、Shadowsocks-2022、TUIC v5、Trojan、AnyTLS 六个协议都能在面板里点一下部署（端口可填可随机，重复部署先弹确认框），自动写分片、开防火墙端口、做 sing-box 预检，失败自动回滚
- 自定义 SSL 证书上传 / 路径替换：支持网页上传 `.crt` / `.key`、粘贴 PEM 文本、或填写服务器已有证书路径；后台自动用 openssl 校验公私钥是否匹配，匹配后零停机热加载，填错自动拦截不崩面板，带“一键恢复默认自签证书”兜底；服务器上有多个域名证书时，部署节点会列出可用证书供选择，默认用上次用过的那张
- 证书自动申请与自动发现：面板「SSL 证书设置」里填域名可直接自动申请证书（acme.sh，HTTP-01 单域名，EC-256，80 端口空闲走 standalone、被占走 webroot，签完自动应用到面板）；服务器上已有的证书（`/etc/lgw-box/tls/`、acme.sh、certbot、1Panel）会自动发现并列出，点一下就能用
- 协议推荐与域名决策卡片：面板首页直接写明各协议优劣、推荐原因及是否需要域名

**自定义访问路径与 Caddy 反代自动跟随：**

- 面板支持自定义访问路径（设置页「面板访问路径」）：**设什么路径，无端口访问就是什么路径**——设 `/lgw`，域名访问就是 `https://域名/lgw/`；设 `/panel` 就是 `https://域名/panel/`。`/lgw-panel/` 不是固定值，只是留空时的默认值；留空 = 跟随当前访问地址（面板自动推导）。
- 面板经 Caddy 反代域名访问时，装面板会自动装一个 **Caddy 看守**（`modules/04_caddy_watch.sh`）：面板改访问路径或端口后，看守读 `auth.json` 里的 `base_path` / `port` / `use_https`，重写 Caddy 面板路由片段并 reload Caddy。改完立即触发（systemd path 单元监听标记），无 systemd 时 cron 每 2 分钟同步一次。
- 看守只写自己的片段文件（默认 `/etc/caddy/lgw-box-panel.caddyfile`），绝不改主 Caddyfile、不动 `/muse/` 等其他路由；只读 `auth.json` 的三个字段，不读密码/token。
- **只需手动做一次**：在主 Caddyfile 的域名 site 块里加一行 `import /etc/caddy/lgw-box-panel.caddyfile`，再 reload 一次 Caddy。装面板时若检测到 Caddy，会打印这一步的提示。
- 看守装不上（没装 Caddy、或 Caddy 在 Docker 里）也不影响面板本身；Caddy 在 Docker 里时，在 `/etc/lgw-box/caddy-watch.conf` 里填 `LGW_CADDY_RELOAD_CMD`（如 `docker exec caddy caddy reload`）。状态查看：`/etc/lgw-box/caddy-watch.sh status`；日志：`/etc/lgw-box/caddy-watch.log`。
- 卸载面板/彻底卸载时会同时清理看守，片段清空并 reload Caddy 恢复默认；主 Caddyfile 里的 `import` 那行可顺手删掉。

**面板安全：**

- PBKDF2-HMAC-SHA256 加盐哈希存密码，HttpOnly + Secure Cookie 签名令牌
- 鉴权配置 `/etc/lgw-box/panel/auth.json`（权限 600，已纳入.gitignore，绝不进仓库）
- 端口冲突预检、端口号/带宽数值合法性校验、X-Requested-With 防跨站请求保护
- 所有配置修改前自动备份（带时间戳的 `.bak` 文件，存于 `/etc/lgw-box/.backup/`），执行 `sing-box check` 预检，通过后才重启，预检失败自动回滚

---

## 四、终端管理命令 `lgw`

安装完成后，终端输入 `lgw` 即可调出管理菜单：

```
1. [网页管理面板] 安装 / 管理 HTTP/HTTPS 网页控制台（含一键建节点 & 自定义证书）
2. [一键部署协议] 一键全装六协议 / 只装 VLESS + Reality / 只装 Hysteria2
   1) 一键部署全部协议（6 协议一次装完，回车即默认）
   2) [默认主力推荐] 一键部署 VLESS + Reality + Vision（免域名、在常见检测下抗封锁较好）
   3) [跨洋高速档位] 一键部署 Hysteria2 速度档（免域名可用/UDP抗丢包满速）
3. [扩展协议管理] 部署 TUIC v5 / Trojan / AnyTLS / Shadowsocks 2022 或删除单个节点
4. [用户与订阅] 查看分享链接 / 全节点增删用户 / 导出 Base64 聚合订阅
5. [网络内核调优] 一键开启 BBR + FQ 并放大 32MB TCP/UDP 缓冲区
6. [证书与分流] 申请域名证书 / Socks5 落地分流 / 端口跳跃 / 屏蔽 BT
7. [运维与指南] 新手选型必读 / 升级核心 / 更新脚本 / 彻底卸载
8. [节点编辑] 修改已部署节点的端口 / SNI / 带宽（不断流）
0. 退出
```

---

## 五、云厂商防火墙放行提醒

安装完成后，务必去云服务商后台（阿里云 / 腾讯云 / AWS / 甲骨文 / CloudCone 等）的安全组 / Firewall 放行端口：

- 网页管理面板端口：TCP 2012（默认，可改）
- Reality 节点端口：TCP
- Hysteria2 节点端口：UDP

只放行安全组还不够的，检查 VPS 本机防火墙（ufw / firewalld）是否也放行了对应端口。

---

## 六、客户端导入指引

面板右上角点击“一键复制整机 Base64 订阅”，粘贴导入以下任一客户端：

- **Windows / macOS**：v2rayN、FlClash、Karing
- **Android**：v2rayNG、FlClash、Karing
- **iOS**：Shadowrocket、Streisand、FoXray

订阅链接为 Base64 聚合格式，一次导入全部节点。

---

## 七、项目结构

```
lgw-box/
├── install.sh # 入口脚本（约 186 行）：自举 + 加载 modules + 主菜单
├── modules/
│ ├── 01_env.sh # 环境检测、系统识别、依赖安装、防火墙
│ ├── 02_singbox.sh # sing-box 核心安装、协议部署、用户管理、订阅、BBR
│ ├── 03_panel.sh # 面板安装/启停、证书管理、菜单集成
│ └── 04_caddy_watch.sh # Caddy 反代看守：面板改路径/端口后自动同步 Caddy 路由片段
├── panel/
│ └── server.py # 零依赖 HTTPS 网页管理面板（Python3 标准库）
├── documents/
│ └── sing-box.json # 客户端分流模板（离线备用，需先填入真实节点信息）
├──.github/workflows/ci.yml # CI：bash -n、shellcheck、py_compile、ruff、密钥扫描、面板冒烟测试
├──.gitignore # 运行时密钥与本地构建文件（永不提交）
└── LICENSE # AGPL-3.0
```

---

## 八、更新与卸载

- **在线更新**：终端输入 `lgw`，选 `8` → `4` 在线更新 lgw-box（从当前仓库拉取最新 modules/、panel/server.py 与 install.sh，更新不丢账号密码与节点）。
- **升级 sing-box 核心**：`lgw` → `8` → `2` 升级核心。
- **彻底卸载**：`lgw` → `8` → `5` 彻底卸载。

---

## 九、常见问题

**Q：面板打不开？**
A：先确认云厂商安全组放行了 2012 TCP，再确认本机防火墙放行，最后看面板是否在运行（`lgw` → `1` 查看状态）。

**Q：Reality 节点突然连不上？**
A：先确认 VPS IP 是否被墙（换个网络试试），再确认 sing-box 是否在运行（`lgw` → `8` → `3` 查看日志）。不要在已装好的机器上执行“全新重装 Reality”，否则 reality_key 变化会导致客户端需重新导入订阅。

**Q：Hysteria2 速度慢？**
A：确认放行的是 UDP 端口（不是 TCP），再确认 `lgw` → `6` 已开启 BBR + 32MB 缓冲。

---

## 十、许可证

本项目遵循 [AGPL-3.0 License](LICENSE)。上游 [mack-a/v2ray-agent](https://github.com/mack-a/v2ray-agent) 按 AGPL-3.0 享有署名权。

> 定位说明：本套件定位家庭自用，无流量统计、配额、到期与多管理员功能；给他人开账号请知悉此限制。
