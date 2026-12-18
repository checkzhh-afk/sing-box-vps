# sing-box VPS 一键部署

在 Debian 或 Ubuntu VPS 上安装 sing-box，并生成可直接导入 Clash Verge Rev / Clash Meta（Mihomo）的完整远程订阅。每台 VPS 独立生成凭据。修改节点时，Clash 刷新原链接即可。

## 安装

适用于有公网入口、使用 systemd 的 Debian 或 Ubuntu，支持 amd64 和 arm64。通过 SSH 登录 VPS，在宿主机上运行。

```bash
curl -fsSLo sb.sh https://github.com/checkzhh-afk/sing-box-vps/releases/latest/download/sing-box-vps.sh && sudo bash sb.sh install
```

全自动安装可将末尾改成 `install --non-interactive`。默认启用 REALITY、Hysteria2、AnyTLS 和 TUIC v5。交互安装时回车保留全部，输入 `3 4` 或 `3,4` 排除 AnyTLS 和 TUIC v5，至少保留一种。节点简称取主机名前 12 个有效字符，无法提取时使用 `VPS`，可以手动修改。默认开启 BBR + fq，输入 `n` 可跳过。

新安装会分别查询公网 IPv4 和 IPv6。交互时可以选择 `4`、`6`、`46`（双栈）或 `m`（手动输入）。自动安装默认使用一个地址，优先 IPv4。出口 IP 可能来自 NAT，请确认外部客户端能通过该地址访问这台机器。

入口选择决定订阅中提供给客户端的地址。安装器会单独检测内核的双栈监听能力。系统不支持 IPv6 时，端口检查和四种协议的入站监听都会使用 IPv4（`0.0.0.0`）。

需要在 sudo 前校验安装包时，可在空目录中下载同一版本的文件并核对 SHA-256。

```bash
base=https://github.com/checkzhh-afk/sing-box-vps/releases/download/v0.8.1
curl -fsSLO "$base/sing-box-vps.sh" &&
curl -fsSLO "$base/SHA256SUMS" &&
sha256sum --check SHA256SUMS &&
sudo bash sing-box-vps.sh install
```

| 选项 | 用法 |
|---|---|
| `--host` | 指定给节点客户端使用的 IP 或域名，默认检测公网 IP |
| `--dual-stack` | 仅用于新装。要求同时检测到公网 IPv4 和 IPv6，IPv4 为主入口，不能与手动入口参数合用 |
| `--template enhanced` 或 `--template basic` | 新装默认增强版。重装和迁移保留所选模板，旧版无模板记录时用基础版 |
| `--secondary-host` | 可选第二节点地址（如 IPv6），同时生成双栈节点；传 `-` 可清除 |
| `--subscription-host` | 指定订阅域名或公网 IP，默认沿用节点地址 |
| `--protocols reality,hysteria2,anytls,tuic` | 自选协议，以逗号分隔 |
| `--name` | 自定义 Clash 节点名称前缀，默认使用主机名短前缀（最长 12 个字符；无有效字符时为 `VPS`） |
| `--reality-port`、`--hysteria2-port`、`--anytls-port`、`--tuic-port` | 自定义节点端口 |
| `--bbr` / `--no-bbr` | 默认在部署成功后启用 BBR + `fq`；`--no-bbr` 跳过设置并保留系统当前状态 |
| `--http` | 在可达端口托管 HTTP 订阅，默认 TCP 18080，也可用 `--subscription-port` 指定 |

默认端口如下。安装和配置更新会自动同步本机防火墙中的实际端口，包括自定义端口；删除协议、修改端口时清理本脚本创建的旧规则。

| 用途 | 默认入站端口 |
|---|---|
| VLESS + REALITY | TCP 14443 |
| Hysteria2 | UDP 14444 |
| AnyTLS | TCP 14445 |
| TUIC v5 | UDP 14446 |
| HTTPS 订阅 | TCP 443 |

自动识别已启用的 UFW、firewalld，或直接使用 iptables/ip6tables、nftables；仅放行所选协议及订阅端口，不关闭防火墙、不修改默认策略和 SSH 规则。UFW/firewalld 使用自身的持久配置，另有 systemd 启动任务在重启后同步规则。手动重载原生 nftables/iptables 规则后，可运行 `sudo sbv firewall` 重新同步。卸载只清理本脚本创建的规则，保留已有放行规则。

云平台安全组属于 VPS 系统之外的另一层。如果供应商默认允许这些端口，无需额外操作；如果云平台另行拦截，仍需在云控制台放行，脚本没有云账号权限。自动放行失败会显示原因和重试命令；不以添加规则成功代替外部连通性检查。UFW 和 firewalld 同时启用、其他管理程序不断重写规则、额外的 ingress/prerouting 过滤等特殊配置需要单独检查。

HTTPS 由 Caddy 通过 TCP 443 验证并续期。使用域名时，先把域名直接解析到这台 VPS。使用固定公网 IP 时，申请 Let’s Encrypt 短期 IP 证书。证书签发后运行 `sudo sbv status` 可检查下载和有效期。HTTP 模式传输包含节点凭据的 YAML，适合受控网络测试。请私下保存订阅链接和备份文件。 [Let’s Encrypt IP 证书](https://letsencrypt.org/2026/01/15/6day-and-ip-general-availability)

### 验收结果

`install` 检查服务状态、所需 TCP/UDP 监听、服务端配置、订阅文件和本机订阅响应。HTTPS 首次签发期间最多尝试 6 次。退出码 `0` 表示本机验收通过，`2` 也可能表示部署已保留但验收或防火墙同步未通过，请结合输出判断。证书就绪后运行 `sudo sbv status`，防火墙同步失败可运行 `sudo sbv firewall`。仍需在客户端网络上验证公网订阅及各协议转发。

## 在 Clash 中使用

复制安装完成后输出的 `/api/v1/client/subscribe?token=…&flag=meta` URL，粘贴到 Clash Verge Rev 的「订阅」或 Clash Meta 客户端的远程配置导入，然后启用。已有的 `/s/…/clash.yaml` 订阅也可以继续刷新。VPS 配置有变化时，点击「更新」，也可以在客户端设置定时刷新。 [Clash Verge Rev 订阅文档](https://www.clashverge.dev/guide/profile.html)

### Clash 策略组

- **节点选择**默认自动测速，每 180 秒检查 Google 204，容差 80 ms。故障转移按需每 120 秒检查 Cloudflare 204。双栈节点名附加 `-4`、`-6`，其他双入口用 `-1`、`-2`。
- **AI 服务**每 180 秒检查 ChatGPT 的公开 robots.txt，仅在主入口的协议中按顺序切换，不会退到第二入口或直连。检测只能说明该资源可达。Google 账号登录和 OAuth 相关主机也使用这个组，会影响其他使用相同登录域名的应用。
- **基础版**包含 11 个策略组和 3 个 MRS 规则集。**增强版**有 13 个策略组和 15 个规则集，增加 GitHub 和指定下载域名分流，并补充 AI、流媒体、Telegram、Apple 和 Microsoft 分类。两版都内置常用域名及 Telegram 网段。规则集首次加载需要能访问 GitHub 原始文件。
- 已有标准部署升级管理脚本后，可用 `sudo sbv configure --template enhanced` 或 `sudo sbv configure --template basic` 切换。切换可能重启服务，保留节点身份和原订阅链接。请在客户端刷新订阅。
- Claude、ChatGPT、Gemini、Meta AI、Muse 等已列出的域名和相关资源优先于广告规则，含共享验证域名。国产 AI 名单直连。YouTube、Netflix、Disney+、Spotify、Telegram 和 🐟 漏网之鱼默认跟随节点选择。🎯 国内站点默认直连。
- 海外默认 DoH 经故障转移组，内置海外 AI 名单的 DoH 经 AI 组。国内解析有两个 DoH 地址，覆盖节点域名引导、直连、.cn 和内置国产 AI。国内 IP 规则使用 `no-resolve`。规则集每 24 小时检查更新。
- Android Clash Meta 请导入完整远程配置并使用规则模式，检查客户端 DNS 覆写和绕过 VPN 的应用。策略只对经过内核并命中相应规则的流量生效。旧版内核若不支持 AnyTLS、MRS 或 DOMAIN-REGEX，请先更新客户端。

### 仅刷新订阅

已部署的机器下载新版 `sb.sh` 后可单独更新订阅，沿用原链接和节点身份，不改服务配置或重启进程。

```bash
sudo bash sb.sh sub update
sudo bash sb.sh sub check
```

`sub check` 对比当前脚本生成内容、订阅文件和本机 HTTP(S) 响应，不检查公网出口。`sub update` 会覆盖手动编辑的订阅，先在当前部署目录的 `public` 外保存上一份，校验失败自动恢复。需要撤回时运行 `sudo bash sb.sh sub rollback`。仅保留当前部署的一份备份，回滚到旧模板后检查会提示差异。仅刷新订阅不会替换已安装的管理命令，旧版 `sbv` 仍按原模板工作，后续重新配置前请升级管理脚本。

## 日常管理

运行 `sudo sbv` 打开中文菜单；root 用户直接输入 `sbv`。原命令 `sing-box-vps` 继续兼容，也可以直接执行以下命令。

| 命令 | 功能 |
|---|---|
| `sudo sbv show` | 查看订阅 URL、协议和端口 |
| `sudo sbv status` | 检查服务、监听端口、订阅响应和 HTTPS 证书 |
| `sudo sbv firewall` | 重新同步本机防火墙规则；失败时返回非零退出码 |
| `sudo sbv logs` | 查看两个服务的近期日志 |
| `sudo sbv configure --protocols reality,hysteria2,anytls,tuic` | 更新节点及订阅内容 |
| `sudo sbv bbr on` / `status` / `off` | 开启、查看或还原 BBR 与队列设置 |
| `sudo sbv backup /root/sing-box-vps-backup.json` | 备份节点身份、端口、证书和订阅令牌 |
| `sudo sbv rollback` | 恢复上一份可用配置，保留当前订阅令牌 |
| `sudo sbv rotate-subscription` | 换订阅令牌，旧链接立即失效 |
| `sudo sbv uninstall` | 备份后卸载受管服务 |

同一台 VPS 重跑安装会沿用原协议选择、凭据和链接，不会自动补装已排除的协议。默认会尝试开启 BBR + fq，使用 `--no-bbr` 可跳过；内核不支持 BBR 时会提示原因，已安装节点仍保留。换机时，把备份传到新 VPS，再使用 `sudo bash ./sing-box-vps.sh install --restore /root/sing-box-vps-backup.json --host 新VPS的公网IP`。如果原订阅使用域名，把域名指向新机后可继续使用旧链接。如果原订阅使用 IP，迁移后重新导入脚本输出的链接。

已有安装下载新版脚本后执行 `sudo bash sb.sh install`，即可更新 `sbv` 管理命令、同步受管服务与本机防火墙规则、检查并升级过时的受管程序（`sing-box` / `caddy`），并按默认设置尝试开启 BBR，同时保留现有节点和订阅。只更新程序、服务单元和管理命令时，可用新版 Release 的脚本执行 `sudo bash ./sing-box-vps.sh upgrade`。安装器锁定官方 sing-box 和 Caddy 的发行版本，并校验下载文件的 SHA-256。WARP 按域名分流作为后续功能。

## 构建和验证

执行 `python3 build.py`，生成 `dist/sing-box-vps.sh` 和 `dist/SHA256SUMS`。订阅测试覆盖官方内核加载配置、原链接读取新内容以及旧令牌失效。Linux CI 还会执行实际安装、重跑、改配置和客户端转发检查。防火墙测试在独立的网络及挂载命名空间内验证 UFW、firewalld、iptables（nft 与 legacy 后端）、原生 nftables 的 IPv4/IPv6 TCP/UDP 通信、重复同步、重载/启动规则恢复、修改端口及卸载清理。

### 上游版本更新

每周一 UTC 03:17 检查 sing-box 和 Caddy 的正式稳定版，只升级 `manager.py` 的 `VERSIONS` 锁定值。Caddy 使用官方校验清单：若清单提供 SHA-512，则先下载并验证发行包，再计算供安装器使用的 SHA-256。sing-box 未单独发布校验清单，使用官方 GitHub Release API 的资产 SHA-256。两种架构的资产和校验值都必须齐全。构建、Shell 语法、校验和、本地单测均通过后，才复用 `chore/bump-upstream-binaries` 分支创建或更新 PR；不自动合并，也不发布 Release。

- 在仓库 **Settings → Actions → General → Workflow permissions** 启用 **Allow GitHub Actions to create and approve pull requests**，并确认组织策略允许所需的 `contents: write` 和 `pull-requests: write`。更新分支需允许工作流推送及更新，不要在该分支手工提交；建议对 `main` 启用分支保护，要求 `linux` / `firewall` 通过和人工审核。
- 默认 `GITHUB_TOKEN` 推送不会自动触发其他 `push` 工作流，不要假定机器人 PR 上的检查已自动运行。检查 PR 是否需要人工批准运行；也可由维护者关闭后重新打开 PR 来触发 `pull_request`。如需自动触发，可配置仅限本仓库、具有 Contents 和 Pull requests 写权限的细粒度令牌为 Actions secret `UPSTREAM_PR_TOKEN`，不要写入仓库。不论如何触发，都要确认 `linux` / `firewall` 在 PR 最新提交上通过后再人工合并。
- 工作流进入默认分支后，可在 Actions 手动运行并保留 `dry_run: true`；也可在本地执行 `python3 .github/scripts/update_upstream.py --dry-run`。预演会检查版本和可用的校验信息，但不写文件、不推送、不创建 PR。未发现更新时不创建 PR。
- 本地运行 `python3 -m unittest discover -s tests -v`。若设置 `SB_VPS_TEST_TOOLS` 使用真实内核，可把 `GeoSite.dat` 和按生成配置下载的 `.mrs` 规则文件（位于 `ruleset/` 目录）放在 Mihomo 二进制旁，供配置加载测试使用。
