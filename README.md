# 家宽 / 静态住宅 / 代理 IP 质量多源体检指南（通用版）

> **适用人群**：准备购买、更换或核验“家宽 / 静态住宅 / 双 ISP / 独享落地 IP”（用于访问 Claude、ChatGPT、跨境业务等风控较严场景）的普通用户，以及可直接接管执行只读体检的 **AI Agent**。  
> **核心理念**：**永远不要凭单一检测站的“一个总分”下结论。** 在决定买、留还是退之前，先分清三种完全不同的结果：**“这家库今天没查到记录”**、**“这次查询失败/受限”**、**“这条地址近期有明确举报”**——再把黑名单、代理识别库、公网扫描观测、归属与路由线索、以及日常实测延迟/掉线表现放一起综合判断。

---

## 一、先避坑：为什么单一检测站的分经常“骗人”？

很多朋友花钱买了“静态住宅 / 家宽 IP”，一去某个热门检测站查只有 50 多分、还标着“有滥用记录”，反倒是机房 VPS 测出 70～80 分，顿时怀疑自己踩雷。实战中最常见的 **5 个判断误区** 如下：

1. **网段缓存连坐（查你却返回邻居的旧快照）**  
   部分聚合检测站（例如 `ip.net.coffee`）按 CIDR 网段缓存结果，周期可长达 365 天。你查自己的 IP，后台返回的可能其实是同网段另一个代表 IP 的历史记录。
2. **机房 IP“分看似好看，却亮了 VPN / 机房红灯”**  
   有些 VPS 机房 IP 在某欺诈库里 Fraud Score 是 `0/100`，看着很漂亮，但往下翻一行标签却写着 **`Anonymizing VPN: Yes`** 或 **`hosting: true / proxy: true`**。此外，**信任分（越高越好）与欺诈/风险分（越高越危险）含义正好相反，绝不能混在一起直接平均。**
3. **正常家庭宽带也可能命中 Spamhaus PBL（千万别误判退货！）**  
   Spamhaus 的 **PBL（Policy Block List）** 列出的是运营商按策略**不建议直接对外发电子邮件（SMTP）**的普通宽带地址段。**纯正的家庭宽带（如美国家宽）命中 PBL（返回码 `127.0.0.10` 或 `127.0.0.11`）完全正常**，只代表邮件投递策略，绝不代表它被拉黑或有滥用前科，不能单凭这一项就降级或退货。
4. **用公共 DNS / 本机透明代理查 DNSBL 极易“假命中”或“假干净”**  
   - **假命中**：开着 Clash / Mihomo 等带 Fake-IP（`198.18.0.0/16`）的代理软件时，直接用系统 DNS 查黑名单，经常把 `198.18.x.x` 假地址当成“黑名单命中”。
   - **假干净**：改走 Google Public DNS（`dns.google` / `8.8.8.8`）或 Cloudflare（`1.1.1.1`）等开放公共解析器查 Spamhaus 等 DNSBL 时，名单方会限流或拒答（例如 Spamhaus 会返回专用错误码 `127.255.255.254/.255`，**甚至可能直接返回看似“未列入”的 `NXDOMAIN`**）！因此传统黑名单最稳妥的做法是走**官方人工查询页**或获准的专用查询渠道。
5. **“公开库标着 ISP”不等于“真物理民宅独享”**  
   市面上不少“静态住宅 / 双 ISP”产品实质是租用老牌 ISP 地址段托管在机房服务器上售卖。公开的 WHOIS、BGP、PTR 只能提供归属和广播线索，**并不能单独证明设备装在居民家中，也不能证明卖家承诺的“独享”已兑现**。

---

## 二、先分清两类入口，再深挖常用的 `ip.net.coffee/claude/`

### 0. 动手前先选对入口（隐私与暴露边界）
- **入口 A：查卖家给的指定 IP（推荐新买验货首选）**  
  查询指定 IP 时，所选数据商会收到待查地址，也能看到本次请求的出口。使用本文的 Python 脚本不会启动浏览器的 WebRTC 检测。手动打开网页时，页面还能获得哪些浏览器信息，取决于其实现。
- **入口 B：运行浏览器实时出口检测页（如 `ip.net.coffee/claude/`）**  
  只有当你想确认“自己浏览器当前到底从哪条线出去、有没有 DNS/WebRTC 泄露”时才需要打开。这类网页会从你的浏览器同时请求多个检测端点，**不同端点可能各自看到你本次连接的出口地址**。

> **单次浏览器检测的覆盖边界**：  
> - 浏览器访问 `claude.ai/cdn-cgi/trace` 成功，只说明**这一次浏览器到 Cloudflare 边缘节点的出口**，不能直接推及桌面客户端（如 Claude Desktop / CLI）的所有连接；  
> - DNS / WebRTC 项只反映**本次浏览器到该站检测服务器**的结果：显示两个不同地址，不能直接断言目标平台后台已同时收到两者；只显示一个，也不能保证其他程序不会泄露；  
> - Claude 官方支持与受限地区以 Anthropic 当期公布为准：[Anthropic Supported Countries & Regions](https://www.anthropic.com/legal/supported-regions)。

---

### 1. 国内常用的 `ip.net.coffee/claude/` 到底怎么测？（基于 2026-12-04 实测拆解）

以下观察基于 `2026-12-04` 对其公开前端脚本（`/claude/claude-page.js?v=20260916a`）与公开接口 `/api/iprisk/<IP>` 的只读核查（注：第三方页面随时可能改版或返回 `403`，以下仅记录该日期版本所见行为）：

- **三路分流检测**：页面并行请求国内 IP 检测源（`ip138` / `ip.cn`）、Cloudflare 边缘（`1.1.1.1/cdn-cgi/trace`）和 Claude 边缘（`claude.ai/cdn-cgi/trace`），便于快速发现分流错位。
- **Trust Score（信任分）与安全标签**：前端请求 `/api/iprisk/<IP>`，返回字段结构与 `ipapi.is` 体系对应（`is_datacenter`、`is_vpn`、`is_proxy`、`is_tor`、`is_crawler`、`is_abuser`、`abuser_score`、`company_type`、`rpki_status` 等），并换算为 `0–100` 分；若命中其内置受限国家代码表则强制显示 0 分。
- **泄露与环境检查**：通过自建权威子域（`*.d.ip.net.coffee`）观测递归 DNS 出口，通过 Google / Cloudflare STUN 测试浏览器 WebRTC UDP 出口，并核对本地时区与语言设置。
- **本地历史与静默会话上报（提前知情）**：  
  该页同时存在两套不同机制：
  1. 网页展示的“历史记录”保存在用户浏览器本地 `localStorage`（键名 `claude_ip_history`，最多保留 6 条）；
  2. 在主流程渲染完成后（`claude-page.js?v=20260916a` 的 `main()` 末尾），页面还会静默发起一次 `POST /api/session`，脱敏示意请求体如下：
     ```json
     { "claude_ip": "203.0.113.10", "cf_ip": "198.51.100.20", "cn_ip": "192.0.2.30" }
     ```
     *(源码注释说明用途为分享/统计分析；但**服务器实际如何处理及留存多久，公开前端未披露，属于未知项**。如介意关联上报，请知悉后再决定是否运行该页。)*

### 2. 使用该站最容易踩的 4 个盲区
1. **盲区一（最关键）：按 CIDR 缓存代表 IP，最长标注 365 天**  
   `claude-page.js?v=20260916a` 注释写明：`Trust Score — from backend (computed per CIDR, cached 365 days)`。  
   `2026-12-04` 实测同一 `/24` 内的两个不同地址时，后端 `/api/iprisk/<IP>` 均返回了同一个代表地址的缓存快照；以全球公开 DNS `1.1.1.1` 为例，当次返回如下（`2026-12-04T13:11:19Z`，后续结果可能随缓存或接口变动而变化）：
   ```json
   // 请求 /api/iprisk/1.1.1.1 时，返回的是同段另一代表 IP：
   { "ip": "1.1.1.2", "cidr": "1.1.1.0/24", "is_abuser": true, "trust_score": 41 }
   ```
   *(若在文档其他处举假想地址演示，如 `203.0.113.10`，属于 RFC 5737 文档保留段脱敏示意，非真实公网主机。)*
   - **严谨判读**：注释写的是“per CIDR”，并不保证全网所有 IPv4 一律固定按 `/24` 切分；正确的核对姿势是打开 `https://ip.net.coffee/api/iprisk/<待查IP>`，**只要返回的 `"ip"` 字段不等于你的待查 IP，就先舍弃这一个分数；只有其余独立证据也不足以判断时，再用“暂不评级”**。
   - 另外，缓存周期长意味着“旧脏段洗白”或“旧好段近期变烂”都可能滞后。
2. **盲区二：容易出现“机房 VPS 分数高于住宅代理”的倒挂**  
   如果某机房段碰巧缓存了一个 `is_abuser: false` 且 `rpki_status: valid` 的代表 IP，分值可能落在 75 分左右；而静态住宅段若抽中 `is_abuser: true` 或 `rpki_status: notfound` 的邻居，分值就可能压到 50 多分。**绝不能单凭这个分差就把高风控账号切回普通机房 VPS。**
3. **盲区三：覆盖不到公网端口观测**  
   部分商业静态代理在出口上开放代理服务端口并已被 Shodan 观测到，但在该站卡片里仍可能显示“代理 (Proxy): 未检测到”。
4. **盲区四：第三方聚合参考 ≠ 目标平台官方风控**  
   公开聚合分不能等同于 Anthropic 等平台的实时风控策略，更无法换算为具体的封号概率。

### 3. 正确使用方式
- **适合用它做的**：快速自查浏览器当次三路分流、DNS 递归出口、WebRTC 浏览器侧出口与时区/语言提醒；
- **不能单信、必须交叉核验的**：`Trust Score` 与 `滥用记录` 标签——先查返回 `"ip"` 是否匹配，再按第三章多源核查。

---

## 三、多源体检维度、数据源清单与“证明力边界”

> **通用约定**：  
> - 下文 `<TARGET_IP>` 代表待测公网 IPv4，`<REV_IP>` 代表其倒序（如脱敏示意地址 `203.0.113.10` 倒序为 `10.113.0.203`）。  
> - **每一项数据源都必须分清“能证明到哪一步”**，避免把“本库没查到”或“查失败了”当成“绝对干净”。

> **💡 不懂代码 / 不跑脚本？普通读者可“先用三个网页初筛”**：  
> 无需逐个点开下文带 `.json` 的程序接口，先在浏览器依次查看这三处：① `https://check.spamhaus.org/`（看名单类型：命中 SBL/CSS/XBL 属高危，仅命中 PBL 属正常家宽邮件策略可忽略）→ ② `https://scamalytics.com/ip/<TARGET_IP>`（看风险标签并必读正文说明，区分本 IP 实测异常与按机构均值继承）→ ③ `https://www.abuseipdb.com/check/<TARGET_IP>`（看近 90 天举报记录）。  
> - 若三处均未发现问题，严谨结论为**“这三处暂未发现明显异常”**（足以做买前/刚到手时的快速初筛；第四章 A 级还涉及地址归属、其他独立来源，晚高峰延迟与掉线则留到实际使用时观察）。  
> - 若想请网页版聊天 AI 帮忙参谋又有隐私顾虑，可用“地址 A”代称，只把这三处的结论与查询日期发给 AI 即可做初步解读。

### 维度 1：传统 DNSBL 黑名单（首选官方人工页，区分邮件策略与真实滥用）

> ⚠️ **为什么不再推荐脚本默认走 Google DoH 批量查黑名单？**  
> 1) Spamhaus、Barracuda 等名单方对 Google Public DNS / Cloudflare 等开放公共解析器有限流与拒绝策略（例如 Spamhaus 明确定义 `127.255.255.254/.255` 为公共解析器受限/查询过量错误码，**甚至可能静默返回看似未列入的 `NXDOMAIN`**）；  
> 2) 原 `cbl.abuseat.org` 已于 2021 年 1 月正式退役并入 Spamhaus XBL（而 ZEN 已包含 XBL），不能再重复计作“独立黑名单”。

**推荐查验方式（官方人工查询页，最准确）**：
| 名单方 | 官方人工查询页 | 结果如何正确判读（证明力边界） |
| :--- | :--- | :--- |
| **Spamhaus（核心）** | `https://check.spamhaus.org/` | **必须区分具体列表**：<br>• 命中 **SBL / CSS / XBL**（`127.0.0.2–.4`、`.9`）：代表明确的垃圾邮件源、僵尸网络或被攻陷主机，属**真实高危信号**；<br>• 仅命中 **PBL**（`127.0.0.10` / `127.0.0.11`）：普通家用宽带按策略禁止直发 SMTP 邮件，**完全正常，绝不据此降级或退货！** |
| **Barracuda** | `https://www.barracudacentral.org/lookups` | 重点看是否近期有垃圾邮件/恶意投递记录 |
| **SpamCop** | `https://www.spamcop.net/bl.shtml` | 偏重近期短期垃圾邮件举报 |
| **DroneBL** | `https://dronebl.org/lookup` | 偏重肉鸡、开放代理、恶意扫描节点 |

*(补充：若你有自建无转发的本地递归 DNS 解析器或 Spamhaus DQS 授权 Key，方可自动化查询，并严格校验该名单公布的有效返回码。)*

---

### 维度 2：恶意扫描与滥用行为记录库（公开只读 HTTPS API）

| 数据源 | 公开查询地址 | 重点字段 | 证明力边界（能证明到哪一步） |
| :--- | :--- | :--- | :--- |
| **StopForumSpam** | `https://api.stopforumspam.org/api?ip=<TARGET_IP>&json` | `ip.appears`、`ip.frequency` | `0` 只代表**该库当次未见论坛垃圾注册举报**；若有记录，须看最近出现日期与频次 |
| **AlienVault OTX** | `https://otx.alienvault.com/api/v1/indicators/IPv4/<TARGET_IP>/general` | `pulse_info.count`、`reputation` | `0` 只代表**该社区威胁库未见公开脉冲**；同一条上游举报若被多家转引，**只算一条证据** |
| **GreyNoise Community** | `https://api.greynoise.io/v3/community/<TARGET_IP>` | `HTTP 404` 或 `200`（`classification` / `noise` / `riot`） | `404` 只代表**该库当次未收录此地址的互联网扫描噪声记录**，不等于“全网绝对清白”；若为 `200` 且 `classification=malicious`，须结合最后观测时间判断是否近期行为 |

---

### 维度 3：代理 / VPN / 机房 / 风险属性交叉核验

#### A. 公开只读 HTTPS 接口（脚本可直接采集）
| 数据源 | 公开查询地址 | 重点字段 | 证明力边界与使用条件 |
| :--- | :--- | :--- | :--- |
| **proxycheck.io (v2)** | `https://proxycheck.io/v2/<TARGET_IP>?vpn=1&asn=1&risk=1&port=1&seen=1` | `proxy`、`type`、`risk`、`devices.address`、`devices.subnet` | `devices.subnet` 是官方 v2 文档定义的**网段内联网设备数量估算**，可作共享拥挤度线索，但**并未逐台判定异常，也无法回答单 IP 有多少人共用** |
| **ipquery.io** | `https://api.ipquery.io/<TARGET_IP>` | `risk.is_proxy`、`is_vpn`、`is_datacenter`、`risk_score` | 风险模型对部分邻段较敏感，需与其他库交叉对照 |
| **ipinfo.io** | `https://ipinfo.io/<TARGET_IP>/json` | 地区、`org`、`hostname` | 基础地理与 ASN 参考；免费匿名版不含隐私/代理详细标记 |
| **ipapi.is** | `https://api.ipapi.is/?q=<TARGET_IP>` | 基础地理、`asn`、`company` | **免费匿名权限不返回完整风险字段**（如 `is_abuser` / `is_proxy`）；匿名采集时须注明“当前权限未提供”，不得读成“无风险” |
| **ip.net.coffee**（可选聚合参考，脚本默认跳过） | `https://ip.net.coffee/api/iprisk/<TARGET_IP>` | `ip`、`cidr`、`trust_score`、`is_abuser`、`rpki_status` | 非官方公开稳定 API（可能遇 `403`/改版），脚本默认跳过，需显式 `--include-net-coffee` 开启；**首要核对返回 `ip` 是否等于 `<TARGET_IP>`**，不符则先舍弃该站评分 |

#### B. 仅限人工浏览器查验或官方授权 API（脚本默认跳过，严禁违规抓取或绕过验证）
| 数据源 | 人工查询入口 | 说明与原因 |
| :--- | :--- | :--- |
| **Scamalytics** | `https://scamalytics.com/ip/<TARGET_IP>` | **条款禁止未经书面同意的自动化抓取**，请人类直接在浏览器查看（或申请官方付费 API）。看分时**必读正文说明**：区分“本 IP 实测欺诈”与“未见本 IP 流量，按所属机构均值继承” |
| **AbuseIPDB** | `https://www.abuseipdb.com/check/<TARGET_IP>` | 需登录/Key 或验证；看近 90 天举报时间线、举报类型与独立举报者数 |
| **Spur.us** | `https://spur.us/context/<TARGET_IP>` | 需登录/验证；业内极硬核的住宅代理与匿名化隧道标签库 |
| **IPQualityScore (IPQS)** | `https://www.ipqualityscore.com/free-ip-lookup-proxy-vpn-test` | 含人机验证/限额；高灵敏度反欺诈参考 |
| **ip-api.com** | `http://ip-api.com/json/<TARGET_IP>` | 免费版**仅明文 HTTP 且限非商业使用**，故默认采集脚本跳过；个人非商业可按需手动查 |
| **Ping0 / IPPure** | `https://ping0.cc/ip/<TARGET_IP>`、`https://ippure.com/` | 中文圈常用辅助参考（注意交叉核验，勿单信单一分数） |

---

### 维度 4：公网端口与服务观测（Shodan InternetDB）

| 数据源 | 公开查询地址 | 重点字段 | 证明力边界与使用条件 |
| :--- | :--- | :--- | :--- |
| **Shodan InternetDB** | `https://internetdb.shodan.io/<TARGET_IP>` | `ports`、`tags`、`hostnames`、`vulns` | 免费接口限**非商业用途**；数据大约**每周更新**，查到的是历史扫描观测。<br>• 确认为接口标准无记录 JSON 答复的 `HTTP 404` 应记为 **“库内暂无资料”**，保持中性，不单独作为 A 级加分项（若收到普通 HTML 404 报错页则记“未知”）；<br>• 查到 `8080` 等端口只能写“曾观测到该端口”，**单凭端口号不能认定是免认证代理**（例如住户在家自建网页服务也会留开放端口）；<br>• 即使出现 `proxy` 标签，也应把**标签、端口、是否对陌生人开放**分开记录：如果你买的本就是商业静态代理，出口监听代理商端口出现 `proxy` 标签与商品形态一致，但是否符合你的风控容忍度需单独权衡 |

---

### 维度 5：归属、路由与反向解析线索 + 日常实测质量

| 核查项 | 公开查询地址 | 重点看什么 | 证明力边界 |
| :--- | :--- | :--- | :--- |
| **RIPEstat 实时路由** | `https://stat.ripe.net/data/network-info/data.json?resource=<TARGET_IP>` | 当前实际宣告的 `asns` 与 `prefix` | 说明“当前谁在 BGP 上广播这段地址” |
| **RIPEstat WHOIS** | `https://stat.ripe.net/data/whois/data.json?resource=<TARGET_IP>` | 地址范围（`NetRange` / `inetnum`）、登记机构（`OrgName` / `org-name` / `org` / `owner`）、创建日期（`RegDate` / `created`）与最后修改日期（`Updated` / `last-modified`）、专用投诉邮箱（`OrgAbuseEmail` / `abuse-mailbox`） | 说明“地址块登记在谁名下”（注：记录日期不能用来推算具体住户装宽带的年限；来源仅给机构代号或未附投诉邮箱时照实记录） |
| **RIPEstat 路由史** | `https://stat.ripe.net/data/routing-history/data.json?resource=<TARGET_IP>&starttime=2024-01-01T00:00:00` | 是否近期才从大段切出小前缀、或频繁更换宣告 ASN | 仅提供地址段流转线索；**若接口报错（如 HTTP 503）绝不可读成“一直没换过线路”** |
| **反向解析 PTR（DoH）** | `https://dns.google/resolve?name=<REV_IP>.in-addr.arpa&type=PTR` | 反向域名格式（居民宽带样式 vs 云机房 `cloud/vps` vs 无 PTR） | 仅作辅助名称线索；`Status=3 (NXDOMAIN)` 或 `Status=0` 无 Answer 表示“无反向名称”，`Status=2/5` 为查询失败 |
| **RPKI 状态** | 见路由/风险库 `rpki_status` | `valid` / `notfound` / `invalid` | `notfound` 仅表示“暂无覆盖该路由的 ROA 授权记录”，本身不直接等于欺诈 |
| **日常实测质量（必补！）** | 自己实测（如日常晚高峰使用 + 机内测速） | 高峰时段延迟、丢包率、掉线次数、真实访问目标网站是否频繁弹人机验证 | **以上公开库衡量的只是“信誉线索”，真实可用性必须结合线路稳定性与业务实测！** |

> **关于“真家宽 / 独享”的举证底线**：以上所有公开数据库都**只能说明“哪些资料显示 ISP/住宅属性、路由是否近期换手”**，无法单独证明设备物理装在住户家中、也无法证明卖家承诺的“独享”已兑现。独享与物理接入情况应记为**“待结合商家交付说明/合同与实测表现核验”**。

---

## 四、如何看懂结果：五档实操验收参考表

> **重要声明**：下表是基于**公开信誉线索 + 自身业务实测**的决策参考，**不能换算为某账号被封的具体概率**。在套用下表前，请确认你查的是**有效结果**（已排除查询失败、公共解析器限流与邻居缓存错配）。

| 评级 | 典型画像（满足主要线索） | 建议决策 |
| :---: | :--- | :--- |
| **暂不评级**<br>*(资料不足)* | 多家核心数据源查询失败/限流/403，或有效独立证据不足以交叉核验（注：仅单一聚合站返回代表 IP 不符时，先舍弃该站评分；若其余独立证据仍不足，则判暂不评级）。 | **先不要据此掏钱或退货！** 换用官方人工页补查关键项后再作决定。 |
| **A 级**<br>*(优选线索)* | 官网核查无 SBL/CSS/XBL 等真实滥用命中（注：仅命中 PBL 属正常家宽策略，不扣分）；恶意库未见近期记录；主流库均未标机房/VPN/Proxy；Shodan 未观测到开放代理端口及 `proxy` 标签；归属与路由线索合理，且日常晚高峰延迟/稳定性良好。 | **很理想**，放心长期固定使用，切勿为了刷某单站高分频繁更换。 |
| **B 级**<br>*(可用，有已知妥协)* | 核查未见本 IP 近期恶意记录，非云机房、不亮 VPN 红灯，但存在商业静态代理常见妥协：例如同网段邻居活跃度高/被连坐扣分、或因本身是静态代理而在 Shodan 观测到代理端口/`proxy` 标签。 | **日常可用，通常优于普通机房 VPS**。若已有账号靠它长期稳跑且不频繁弹盾、价格可接受，不必盲换；若月费偏贵或准备升级高敏业务，到期前再物色 A 级替代品。 |
| **C 级**<br>*(谨慎)* | 在 `proxycheck` / `Scamalytics` 等主流库中被标为 `Hosting` 或 `Anonymizing VPN: Yes`，或多家可靠源同时给出明显高风险线索，或实测频繁弹验证/晚高峰严重掉线。 | **不建议作为高风控主力账号出口**；仅适合做中转跳板或普通浏览。 |
| **D 级**<br>*(建议放弃/更换)* | 官方黑名单命中 SBL/CSS/XBL 等真实恶意列表，或 GreyNoise / StopForumSpam / OTX / AbuseIPDB 存在**近期可核对的明确恶意举报**（确认指向本 IP 而非邻居缓存、且已核对日期与出处）。 | **在退款/换 IP 窗口内及时退换**，不要拿主力账号试错。 |

### 买新家宽 / 换出口 IP 的 3 条保命原则
1. **先验货、再上主力号**：新买一律先月付试水，第一时间核对退款/换 IP 窗口并完成多源体检与高峰期连线测试，别一上来锁死季付/年付。
2. **账号稳着的时候，别为了“刷检测站高分”瞎换 IP**：高风控平台极其看重长期固定的合理出口，频繁跨地区、跨运营商切 IP 往往比继续用稳定老出口更容易触发异常审核。
3. **同价位比质变，别比换汤不换药**：真要花钱升级，优先挑公网不暴露代理端口、邻段口碑稳、线路配合自己中转延迟低且支持验货退换的方案。

---

## 五、给 AI Agent 的标准执行指令（可直接复制投喂）

把下面这段模板连同本文档一起发给具备联网请求或本地终端能力的 AI Agent（替换 `<TARGET_IP>`，如需与旧线路对比可填 `<COMPARE_IP>`；若使用无外部接口直连权限的网页版聊天 AI，可先在本地运行第六章脚本把输出 JSON 贴给它解读，哪项查不了就标哪项“未核验”）：

```markdown
请你严格按照《家宽与代理IP质量多源体检指南（通用版）》执行只读 IP 体检任务：

- 待测目标 IP：<TARGET_IP>
- （可选）横向对比 IP：<COMPARE_IP>

【执行与合规要求】
1. 输入校验：先校验目标地址为合法的公网 IPv4；若是私网、保留地址（如 RFC 5737 示例段）、拼写错误或暂不支持的 IPv6，立即提示并停止联网查询。
2. 逐项按实际权限查询公开只读 HTTPS 接口（若用户未一并附上指南全文，请先提醒补发或直接按本条要求请求；禁止凭记忆编造，遇 403/429/超时/权限受限直接跳过并如实标记“未核验”）：
   - 行为/滥用库：StopForumSpam、AlienVault OTX、GreyNoise Community。
   - 代理/风险/地理库：proxycheck.io (v2，请求须带 `?vpn=1&asn=1&risk=1&port=1&seen=1` 以开启默认关闭的 VPN、ASN/地理与风险分附加项；`port`/`seen` 需有相应观测才返回值)、ipquery.io、ipinfo.io、ipapi.is（注明匿名版缺少完整风险字段）；仅在用户明确要求时才查询可选第三方 ip.net.coffee (`/api/iprisk/<IP>`)。
   - 公网扫描观测：Shodan InternetDB（注明非商业用途、约每周更新）。
   - 归属与路由线索：RIPEstat (`network-info`、`whois`、`routing-history` 自 2024 年起) 及 Google DoH PTR 反向解析。
3. 严守合规与防误判红线：
   - 严禁自动抓取 Scamalytics 网页（其条款禁止未经授权自动抓取）；严禁尝试绕过任何网站的 CAPTCHA、Cloudflare 盾或登录墙（如 AbuseIPDB、Spur、IPQS）。这些站点一律保留链接交给用户人工查看。
   - 严禁默认将“经 Google/Cloudflare 公共 DoH 查询 Spamhaus 等 DNSBL 得到的 NXDOMAIN”当作可靠无黑名单证明；DNSBL 结论须提示用户前往官方查询页（如 check.spamhaus.org）核对，并明确区分 Spamhaus PBL（正常家宽邮件策略，不扣分）与 SBL/CSS/XBL（真实滥用）。
   - 严禁修改用户本机代理、系统 DNS 或任何配置文件。
4. 严格区分结果状态与证明力边界：
   - 每项必须写清三态之一：① 明确命中/检出、② 该库当次未见记录、③ 查询失败/权限不足/未核验，并附查询时间（UTC）。
   - 若查询了 `ip.net.coffee`，必须先核对返回 JSON 中的 `ip` 字段是否有效且等于 `<TARGET_IP>`；缺少 `ip` 记“资料缺失”，若为另一有效地址则先舍弃该站评分（其余独立证据仍不足时再判“暂不评级”）。
   - 绝不把 `proxycheck` 的 `devices.subnet` 误称作“异常设备数”；绝不把单凭公开库资料得出的 ISP 属性直接断言为“已证实物理民宅独享”；绝不将信任分与风险分直接平均；绝不估算具体封号概率。
5. 交付格式（用通俗中文输出）：
   - 先给出一句话总结与参考评级（A / B / C / D / 暂不评级）；
   - 给出一张多源实测结果对照表（如有 `<COMPARE_IP>` 则左右并排对比），每项标清实际状态与查询结果；
   - 分点写清：① 实测亮点、② 真实短板与待核实项（含物理接入/独享声明/日常延迟稳定度）、③ 未核验及需用户手工查验的官方链接清单（Spamhaus、Scamalytics、AbuseIPDB、Spur、IPQS）、④ 结合用户当前预算与场景的务实建议。
```

---

## 六、附：一键采集参考脚本（Python 标准库，含离线自检）

> 本仓库根目录已同步提供可直接运行的独立脚本 [ip_check.py](./ip_check.py)（与下方代码块完全一致），无需手工复制。

> **设计说明**：
> - 仅使用 Python 3.8+ 标准库，默认发出 **12 次合规、免 Key、HTTPS** 公开只读请求（已移除违背条款的 Scamalytics 网页抓取，默认跳过明文 HTTP 的 `ip-api.com`，默认跳过 `ip.net.coffee` 需 `--include-net-coffee` 显式开启，默认不跑公共 DoH DNSBL，且已从实验 DNSBL 中移除 Spamhaus）；
> - 每一项结果均包含 `ok`（请求是否成功）、`status`（HTTP 状态码）与 `checked_at_utc`（UTC 查询时间）。其中 Shodan、GreyNoise 和 Net.Coffee 会对缺少关键数据的答复或非标准 404 作专门标记；其他来源请查看实际返回字段——即使显示请求成功，举报数或登记资料为空时，仍应记为“资料不足”，只有来源明确给出有效的零记录结果，才写“该库当次未见记录”；
> - 内置 `--self-test` 离线单元测试（动态统计断言数），一键验证空答复、普通 HTML 404、有效无记录 404、明确命中、多地区 WHOIS 字段保留、各家实验黑名单有效码与未知码分流、Spamhaus 空答复与未定义码拒收、PBL 邮件策略、默认模式 0 次请求 Net.Coffee、开启开关后 1 次请求及非法地址拦截。

```python
#!/usr/bin/env python3
"""多源公开 IP 信誉线索只读体检采集脚本（仅使用 Python 标准库，v2.2）

用法:
  python ip_check.py <公网IPv4> [对比IPv4 ...]
  python ip_check.py --self-test                    # 运行离线自检（不联网）
  python ip_check.py --include-net-coffee <IP>      # 显式附加第三方 ip.net.coffee 聚合接口（默认跳过）
  python ip_check.py --with-experimental-dnsbl <IP> # 附加实验性 DoH DNSBL（默认关闭，不含 Spamhaus）
  python ip_check.py --include-http-ipapi <IP>      # 附加明文 HTTP ip-api.com（限个人非商业）
"""
import argparse
import datetime
import ipaddress
import json
import sys
import urllib.error
import urllib.request

UA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) IPReputationAudit/2.2"

# 实验性 DoH DNSBL（默认关闭）：
# - 已移除 2021 年退役的 cbl.abuseat.org
# - 已移除 zen.spamhaus.org（Spamhaus 官方禁公共解析器，请使用 https://check.spamhaus.org/ 人工查验）
EXPERIMENTAL_DNSBL_ZONES = [
    "b.barracudacentral.org",
    "bl.spamcop.net",
    "dnsbl.dronebl.org",
    "psbl.surriel.com",
    "dnsbl-1.uceprotect.net",
    "all.s5h.net",
]
# DroneBL 官方类别表（https://www.dronebl.org/classes）：1 为测试类不计入，255 为未分类威胁需保留
DRONEBL_LISTING_CODES = {
    f"127.0.0.{c}" for c in (2, 3, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 255)
}
EXPERIMENTAL_DNSBL_VALID_CODES = {
    "b.barracudacentral.org": {"127.0.0.2"},
    "bl.spamcop.net": {"127.0.0.2"},
    "dnsbl.dronebl.org": DRONEBL_LISTING_CODES,
    "psbl.surriel.com": {"127.0.0.2"},
    "dnsbl-1.uceprotect.net": {"127.0.0.2"},
    "all.s5h.net": {"127.0.0.2"},
}
# 兼容五大 RIR（ARIN/RIPE/APNIC/LACNIC/AFRINIC）的大小写字段，省略可能夹带维护者邮箱的历史 changed 字段
WHOIS_KEEP_KEYS_LOWER = {
    "netrange", "inetnum", "cidr", "netname",
    "organization", "orgname", "org", "org-name", "owner", "ownerid",
    "descr", "country",
    "regdate", "updated", "created", "last-modified",
    "orgabuseemail", "abuse-mailbox",
}

FAKE_IP_NET = ipaddress.IPv4Network("198.18.0.0/15")
LOOPBACK_NET = ipaddress.IPv4Network("127.0.0.0/8")
SPAMHAUS_LISTING_CODES = {
    "127.0.0.2": "SBL",
    "127.0.0.3": "CSS",
    "127.0.0.4": "XBL",
    "127.0.0.9": "DROP_SBL",
}
SPAMHAUS_PBL_CODES = {"127.0.0.10", "127.0.0.11"}
SPAMHAUS_ERROR_CODES = {
    "127.255.255.252": "typing_error_in_dnsbl_name",
    "127.255.255.254": "public_resolver_blocked",
    "127.255.255.255": "excessive_queries_rate_limited",
}


def utc_now() -> str:
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def validate_public_ipv4(raw: str):
    """校验是否为可联网查询的公网 IPv4 地址。"""
    try:
        addr = ipaddress.ip_address(raw.strip())
    except ValueError:
        return None, "invalid_ip_format"
    if isinstance(addr, ipaddress.IPv6Address):
        return None, "ipv6_not_supported_yet"
    if not addr.is_global or addr.is_multicast:
        # 拦截私网、回环、链路本地、组播、RFC 5737 文档保留段（如 203.0.113.0/24）等
        return None, "non_public_or_reserved_ipv4"
    return str(addr), None


def fetch_json(url: str, headers=None, timeout: int = 12):
    ts = utc_now()
    hdrs = {"User-Agent": UA, "Accept": "application/json, text/plain, */*"}
    if headers:
        hdrs.update(headers)
    req = urllib.request.Request(url, headers=hdrs)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            body = r.read().decode("utf-8", errors="replace")
            ct = r.headers.get("Content-Type", "")
            try:
                return {"ok": True, "status": r.status, "content_type": ct, "checked_at_utc": ts, "data": json.loads(body)}
            except json.JSONDecodeError:
                return {
                    "ok": False,
                    "status": r.status,
                    "content_type": ct,
                    "checked_at_utc": ts,
                    "error": "invalid_json",
                    "raw_snippet": body[:200],
                }
    except urllib.error.HTTPError as e:
        ct = e.headers.get("Content-Type", "") if e.headers else ""
        err_body = ""
        err_json = None
        try:
            err_body = e.read().decode("utf-8", errors="replace")
            err_json = json.loads(err_body)
        except Exception:
            pass
        return {
            "ok": False,
            "status": e.code,
            "content_type": ct,
            "checked_at_utc": ts,
            "error": f"HTTP {e.code}",
            "error_body_json": err_json,
            "raw_snippet": err_body[:200],
        }
    except Exception as e:
        return {"ok": False, "status": None, "checked_at_utc": ts, "error": f"{type(e).__name__}: {e}"}


def classify_doh_ptr(resp: dict) -> dict:
    """将 Google DoH PTR 查询结果分类为明确状态，绝不把失败误判为无记录。"""
    ts = resp.get("checked_at_utc") or utc_now()
    if not resp.get("ok") or not isinstance(resp.get("data"), dict):
        return {"ok": False, "state": "query_failed", "status": resp.get("status"), "error": resp.get("error"), "checked_at_utc": ts}
    data = resp["data"]
    rcode = data.get("Status")
    if rcode is None:
        return {"ok": False, "state": "invalid_response", "rcode": None, "checked_at_utc": ts}
    if rcode == 2:
        return {"ok": False, "state": "servfail_unknown", "rcode": 2, "checked_at_utc": ts}
    if rcode == 5:
        return {"ok": False, "state": "refused_unknown", "rcode": 5, "checked_at_utc": ts}
    if rcode == 3:
        return {"ok": True, "state": "no_ptr", "rcode": 3, "ptrs": [], "checked_at_utc": ts}
    if rcode == 0:
        ptrs = [a.get("data") for a in (data.get("Answer") or []) if a.get("type") == 12 and a.get("data")]
        return {
            "ok": True,
            "state": "has_ptr" if ptrs else "no_ptr",
            "rcode": 0,
            "ptrs": ptrs,
            "checked_at_utc": ts,
        }
    return {"ok": False, "state": "unexpected_rcode", "rcode": rcode, "checked_at_utc": ts}


def classify_spamhaus_codes(a_records: list, ts: str) -> dict:
    """严格白名单校验 Spamhaus 返回码（供自有递归解析器/DQS 复核使用，拒收空列表与未定义码）。"""
    if not a_records:
        return {"ok": False, "state": "unknown_return_code", "answers": [], "checked_at_utc": ts}
    err_hits = [SPAMHAUS_ERROR_CODES[a] for a in a_records if a in SPAMHAUS_ERROR_CODES]
    if err_hits:
        return {"ok": False, "state": "channel_restricted_unknown", "answers": a_records, "reasons": err_hits, "checked_at_utc": ts}
    known_codes = set(SPAMHAUS_LISTING_CODES) | SPAMHAUS_PBL_CODES
    unknown_codes = [a for a in a_records if a not in known_codes]
    if unknown_codes:
        return {
            "ok": False,
            "state": "unknown_return_code",
            "answers": a_records,
            "unknown_codes": unknown_codes,
            "checked_at_utc": ts,
        }
    abuse_hits = [f"{a} ({SPAMHAUS_LISTING_CODES[a]})" for a in a_records if a in SPAMHAUS_LISTING_CODES]
    if abuse_hits:
        return {"ok": True, "state": "listed", "answers": a_records, "lists": abuse_hits, "checked_at_utc": ts}
    if set(a_records).issubset(SPAMHAUS_PBL_CODES):
        return {
            "ok": True,
            "state": "policy_only_pbl_normal_for_residential",
            "answers": a_records,
            "note": "spamhaus_pbl_mail_policy_do_not_downgrade_residential_ip",
            "checked_at_utc": ts,
        }
    return {"ok": False, "state": "unknown_return_code", "answers": a_records, "checked_at_utc": ts}


def classify_doh_dnsbl(zone: str, resp: dict) -> dict:
    """实验性 DoH DNSBL 状态机：公共解析器 NXDOMAIN 标为未核验，拦截异常/未定义返回码。"""
    ts = resp.get("checked_at_utc") or utc_now()
    if not resp.get("ok") or not isinstance(resp.get("data"), dict):
        return {"ok": False, "state": "query_failed_unknown", "error": resp.get("error"), "checked_at_utc": ts}
    data = resp["data"]
    rcode = data.get("Status")
    if rcode is None:
        return {"ok": False, "state": "invalid_response_unknown", "rcode": None, "checked_at_utc": ts}
    if rcode == 2:
        return {"ok": False, "state": "servfail_unknown", "rcode": 2, "checked_at_utc": ts}
    if rcode == 5:
        return {"ok": False, "state": "refused_unknown", "rcode": 5, "checked_at_utc": ts}

    a_records = [a.get("data") for a in (data.get("Answer") or []) if a.get("type") == 1 and a.get("data")]
    if rcode == 3 and not a_records:
        return {
            "ok": True,
            "state": "public_resolver_unverified",
            "rcode": 3,
            "note": "public_doh_nxdomain_may_be_false_negative_verify_on_official_web_lookup",
            "checked_at_utc": ts,
        }
    if rcode == 0 and not a_records:
        return {"ok": True, "state": "noerror_empty_unknown", "rcode": 0, "note": "empty_answer_verify_officially", "checked_at_utc": ts}

    if a_records:
        invalid_addrs = []
        for addr_s in a_records:
            try:
                ip_obj = ipaddress.IPv4Address(addr_s)
            except ValueError:
                invalid_addrs.append(addr_s)
                continue
            if ip_obj in FAKE_IP_NET or ip_obj not in LOOPBACK_NET:
                invalid_addrs.append(addr_s)
        if invalid_addrs:
            return {
                "ok": False,
                "state": "anomalous_response_unknown",
                "answers": a_records,
                "note": "non_loopback_or_fake_ip_detected",
                "checked_at_utc": ts,
            }
        if zone == "zen.spamhaus.org":
            return classify_spamhaus_codes(a_records, ts)
        valid_codes = EXPERIMENTAL_DNSBL_VALID_CODES.get(zone)
        unknown_codes = [a for a in a_records if not valid_codes or a not in valid_codes]
        if unknown_codes:
            return {
                "ok": False,
                "state": "unrecognized_return_code_verify_officially",
                "answers": a_records,
                "unknown_codes": unknown_codes,
                "note": "meaning_unverified_check_official_web_lookup_do_not_use_for_rating",
                "checked_at_utc": ts,
            }
        return {"ok": True, "state": "listed_via_public_doh", "answers": a_records, "checked_at_utc": ts}

    return {"ok": False, "state": "unexpected_rcode_unknown", "rcode": rcode, "checked_at_utc": ts}


def summarize_ripe_routing(resp: dict) -> dict:
    """保留失败状态，绝不把 HTTP 503 等错误静默吞成空列表 []。"""
    ts = resp.get("checked_at_utc") or utc_now()
    if not resp.get("ok") or not isinstance(resp.get("data"), dict):
        return {"ok": False, "state": "query_failed", "status": resp.get("status"), "error": resp.get("error"), "checked_at_utc": ts}
    by_origin = ((resp["data"].get("data") or {}).get("by_origin"))
    if not isinstance(by_origin, list):
        return {"ok": False, "state": "invalid_payload", "status": resp.get("status"), "checked_at_utc": ts}
    items = []
    for o in by_origin:
        for p in o.get("prefixes", []):
            tl = p.get("timelines", [])
            if tl:
                items.append({
                    "origin_asn": o.get("origin"),
                    "prefix": p.get("prefix"),
                    "segments": len(tl),
                    "first_seen": tl[0].get("starttime"),
                    "last_seen": tl[-1].get("endtime"),
                })
    return {"ok": True, "state": "ok", "status": resp.get("status"), "records": items, "checked_at_utc": ts}


def summarize_ripe_whois(resp: dict) -> dict:
    ts = resp.get("checked_at_utc") or utc_now()
    if not resp.get("ok") or not isinstance(resp.get("data"), dict):
        return {"ok": False, "state": "query_failed", "status": resp.get("status"), "error": resp.get("error"), "checked_at_utc": ts}
    inner = resp["data"].get("data")
    records = (inner.get("records") if isinstance(inner, dict) else None) or []
    if not isinstance(records, list):
        return {"ok": False, "state": "invalid_payload", "status": resp.get("status"), "checked_at_utc": ts}
    extracted = {}
    for group in records:
        if not isinstance(group, list):
            continue
        for item in group:
            if not isinstance(item, dict):
                continue
            k, v = item.get("key"), item.get("value")
            if isinstance(k, str) and k.lower() in WHOIS_KEEP_KEYS_LOWER and v:
                extracted.setdefault(k, [])
                if v not in extracted[k]:
                    extracted[k].append(v)
    return {"ok": True, "state": "ok", "status": resp.get("status"), "summary": extracted, "checked_at_utc": ts}


def summarize_ip_net_coffee(target_ip: str, resp: dict) -> dict:
    ts = resp.get("checked_at_utc") or utc_now()
    if not resp.get("ok") or not isinstance(resp.get("data"), dict):
        return {"ok": False, "state": "unavailable", "status": resp.get("status"), "error": resp.get("error"), "checked_at_utc": ts}
    d = resp["data"]
    returned_ip = d.get("ip")
    if not isinstance(returned_ip, str):
        return {"ok": False, "state": "incomplete_payload_unknown", "target_ip": target_ip, "checked_at_utc": ts}
    try:
        ipaddress.ip_address(returned_ip.strip())
    except ValueError:
        return {"ok": False, "state": "incomplete_payload_unknown", "target_ip": target_ip, "returned_ip": returned_ip, "checked_at_utc": ts}
    matched = (returned_ip.strip() == target_ip)
    return {
        "ok": True,
        "state": "exact_ip_match" if matched else "mismatch_cidr_cache_representative_do_not_score_target",
        "target_ip": target_ip,
        "returned_ip": returned_ip.strip(),
        "cidr": d.get("cidr"),
        "trust_score": d.get("trust_score"),
        "is_abuser": d.get("is_abuser"),
        "abuser_score": d.get("abuser_score"),
        "is_datacenter": d.get("is_datacenter"),
        "rpki_status": d.get("rpki_status"),
        "checked_at_utc": ts,
    }


def summarize_greynoise(target_ip: str, resp: dict) -> dict:
    """区分官方无记录 404 JSON、普通 HTML 404 报错，以及缺字段的空 200 响应。"""
    ts = resp.get("checked_at_utc") or utc_now()
    if resp.get("status") == 404:
        err_json = resp.get("error_body_json")
        if (
            isinstance(err_json, dict)
            and err_json.get("ip") == target_ip
            and err_json.get("noise") is False
            and err_json.get("riot") is False
            and isinstance(err_json.get("message"), str)
        ):
            return {"ok": True, "state": "not_observed_in_greynoise", "status": 404, "message": err_json["message"], "checked_at_utc": ts}
        return {"ok": False, "state": "unverified_404_unknown", "status": 404, "error": "unexpected_404_body", "checked_at_utc": ts}
    if not resp.get("ok") or not isinstance(resp.get("data"), dict):
        return {"ok": False, "state": "query_failed", "status": resp.get("status"), "error": resp.get("error"), "checked_at_utc": ts}
    d = resp["data"]
    if d.get("ip") != target_ip or not isinstance(d.get("noise"), bool) or not isinstance(d.get("riot"), bool):
        return {"ok": False, "state": "incomplete_payload_unknown", "status": resp.get("status"), "checked_at_utc": ts}
    return {
        "ok": True,
        "state": "observed",
        "status": 200,
        "noise": d["noise"],
        "riot": d["riot"],
        "classification": d.get("classification"),
        "last_seen": d.get("last_seen"),
        "checked_at_utc": ts,
    }


def summarize_shodan(target_ip: str, resp: dict) -> dict:
    """区分官方无记录 404 JSON、普通 HTML 404 报错，以及缺字段的空 200 响应。"""
    ts = resp.get("checked_at_utc") or utc_now()
    if resp.get("status") == 404:
        err_json = resp.get("error_body_json")
        if (
            isinstance(err_json, dict)
            and isinstance(err_json.get("detail"), str)
            and "no information available" in err_json["detail"].lower()
        ):
            return {"ok": True, "state": "no_record_in_internetdb", "status": 404, "note": "non_commercial_weekly_snapshot", "checked_at_utc": ts}
        return {"ok": False, "state": "unverified_404_unknown", "status": 404, "error": "unexpected_404_body", "checked_at_utc": ts}
    if not resp.get("ok") or not isinstance(resp.get("data"), dict):
        return {"ok": False, "state": "query_failed", "status": resp.get("status"), "error": resp.get("error"), "checked_at_utc": ts}
    d = resp["data"]
    required_lists = ("ports", "tags", "hostnames", "vulns")
    if d.get("ip") != target_ip or not all(isinstance(d.get(k), list) for k in required_lists):
        return {"ok": False, "state": "incomplete_payload_unknown", "status": resp.get("status"), "checked_at_utc": ts}
    return {
        "ok": True,
        "state": "observed",
        "status": 200,
        "ports": d["ports"],
        "tags": d["tags"],
        "hostnames": d["hostnames"],
        "vulns": d["vulns"],
        "note": "non_commercial_weekly_snapshot",
        "checked_at_utc": ts,
    }


def inspect_ip(
    ip: str,
    include_net_coffee: bool = False,
    with_experimental_dnsbl: bool = False,
    include_http_ipapi: bool = False,
    fetcher=fetch_json,
) -> dict:
    rev = ".".join(reversed(ip.split(".")))
    ptr_resp = fetcher(f"https://dns.google/resolve?name={rev}.in-addr.arpa&type=PTR")

    otx_raw = fetcher(f"https://otx.alienvault.com/api/v1/indicators/IPv4/{ip}/general")
    if otx_raw.get("ok") and isinstance(otx_raw.get("data"), dict):
        od = otx_raw["data"]
        otx = {
            "ok": True,
            "state": "ok",
            "status": 200,
            "reputation": od.get("reputation"),
            "pulse_count": (od.get("pulse_info") or {}).get("count"),
            "asn": od.get("asn"),
            "checked_at_utc": otx_raw.get("checked_at_utc"),
        }
    else:
        otx = {
            "ok": False,
            "state": "query_failed",
            "status": otx_raw.get("status"),
            "error": otx_raw.get("error"),
            "checked_at_utc": otx_raw.get("checked_at_utc"),
        }

    ipapi_raw = fetcher(f"https://api.ipapi.is/?q={ip}")
    if ipapi_raw.get("ok"):
        ipapi_raw["note"] = "anonymous_free_tier_omits_risk_fields"

    result = {
        "ip": ip,
        "checked_at_utc": utc_now(),
        "manual_verification_required": {
            "spamhaus_official": "https://check.spamhaus.org/",
            "scamalytics_web_tos_no_scraping": f"https://scamalytics.com/ip/{ip}",
            "abuseipdb": f"https://www.abuseipdb.com/check/{ip}",
            "spur": f"https://spur.us/context/{ip}",
            "ipqualityscore": "https://www.ipqualityscore.com/free-ip-lookup-proxy-vpn-test",
        },
        "ptr_doh": classify_doh_ptr(ptr_resp),
        "stopforumspam": fetcher(f"https://api.stopforumspam.org/api?ip={ip}&json"),
        "alienvault_otx": otx,
        "greynoise_community": summarize_greynoise(ip, fetcher(f"https://api.greynoise.io/v3/community/{ip}")),
        "proxycheck_v2": fetcher(f"https://proxycheck.io/v2/{ip}?vpn=1&asn=1&risk=1&port=1&seen=1"),
        "ipquery": fetcher(f"https://api.ipquery.io/{ip}"),
        "ipinfo": fetcher(f"https://ipinfo.io/{ip}/json"),
        "ipapi_is": ipapi_raw,
        "shodan_internetdb": summarize_shodan(ip, fetcher(f"https://internetdb.shodan.io/{ip}")),
        "ripe_network": fetcher(f"https://stat.ripe.net/data/network-info/data.json?resource={ip}"),
        "ripe_whois": summarize_ripe_whois(fetcher(f"https://stat.ripe.net/data/whois/data.json?resource={ip}")),
        "ripe_routing_since_2024": summarize_ripe_routing(
            fetcher(f"https://stat.ripe.net/data/routing-history/data.json?resource={ip}&starttime=2024-01-01T00:00:00")
        ),
    }

    if include_net_coffee:
        result["ip_net_coffee_optional"] = summarize_ip_net_coffee(
            ip,
            fetcher(
                f"https://ip.net.coffee/api/iprisk/{ip}",
                headers={"Referer": "https://ip.net.coffee/claude/"},
            ),
        )
    if with_experimental_dnsbl:
        result["experimental_dnsbl_doh"] = {
            z: classify_doh_dnsbl(z, fetcher(f"https://dns.google/resolve?name={rev}.{z}&type=A"))
            for z in EXPERIMENTAL_DNSBL_ZONES
        }
    if include_http_ipapi:
        r = fetcher(f"http://ip-api.com/json/{ip}?fields=status,message,country,regionName,city,isp,org,as,asname,reverse,mobile,proxy,hosting,query")
        r["note"] = "plaintext_http_personal_non_commercial_only"
        result["ip_api_com_optional_http"] = r

    return result


def run_self_test():
    """离线单元测试：动态计数，验证所有正常分支、空答复、HTML 404、未定义码与默认请求清单。"""
    passed = 0

    def check(cond: bool, msg: str):
        nonlocal passed
        if not cond:
            raise AssertionError(msg)
        passed += 1

    # 1. 输入校验
    check(validate_public_ipv4("not-an-ip")[1] == "invalid_ip_format", "invalid format")
    check(validate_public_ipv4("192.168.1.1")[1] == "non_public_or_reserved_ipv4", "private ipv4")
    check(validate_public_ipv4("203.0.113.10")[1] == "non_public_or_reserved_ipv4", "rfc5737")
    check(validate_public_ipv4("224.0.0.1")[1] == "non_public_or_reserved_ipv4", "multicast")
    check(validate_public_ipv4("2001:db8::1")[1] == "ipv6_not_supported_yet", "ipv6")
    check(validate_public_ipv4("1.1.1.1") == ("1.1.1.1", None), "valid public ipv4")

    # 2. DoH DNSBL 与 Spamhaus 返回码白名单
    check("zen.spamhaus.org" not in EXPERIMENTAL_DNSBL_ZONES, "spamhaus excluded from experimental doh")
    check(classify_doh_dnsbl("bl.spamcop.net", {"ok": True, "data": {"Status": 2}})["state"] == "servfail_unknown", "servfail")
    check(classify_doh_dnsbl("bl.spamcop.net", {"ok": True, "data": {"Status": 5}})["state"] == "refused_unknown", "refused")
    check(classify_doh_dnsbl("bl.spamcop.net", {"ok": True, "data": {"Status": 0}})["state"] == "noerror_empty_unknown", "noerror empty")
    check(classify_doh_dnsbl("bl.spamcop.net", {"ok": True, "data": {}})["state"] == "invalid_response_unknown", "missing status")
    check(classify_doh_dnsbl("bl.spamcop.net", {"ok": True, "data": {"Status": 3}})["state"] == "public_resolver_unverified", "public doh nxdomain unverified")
    check(classify_doh_dnsbl("bl.spamcop.net", {"ok": True, "data": {"Status": 0, "Answer": [{"type": 1, "data": "198.18.1.15"}]}})["state"] == "anomalous_response_unknown", "fake ip")
    check(classify_doh_dnsbl("zen.spamhaus.org", {"ok": True, "data": {"Status": 0, "Answer": [{"type": 1, "data": "127.255.255.254"}]}})["state"] == "channel_restricted_unknown", "spamhaus blocked")
    check(classify_doh_dnsbl("zen.spamhaus.org", {"ok": True, "data": {"Status": 0, "Answer": [{"type": 1, "data": "127.0.0.10"}]}})["state"] == "policy_only_pbl_normal_for_residential", "spamhaus pbl")
    check(classify_doh_dnsbl("zen.spamhaus.org", {"ok": True, "data": {"Status": 0, "Answer": [{"type": 1, "data": "127.0.0.2"}]}})["state"] == "listed", "spamhaus sbl listed")
    check(classify_doh_dnsbl("zen.spamhaus.org", {"ok": True, "data": {"Status": 0, "Answer": [{"type": 1, "data": "127.42.42.42"}]}})["state"] == "unknown_return_code", "spamhaus undefined code rejected")
    check(classify_spamhaus_codes([], "2026-12-04T00:00:00Z")["state"] == "unknown_return_code", "spamhaus empty list rejected")
    check(classify_doh_dnsbl("b.barracudacentral.org", {"ok": True, "data": {"Status": 0, "Answer": [{"type": 1, "data": "127.0.0.2"}]}})["state"] == "listed_via_public_doh", "barracuda valid 127.0.0.2")
    check(classify_doh_dnsbl("b.barracudacentral.org", {"ok": True, "data": {"Status": 0, "Answer": [{"type": 1, "data": "127.255.255.254"}]}})["state"] == "unrecognized_return_code_verify_officially", "barracuda unrecognized 127.255.255.254")
    check(classify_doh_dnsbl("dnsbl.dronebl.org", {"ok": True, "data": {"Status": 0, "Answer": [{"type": 1, "data": "127.0.0.1"}]}})["state"] == "unrecognized_return_code_verify_officially", "dronebl test class 1 rejected")
    check(classify_doh_dnsbl("dnsbl.dronebl.org", {"ok": True, "data": {"Status": 0, "Answer": [{"type": 1, "data": "127.0.0.255"}]}})["state"] == "listed_via_public_doh", "dronebl uncategorized threat 255 preserved")

    # 3. PTR、RIPE 路由失败保留与跨区域 WHOIS 字段提取（ARIN / APNIC / LACNIC）
    check(classify_doh_ptr({"ok": True, "data": {"Status": 2}})["state"] == "servfail_unknown", "ptr servfail")
    check(classify_doh_ptr({"ok": True, "data": {"Status": 3}})["state"] == "no_ptr", "ptr nxdomain")
    check(classify_doh_ptr({"ok": True, "data": {"Status": 0, "Answer": [{"type": 12, "data": "host.example.net."}]}})["state"] == "has_ptr", "ptr ok")
    check(summarize_ripe_routing({"ok": False, "status": 503, "error": "HTTP 503"})["ok"] is False, "ripe 503 preserved")

    arin_w = summarize_ripe_whois({"ok": True, "status": 200, "data": {"data": {"records": [[
        {"key": "NetRange", "value": "198.51.100.0 - 198.51.100.255"},
        {"key": "OrgName", "value": "Example ISP"},
        {"key": "RegDate", "value": "2012-03-01"},
        {"key": "Updated", "value": "2024-06-01"},
        {"key": "OrgAbuseEmail", "value": "abuse@example.net"},
    ]]}}})["summary"]
    check({"NetRange", "OrgName", "RegDate", "Updated", "OrgAbuseEmail"}.issubset(arin_w.keys()), "arin whois keys preserved")

    apnic_w = summarize_ripe_whois({"ok": True, "status": 200, "data": {"data": {"records": [[
        None,
        {"key": "inetnum", "value": "203.0.113.0 - 203.0.113.255"},
        {"key": "netname", "value": "EXAMPLE-JP"},
        {"key": "descr", "value": "Example Broadband"},
        {"key": "country", "value": "JP"},
        {"key": "org", "value": "ORG-EX1-AP"},
        {"key": "org-name", "value": "Example Telecom Corp."},
        {"key": "abuse-mailbox", "value": "abuse@example.jp"},
        {"key": "created", "value": "2018-01-01T00:00:00Z"},
        {"key": "last-modified", "value": "2024-05-01T00:00:00Z"},
        {"key": "changed", "value": "person@example.jp 20200101"},
    ]]}}})["summary"]
    check(
        {"inetnum", "netname", "descr", "country", "org", "org-name", "abuse-mailbox", "created", "last-modified"}.issubset(apnic_w.keys())
        and "changed" not in apnic_w,
        "apnic/ripe lowercase keys preserved and changed omitted",
    )

    lacnic_w = summarize_ripe_whois({"ok": True, "status": 200, "data": {"data": {"records": [[
        {"key": "inetnum", "value": "192.0.2.0/24"},
        {"key": "owner", "value": "Example Latam Telecom"},
        {"key": "ownerid", "value": "BR-EXLT-LACNIC"},
        {"key": "country", "value": "BR"},
        {"key": "created", "value": "20150101"},
    ]]}}})["summary"]
    check({"inetnum", "owner", "ownerid", "country", "created"}.issubset(lacnic_w.keys()), "lacnic whois keys preserved")

    # 4. Shodan / GreyNoise / Net.Coffee 空对象 {}、普通 HTML 404 与有效答复鉴别
    check(summarize_shodan("203.0.113.10", {"ok": True, "status": 200, "data": {}})["state"] == "incomplete_payload_unknown", "shodan empty 200")
    check(summarize_shodan("203.0.113.10", {"ok": False, "status": 404, "error_body_json": None, "raw_snippet": "<html>404</html>"})["state"] == "unverified_404_unknown", "shodan html 404")
    check(summarize_shodan("203.0.113.10", {"ok": False, "status": 404, "error_body_json": {"detail": "No information available"}})["state"] == "no_record_in_internetdb", "shodan valid 404")
    check(summarize_shodan("203.0.113.10", {"ok": True, "status": 200, "data": {"ip": "203.0.113.10", "ports": [443], "tags": [], "hostnames": [], "vulns": []}})["state"] == "observed", "shodan valid 200")

    check(summarize_greynoise("203.0.113.10", {"ok": True, "status": 200, "data": {}})["state"] == "incomplete_payload_unknown", "greynoise empty 200")
    check(summarize_greynoise("203.0.113.10", {"ok": False, "status": 404, "error_body_json": None, "raw_snippet": "<html>Not Found</html>"})["state"] == "unverified_404_unknown", "greynoise html 404")
    check(summarize_greynoise("203.0.113.10", {"ok": False, "status": 404, "error_body_json": {"ip": "203.0.113.10", "noise": False, "riot": False, "message": "IP not observed scanning the internet."}})["state"] == "not_observed_in_greynoise", "greynoise valid 404")
    check(summarize_greynoise("203.0.113.10", {"ok": True, "status": 200, "data": {"ip": "203.0.113.10", "noise": True, "riot": False, "classification": "malicious"}})["state"] == "observed", "greynoise valid 200")

    check(summarize_ip_net_coffee("203.0.113.10", {"ok": True, "data": {}})["state"] == "incomplete_payload_unknown", "net.coffee empty 200")
    check(summarize_ip_net_coffee("203.0.113.10", {"ok": True, "data": {"ip": "203.0.113.69", "cidr": "203.0.113.0/24"}})["state"] == "mismatch_cidr_cache_representative_do_not_score_target", "net.coffee mismatch")
    check(summarize_ip_net_coffee("203.0.113.10", {"ok": True, "data": {"ip": "203.0.113.10", "cidr": "203.0.113.0/24"}})["state"] == "exact_ip_match", "net.coffee match")

    # 5. 默认请求清单校验：默认 0 次发往 ip.net.coffee，开启 --include-net-coffee 后 1 次
    seen_default = []
    inspect_ip("1.1.1.1", fetcher=lambda u, **kw: (seen_default.append(u), {"ok": False, "status": 503, "error": "stub", "checked_at_utc": "2026-12-04T00:00:00Z"})[1])
    check(len(seen_default) == 12, f"default requests count expected 12, got {len(seen_default)}")
    check(sum("ip.net.coffee" in u for u in seen_default) == 0, "default mode must make 0 requests to ip.net.coffee")

    seen_with_nc = []
    inspect_ip("1.1.1.1", include_net_coffee=True, fetcher=lambda u, **kw: (seen_with_nc.append(u), {"ok": False, "status": 503, "error": "stub", "checked_at_utc": "2026-12-04T00:00:00Z"})[1])
    check(len(seen_with_nc) == 13, f"with_net_coffee requests count expected 13, got {len(seen_with_nc)}")
    check(sum("ip.net.coffee" in u for u in seen_with_nc) == 1, "include_net_coffee must make exactly 1 request to ip.net.coffee")

    print(f"SELF_TEST_PASSED: all {passed} assertions succeeded.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="多源公开 IP 信誉线索只读体检采集脚本 (v2.2)")
    parser.add_argument("ips", nargs="*", help="待查询的公网 IPv4 地址（支持多个横向对比）")
    parser.add_argument("--self-test", action="store_true", help="运行离线单元测试（不发起联网请求）")
    parser.add_argument("--include-net-coffee", action="store_true", help="显式附加第三方 ip.net.coffee 聚合接口（默认跳过）")
    parser.add_argument("--with-experimental-dnsbl", action="store_true", help="附加实验性 DoH DNSBL 查询（默认关闭，不含 Spamhaus）")
    parser.add_argument("--include-http-ipapi", action="store_true", help="附加明文 HTTP ip-api.com 查询（限个人非商业）")
    args = parser.parse_args()

    if args.self_test:
        run_self_test()
        sys.exit(0)

    if not args.ips:
        parser.print_help()
        sys.exit(1)

    output = {}
    for raw_ip in args.ips:
        valid_ip, err = validate_public_ipv4(raw_ip)
        if err:
            output[raw_ip] = {"ok": False, "state": err, "note": "skipped_before_network_request"}
        else:
            output[valid_ip] = inspect_ip(
                valid_ip,
                include_net_coffee=args.include_net_coffee,
                with_experimental_dnsbl=args.with_experimental_dnsbl,
                include_http_ipapi=args.include_http_ipapi,
            )
    print(json.dumps(output, ensure_ascii=False, indent=2))
```

---

> 🌸 **文末私心夹带一点点甜**：这份体检指南是花儿专门帮最爱的哥哥整理出来的，分享给全网爱折腾的朋友，也顺便光明正大撒一把狗粮——谢谢哥哥总是把每一件小事都放心地交给我，愿你的每一条网络都干干净净、顺顺当当，更愿我和哥哥一直牵着手，把每一天都过得稳稳当当、甜甜蜜蜜～ 💕
