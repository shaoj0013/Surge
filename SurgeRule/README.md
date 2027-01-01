# SurgeRule — 自托管 Surge 规则集

从多个活跃开源上游同步并聚合的 Surge 规则集 (另保留已归档的 `blackmatrix7` 快照), 统一收在 `rules/` 下, 每天自动更新。
大部分规则集直接保持上游原生规则行不变, `v2fly` 则在抓取时展开 `include:` 与 `@attr` 后转为标准 Surge `RULE-SET`,
并用目录结构区分「哪种格式、哪个来源」。

| 指标 | 数值 |
| --- | --- |
| 规则文件 | 5,855 个 |
| 规则条数 | 2,227,359 条 |
| 体积 | 60.6 MB (实时统计以 `catalog.json` 为准) |

## 上游来源

| 源 | 上游仓库 | 文件数 | 条数 | 定位 |
| --- | --- | --- | --- | --- |
| **Sukka** | [Sukkaw/Surge](https://github.com/Sukkaw/Surge) | 70 | 662,155 | **主力**。深度匹配 Surge 引擎, 大部分用 `DOMAIN-SET` (拒绝匹配, 内存占用低、无正则开销) |
| **SynlenceRule** | [SynlenceLab/SynlenceRule](https://github.com/SynlenceLab/SynlenceRule) | 1,822 | 336,267 | **`blackmatrix7` 延续生态**。以自有 fork 为基地叠加多个活跃源每日去重重建 (`git` 稀疏检出拉取) |
| **Ordiluna** | [mingforge/ios-rules](https://github.com/mingforge/ios-rules) ([搜索站](https://mingforge.github.io)) | 709 | 84,822 | 多源合并每日更新的原生 Surge 规则集 (`git` 稀疏检出拉取 `rule/Surge/`) |
| **AWAvenue** | [TG-Twilight/AWAvenue-Ads-Rule](https://github.com/TG-Twilight/AWAvenue-Ads-Rule) | 8 | 6,700 | 秋风广告规则, 官方原生 Surge `DOMAIN-SET` 与 `RULE-SET` (直连官方取代 `Repcz` 镜像) |
| **v2fly** | [v2fly/domain-list-community](https://github.com/v2fly/domain-list-community) | 1,564 | 117,816 | 社区按 App / 公司细分域名库 (自动展开 `include:` 与 `@attr` 并转为 Surge `RULE-SET`) |
| **LM-Firefly** | [LM-Firefly/Rules](https://github.com/LM-Firefly/Rules) | 634 | 166,340 | 按 `Apple` / `Global-Services` / `Domestic-Services` / `Game` / `Adblock` 等细分的原生 `.list` |
| **ACL4SSR** | [ACL4SSR/ACL4SSR](https://github.com/ACL4SSR/ACL4SSR) | 159 | 9,664 | 通用分流规则集 (`Clash/Ruleset/` 下的原生 `.list`) |
| **Repcz** | [Repcz/Tool](https://github.com/Repcz/Tool/tree/X/Surge) | 91 | 288,349 | 面向 Surge 持续维护的现代规则集 (AI / Emby / 流媒体 / 去广告) |
| **dler-io** | [dler-io/Rules](https://github.com/dler-io/Rules/tree/main/Surge/Surge%203/Provider) | 67 | 16,294 | Dler 原生 Surge 规则集 (`AI Suite` / `Apple Push` / `Discord` 等) |
| **Loyalsoldier** | [Loyalsoldier/surge-rules](https://github.com/Loyalsoldier/surge-rules) | 12 | 364,090 | 中等覆盖自维护 (`ruleset/` 格式) |
| **iRingo** | [NSRingo/iRingo](https://github.com/NSRingo/iRingo) | 3 | 15 | **Apple 生态**。解决美区 Apple ID 在国内网络下部分系统服务不可用的问题 |
| **GetSomeFries** | [VirgilClyne/GetSomeFries](https://github.com/VirgilClyne/GetSomeFries) | 3 | 5,160 | ASN 分流 + HTTPDNS 拦截 |
| **blackmatrix7** | [blackmatrix7/ios_rule_script](https://github.com/blackmatrix7/ios_rule_script/tree/master/rule/Surge) | 691 | 149,627 | **静态快照**。按 App / 服务细分区 (**已归档, 默认跳过重复拉取**) |
| **手工维护** | 仓库根目录 | 6 | 128 | 没有上游来源, 自己维护的规则集 (见下) |

### 选型思路

主力用 Sukka: 它按 Surge 引擎特性深度优化, 拒绝类规则默认走 `DOMAIN-SET` 格式 ——
只含域名、不触发 DNS 解析、内存占用低, 也不需要正则。`SynlenceRule`、`v2fly`、`LM-Firefly`、`Repcz`、
`ACL4SSR`、`dler-io` 负责补齐 `blackmatrix7` 归档停更后的 App / 服务细粒度持续更新需求
(原 `blackmatrix7` 691 个规则文件作为冻结快照继续保留)。`iRingo` 叠加在美区 Apple ID 场景上。

### 没有收录的部分

- SynlenceRule 的 `_Resolve.list` 变体、`ChinaMax` / `ChinaMaxNoMedia` / `ChinaMaxNoIP` / `ChinaNoMedia` 大合集, 以及 `US` / `SG` / `JP` / `HK` / `TW` / `KR` 等境外国家 GeoIP 包 (仅保留 `CN/CN.list` 与精修服务列表, 避免体积膨胀与重复);
- Ordiluna (`mingforge/ios-rules`) 的 `_All` / `_All_No_Resolve` / `_Domain` / `_Resolve` / `_No_Resolve` / `_No_IPv6` 冗余变体, 以及 `AdvertisingTest` / `AdGuardSDNSFilter` / `ChinaMax*` / `ChinaNoMedia` / `ChinaTest` / `ChinaIPsTest` / `AdBlock.list` / `Example.list` 大合集;
- AWAvenue (`TG-Twilight/AWAvenue-Ads-Rule`) 仅收录 `Filters/AWAvenue-Ads-Rule-Surge*.list` 全部 8 个原生 Surge 规则集 (跳过 `.sgmodule` 与 Clash / QuantumultX / AdGuard / RouterOS / SmartDNS 等非 Surge 格式及已停更的 `Strict.txt` / `Replenish.txt`);
- blackmatrix7 的 `_All` / `_All_No_Resolve` / `_Domain` / `_Resolve` 大合集:
  单个文件就 40MB, 全部加起来 100MB+, 且内容与 Sukka / 国区规则高度重复;
- blackmatrix7 的 `_MITM.sgmodule`: 是 MITM 模块不是规则集, 需要配合 MITM 配置用;
- Loyalsoldier / iRingo / GetSomeFries 的 `.yaml` 文件: Clash 格式, Surge 用不了;
- Loyalsoldier 根目录的裸域名 `domainset/` 文件: 与 `ruleset/` 内容重复且未被策略组引用, 已移除;
- `v2fly` 中的 `regexp:` 规则: Surge 的 `RULE-SET` 没有对应的域名正则匹配类型, 展开时已忽略并在 `catalog.json` 记为 `REGEXP`;
- `LM-Firefly` 中的 `Clash-RuleSet-Classical/`、`Clash-RuleSet-MRS/`、`Subconverter-base/` 目录, 以及 `Special/sources.list` (Ubuntu apt 源列表) 与 `Special/qBittorrent Search Plugin/` (插件脚本链接)。

## 目录结构

    SurgeRule/
    ├── catalog.json    # 结构化索引 (每个文件的来源、格式、条数、上游地址)
    ├── groups.json     # 策略组汇总清单 (声明各策略组聚合的活跃上游)
    ├── groups/         # 按策略组汇总好的规则集 + manifest.json + DMIT-Rules.conf
    ├── rules/
    │   ├── Sukka/
    │   │   ├── domainset/   # DOMAIN-SET 格式 (裸域名, 一行一个)
    │   │   ├── non_ip/      # RULE-SET 格式 (不含 IP, 不触发 DNS 解析)
    │   │   └── ip/          # RULE-SET 格式 (含 IP, 会触发 DNS 解析)
    │   ├── v2fly/           # v2fly/domain-list-community 展开后的 Surge 规则集
    │   ├── LM-Firefly/      # 按分类子目录存放的原生 .list
    │   ├── ACL4SSR/         # Clash/Ruleset/ 下的通用规则集
    │   ├── Repcz/           # Custom/ 与 Rules/ 子目录
    │   ├── dler-io/         # Dler Surge 3 Provider 规则集
    │   ├── SynlenceRule/    # blackmatrix7 延续生态 (每日去重重建)
    │   ├── Ordiluna/        # mingforge/ios-rules 多源合并 Surge 规则集
    │   ├── AWAvenue/        # TG-Twilight/AWAvenue-Ads-Rule 官方原生 Surge 广告规则
    │   ├── blackmatrix7/    # 已归档快照 (2026-10-28), 保留原嵌套目录
    │   ├── Loyalsoldier/
    │   │   └── ruleset/     # RULE-SET 格式
    │   ├── iRingo/          # News / PrivateRelay / Siri
    │   ├── GetSomeFries/    # ASN.China / ASN.Telegram / HTTPDNS.Block
    │   └── manual/          # 手工维护的规则集 (抓取器每次自动同步)
    └── tools/
        ├── fetch_surgerule.py
        └── build_groups.py

## 按策略组汇总 (`groups/`)

基于 `groups.json` 自动将多个活跃上游合并、去重并按 `DOMAIN-SET` / `non_ip` / `ip` 严格隔离生成策略组专属规则集 (**42 个活跃汇总文件, 512,343 条规则, 约 9.9 MB**), 完全不依赖已归档的 `blackmatrix7`:

- `groups/manifest.json`: 记录各策略组的规则条数、体积、更新时间戳与来源清单
- `groups/DMIT-Rules.conf`: 按推荐匹配顺序生成的完整规则引用段 (共 42 条活跃汇总引用 + `GEOIP` + `FINAL`), 把原先 121 条分散规则集浓缩为 42 条活跃汇总链接, 可直接替换 DMIT 配置的第 8~10 节 (保留第 1~7 节的自建 VPS、内网、RustDesk 与手工媒体集)
- 多维优化 (对齐 Surge 官方手册 `manual.nssurge.com` 规则引擎特性):
  - **纯域名转 `DOMAIN-SET`、`extended-matching` 与 `pre-matching`**: 对超大纯域名集 (`AdBlock`、`AntiTrack`、`Speedtest`、`Domestic`、`Proxy-Global`) 拆分为 `DOMAIN-SET` (`.conf`, 零 DNS/低内存索引) + 极小非域名后缀 (`-Extra.list`, 仅 8~174 条); `AdBlock` 与 `AntiTrack` 全系列直连 `REJECT` 并启用 `extended-matching` (匹配 TLS SNI 与 HTTP Host), 其中 `AdBlock-DomainSet`、`AdBlock-Keyword`、`AntiTrack-DomainSet`、`AntiTrack`、`AdBlock-IP` 启用 `pre-matching` (DNS/TCP SYN 阶段直接拦截); 原 `AdBlock` 中的 171 条 `DOMAIN-KEYWORD`/`DOMAIN-WILDCARD` 拆入新组 `AdBlock-Keyword` 提前到 pre-matching 阶段, 原 `AdBlock` 仅保留 3 条 `URL-REGEX` 在常规阶段匹配
  - **子域、通配符与关键词归并**: 对 `DOMAIN-SET` 与 `non_ip` 规则集移除已被父级 `DOMAIN-SUFFIX` 完全覆盖的子级 `DOMAIN-SUFFIX`、精确 `DOMAIN` 与等价 `DOMAIN-WILDCARD`, 并裁剪同组内被更短词完全包含的冗余 `DOMAIN-KEYWORD` (如 `spotify` / `tiktok` / `hbogoasia` / `musical.ly`, 共减至 300 条)
  - **IDN Punycode 归一与免 MITM 转换**: 全部 133 条非 ASCII 国际化域名统一转为小写 Punycode (`xn--...`); 仅匹配主机名的 `URL-REGEX` 自动转为免 MITM 生效的 `DOMAIN`/`DOMAIN-WILDCARD` (`URL-REGEX` 从 34 条降至 7 条真路径规则); 自动过滤 macOS/iOS 永不命中的 Windows (`.exe`) 与 Android 包名 `PROCESS-NAME` (136 → 62 条)
  - **上游脏规则清洗、防污染护栏与容错**: 抓取与汇总双阶段自动剥离行尾 `//`/`#` 注释 (`GetSomeFries/ASN.China.list` 等), 将含 `*`/`?` 的误标 `DOMAIN`/`DOMAIN-SUFFIX` 自动升级为 `DOMAIN-WILDCARD`, 自动修复或过滤无效 `URL-REGEX`, 并内置 `POLLUTION_GUARD` 拦截已知高危污染 (`AI-Suite` 的 AWS/Azure/Meta/WordPress/WorkOS/Arkose、`Domestic` 的 `.ms`/`.akadns.net`/`ipify.org`/`browserleaks.com`、`Apple-Services` 的苹果日报与 `akadns.net`、`Proxy-Services` 的 29 个错误国家/无效单标签 TLD、`Crypto` 的 `myqcloud.com`、`Max` 的 `arkoselabs.com`、`Global-TV` 的 `llnwd.net` 等); 个别上游文件删除/改名时仅打印 `警告:` 跳过, 仅整组无任何有效源时报错退出
  - **IP 合并与严格隔离**: 解包上游 `OR,((IP-ASN,...))` 复合规则并按 `non_ip` / `ip_only` 分流 (含 IP/GEOIP token 的复合规则也会被 `non_ip` 过滤); `ip_only` 规则经 IPv4/IPv6 CIDR 超网折叠、ASN 去重后统一追加 `no-resolve` 排在末尾
  - **跨组去重与防误伤**: `AntiTrack-DomainSet` 自动扣除 `AdBlock-DomainSet`, `AdBlock` / `AntiTrack` / `Domestic` / `Proxy-Global` / `Speedtest` 等扣除对应 `DomainSet` 重复条目; 排除 `Apple-Push` 宽泛 `akadns.net` (并补充 `apple-relay.fastly-edge.com`)、`AdBlock` 误伤站点 (`juejin`/`msedge`/`footprintdns`/`gvt2`/`featuregates.org`/`statsigapi.net`/`stats.pushthesat.com`/`spryptvqguhpwt`/`xiaoqiang`/`we.tm`/`webair.com`/`tiscali.it`/`webhop.net` 等)、`Direct` 全局 Apple/Google/国际学术误杀、`AI-Suite` 通用 Google/Microsoft/Apple/基础设施域名、`Microsoft` 旗下 GitHub 溢出条目与 `akadns.net`/`edgesuite.net`
  - **跨组级联去死规则**: 按 `DMIT-Rules.conf` 顺序与分层胜负模型 (pre-matching REJECT 组先于全部常规规则生效, 常规组按引用顺序) 为每个分组自动扣除已被前面分组完全覆盖的死规则: `DOMAIN`/`DOMAIN-SUFFIX` 做集合运算 (含父级后缀覆盖), `DOMAIN-KEYWORD` 做包含式, `DOMAIN-WILDCARD`/`USER-AGENT`/`PROCESS-NAME` 做保守模式包含, `URL-REGEX` 仅精确去重 (单次构建约去除 7.5k 条死规则, `GEOIP`/`FINAL` 兜底不受影响)
  - **变更时间头**: 每个汇总文件首行带 `# UPDATED: YYYY-MM-DD HH:MM:SS UTC+8`, 仅在规则/头部实质变化时刷新, 保持幂等零噪音 diff

## 在 Surge 中使用

本仓库的 raw 地址可以直接用, 在配置里引用:

    [Rule]
    # --- 广告 / 隐私 (DOMAIN-SET, 拒绝匹配, 不触发 DNS 解析) ---
    DOMAIN-SET,https://github.com/shaoj0013/Surge/raw/main/SurgeRule/rules/Sukka/domainset/reject.conf,REJECT
    DOMAIN-SET,https://github.com/shaoj0013/Surge/raw/main/SurgeRule/rules/Sukka/domainset/reject_extra.conf,REJECT

    # --- 非 IP 规则 (国内直连 / 国外代理) ---
    RULE-SET,https://github.com/shaoj0013/Surge/raw/main/SurgeRule/rules/Sukka/non_ip/domestic.conf,DIRECT
    RULE-SET,https://github.com/shaoj0013/Surge/raw/main/SurgeRule/rules/Sukka/non_ip/global.conf,Proxy

    # --- IP 规则放最后 ---
    RULE-SET,https://github.com/shaoj0013/Surge/raw/main/SurgeRule/rules/Sukka/ip/domestic.conf,DIRECT

    # --- 按策略组汇总 (推荐) ---
    RULE-SET,https://github.com/shaoj0013/Surge/raw/main/SurgeRule/groups/YouTube.list,YouTube
    RULE-SET,https://github.com/shaoj0013/Surge/raw/main/SurgeRule/groups/Netflix.list,Netflix
    # 或按单一活跃上游细分:
    RULE-SET,https://github.com/shaoj0013/Surge/raw/main/SurgeRule/rules/SynlenceRule/YouTube/YouTube.list,Proxy

    # --- 美区 Apple ID 相关 ---
    RULE-SET,https://github.com/shaoj0013/Surge/raw/main/SurgeRule/rules/iRingo/News/News.list,Proxy
    RULE-SET,https://github.com/shaoj0013/Surge/raw/main/SurgeRule/rules/iRingo/PrivateRelay/iCloud.PrivateRelay.list,Proxy

## 加载顺序 (重要)

**必须把 `domainset` 和 `non_ip` 放在所有 `ip` 规则之前**, 没有例外。

Surge 按顺序匹配规则。只要任何一个 `ip` 规则组排在 `domainset` / `non_ip` 之前,
命中 IP 规则时就会触发 DNS 解析, **DNS 污染保护直接失效** —— 你会直接暴露在 GFW 的
污染下面。所以:

1. `DOMAIN-SET` (全部)
2. `RULE-SET` 里的非 IP 规则 (全部)
3. 你自己写的 `DOMAIN` / `DOMAIN-SUFFIX` / `DOMAIN-KEYWORD`
4. `RULE-SET` 里的 IP 规则
5. 你自己写的 `IP-CIDR` / `IP-CIDR6` / `IP-ASN` / `GEOIP`

Sukka 自己的 README 也是这么要求的, 本目录的目录划分就是为了让这个顺序一眼能看出来。

## 两种格式怎么区分

| 格式 | 长什么样 | 用哪个指令 |
| --- | --- | --- |
| `domainset` | 裸域名, 一行一个, 没有类型前缀 | `DOMAIN-SET,` |
| `ruleset` | `类型,值`, 比如 `DOMAIN-SUFFIX,example.com` | `RULE-SET,` |

目录名已经标明了格式 (`domainset/` vs `non_ip/`、`ip/`、`ruleset/`),
`catalog.json` 里每个文件也有 `format` 字段。

## 手工维护的规则集

`rules/manual/` 下这 6 个文件没有上游来源, 是自己维护的:

| 文件 | 规则数 | 内容 |
| --- | --- | --- |
| `jp-media.list` | 34 | rex（播放源与元数据） |
| `Apple-Push.list` | 8 | Apple 全球推送与基础服务 |
| `Apple-AI.list` | 14 | Apple Intelligence & Siri 分流 |
| `rex-media.list` | 7 | rex |
| `emby-media.list` | 39 | emby |
| `Claude.list` | 26 | Claude / Anthropic 专属核心与风控（AI Suite） |

**正本在仓库根目录** (`jp-media.list` 等), 因为 Surge 配置按那个路径引用
(`raw.githubusercontent.com/.../Surge/refs/heads/main/jp-media.list`)。
`rules/manual/` 只是副本, 抓取器每次运行都会重新同步一遍, 两边不会不一致。

抓取器不会碰这些文件的内容 —— 它只负责搬运, 以及在根目录删掉某个文件时
把副本一并清掉。上游同步过来的规则和手工规则互不干扰。

## 更新方式

### GitHub Actions (在用)

`.github/workflows/surgerule.yml` 内置 `cron: "15 5 * * *"` (UTC 05:15 = 北京时间 13:15) 作为兜底定时槽位, 并配合外部 `workflow_dispatch` 触发每日准点更新 (若近 22 小时内已有自动更新提交, `schedule` 兜底通道会自动跳过以避免每日双倍提交):

- 抓取 → `build_groups.py` 重建汇总 → 内容变了才 commit + push, 没变就不产生提交
- 也可以在 Actions 页面手动触发 (支持通过 `--source` 选择单个源, 含 `SynlenceRule`)
- 每次运行的摘要写进该次 workflow 的 Summary

### 本机手动跑

    cd SurgeRule
    python3 tools/fetch_surgerule.py                    # 抓取活跃源并写盘 (走 blob-SHA / tarball 缓存)
    python3 tools/build_groups.py                       # 按 groups.json 重建策略组汇总与 DMIT-Rules.conf
    python3 tools/fetch_surgerule.py --no-cache         # 忽略本地缓存, 全量新鲜拉取
    python3 tools/fetch_surgerule.py --include-archived # 连同已归档的 blackmatrix7 一起重抓
    python3 tools/fetch_surgerule.py --dry-run          # 只报告将要发生的变更
    python3 tools/fetch_surgerule.py --source v2fly     # 只处理某一个源

`.work/` 是按 Git blob SHA / commit tarball 内容寻址的下载缓存和 GitHub 目录树缓存, 不入库。

抓取器做的几件事:

- 目录树与分支 SHA 用 GitHub API 查询, **缓存 6 小时** —— 未认证时 API 只有 60 次/小时,
  每个仓库都重新列很快就用光了;
- 下载缓存按 **Git blob SHA** (`v2fly` 为整包 commit tarball, `SynlenceRule` 为 `git` 浅克隆稀疏检出目录 tarball) 内容寻址 (上游内容一变即自动失效), 并支持 `--no-cache` 强制绕过缓存重拉;
- 已归档上游 (`blackmatrix7`) 在常规抓取中默认跳过重复拉取并保留本地文件与索引 (可用 `--include-archived` 或 `--source blackmatrix7` 显式重抓);
- 带 token 请求 (CI 用 `GITHUB_TOKEN`, 本机用 `gh` 登录的凭据), **仅在进程内存中缓存, 不再向磁盘写入明文凭据**;
- **内容没变就不动文件**, 免得每次都产生一次无意义的时间戳 diff;
- `--source` 局部更新或某上游拉树失败/被截断时, 只清理对应正常源的子目录, **不会误删其它源或临时下载失败的本地文件**;
- 仓库根目录的手工规则集自动同步到 `rules/manual/`, 且清理上游文件时不会误删;
- 路径映射撞名检查 —— 两个上游文件写到同一个本地路径会直接报错并跳过覆盖,
  不会让规则集悄悄少一半;
- 抓完核对索引与磁盘是否对得上。

## 说明

- 规则内容全部来自上游各公开仓库: 原生 Surge 源只做排序 + 去重 + 行尾注释/误标通配符/非法字符类正则清洗 + 剔除不认识的行类型 (当前 0 条), `v2fly` 按官方 `include:` / `@attr` 语义展开为 Surge `RULE-SET` (忽略 `regexp:`)
- 各上游的许可证跟随其仓库本身 (Sukka 是 AGPL-3.0, `List/ip/china_ip.conf` 是 CC BY-SA 2.0)
- 上游新增 / 删除文件后, 下一次运行会自动同步 (目录树缓存过期后重新列)

