# MagicRule 规则聚合

从 [MagicRule](https://magicrule.pages.dev) 抓取的客户端规则集。按客户端分目录存放。

| 目录 | 客户端 | 规则数 | 有效行数 | 体积 |
| --- | --- | --- | --- | --- |
| `surge/` | Surge | 1,185 | 178,010 | 24.7 MB |

详细说明见 [`surge/README.md`](surge/README.md)。

Surge 的规则文件在抓取时会只保留 Surge 认得的行类型
(白名单取自上游 `/data/meta/capabilities.json` 里 Surge 的 `line_type_options`),
另外 `URL-REGEX` / `PROCESS-NAME` / `GEOIP` 三种虽然 Surge 认, 但放在规则集里不合适, 一样剔除;
头部注释里的类型计数同步重算。

## 上游改版后的抓取原理

2026-11-28 上游改版, 站点结构变了:

| 接口 | 状态 |
| --- | --- |
| `GET /data/index/<客户端>.json` | 公开 —— 规则清单(名称、类型、行数、时间戳)照常可读 |
| `POST /api/rule-manifest` | **需人机校验** —— 领单条规则的 manifest 要先过 Cloudflare Turnstile |
| `GET /data/_shared/artifacts/<名称>` | 规则文件本体, 但地址只在 manifest 里, 拿不到 |
| `GET /data/rules/<客户端>/<hash>/manifest.json` | 旧路径, 已 404 |

也就是说**规则文件本体没法在 CI 里直接抓了**。所以抓取改成:

1. **清单**走公开的 `/data/index/<客户端>.json`, 规则叫什么、有多少行、上游什么时候更新的, 照旧;
2. **内容**回到各家原始来源直接拉 —— `v2fly/domain-list-community` 的分类文件, 以及各规则仓库的 raw 文件;
3. 每个规则到底用了哪几个来源, 记在 [`surge/sources.json`](surge/sources.json) 里, 由工具反推出来。

`sources.json` 的推导方式: 拿上一次落地的规则内容当基准, 逐个来源算「它有多少比例真的出现在规则里」,
只有基本对得上的才算这条规则真的用了它 —— 上游对每条规则是挑来源用的, 不是把 manifest 里列的来源全灌进去。
v2fly 那部分上游只记了仓库根地址, 这里按内容比对反推出具体是哪个分类文件。

比内容时会先做**归一化**: 域名转小写、国际域名转 punycode (中文域名和 `xn--` 形式是同一个域名)。
上游产物写的是 punycode, 各家来源写的五花八门, 不归一化就会把「同一个域名」当成「内容变了」。

另外有两条补充途径, 用来覆盖上游 manifest 没记来源的规则:

- 旧 `catalog.json` 里记了来源的, 拿来源直接比;
- 没记来源的, 按**文件名**在 `dler-io/Rules`、`LM-Firefly/Rules`、`ACL4SSR/ACL4SSR` 里找同名文件,
  再比内容确认 —— 名字对得上但内容不符的不算。

### 索引拉取的降级链

`/data/index/<客户端>.json` 虽然还是公开的, 但 **Cloudflare 会按出口 IP 段挑着拦**: 同一台机器上 `curl` 是 200,
GitHub Actions 的 runner 出口 IP 上却是 404。所以索引不能只直连, 按下面的顺序降级:

1. **直连** `https://magicrule.pages.dev/data/index/<客户端>.json`;
2. **公共读代理** `https://r.jina.ai/` 转发同一地址 —— 要带 `x-return-format: text` 头, 且 UA 得是 `curl` 这种朴素的,
   用浏览器 UA 会被它 403;
3. **本地兜底** 用库里已提交的 `surge/catalog.json` 当清单, 保证规则内容照常更新。

降级到第 3 步时, 规则**内容**仍然会更新 (内容走的是各家 raw 地址, 不经过上游), 但**上游新增的规则发现不了** ——
清单是死的。索引恢复可达后, 下一次运行会自动把新规则补进来。

### 三个工具

| 工具 | 作用 |
| --- | --- |
| `tools/build_sources.py` | 重建 `surge/sources.json`。已有映射先校验还能不能用, 覆盖得住就沿用; 只对新增或失效的规则重新推导 |
| `tools/fetch_magicrule.py` | 按来源重抓规则、重建 `catalog.json` / `catalog.csv` |
| `tools/install_launchd.sh` | 本机定时任务的安装脚本 |

## 重新抓取

    cd magicrule
    python3 tools/build_sources.py
    python3 tools/fetch_magicrule.py Surge

`.work/` 是下载缓存 (按来源 URL 存), 不入库。

### 增量是怎么判定的

每份来源都拉下来, 归一化之后和本地文件正文逐条比对, **只有真的变了才写盘**。本地文件本身就是状态, 不依赖任何启发式判断。

还有一道保险: 重建结果必须盖住上次的内容 —— 少了超过 1% 的条目, 这条规则就**保留旧文件不写**, 宁可让它停在旧版本, 也不让规则集凭空缩水。
目前有 73 条规则走的是这条保底路径(上游是多家来源拼的, 没法从单个来源还原), 23 条规则暂时没有来源映射, 同样保留旧内容。
这 96 条规则会一直停在最后一次成功重建的版本上, 直到反推出新的来源 —— 上游新增的规则不受影响 (清单是活的)。

「失败」分两种, 只有真失败才算这轮跑崩了:

| 情况 | 算不算失败 |
| --- | --- |
| 缺来源映射 (结构性缺口, 每轮都在) | 不算, 规则保留旧内容 |
| 下载 / 解析挂了 (来源抽风) | 算, 超过总数 5% 才判整轮失败 |

另外两个可选项:

| 参数 | 作用 |
| --- | --- |
| `--fast` | 条件请求: 带 `ETag` / `Last-Modified` 问一次, 服务器说没变就不重下正文。流量从 25MB 降到 1MB 以内 |
| `--force` | 忽略缓存, 全量重抓 |
| `--dry-run` | 只报告将要发生的变更, 不写盘 |

实测: 内容未变时报告「更新 0 条」, 不产生任何提交。

## 站点接口备忘

MagicRule 是纯前端站点, 数据通过以下静态路径获取:

| 路径 | 内容 |
| --- | --- |
| `/data/index/<客户端>.json` | 该客户端的全部规则索引 |
| `/data/meta/clients.json` | 支持的客户端列表 |
| `/data/meta/capabilities.json` | 各客户端支持的行类型与渲染选项 |
| `/data/meta/config.json` | 站点配置(图标目录等) |
| `/api/rule-manifest` | 单条规则的 manifest, **需 Turnstile 人机校验**, 脚本用不到 |
| `/data/_shared/artifacts/<名称>.<ext>` | 规则文件本体, 地址只在 manifest 里 |

站点无批量打包端点, 未知路径会回落到 SPA 的 `index.html` (HTTP 200 但内容是 HTML), 所以抓取时必须校验内容类型。

## 定时更新

两条路, 各有取舍。

### 方案 A: GitHub Actions(推荐)

仓库里已经带了 `.github/workflows/magicrule.yml`:

- 每天 **18:07 UTC**(北京时间 02:07)自动跑一次
- 抓取 → 有变化就 commit + push, 没变化就不产生提交
- 也可以在 Actions 页面手动触发, 支持 `force` 和 `fast` 两个开关
- 每次运行的摘要会写进该次 workflow 的 Summary

不需要本机开机, 也不占本机资源。唯一的要求是 `permissions: contents: write`(已在文件里配好)。

注意: GitHub 会在仓库连续 60 天无活动时停用定时任务。这个仓库更新很勤, 不会触发。

### 方案 B: 本机 launchd

    cd magicrule/tools
    ./install_launchd.sh

装一个 `com.surge.magicrule` 的 LaunchAgent, 每天 05:23 本机时间跑一遍, 抓完直接推回 GitHub。

    launchctl kickstart -p gui/$(id -u)/com.surge.magicrule   # 立即试跑
    tail -f ~/Library/Logs/surge/magicrule.log                 # 看日志
    ./install_launchd.sh --uninstall                           # 卸载

本机方案有个坑: `git push` 依赖 `gh` 的钥匙串凭据, 而后台任务在钥匙串锁定时读不到密码, 会静默失败。想避开就用方案 A——云端用 `GITHUB_TOKEN`, 没有这个问题。

### 两条别同时开

两个方案都往同一个 `main` 分支推, 同时开会互相覆盖。选一个就行。
