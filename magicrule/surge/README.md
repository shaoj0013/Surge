# MagicRule — Surge 规则集

从 [magicrule.pages.dev/#/c/Surge](https://magicrule.pages.dev/#/c/Surge) 抓取的完整 Surge 规则集。

| 指标 | 数值 |
| --- | --- |
| 规则条数 | 1,185 |
| 有效行数 | 805,606 |
| 规则体积 | 24.7 MB |
| 站点数据版本 | 2026-11-28 |

## 目录内容

    surge/
    ├── catalog.json    # 结构化索引 (元数据 + 行数 + 类型分布 + 上游来源 + sha256)
    ├── catalog.csv     # 同上, 表格版, UTF-8 BOM, Excel 可直接打开
    ├── sources.json    # 每条规则的来源 (v2fly 分类文件 / 各家规则仓库的 raw 文件)
    └── rules/          # 1185 个 .list 规则文件, 文件名即规则名

## 内容从哪来

上游 2026-11-28 改版后, 规则清单索引还是公开的, 但规则文件本体要过人机校验才能拿到,
CI 里抓不到了。所以这里的规则内容改成从**原始来源**直接拉 —— v2fly 的分类文件和各家规则仓库的 raw 文件,
每个规则用了哪几个来源记在 `sources.json` 里 (推导方式见 [`../README.md`](../README.md))。

`catalog.json` 里 `rebuilt` 为 `true` 的 1,161 条是本轮重建出来的;
另外 24 条暂时找不到能还原的来源, 保留的是上一次从上游同步下来的内容。

## 规则格式

标准 Surge 规则集格式, 每个文件自带头部注释:

    # NAME: 115
    # AUTHOR: MagicRule
    # REPO: https://magicrule.pages.dev
    # UPDATED: 2026-11-07 03:20:35
    # DOMAIN: 1
    # DOMAIN-SUFFIX: 14

    DOMAIN,fhnfile.oss-cn-shenzhen.aliyuncs.com
    DOMAIN-SUFFIX,115.com
    DOMAIN-SUFFIX,115cdn.com

支持的行类型及数量:

| 类型 | 行数 |
| --- | --- |
| DOMAIN-SUFFIX | 504,327 |
| DOMAIN | 250,229 |
| IP-CIDR | 31,531 |
| IP-ASN | 10,180 |
| IP-CIDR6 | 8,603 |
| DOMAIN-KEYWORD | 581 |
| USER-AGENT | 155 |

抓取时只保留 Surge 认得的行类型 (白名单取自上游 `/data/meta/capabilities.json`),
`URL-REGEX` / `PROCESS-NAME` / `GEOIP` 三种虽然 Surge 认, 但放在规则集里不合适, 一样剔除。
`GEOIP` 是全局规则, 放在规则集里只会触发无谓的解析, 由配置里的 `GEOIP,CN,...` 统一处理。
头部注释里的类型计数会按剔除后的内容重算。

## 在 Surge 中使用

把 `rules/` 目录部署到可访问的 URL 下, 然后在配置中引用:

    [Rule]
    RULE-SET,https://your-host/magicrule/surge/rules/Advertising.list
    RULE-SET,https://your-host/magicrule/surge/rules/China.list
    RULE-SET,https://your-host/magicrule/surge/rules/Global.list

或者把整个目录克隆到本地, 用 `file://` 路径引用。

## 上游来源

1,161 / 1,185 条规则标注了上游仓库, 主要来自:

- `github.com` / `raw.githubusercontent.com` — 各类公开规则仓库
- `ruleset.skk.moe`
- `adguardteam.github.io`

每条规则的上游地址见 `catalog.json` 的 `providers` 字段。

## 更新

    cd magicrule
    python3 tools/fetch_magicrule.py          # 默认抓 Surge
    python3 tools/fetch_magicrule.py Surge   # 也可显式指定

脚本会复用已下载的文件, 只补齐缺失部分, 并重新生成 `catalog.json` 与 `catalog.csv`。

## 说明

- 站点同时提供 `DOMAIN-SET` 变体 (给非 Surge 客户端用), 本目录只收录 **完整规则** 变体
- 规则内容全部来自上游各公开仓库, 本目录只做聚合与索引; 唯一的加工是把国际域名
  统一写成 punycode (`爱范儿.com` → `xn--v4qz61fdrl.com`), 跟上游产物保持一致
- 抓取时间与站点数据版本见 `catalog.json` 的 `generated_at`
