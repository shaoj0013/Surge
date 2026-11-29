#!/usr/bin/env python3
"""重建规则来源映射 magicrule/surge/sources.json。

背景: MagicRule 改版后, 规则清单索引 (/data/index/<客户端>.json) 仍然公开,
但单条规则的 manifest 改由 POST /api/rule-manifest 发放, 且必须先过
Cloudflare Turnstile 人机校验 —— CI 里拿不到规则文件本体。

所以规则内容改为从它的原始来源直接拉取:
  * v2fly/domain-list-community: 站点里大量规则来自这个仓库的某个分类文件,
    上游只记了仓库根地址, 这里按内容比对反推出具体分类文件;
  * 其余来源是各家规则仓库的 raw 文件, 旧 catalog.json 里已经记着完整地址。

用法:
    python3 build_sources.py                 # 生成/更新 sources.json
    python3 build_sources.py --check         # 只报告覆盖情况, 不写文件
"""
import argparse
import concurrent.futures
import hashlib
import json
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
WORK = ROOT / ".work"
V2FLY_REPO = "v2fly/domain-list-community"
V2FLY_RAW = f"https://raw.githubusercontent.com/{V2FLY_REPO}/master/data"
V2FLY_TARBALL = (
    f"https://codeload.github.com/{V2FLY_REPO}/tar.gz/refs/heads/master")
V2FLY_ROOT_URL = f"https://github.com/{V2FLY_REPO}"
UA = ("Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 "
      "(KHTML, like Gecko) Chrome/120 Safari/537.36")

# 候选来源仓库: 有些规则旧 catalog 里压根没记来源 (上游自己拼出来的),
# 但这些仓库的文件名跟规则名是对得上的, 按名字找回来再比内容。
CANDIDATE_REPOS = (
    ("dler-io/Rules", "main"),
    ("LM-Firefly/Rules", "master"),
    ("ACL4SSR/ACL4SSR", "master"),
)
CANDIDATE_PATH_HINTS = ("provider", "ruleset", "services", "media",
                         "proxy", "special")

sys.path.insert(0, str(Path(__file__).resolve().parent))
from fetch_magicrule import (Fetcher, normalize_value,  # noqa: E402  复用同一套解析与缓存
                             normalized_set, parse_typed)

# Surge 不支持的行类型: 出现会让整份规则集加载失败。
UNSUPPORTED_SURGE = {"URL-REGEX", "PROCESS-NAME", "GEOIP"}
# 这些类型不是域名, 参与相似度比对只会引入噪声。
NON_DOMAIN_TYPES = {"IP-CIDR", "IP-CIDR6", "IP-ASN", "GEOIP"}


def log(message):
    print(message, flush=True)


FETCHER = Fetcher(WORK / "cache")


def curl_bytes(url, retries=4, timeout=90):
    """带重试的下载。上游偶发 404/超时是常态, 单次失败不该中断整轮。"""
    return FETCHER.get(url, retries=retries, timeout=timeout)


def ensure_v2fly():
    """下载并解包 v2fly 的 data/ 目录, 返回其中的分类文件目录。"""
    target = WORK / "v2fly"
    marker = target / ".stamp"
    if marker.exists():
        return Path(marker.read_text(encoding="utf-8").strip())
    if target.exists():
        shutil.rmtree(target)
    target.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory() as tmp:
        archive = Path(tmp) / "v2fly.tar.gz"
        archive.write_bytes(curl_bytes(V2FLY_TARBALL, timeout=300))
        with tarfile.open(archive) as tar:
            tar.extractall(target)
    inner = next(target.iterdir())
    data = inner / "data"
    if not data.is_dir():
        raise RuntimeError("v2fly 压缩包结构异常, 找不到 data/ 目录")
    marker.write_text(str(data), encoding="utf-8")
    return data


def parse_v2fly(data_dir, name, seen=None):
    """展开 v2fly 分类文件: 跟随 include: 指令, 返回 (类型, 值) 列表。

    渲染规则和 fetch_magicrule.py 保持一致:
      * 普通域名      -> DOMAIN-SUFFIX
      * full:域名     -> DOMAIN-SUFFIX + DOMAIN
      * domain:域名   -> DOMAIN
    """
    seen = seen if seen is not None else set()
    if name in seen:
        return []
    seen.add(name)
    path = data_dir / name
    if not path.is_file():
        return []
    domains = []
    for raw in path.read_text(encoding="utf-8", errors="ignore").splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("include:"):
            child = line.split(":", 1)[1].strip()
            child = child.split("#", 1)[0].strip()
            child = child.split("@", 1)[0].strip()
            domains += parse_v2fly(data_dir, child, seen)
        elif line.startswith("full:"):
            domain = line[len("full:"):].split()[0].split("@", 1)[0].lower()
            domains.append(("DOMAIN-SUFFIX", domain))
            domains.append(("DOMAIN", domain))
        elif line.startswith("domain:"):
            domains.append(("DOMAIN", line[len("domain:"):].split()[0].split("@", 1)[0].lower()))
        elif line.startswith("regexp:"):
            continue
        else:
            domains.append(("DOMAIN-SUFFIX", line.split()[0].split("@", 1)[0].lower()))
    return domains


def local_entries(path):
    """本地规则文件正文里的 (类型, 值)。"""
    if not path.exists():
        return []
    return parse_typed(path.read_bytes())


def v2fly_direct_count(data_dir, name):
    """文件里自己定义了多少条 (不算 include: 进来的)。

    v2fly 里有 google-gemini 这种纯转发文件, 展开后和 google-deepmind 一模一样,
    挑来源时要用这个把"真身"选出来, 不然同一份内容每次挑到的来源都不一样。
    """
    path = data_dir / name
    if not path.is_file():
        return 0
    count = 0
    for raw in path.read_text(encoding="utf-8", errors="ignore").splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or line.startswith("include:"):
            continue
        count += 1
    return count


def github_tree(repo, branch):
    """列仓库里的规则文件, 返回 (文件名归一化, raw 地址) 列表。

    拿不到就返回空 —— 少一批候选而已, 不该中断整轮。
    """
    api = f"https://api.github.com/repos/{repo}/git/trees/{branch}?recursive=1"
    try:
        data = json.loads(curl_bytes(api, retries=2, timeout=60))
    except Exception as exc:
        log(f"候选仓库 {repo} 列目录失败: {exc}")
        return []
    out = []
    for item in data.get("tree", []):
        path = item.get("path", "")
        if item.get("type") != "blob":
            continue
        if not path.endswith((".yaml", ".yml", ".list", ".txt", ".conf")):
            continue
        if not any(hint in path.lower() for hint in CANDIDATE_PATH_HINTS):
            continue
        raw = (f"https://raw.githubusercontent.com/{repo}/{branch}/"
               f"{path.replace(' ', '%20')}")
        out.append((re.sub(r"[^a-z0-9]", "", Path(path).stem.lower()), raw))
    return out


def build():
    catalog_path = ROOT / "surge" / "catalog.json"
    catalog = json.loads(catalog_path.read_text(encoding="utf-8"))
    rules_dir = ROOT / "surge" / "rules"

    log(f"读取旧 catalog: {len(catalog['rules'])} 条规则")

    # 规则清单优先用上游索引 (能发现上游新增的规则), 拉不到就用本地 catalog。
    provider_of = {r["name"]: (r.get("providers") or []) for r in catalog["rules"]}
    try:
        index = Fetcher(WORK / "cache").get_index("Surge")
        names = [rule["name"] for rule in index["rules"]]
        log(f"上游索引可用: {len(names)} 条规则 ({index.get('generated_at', '')})")
    except Exception as exc:
        log(f"上游索引拉取失败 ({exc}), 改用本地 catalog")
        names = [r["name"] for r in catalog["rules"]]

    data_dir = ensure_v2fly()
    v2_files = sorted(p.name for p in data_dir.iterdir() if p.is_file())
    log(f"v2fly 分类文件: {len(v2_files)} 个")

    expanded = {}
    for name in v2_files:
        expanded[name] = set(parse_v2fly(data_dir, name))
    direct_counts = {name: v2fly_direct_count(data_dir, name)
                     for name in v2_files}
    # 反向索引: 域名 -> 候选分类文件
    inverted = {}
    for name, entries in expanded.items():
        for kind, value in entries:
            inverted.setdefault(normalize_value(value), set()).add(name)
    log("v2fly 反向索引构建完成")

    provider_urls = sorted({p for ps in provider_of.values() for p in ps})
    provider_cache = {}
    provider_norm = {}

    def load_provider(url):
        if url not in provider_cache:
            try:
                provider_cache[url] = set(parse_typed(curl_bytes(url)))
                provider_norm[url] = normalized_set(provider_cache[url])
            except Exception:
                provider_cache[url] = None
                provider_norm[url] = set()
        return provider_cache[url]

    log(f"抓取 {len(provider_urls)} 个 provider 源")
    with concurrent.futures.ThreadPoolExecutor(12) as pool:
        list(pool.map(load_provider, provider_urls))
    failed = [u for u, v in provider_cache.items() if v is None]
    log(f"provider 抓取: 成功 {len(provider_urls) - len(failed)} 失败 {len(failed)}")

    mapping = {}
    stats = {"v2fly": 0, "provider": 0, "partial": 0, "unresolved": 0}
    incomplete = []
    by_name = {re.sub(r"[^a-z0-9]", "", name.lower()): name for name in v2_files}

    def source_ratio(entries, local, local_domains, entries_norm=None,
                     local_norm=None):
        """来源内容有多大比例真的出现在规则里 —— 上游会按规则挑来源, 不是全都要。"""
        if not entries:
            return 0.0
        # 按归一化后的值比: 中文域名和 punycode 是同一个域名, 不然会误判。
        if entries_norm is None:
            entries_norm = normalized_set(entries)
        if local_norm is None:
            local_norm = normalized_set(local)
        hit = len(entries_norm & local_norm)
        # 除了"来源里有多少落在规则里", 还得看"来源盖住了规则多少" ——
        # 光看占比会被大规则骗: 几千个域名凑巧都在规则里, 占比是 100%,
        # 但它对这个规则其实一点贡献都没有。
        min_cover = max(1, len(local) * 0.01)
        if hit / len(entries) >= 0.9 and hit >= min_cover:
            return hit / len(entries)
        # 类型对不上时退回按域名比
        src_domains = {value for _, value in entries_norm}
        dom_hit = len(src_domains & local_domains)
        if dom_hit / len(src_domains) < 0.9 or dom_hit < min_cover:
            return 0.0
        return dom_hit / len(src_domains)

    # 已有映射先校验: 还能覆盖住当前内容就沿用, 避免每次重跑都重新推导。
    existing_path = ROOT / "surge" / "sources.json"
    existing = {}
    if existing_path.exists():
        try:
            existing = json.loads(existing_path.read_text(encoding="utf-8")) \
                .get("clients", {}).get("Surge", {})
        except Exception:
            existing = {}

    def source_entries_of(source):
        if source.get("kind") == "v2fly":
            return expanded.get(source.get("file"), set())
        return provider_cache.get(source.get("url")) or set()

    # 候选仓库的文件名索引, 按需构建 (只在有规则缺来源时才去列目录)。
    name_index = None

    def candidates_by_name(name):
        nonlocal name_index
        if name_index is None:
            name_index = {}
            for repo, branch in CANDIDATE_REPOS:
                for stem, raw in github_tree(repo, branch):
                    name_index.setdefault(stem, []).append(raw)
            log(f"候选仓库文件名索引: {len(name_index)} 个")
        key = re.sub(r"[^a-z0-9]", "", name.lower())
        return name_index.get(key, [])

    for name in names:
        local = set(local_entries(rules_dir / f"{name}.list"))
        local_norm = normalized_set(local)
        local_domains = {normalize_value(v) for _, v in local}
        providers = [p for p in provider_of.get(name, [])
                     if p != V2FLY_ROOT_URL]

        kept = existing.get(name, {}).get("sources", [])
        if kept:
            union = set()
            for source in kept:
                union |= source_entries_of(source)
            if union and len(normalized_set(union) & local_norm) \
                    / max(1, len(local)) >= 0.99:
                mapping[name] = {"sources": kept}
                stats["沿用"] = stats.get("沿用", 0) + 1
                continue

        sources = []
        for url in providers:
            entries = provider_cache.get(url)
            if not entries:
                continue
            if source_ratio(entries, local, local_domains,
                            entries_norm=provider_norm.get(url),
                            local_norm=local_norm) >= 0.9:
                sources.append({"kind": "text", "url": url})

        # v2fly 分类文件: 选内容确实出现在规则里的那个。
        candidates = set()
        for domain in local_domains:
            candidates |= inverted.get(domain, set())
        best = None
        for candidate in sorted(candidates):
            entries = expanded[candidate]
            ratio = source_ratio(entries, local, local_domains,
                                 local_norm=local_norm)
            if ratio < 0.9:
                continue
            cover = len(normalized_set(entries) & local_norm)
            # 打平时挑"真身" (自己定义了条目的那个), 再按文件名定序 —— 同一个
            # 候选集合在两次运行里必须挑出同一个, 否则每次都会产生一次无意义提交。
            key = (ratio, cover, direct_counts.get(candidate, 0))
            if best is None or key > best[1] or (
                    key == best[1] and candidate < best[0]):
                best = (candidate, key)
        if best:
            sources.insert(0, {"kind": "v2fly", "file": best[0]})
        if not sources:
            # 旧 catalog 没记来源的规则: 按文件名在候选仓库里找,
            # 再比内容确认 —— 名字对得上但内容不符的不算。
            for url in candidates_by_name(name):
                entries = load_provider(url)
                if not entries:
                    continue
                if source_ratio(entries, local, local_domains,
                                entries_norm=provider_norm.get(url),
                                local_norm=local_norm) >= 0.9:
                    sources.append({"kind": "text", "url": url})
                    break
        if not sources:
            guessed = by_name.get(re.sub(r"[^a-z0-9]", "", name.lower()))
            if guessed:
                sources.append({"kind": "v2fly", "file": guessed})

        if sources:
            mapping[name] = {"sources": sources}
            kinds = {source["kind"] for source in sources}
            if "v2fly" in kinds:
                stats["v2fly"] += 1
            if "text" in kinds:
                stats["provider"] += 1
        else:
            stats["unresolved"] += 1
            incomplete.append(name)

    out = {
        "version": 2,
        "generated_at": catalog.get("generated_at", ""),
        "note": ("上游 manifest 需要人机校验, 规则内容改从各原始来源直接拉取; "
                 "每个来源是否启用按它在上次结果里的实际占比判定。"),
        "clients": {"Surge": mapping},
    }
    return out, stats, incomplete


def main():
    parser = argparse.ArgumentParser(description="生成规则来源映射")
    parser.add_argument("--check", action="store_true", help="只报告, 不写文件")
    parser.add_argument("--out", default=str(ROOT / "surge" / "sources.json"))
    args = parser.parse_args()

    WORK.mkdir(parents=True, exist_ok=True)
    mapping, stats, unresolved = build()
    log(f"来源统计: {stats}")
    if unresolved:
        log(f"未完全解析来源的规则 {len(unresolved)} 条: {unresolved[:20]}")
    if args.check:
        return 0
    Path(args.out).write_text(
        json.dumps(mapping, ensure_ascii=False, indent=1), encoding="utf-8")
    log(f"已写入 {args.out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
