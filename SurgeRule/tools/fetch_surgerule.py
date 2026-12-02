#!/usr/bin/env python3
"""抓取并重建 SurgeRule 规则集。

上游有五个, 各有各的形态, 这里统一成一份自托管的规则库:

    Sukkaw/Surge               主力。DOMAIN-SET (裸域名) / non_ip / ip 三分,
                               分开存放 —— 顺序错了会失去 DNS 污染保护。
    blackmatrix7               按 App / 服务分区, 几百个独立规则集, 覆盖最细。
    Loyalsoldier/surge-rules   中等覆盖, 自维护。
    NSRingo/iRingo             Apple 生态 (Private Relay / News / Siri)。
    VirgilClyne/GetSomeFries  ASN 分流 + HTTPDNS 拦截。

用法:
    python3 fetch_surgerule.py                    # 抓取并写盘 (走 blob-SHA 缓存)
    python3 fetch_surgerule.py --no-cache         # 忽略本地缓存, 全量新鲜拉取
    python3 fetch_surgerule.py --dry-run          # 只报告将要发生的变更
    python3 fetch_surgerule.py --source Sukka     # 只处理某一个源
"""
import argparse
import concurrent.futures
import functools
import json
import os
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
WORK = ROOT / ".work"
UA = ("Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 "
      "(KHTML, like Gecko) Chrome/120 Safari/537.36")
WORKERS = 12
# 目录树缓存的有效期。GitHub 的 tree API 未认证时限流 60 次/小时,
# 每个仓库都重新列目录很快就用完了 —— 缓存几小时足够。
TREE_TTL = 6 * 3600
_TREE_MEMO = {}

# 手工维护的规则集: 文件放在仓库根目录 (用户的 Surge 配置按那个路径引用),
# 这里每次抓取都同步一份到 rules/manual/。
# 这些文件没有上游来源, 抓取器不碰它们的内容, 只负责搬运。
MANUAL_FILES = ("jp-media.list", "Apple-Push.list", "Apple-AI.list",
                "rex-media.list", "emby-media.list")
MANUAL_DIR = Path("rules") / "manual"

# Surge 能识别的规则行类型。URL-REGEX / PROCESS-NAME 也认,
# 上游本来就提供, 不做剔除。
SUPPORTED_SURGE = {
    "DOMAIN", "DOMAIN-SUFFIX", "DOMAIN-KEYWORD", "DOMAIN-WILDCARD",
    "USER-AGENT",
    "URL-REGEX", "IP-CIDR", "IP-CIDR6", "IP-ASN", "DEST-PORT", "IN-PORT",
    "SRC-IP", "PROTOCOL", "GEOIP", "PROCESS-NAME", "AND", "OR", "NOT",
}


def log(message):
    print(message, flush=True)


@functools.lru_cache(maxsize=1)
def github_token():
    """拿一个有配额的 GitHub token, 仅在进程内存中缓存, 不落盘。

    未认证的 tree API 只有 60 次/小时, 几个仓库就吃光了。
    CI 里用 GITHUB_TOKEN, 本机用 gh 登录的凭据。
    """
    for name in ("GITHUB_TOKEN", "GH_TOKEN"):
        value = os.environ.get(name)
        if value:
            return value.strip()
    try:
        result = subprocess.run(["gh", "auth", "token"],
                                capture_output=True, timeout=20)
        token = result.stdout.decode("utf-8", "ignore").strip()
        if result.returncode == 0 and token:
            return token
    except Exception:
        pass
    return ""


class Source:
    """一个上游规则源。

    repos        仓库坐标列表 [(仓库, 分支, 路径前缀)]
                 路径前缀为 None 表示只收仓库根目录下的文件
    dest_prefix  本地输出目录 (相对 SurgeRule/), 用于限定 prune 作用域
    exclude      排除的路径片段
    fmt          文件格式: domainset (裸域名) / ruleset (TYPE,value) / mixed
    """

    def __init__(self, name, repos, fmt, dest_prefix, exclude=(), note=""):
        self.name = name
        self.repos = tuple(repos)
        self.fmt = fmt
        self.dest_prefix = dest_prefix
        self.exclude = tuple(exclude)
        self.note = note


def build_sources():
    """五个上游源的登记信息。

    Sukka 取官方镜像 SukkaLab/ruleset.skk.moe —— 那是构建后的产物 (带去重、
    校验和元信息头), ruleset.skk.moe 官方 CDN 在国内访问极不稳定。
    """
    return [
        Source(
            name="Sukka",
            repos=[("SukkaLab/ruleset.skk.moe", "master", "List/")],
            fmt="mixed",
            dest_prefix=Path("rules/Sukka"),
            note="主力规则集, DOMAIN-SET / non_ip / ip 三分",
        ),
        Source(
            name="blackmatrix7",
            repos=[("blackmatrix7/ios_rule_script", "master", "rule/Surge/")],
            exclude=("_All.list", "_All_No_Resolve.list", "_Domain.list",
                     "_Resolve.list", "_MITM.sgmodule", "README.md"),
            fmt="ruleset",
            dest_prefix=Path("rules/blackmatrix7"),
            note="按 App / 服务分区, 覆盖最细",
        ),
        Source(
            name="Loyalsoldier",
            repos=[("Loyalsoldier/surge-rules", "release", "ruleset/")],
            fmt="ruleset",
            dest_prefix=Path("rules/Loyalsoldier/ruleset"),
            note="中等覆盖, 自维护",
        ),
        Source(
            name="Loyalsoldier-DS",
            repos=[("Loyalsoldier/surge-rules", "release", None)],
            # cncidr.txt / telegramcidr.txt 实为 IP-CIDR 格式, 与 ruleset/ 完全相同,
            # 不能放进 domainset/。
            exclude=("cncidr.txt", "telegramcidr.txt"),
            fmt="domainset",
            dest_prefix=Path("rules/Loyalsoldier/domainset"),
            note="Loyalsoldier 的 DOMAIN-SET 版本 (仓库根目录的裸域名文件)",
        ),
        Source(
            name="iRingo",
            repos=[
                ("NSRingo/PrivateRelay", "main", "rulesets/"),
                ("NSRingo/News", "main", "rulesets/"),
                ("NSRingo/Siri", "main", "rulesets/"),
            ],
            exclude=(".yaml", ".yml"),
            fmt="ruleset",
            dest_prefix=Path("rules/iRingo"),
            note="Apple 生态 (Private Relay / News / Siri)",
        ),
        Source(
            name="GetSomeFries",
            repos=[("VirgilClyne/GetSomeFries", "main", "ruleset/")],
            exclude=(".yaml", ".yml"),
            fmt="ruleset",
            dest_prefix=Path("rules/GetSomeFries"),
            note="ASN 分流 + HTTPDNS 拦截",
        ),
    ]


def curl_bytes(url, retries=4, timeout=120):
    """带重试的下载。上游偶发失败是常态, 单次失败不该中断整轮。"""
    last = None
    for attempt in range(retries):
        try:
            result = subprocess.run(
                ["curl", "-sSL", "--fail", "--max-time", str(timeout),
                 "--retry", "1", "--retry-delay", "1", "-A", UA, url],
                capture_output=True, timeout=timeout + 15)
            if result.returncode == 0 and result.stdout:
                return result.stdout
            last = result.stderr.decode("utf-8", "ignore")[:200]
        except Exception as exc:
            last = str(exc)
        time.sleep(1.2 * (attempt + 1))
    raise RuntimeError(f"{url}: {last or '下载失败'}")


def _read_tree_cache(cache):
    """读取新版目录树缓存 ({truncated, blobs}) 并校验元素包含 sha。"""
    data = json.loads(cache.read_text(encoding="utf-8"))
    if not isinstance(data, dict) or not isinstance(data.get("blobs"), list):
        return None
    blobs = data["blobs"]
    if not all(isinstance(item, list) and len(item) >= 3 for item in blobs):
        return None
    return blobs, bool(data.get("truncated"))


def github_tree(repo, branch, retries=3, use_cache=True):
    """列出仓库文件, 返回 ([(路径, 大小, sha)], 是否被截断)。结果缓存几小时。"""
    memo_key = (repo, branch)
    if memo_key in _TREE_MEMO:
        return _TREE_MEMO[memo_key]

    api = f"https://api.github.com/repos/{repo}/git/trees/{branch}?recursive=1"
    cache = WORK / "trees" / f"{repo.replace('/', '__')}@{branch}.json"
    if use_cache and cache.exists() and time.time() - cache.stat().st_mtime < TREE_TTL:
        try:
            cached = _read_tree_cache(cache)
            if cached is not None:
                _TREE_MEMO[memo_key] = cached
                return cached
        except Exception:
            pass

    token = github_token()
    last = None
    for attempt in range(retries):
        try:
            command = ["curl", "-sSL", "--fail", "--max-time", "120",
                       "-A", UA, "-H", "Accept: application/vnd.github+json"]
            if token:
                command += ["-H", f"Authorization: Bearer {token}"]
            command.append(api)
            result = subprocess.run(command, capture_output=True, timeout=150)
            if result.returncode != 0:
                raise RuntimeError(
                    result.stderr.decode("utf-8", "ignore")[:200])
            data = json.loads(result.stdout)
            if "tree" not in data:
                raise RuntimeError(str(data.get("message"))[:120])
            truncated = bool(data.get("truncated"))
            if truncated:
                log(f"警告: {repo} 的目录树被 GitHub 截断了, 文件可能不全")
            blobs = [x for x in data["tree"] if x.get("type") == "blob"]
            out = [[x["path"], x.get("size", 0), x.get("sha", "")] for x in blobs]
            cache.parent.mkdir(parents=True, exist_ok=True)
            cache.write_text(
                json.dumps({"truncated": truncated, "blobs": out}),
                encoding="utf-8",
            )
            result_pair = (out, truncated)
            _TREE_MEMO[memo_key] = result_pair
            return result_pair
        except Exception as exc:
            last = exc
        time.sleep(1.5 * (attempt + 1))

    # 拉不到就用缓存的旧目录树 —— 上游当天没动的话内容是一样的。
    if cache.exists():
        try:
            cached = _read_tree_cache(cache)
            if cached is not None:
                log(f"{repo}: 用缓存的目录树兜底")
                _TREE_MEMO[memo_key] = cached
                return cached
        except Exception:
            pass
    raise RuntimeError(f"{repo}@{branch}: {last}")


class Downloader:
    """按 Git blob SHA 内容寻址的下载器, 同一地址在进程内只下一次。"""

    def __init__(self, cache_dir, use_cache=True):
        self.cache_dir = cache_dir
        self.use_cache = use_cache
        self.cache_dir.mkdir(parents=True, exist_ok=True)
        self.memo = {}
        self.inflight = {}
        self.guard = threading.Lock()

    def _cache_path(self, blob_sha):
        return self.cache_dir / f"{blob_sha}.bin"

    def get(self, url, blob_sha="", retries=4, timeout=120):
        # 用 Event 而不是 Lock 做去重 —— 下载期间不持锁, 免得互相等待。
        with self.guard:
            if url in self.memo:
                return self.memo[url]
            event = self.inflight.get(url)
            owner = event is None
            if owner:
                event = threading.Event()
                self.inflight[url] = event
        if not owner:
            event.wait(timeout=timeout * retries + 30)
            with self.guard:
                if url in self.memo:
                    return self.memo[url]
            raise RuntimeError(f"{url}: 同一来源被其它线程判定为下载失败")
        try:
            cache_key = blob_sha if (self.use_cache and blob_sha) else ""
            path = self._cache_path(cache_key) if cache_key else None
            if path is not None and path.exists() and path.stat().st_size:
                data = path.read_bytes()
            else:
                data = curl_bytes(url, retries=retries, timeout=timeout)
                if path is not None:
                    self.cache_dir.mkdir(parents=True, exist_ok=True)
                    tmp_fd, tmp_name = tempfile.mkstemp(
                        dir=self.cache_dir, prefix=f".{cache_key}.")
                    try:
                        with os.fdopen(tmp_fd, "wb") as handle:
                            handle.write(data)
                        os.replace(tmp_name, path)
                    except Exception:
                        if os.path.exists(tmp_name):
                            os.unlink(tmp_name)
                        raise
            with self.guard:
                self.memo[url] = data
            return data
        finally:
            with self.guard:
                self.inflight.pop(url, None)
            event.set()


def parse_domainset(payload):
    """DOMAIN-SET 格式: 正文是裸域名, 一行一个。"""
    entries = []
    for raw in payload.decode("utf-8-sig", "ignore").splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or line.startswith(";"):
            continue
        # 上游偶尔在域名后面跟注释, 去掉
        line = line.split("//", 1)[0].split("#", 1)[0].strip()
        if line:
            entries.append(line)
    return entries


def parse_ruleset(payload):
    """RULE-SET 格式: 每行是 TYPE,value。返回 [(类型, 值)]。"""
    entries = []
    for raw in payload.decode("utf-8-sig", "ignore").splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or line.startswith(";"):
            continue
        while line.startswith("-"):
            line = line[1:].strip()
        if "," not in line:
            continue
        kind, value = line.split(",", 1)
        kind = kind.strip().upper()
        value = value.strip()
        if kind and value:
            entries.append((kind, value))
    return entries


def detect_format(text):
    """看正文长什么样判断格式 —— 同一目录里两种格式混放时靠这个区分。"""
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or line.startswith(";"):
            continue
        if "," in line:
            kind = line.split(",", 1)[0].strip().upper()
            if kind in SUPPORTED_SURGE:
                return "ruleset"
        return "domainset"
    return "domainset"


def header_of(payload):
    """取文件头部注释 (上游自带的元信息, 原样保留)。"""
    lines = []
    for raw in payload.decode("utf-8-sig", "ignore").splitlines():
        if raw.startswith("#"):
            lines.append(raw.rstrip())
            continue
        if not raw.strip():
            if lines:
                break
            continue
        break
    return lines


def source_files(source, use_cache=True):
    """列出这个源要收的文件: ([(仓库, 分支, 上游路径, 大小, sha)], 是否截断)。"""
    out = []
    any_truncated = False
    for repo, branch, prefix in source.repos:
        blobs, truncated = github_tree(repo, branch, use_cache=use_cache)
        any_truncated = any_truncated or truncated
        for path, size, sha in blobs:
            if prefix is None:
                if "/" in path:
                    continue
            elif not path.startswith(prefix):
                continue
            if any(bad in path for bad in source.exclude):
                continue
            out.append((repo, branch, path, size, sha))
    return out, any_truncated


def local_path(source, repo, upstream_path):
    """上游路径 -> 本地路径。

    目录层级保留来源信息: Sukka 的 domainset / non_ip / ip 要分开放
    (顺序错了会失去 DNS 污染保护); blackmatrix7 有嵌套目录
    (Cloud/NeteaseCloud/NeteaseCloud.list), 必须原样保留, 拍平会撞名。
    """
    parts = upstream_path.split("/")
    if source.name == "Sukka":
        # List/<bucket>/<file> -> rules/Sukka/<bucket>/<file>
        return Path("rules") / source.name / Path(*parts[1:])
    if source.name == "blackmatrix7":
        # rule/Surge/<...> -> rules/blackmatrix7/<...>
        # rule/Surge/Cloud/NeteaseCloud/NeteaseCloud.list -> 原样保留嵌套
        return Path("rules") / source.name / Path(*parts[2:])
    if source.name == "Loyalsoldier-DS":
        # 仓库根目录的 apple.txt -> rules/Loyalsoldier/domainset/apple.txt
        return Path("rules") / "Loyalsoldier" / "domainset" / parts[-1]
    if source.name == "Loyalsoldier":
        # ruleset/apple.txt -> rules/Loyalsoldier/ruleset/apple.txt
        return Path("rules") / "Loyalsoldier" / Path(*parts)
    if source.name == "iRingo":
        # rulesets/News.list -> rules/iRingo/News/News.list
        return Path("rules") / source.name / repo.split("/")[1] / Path(*parts[1:])
    # GetSomeFries: ruleset/ASN.Telegram.list -> rules/GetSomeFries/ASN.Telegram.list
    return Path("rules") / source.name / Path(*parts[1:])


def render(header, body, fmt):
    """生成落地文件内容 (body 已去重排序)。头部沿用上游自带的元信息。"""
    out = []
    if header:
        out.extend(header)
        out.append("")
    if fmt == "domainset":
        out.extend(body)
    else:
        out.extend(f"{kind},{value}" for kind, value in body)
    return ("\n".join(out) + "\n").encode("utf-8")


def fetch_source(source, downloader, out_dir, dry_run=False, use_cache=True):
    """抓一个源, 返回 (条目列表, 错误列表, 预期路径集合, 目录树是否截断)。"""
    files, truncated = source_files(source, use_cache=use_cache)
    expected_paths = {
        str(local_path(source, repo, upstream_path))
        for repo, _branch, upstream_path, _size, _sha in files
    }
    log(f"{source.name}: 上游 {len(files)} 个文件")

    def handle(item):
        repo, branch, upstream_path, _size, sha = item
        url = f"https://raw.githubusercontent.com/{repo}/{branch}/{upstream_path}"
        payload = downloader.get(url, blob_sha=sha)
        fmt = source.fmt
        if fmt == "mixed":
            fmt = detect_format(payload.decode("utf-8-sig", "ignore"))
        return (local_path(source, repo, upstream_path), repo, branch,
                upstream_path, payload, fmt)

    results = []
    errors = []
    with concurrent.futures.ThreadPoolExecutor(WORKERS) as pool:
        futures = {pool.submit(handle, item): item for item in files}
        for future in concurrent.futures.as_completed(futures):
            repo, _branch, upstream_path, _size, _sha = futures[future]
            try:
                results.append(future.result())
            except Exception as exc:
                errors.append(f"{repo}/{upstream_path}: {exc}")

    # 路径映射撞名检查: 两个上游文件写到同一个本地路径, 后写的会盖掉先写的,
    # 规则集就会少一半 —— 必须在这里拦住并跳过重复条目。
    seen = {}
    deduped_results = []
    for rel, repo, branch, upstream_path, payload, fmt in results:
        key = str(rel)
        origin = f"{repo}/{upstream_path}"
        if key in seen:
            errors.append(f"路径冲突: {key} 同时对应 {seen[key]} 和 {origin}")
            continue
        seen[key] = origin
        deduped_results.append((rel, repo, branch, upstream_path, payload, fmt))

    entries = []
    for rel, repo, branch, upstream_path, payload, fmt in deduped_results:
        if fmt == "domainset":
            body = sorted(set(parse_domainset(payload)))
            if any("," in line for line in body):
                log(f"警告: {rel} 标为 domainset 但包含逗号规则行, 请检查格式")
            unsupported = []
        else:
            parsed = parse_ruleset(payload)
            unsupported = sorted({k for k, _ in parsed
                                  if k not in SUPPORTED_SURGE})
            body = sorted({(k, v) for k, v in parsed if k in SUPPORTED_SURGE})
        path = out_dir / rel
        content = render(header_of(payload), body, fmt)
        entries.append({
            "path": str(rel),
            "source": source.name,
            "format": fmt,
            "entry_count": len(body),
            "size": len(content),
            "upstream": f"https://github.com/{repo}/blob/{branch}/{upstream_path}",
            "unsupported_types": unsupported,
        })
        if not dry_run:
            path.parent.mkdir(parents=True, exist_ok=True)
            # 内容没变就不动文件 —— 免得每次都产生一次无意义的时间戳 diff。
            if not path.exists() or path.read_bytes() != content:
                path.write_bytes(content)
    return entries, errors, expected_paths, truncated


def prune(out_dir, keep, prefixes=None):
    """删掉上游已经不再提供的文件。

    rules/manual/ 是手工维护的, 不归上游管 —— 跳过。
    传入 prefixes 时仅扫描对应源的子目录, 防止局部更新或拉树失败时误删其它源。
    """
    rules_dir = out_dir / "rules"
    if not rules_dir.exists():
        return []
    roots = [out_dir / p for p in prefixes] if prefixes is not None else [rules_dir]
    keep_names = set(keep)
    removed = []
    for scan_root in roots:
        if not scan_root.exists():
            continue
        for path in sorted(scan_root.rglob("*")):
            if not path.is_file():
                continue
            if MANUAL_DIR in path.relative_to(out_dir).parents:
                continue
            rel = str(path.relative_to(out_dir))
            if rel not in keep_names:
                path.unlink()
                removed.append(rel)
        for path in sorted(scan_root.rglob("*"), reverse=True):
            if path != rules_dir and path.is_dir() and not any(path.iterdir()):
                path.rmdir()
        if scan_root != rules_dir and scan_root.is_dir() and not any(scan_root.iterdir()):
            scan_root.rmdir()
    return removed


def sync_manual(out_dir, dry_run=False):
    """把仓库根目录的手工规则集同步到 rules/manual/。

    根目录那几个文件是用户 Surge 配置直接引用的, 不能挪走;
    这里留一份副本, 让 rules/ 下能一次凑齐所有规则集。
    """
    root = out_dir.parent
    target_dir = out_dir / MANUAL_DIR
    copied = []
    for name in MANUAL_FILES:
        src = root / name
        if not src.exists():
            log(f"手工规则 {name} 不在仓库根目录, 跳过")
            continue
        payload = src.read_bytes()
        dst = target_dir / name
        changed = not dst.exists() or dst.read_bytes() != payload
        copied.append((name, changed))
        if changed and not dry_run:
            target_dir.mkdir(parents=True, exist_ok=True)
            dst.write_bytes(payload)
    if not dry_run:
        # 根目录删掉的文件, 这里也要跟着删
        if target_dir.exists():
            for path in sorted(target_dir.glob("*.list")):
                if path.name not in MANUAL_FILES:
                    path.unlink()
    changed = [name for name, is_changed in copied if is_changed]
    log(f"手工规则集: {len(copied)} 个, 更新 {len(changed)} 个")
    return copied


def manual_entries(out_dir):
    """手工规则集的索引条目。"""
    out = []
    target_dir = out_dir / MANUAL_DIR
    if not target_dir.exists():
        return out
    for path in sorted(target_dir.glob("*.list")):
        payload = path.read_bytes()
        entries = parse_ruleset(payload)
        counts = {}
        for kind, _value in entries:
            counts[kind] = counts.get(kind, 0) + 1
        out.append({
            "path": str(path.relative_to(out_dir)),
            "source": "手工维护",
            "format": "ruleset",
            "entry_count": len(entries),
            "size": len(payload),
            "upstream": "",
            "unsupported_types": [],
            "type_counts": counts,
        })
    return out


def build_catalog(entries, out_dir):
    by_source = {}
    for entry in entries:
        by_source.setdefault(entry["source"], []).append(entry)
    # 索引必须跟磁盘对得上 —— 用户加载的是 rules/ 下的文件。
    missing = [e["path"] for e in entries
               if not (out_dir / e["path"]).exists()]
    if missing:
        log(f"警告: {len(missing)} 个文件没落盘, 索引与实际不符")
    catalog = {
        "rule_count": len(entries),
        "total_entry_count": sum(e["entry_count"] for e in entries),
        "sources": [
            {
                "name": name,
                "file_count": len(items),
                "entry_count": sum(i["entry_count"] for i in items),
            }
            for name, items in sorted(by_source.items())
        ],
        "rules": sorted(entries, key=lambda e: e["path"].lower()),
    }
    (out_dir / "catalog.json").write_text(
        json.dumps(catalog, ensure_ascii=False, indent=1), encoding="utf-8")
    return catalog


def main():
    parser = argparse.ArgumentParser(description="抓取 SurgeRule 规则集")
    parser.add_argument("--dry-run", action="store_true",
                        help="只报告将要发生的变更, 不写盘")
    parser.add_argument("--no-cache", action="store_true",
                        help="忽略本地目录树与 blob 下载缓存, 全量新鲜拉取")
    parser.add_argument("--source", action="append",
                        help="只处理指定的源 (可重复)")
    parser.add_argument("--out", default=str(ROOT))
    args = parser.parse_args()

    out_dir = Path(args.out)
    use_cache = not args.no_cache
    WORK.mkdir(parents=True, exist_ok=True)
    downloader = Downloader(WORK / "cache", use_cache=use_cache)

    sources = build_sources()
    if args.source:
        wanted = {s.lower() for s in args.source}
        sources = [s for s in sources if s.name.lower() in wanted]
        if not sources:
            log(f"没有匹配的源: {args.source}")
            return 1

    existing_by_path = {}
    catalog_path = out_dir / "catalog.json"
    if catalog_path.exists():
        try:
            old_catalog = json.loads(catalog_path.read_text(encoding="utf-8"))
            for entry in old_catalog.get("rules", []):
                if "path" in entry:
                    existing_by_path[entry["path"]] = entry
        except Exception as exc:
            log(f"警告: 读取旧 catalog.json 失败 ({exc}), 将仅基于本轮结果重建")

    entries = []
    errors = []
    prune_prefixes = []
    prune_keep = set()
    tree_failed = False

    for source in sources:
        try:
            source_entries, source_errors, expected_paths, truncated = fetch_source(
                source, downloader, out_dir,
                dry_run=args.dry_run, use_cache=use_cache)
        except Exception as exc:
            tree_failed = True
            errors.append(f"{source.name}: {exc}")
            log(f"  {source.name}: 拉取目录树失败 ({exc}), 保留已有本地文件")
            continue
        entries += source_entries
        errors += source_errors
        if source_errors:
            log(f"  {source.name}: {len(source_errors)} 个文件下载失败")
        if not truncated:
            prune_prefixes.append(source.dest_prefix)
            prune_keep.update(expected_paths)
        else:
            log(f"  {source.name}: 目录树被截断, 跳过该源的过期清理")

    if not args.dry_run:
        removed = (
            prune(out_dir, prune_keep, prefixes=prune_prefixes)
            if prune_prefixes
            else []
        )
        sync_manual(out_dir)

        fetched_paths = {e["path"] for e in entries}
        preserved = []
        for path, old_entry in existing_by_path.items():
            if old_entry.get("source") == "手工维护":
                continue
            if path in fetched_paths:
                continue
            if (out_dir / path).exists():
                preserved.append(old_entry)

        catalog_entries = entries + preserved + manual_entries(out_dir)
        catalog = build_catalog(catalog_entries, out_dir)
        log(f"catalog: {catalog['rule_count']} 个文件, "
            f"{catalog['total_entry_count']} 条规则")
        if removed:
            log(f"清理了 {len(removed)} 个上游已删除的文件")
        summary_entries = catalog_entries
    else:
        summary_entries = entries

    summary = {}
    for entry in summary_entries:
        summary[entry["source"]] = summary.get(entry["source"], 0) + 1
    log(f"完成: {len(summary_entries)} 个文件, 失败 {len(errors)} 个")
    for name, count in sorted(summary.items()):
        log(f"  {name}: {count} 个文件")
    if errors:
        log("失败明细 (前 20 条):")
        for line in errors[:20]:
            log(f"  {line}")
        # 少量文件失败不该让整轮失败, 超过 5% 或整个源目录树失败才判本轮失败。
        if tree_failed or len(errors) > max(10, len(entries) * 0.05):
            log("失败过多, 本轮视为失败")
            return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
