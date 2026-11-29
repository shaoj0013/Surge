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
    python3 fetch_surgerule.py                    # 抓取并写盘
    python3 fetch_surgerule.py --dry-run          # 只报告将要发生的变更
    python3 fetch_surgerule.py --source Sukka     # 只处理某一个源
"""
import argparse
import concurrent.futures
import hashlib
import json
import os
import subprocess
import sys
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

# 手工维护的规则集: 文件放在仓库根目录 (用户的 Surge 配置按那个路径引用),
# 这里每次抓取都同步一份到 rules/manual/。
# 这些文件没有上游来源, 抓取器不碰它们的内容, 只负责搬运。
MANUAL_FILES = ("jp-media.list", "Apple-Push.list",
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


def github_token():
    """拿一个有配额的 GitHub token。

    未认证的 tree API 只有 60 次/小时, 几个仓库就吃光了。
    CI 里用 GITHUB_TOKEN, 本机用 gh 登录的凭据。
    """
    for name in ("GITHUB_TOKEN", "GH_TOKEN"):
        value = os.environ.get(name)
        if value:
            return value.strip()
    cached = WORK / "gh_token"
    if cached.exists():
        return cached.read_text(encoding="utf-8").strip()
    try:
        result = subprocess.run(["gh", "auth", "token"],
                                capture_output=True, timeout=20)
        token = result.stdout.decode("utf-8", "ignore").strip()
        if result.returncode == 0 and token:
            WORK.mkdir(parents=True, exist_ok=True)
            cached.write_text(token, encoding="utf-8")
            return token
    except Exception:
        pass
    return ""


class Source:
    """一个上游规则源。

    repos        仓库坐标列表 [(仓库, 分支, 路径前缀)]
                 路径前缀为 None 表示只收仓库根目录下的文件
    exclude      排除的路径片段
    fmt          文件格式: domainset (裸域名) / ruleset (TYPE,value) / mixed
    """

    def __init__(self, name, repos, fmt, exclude=(), note=""):
        self.name = name
        self.repos = tuple(repos)
        self.exclude = tuple(exclude)
        self.fmt = fmt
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
            note="主力规则集, DOMAIN-SET / non_ip / ip 三分",
        ),
        Source(
            name="blackmatrix7",
            repos=[("blackmatrix7/ios_rule_script", "master", "rule/Surge/")],
            exclude=("_All.list", "_All_No_Resolve.list", "_Domain.list",
                     "_Resolve.list", "_MITM.sgmodule", "README.md"),
            fmt="ruleset",
            note="按 App / 服务分区, 覆盖最细",
        ),
        Source(
            name="Loyalsoldier",
            repos=[("Loyalsoldier/surge-rules", "release", "ruleset/")],
            fmt="ruleset",
            note="中等覆盖, 自维护",
        ),
        Source(
            name="Loyalsoldier-DS",
            repos=[("Loyalsoldier/surge-rules", "release", None)],
            fmt="domainset",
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
            note="Apple 生态 (Private Relay / News / Siri)",
        ),
        Source(
            name="GetSomeFries",
            repos=[("VirgilClyne/GetSomeFries", "main", "ruleset/")],
            exclude=(".yaml", ".yml"),
            fmt="ruleset",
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


def github_tree(repo, branch, retries=3):
    """列出仓库文件, 返回 [(路径, 大小)]。结果缓存几小时。"""
    api = f"https://api.github.com/repos/{repo}/git/trees/{branch}?recursive=1"
    cache = WORK / "trees" / f"{repo.replace('/', '__')}@{branch}.json"
    if cache.exists() and time.time() - cache.stat().st_mtime < TREE_TTL:
        try:
            return json.loads(cache.read_text(encoding="utf-8"))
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
            if data.get("truncated"):
                log(f"警告: {repo} 的目录树被 GitHub 截断了, 文件可能不全")
            blobs = [x for x in data["tree"] if x.get("type") == "blob"]
            out = [[x["path"], x.get("size", 0)] for x in blobs]
            cache.parent.mkdir(parents=True, exist_ok=True)
            cache.write_text(json.dumps(out), encoding="utf-8")
            return out
        except Exception as exc:
            last = exc
        time.sleep(1.5 * (attempt + 1))
    # 拉不到就用缓存的旧目录树 —— 上游当天没动的话内容是一样的。
    if cache.exists():
        try:
            log(f"{repo}: 用缓存的目录树兜底")
            return json.loads(cache.read_text(encoding="utf-8"))
        except Exception:
            pass
    raise RuntimeError(f"{repo}@{branch}: {last}")


class Downloader:
    """带磁盘缓存的下载器, 同一个地址只下一次。"""

    def __init__(self, cache_dir):
        self.cache_dir = cache_dir
        self.cache_dir.mkdir(parents=True, exist_ok=True)
        self.memo = {}
        self.inflight = {}
        self.guard = threading.Lock()

    def _cache_path(self, url):
        digest = hashlib.sha256(url.encode()).hexdigest()
        return self.cache_dir / (digest + ".bin")

    def get(self, url, retries=4, timeout=120):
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
            path = self._cache_path(url)
            if path.exists() and path.stat().st_size:
                data = path.read_bytes()
            else:
                data = curl_bytes(url, retries=retries, timeout=timeout)
                path.write_bytes(data)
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
    for raw in payload.decode("utf-8", "ignore").splitlines():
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
    for raw in payload.decode("utf-8", "ignore").splitlines():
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
    for raw in payload.decode("utf-8", "ignore").splitlines():
        if raw.startswith("#"):
            lines.append(raw.rstrip())
            continue
        if not raw.strip():
            if lines:
                break
            continue
        break
    return lines


def source_files(source):
    """列出这个源要收的文件: [(仓库, 分支, 上游路径, 大小)]。"""
    out = []
    for repo, branch, prefix in source.repos:
        for path, size in github_tree(repo, branch):
            if prefix is None:
                if "/" in path:
                    continue
            elif not path.startswith(prefix):
                continue
            if any(bad in path for bad in source.exclude):
                continue
            out.append((repo, branch, path, size))
    return out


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
    """生成落地文件内容。头部沿用上游自带的元信息。"""
    out = []
    if header:
        out.extend(header)
        out.append("")
    if fmt == "domainset":
        out.extend(sorted(set(body)))
    else:
        out.extend(f"{kind},{value}" for kind, value in sorted(set(body)))
    return ("\n".join(out) + "\n").encode("utf-8")


def fetch_source(source, downloader, out_dir, dry_run=False):
    """抓一个源, 返回 (条目列表, 错误列表)。"""
    files = source_files(source)
    log(f"{source.name}: 上游 {len(files)} 个文件")

    def handle(item):
        repo, branch, upstream_path, size = item
        url = f"https://raw.githubusercontent.com/{repo}/{branch}/{upstream_path}"
        payload = downloader.get(url)
        fmt = source.fmt
        if fmt == "mixed":
            fmt = detect_format(payload.decode("utf-8", "ignore"))
        return (local_path(source, repo, upstream_path), repo, branch,
                upstream_path, payload, fmt)

    results = []
    errors = []
    with concurrent.futures.ThreadPoolExecutor(WORKERS) as pool:
        futures = {pool.submit(handle, item): item for item in files}
        for future in concurrent.futures.as_completed(futures):
            upstream_path = futures[future][0]
            try:
                results.append(future.result())
            except Exception as exc:
                errors.append(f"{upstream_path}: {exc}")

    # 路径映射撞名检查: 两个上游文件写到同一个本地路径, 后写的会盖掉先写的,
    # 规则集就会少一半 —— 必须在这里拦住。
    seen = {}
    for rel, upstream_path, _repo, _branch, _payload, _fmt in results:
        key = str(rel)
        if key in seen:
            errors.append(f"路径冲突: {key} 同时对应 "
                          f"{seen[key]} 和 {upstream_path}")
        seen[key] = upstream_path

    entries = []
    for rel, repo, branch, upstream_path, payload, fmt in results:
        if fmt == "domainset":
            body = parse_domainset(payload)
            unsupported = []
        else:
            parsed = parse_ruleset(payload)
            unsupported = sorted({k for k, _ in parsed
                                  if k not in SUPPORTED_SURGE})
            body = [(k, v) for k, v in parsed if k in SUPPORTED_SURGE]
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
    return entries, errors


def prune(out_dir, keep):
    """删掉上游已经不再提供的文件。

    rules/manual/ 是手工维护的, 不归上游管 —— 跳过。
    """
    rules_dir = out_dir / "rules"
    if not rules_dir.exists():
        return []
    keep_names = set(keep)
    removed = []
    for path in sorted(rules_dir.rglob("*")):
        if not path.is_file():
            continue
        if MANUAL_DIR in path.relative_to(out_dir).parents:
            continue
        rel = str(path.relative_to(out_dir))
        if rel not in keep_names:
            path.unlink()
            removed.append(rel)
    for path in sorted(rules_dir.rglob("*"), reverse=True):
        if path.is_dir() and not any(path.iterdir()):
            path.rmdir()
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
    parser.add_argument("--source", action="append",
                        help="只处理指定的源 (可重复)")
    parser.add_argument("--out", default=str(ROOT))
    args = parser.parse_args()

    out_dir = Path(args.out)
    WORK.mkdir(parents=True, exist_ok=True)
    downloader = Downloader(WORK / "cache")

    sources = build_sources()
    if args.source:
        wanted = {s.lower() for s in args.source}
        sources = [s for s in sources if s.name.lower() in wanted]
        if not sources:
            log(f"没有匹配的源: {args.source}")
            return 1

    entries = []
    errors = []
    for source in sources:
        source_entries, source_errors = fetch_source(
            source, downloader, out_dir, dry_run=args.dry_run)
        entries += source_entries
        errors += source_errors
        if source_errors:
            log(f"  {source.name}: {len(source_errors)} 个文件下载失败")

    if not args.dry_run:
        removed = prune(out_dir, [e["path"] for e in entries])
        sync_manual(out_dir)
        entries = entries + manual_entries(out_dir)
        catalog = build_catalog(entries, out_dir)
        log(f"catalog: {catalog['rule_count']} 个文件, "
            f"{catalog['total_entry_count']} 条规则")
        if removed:
            log(f"清理了 {len(removed)} 个上游已删除的文件")

    summary = {}
    for entry in entries:
        summary[entry["source"]] = summary.get(entry["source"], 0) + 1
    log(f"完成: {len(entries)} 个文件, 失败 {len(errors)} 个")
    for name, count in sorted(summary.items()):
        log(f"  {name}: {count} 个文件")
    if errors:
        log("失败明细 (前 20 条):")
        for line in errors[:20]:
            log(f"  {line}")
        # 少量文件失败不该让整轮失败, 超过 5% 才判整轮崩了。
        if len(errors) > max(10, len(entries) * 0.05):
            log("失败过多, 本轮视为失败")
            return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
