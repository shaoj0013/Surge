#!/usr/bin/env python3
"""抓取并重建 SurgeRule 规则集。

接入以下上游并统一收归为自托管规则库:

    Sukkaw/Surge                    主力。DOMAIN-SET / non_ip / ip 三分。
    v2fly/domain-list-community     社区按 App / 公司细分域名库 (展开转 RULE-SET)。
    LM-Firefly/Rules                按 Apple / Global / Domestic / Game 等细分的原生 .list。
    ACL4SSR/ACL4SSR                 通用分流规则集。
    Repcz/Tool                      面向 Surge 持续维护的现代规则集。
    dler-io/Rules                   Dler 原生 Surge 规则集。
    Loyalsoldier/surge-rules        中等覆盖, 自维护 (ruleset + domainset)。
    NSRingo/iRingo                  Apple 生态 (Private Relay / News / Siri)。
    VirgilClyne/GetSomeFries        ASN 分流 + HTTPDNS 拦截。
    SynlenceLab/SynlenceRule        blackmatrix7 延续生态 (每日去重重建)。
    TG-Twilight/AWAvenue-Ads-Rule   秋风广告规则 (官方原生 Surge DOMAIN-SET / RULE-SET)。
    blackmatrix7/ios_rule_script    按 App / 服务分区 (已归档于 2026-10-28, 默认跳过重抓)。

用法:
    python3 fetch_surgerule.py                    # 抓取活跃源并写盘 (走缓存)
    python3 fetch_surgerule.py --no-cache         # 忽略本地缓存, 全量新鲜拉取
    python3 fetch_surgerule.py --include-archived # 连同已归档上游一起重抓
    python3 fetch_surgerule.py --dry-run          # 只报告将要发生的变更
    python3 fetch_surgerule.py --source v2fly     # 只处理某一个源
"""
import argparse
import concurrent.futures
import functools
import hashlib
import http.client
import io
import json
import os
import re
import ssl
import subprocess
import sys
import tarfile
import tempfile
import threading
import time
import urllib.parse
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
WORK = ROOT / ".work"
UA = ("Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 "
      "(KHTML, like Gecko) Chrome/120 Safari/537.36")
WORKERS = 12
SOURCE_WORKERS = 6
RENDERER_VERSION = 1
# 目录树 / ref 缓存的有效期。GitHub API 未认证时限流 60 次/小时,
# 每个仓库都重新请求很快就用完了 —— 缓存几小时足够。
TREE_TTL = 6 * 3600
_TREE_MEMO = {}
_REF_MEMO = {}
_MEMO_LOCK = threading.Lock()
_TLS_CONTEXT = ssl.create_default_context()
_THREAD_LOCAL = threading.local()

# 手工维护的规则集: 文件放在仓库根目录 (用户的 Surge 配置按那个路径引用),
# 这里每次抓取都同步一份到 rules/manual/。
# 这些文件没有上游来源, 抓取器不碰它们的内容, 只负责搬运。
MANUAL_FILES = ("jp-media.list", "Apple-Push.list", "Apple-AI.list",
                "rex-media.list", "emby-media.list", "Claude.list")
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
                 路径前缀为 None 表示只收仓库根目录下的文件, "" 表示全仓库
    dest_prefix  本地输出目录 (相对 SurgeRule/), 用于限定 prune 作用域
    exclude      排除的路径片段
    extensions   仅收录指定后缀的文件 (空元组表示不限)
    archived     上游是否已归档 (默认跳过重复拉取, 保留本地文件与索引)
    kind         抓取方式: "github" (逐文件)、"v2fly" (单 tarball) 或 "git_sparse" (浅克隆稀疏目录)
    fmt          文件格式: domainset (裸域名) / ruleset (TYPE,value) / mixed
    """

    def __init__(self, name, repos, fmt, dest_prefix, exclude=(),
                 extensions=(), archived=False, kind="github", note=""):
        self.name = name
        self.repos = tuple(repos)
        self.fmt = fmt
        self.dest_prefix = dest_prefix
        self.exclude = tuple(exclude)
        self.extensions = tuple(extensions)
        self.archived = archived
        self.kind = kind
        self.note = note


def build_sources():
    """上游源的登记信息。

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
            archived=True,
            note="按 App / 服务分区, 覆盖最细 (已归档于 2026-10-28)",
        ),
        Source(
            name="Loyalsoldier",
            repos=[("Loyalsoldier/surge-rules", "release", "ruleset/")],
            fmt="ruleset",
            dest_prefix=Path("rules/Loyalsoldier/ruleset"),
            note="中等覆盖, 自维护",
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
        Source(
            name="v2fly",
            repos=[("v2fly/domain-list-community", "master", "data/")],
            fmt="ruleset",
            dest_prefix=Path("rules/v2fly"),
            kind="v2fly",
            note="社区按 App/公司细分域名库 (展开 include 与 @attr 转 Surge RULE-SET)",
        ),
        Source(
            name="LM-Firefly",
            repos=[("LM-Firefly/Rules", "master", "")],
            exclude=("Clash-RuleSet-Classical/", "Clash-RuleSet-MRS/",
                     "Subconverter-base/", "Special/sources.list",
                     "Special/qBittorrent Search Plugin/"),
            extensions=(".list",),
            fmt="ruleset",
            dest_prefix=Path("rules/LM-Firefly"),
            note="按 Apple / Global / Domestic / Game / Adblock 等细分的原生 .list",
        ),
        Source(
            name="ACL4SSR",
            repos=[("ACL4SSR/ACL4SSR", "master", "Clash/Ruleset/")],
            extensions=(".list",),
            fmt="ruleset",
            dest_prefix=Path("rules/ACL4SSR"),
            note="ACL4SSR 通用分流规则集",
        ),
        Source(
            name="Repcz",
            repos=[("Repcz/Tool", "X", "Surge/")],
            extensions=(".list",),
            fmt="ruleset",
            dest_prefix=Path("rules/Repcz"),
            note="面向 Surge 持续维护的现代规则集 (AI / Emby / 流媒体 / 去广告)",
        ),
        Source(
            name="dler-io",
            repos=[("dler-io/Rules", "main", "Surge/Surge 3/Provider/")],
            extensions=(".list",),
            fmt="ruleset",
            dest_prefix=Path("rules/dler-io"),
            note="Dler 原生 Surge 规则集 (AI Suite / Apple Push / Discord 等)",
        ),
        Source(
            name="SynlenceRule",
            repos=[("SynlenceLab/SynlenceRule", "main", "Rules/Surge/")],
            exclude=(
                "_Resolve.list",
                "/ChinaMax/", "/ChinaMaxNoMedia/", "/ChinaMaxNoIP/", "/ChinaNoMedia/",
                "/US/", "/SG/", "/JP/", "/HK/", "/TW/", "/KR/",
            ),
            extensions=(".list",),
            fmt="ruleset",
            dest_prefix=Path("rules/SynlenceRule"),
            kind="git_sparse",
            note="blackmatrix7 延续生态, 每日聚合去重后的原生 Surge 规则集",
        ),
        Source(
            name="Ordiluna",
            repos=[("mingforge/ios-rules", "main", "rule/Surge/")],
            exclude=(
                "_All.list", "_All_No_Resolve.list", "_Domain.list",
                "_Resolve.list", "_No_Resolve.list", "_No_IPv6.list",
                "/AdvertisingTest/", "/AdGuardSDNSFilter/",
                "/ChinaMax/", "/ChinaMaxNoMedia/", "/ChinaMaxNoIP/",
                "/ChinaNoMedia/", "/ChinaTest/", "/ChinaIPsTest/",
                "rule/Surge/AdBlock.list", "rule/Surge/Example.list",
            ),
            extensions=(".list",),
            fmt="ruleset",
            dest_prefix=Path("rules/Ordiluna"),
            kind="git_sparse",
            note="Ordiluna (mingforge/ios-rules) 多源合并每日更新的原生 Surge 规则集",
        ),
        Source(
            name="AWAvenue",
            repos=[("TG-Twilight/AWAvenue-Ads-Rule", "main", "Filters/AWAvenue-Ads-Rule-Surge")],
            extensions=(".list",),
            fmt="mixed",
            dest_prefix=Path("rules/AWAvenue"),
            note="AWAvenue 秋风广告规则 (官方原生 Surge DOMAIN-SET 与 RULE-SET)",
        ),
    ]


def source_config_hash(source):
    """计算源配置的稳定哈希, 配置变化时自动使 catalog 增量缓存失效。"""
    payload = json.dumps(
        [
            list(source.repos),
            source.fmt,
            str(source.dest_prefix),
            list(source.exclude),
            list(source.extensions),
            source.kind,
        ],
        ensure_ascii=False,
    ).encode("utf-8")
    return hashlib.sha256(payload).hexdigest()[:16]


def _has_proxy_env():
    return any(
        os.environ.get(k)
        for k in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY",
                  "http_proxy", "https_proxy", "all_proxy")
    )


def _get_thread_conn(host, port, timeout):
    conns = getattr(_THREAD_LOCAL, "conns", None)
    if conns is None:
        conns = {}
        _THREAD_LOCAL.conns = conns
    key = (host, port)
    conn = conns.get(key)
    if conn is None:
        conn = http.client.HTTPSConnection(
            host, port, timeout=timeout, context=_TLS_CONTEXT)
        conns[key] = conn
    else:
        conn.timeout = timeout
        if conn.sock is not None:
            conn.sock.settimeout(timeout)
    return conn


def _drop_thread_conn(host, port):
    conns = getattr(_THREAD_LOCAL, "conns", None)
    if not conns:
        return
    conn = conns.pop((host, port), None)
    if conn is not None:
        try:
            conn.close()
        except Exception:
            pass


def curl_bytes(url, retries=4, timeout=120, extra_headers=None):
    """带重试的 curl 下载兜底。上游偶发失败是常态, 单次失败不该中断整轮。"""
    last = None
    header_args = []
    for k, v in (extra_headers or {}).items():
        header_args += ["-H", f"{k}: {v}"]
    for attempt in range(retries):
        try:
            result = subprocess.run(
                ["curl", "-sSL", "--fail", "--max-time", str(timeout),
                 "--retry", "1", "--retry-delay", "1", "-A", UA,
                 *header_args, url],
                capture_output=True, timeout=timeout + 15)
            if result.returncode == 0 and result.stdout:
                return result.stdout
            last = result.stderr.decode("utf-8", "ignore")[:200]
        except Exception as exc:
            last = str(exc)
        time.sleep(1.2 * (attempt + 1))
    raise RuntimeError(f"{url}: {last or '下载失败'}")


def _https_get_once(url, headers=None, timeout=120):
    """使用线程局部 HTTPS keep-alive 连接单次请求, 最多跟随 5 次重定向。"""
    cur_url = url
    cur_headers = dict(headers or {})
    orig_host = urllib.parse.urlsplit(url).hostname
    for _ in range(6):
        parsed = urllib.parse.urlsplit(cur_url)
        if parsed.scheme != "https" or not parsed.hostname:
            raise RuntimeError(f"非 HTTPS 地址: {cur_url}")
        host = parsed.hostname
        port = parsed.port or 443
        target = parsed.path or "/"
        if parsed.query:
            target = f"{target}?{parsed.query}"
        req_headers = {
            "User-Agent": UA,
            "Connection": "keep-alive",
        }
        for k, v in cur_headers.items():
            if k.lower() == "authorization" and host != orig_host:
                continue
            req_headers[k] = v
        conn = _get_thread_conn(host, port, timeout)
        try:
            conn.request("GET", target, headers=req_headers)
            resp = conn.getresponse()
            body = resp.read()
            status = resp.status
            location = resp.getheader("Location")
            if resp.will_close:
                _drop_thread_conn(host, port)
        except (http.client.HTTPException, OSError):
            _drop_thread_conn(host, port)
            raise
        if status in (301, 302, 303, 307, 308) and location:
            cur_url = urllib.parse.urljoin(cur_url, location)
            continue
        if status == 200 and body:
            return body
        if status >= 400:
            _drop_thread_conn(host, port)
        raise RuntimeError(f"HTTP {status}" + ("" if body else " (empty body)"))
    raise RuntimeError("重定向次数过多")


def _https_get_bytes(url, headers=None, retries=4, timeout=120):
    """优先走线程局部 HTTPS keep-alive 连接池; 有代理或最终失败时回退到 curl。"""
    if _has_proxy_env() or not url.startswith("https://"):
        return curl_bytes(url, retries=retries, timeout=timeout, extra_headers=headers)
    last = None
    for attempt in range(retries):
        try:
            return _https_get_once(url, headers=headers, timeout=timeout)
        except Exception as exc:
            last = str(exc)
        if attempt + 1 < retries:
            time.sleep(1.2 * (attempt + 1))
    try:
        return curl_bytes(url, retries=1, timeout=timeout, extra_headers=headers)
    except Exception as exc:
        raise RuntimeError(f"{url}: {last or exc}") from exc


def _github_api_json(api, retries=3):
    """请求 GitHub API 并返回解析后的 JSON。"""
    token = github_token()
    headers = {"Accept": "application/vnd.github+json"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    raw = _https_get_bytes(api, headers=headers, retries=retries, timeout=120)
    return json.loads(raw)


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
    with _MEMO_LOCK:
        if memo_key in _TREE_MEMO:
            return _TREE_MEMO[memo_key]

    api = f"https://api.github.com/repos/{repo}/git/trees/{branch}?recursive=1"
    cache = WORK / "trees" / f"{repo.replace('/', '__')}@{branch}.json"
    if use_cache and cache.exists() and time.time() - cache.stat().st_mtime < TREE_TTL:
        try:
            cached = _read_tree_cache(cache)
            if cached is not None:
                with _MEMO_LOCK:
                    _TREE_MEMO[memo_key] = cached
                return cached
        except Exception:
            pass

    try:
        data = _github_api_json(api, retries=retries)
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
        with _MEMO_LOCK:
            _TREE_MEMO[memo_key] = result_pair
        return result_pair
    except Exception as exc:
        # 拉不到就用缓存的旧目录树 —— 上游当天没动的话内容是一样的。
        if cache.exists():
            try:
                cached = _read_tree_cache(cache)
                if cached is not None:
                    log(f"{repo}: 用缓存的目录树兜底")
                    with _MEMO_LOCK:
                        _TREE_MEMO[memo_key] = cached
                    return cached
            except Exception:
                pass
        raise RuntimeError(f"{repo}@{branch}: {exc}") from exc


def github_ref_sha(repo, branch, retries=3, use_cache=True):
    """获取分支最新的 commit SHA, 结果缓存几小时。"""
    memo_key = (repo, branch)
    with _MEMO_LOCK:
        if memo_key in _REF_MEMO:
            return _REF_MEMO[memo_key]

    api = f"https://api.github.com/repos/{repo}/git/ref/heads/{branch}"
    cache = WORK / "trees" / f"{repo.replace('/', '__')}@{branch}.ref.json"
    if use_cache and cache.exists() and time.time() - cache.stat().st_mtime < TREE_TTL:
        try:
            sha = json.loads(cache.read_text(encoding="utf-8")).get("sha", "")
            if sha:
                with _MEMO_LOCK:
                    _REF_MEMO[memo_key] = sha
                return sha
        except Exception:
            pass

    try:
        data = _github_api_json(api, retries=retries)
        sha = data.get("object", {}).get("sha", "")
        if not sha:
            raise RuntimeError(str(data.get("message"))[:120] or "缺少 commit sha")
        cache.parent.mkdir(parents=True, exist_ok=True)
        cache.write_text(json.dumps({"sha": sha}), encoding="utf-8")
        with _MEMO_LOCK:
            _REF_MEMO[memo_key] = sha
        return sha
    except Exception as exc:
        if cache.exists():
            try:
                sha = json.loads(cache.read_text(encoding="utf-8")).get("sha", "")
                if sha:
                    log(f"{repo}: 用缓存的分支 SHA 兜底")
                    with _MEMO_LOCK:
                        _REF_MEMO[memo_key] = sha
                    return sha
            except Exception:
                pass
        raise RuntimeError(f"{repo}@{branch}: {exc}") from exc


class Downloader:
    """按 Git blob SHA 内容寻址的下载器, 同一地址在进程内只下一次。"""

    def __init__(self, cache_dir, use_cache=True):
        self.cache_dir = cache_dir
        self.use_cache = use_cache
        self.cache_dir.mkdir(parents=True, exist_ok=True)
        self.memo = {}
        self.inflight = {}
        self.touched_names = set()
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
                with self.guard:
                    self.touched_names.add(path.name)
            else:
                data = _https_get_bytes(url, retries=retries, timeout=timeout)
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
                        self.touched_names.add(path.name)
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


def _sanitize_url_regex(pattern):
    """校验 URL-REGEX 正则, 自动转义字符类中紧邻 shorthand 的连字符; 无效返回 None。"""
    try:
        re.compile(pattern)
        return pattern
    except re.error:
        fixed = re.sub(r"(\\[wdsWDS])-(?=[^\]]*\])", r"\1\-", pattern)
        try:
            re.compile(fixed)
            return fixed
        except re.error:
            return None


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
        if kind not in ("URL-REGEX", "USER-AGENT", "AND", "OR", "NOT"):
            value = value.split("//", 1)[0].split("#", 1)[0].strip().rstrip(",").strip()
        if not kind or not value:
            continue
        if kind in ("DOMAIN", "DOMAIN-SUFFIX"):
            val0 = value.split(",", 1)[0].strip()
            if "*" in val0 or "?" in val0:
                kind = "DOMAIN-WILDCARD"
                value = val0
        elif kind == "URL-REGEX":
            sanitized = _sanitize_url_regex(value)
            if sanitized is None:
                log(f"警告: 跳过无效 URL-REGEX: {value[:80]}")
                continue
            value = sanitized
        entries.append((kind, value))
    return entries


def detect_format(text, hint_path=""):
    """看正文长什么样判断格式 —— 同一目录里两种格式混放时靠这个区分, 空文件按路径兜底。"""
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or line.startswith(";"):
            continue
        if "," in line:
            kind = line.split(",", 1)[0].strip().upper()
            if kind in SUPPORTED_SURGE:
                return "ruleset"
        return "domainset"
    hint = hint_path.replace("\\", "/")
    if "/non_ip/" in hint or "/ip/" in hint or "/ruleset/" in hint:
        return "ruleset"
    if "/domainset/" in hint:
        return "domainset"
    return "ruleset"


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
            elif prefix and not path.startswith(prefix):
                continue
            if source.extensions and not path.endswith(source.extensions):
                continue
            if any(bad in path for bad in source.exclude):
                continue
            out.append((repo, branch, path, size, sha))
    return out, any_truncated


def local_path(source, repo, upstream_path):
    """上游路径 -> 本地路径。

    目录层级保留来源信息: Sukka 的 domainset / non_ip / ip 要分开放
    (顺序错了会失去 DNS 污染保护); blackmatrix7 / LM-Firefly / Repcz
    均有子目录结构, 必须原样保留, 拍平会撞名。
    """
    parts = upstream_path.split("/")
    if source.name == "Sukka":
        # List/<bucket>/<file> -> rules/Sukka/<bucket>/<file>
        return Path("rules") / source.name / Path(*parts[1:])
    if source.name == "blackmatrix7":
        # rule/Surge/<...> -> rules/blackmatrix7/<...>
        return Path("rules") / source.name / Path(*parts[2:])
    if source.name == "Loyalsoldier":
        # ruleset/apple.txt -> rules/Loyalsoldier/ruleset/apple.txt
        return Path("rules") / "Loyalsoldier" / Path(*parts)
    if source.name == "iRingo":
        # rulesets/News.list -> rules/iRingo/News/News.list
        return Path("rules") / source.name / repo.split("/")[1] / Path(*parts[1:])
    if source.name == "v2fly":
        # data/google -> rules/v2fly/google.list
        return Path("rules") / source.name / f"{parts[-1]}.list"
    if source.name == "LM-Firefly":
        # Apple/AppleDev.list -> rules/LM-Firefly/Apple/AppleDev.list
        return Path("rules") / source.name / Path(*parts)
    if source.name == "ACL4SSR":
        # Clash/Ruleset/AI.list -> rules/ACL4SSR/AI.list
        return Path("rules") / source.name / Path(*parts[2:])
    if source.name == "Repcz":
        # Surge/Custom/AI.list -> rules/Repcz/Custom/AI.list
        return Path("rules") / source.name / Path(*parts[1:])
    if source.name == "dler-io":
        # Surge/Surge 3/Provider/AI Suite.list -> rules/dler-io/AI Suite.list
        return Path("rules") / source.name / Path(*parts[3:])
    if source.name == "SynlenceRule":
        # Rules/Surge/Telegram/Telegram.list -> rules/SynlenceRule/Telegram/Telegram.list
        return Path("rules") / source.name / Path(*parts[2:])
    if source.name == "Ordiluna":
        # rule/Surge/Telegram/Telegram.list -> rules/Ordiluna/Telegram/Telegram.list
        return Path("rules") / source.name / Path(*parts[2:])
    if source.name == "AWAvenue":
        # Filters/AWAvenue-Ads-Rule-Surge.list -> rules/AWAvenue/AWAvenue-Ads-Rule-Surge.list
        return Path("rules") / source.name / Path(*parts[1:])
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


def _source_files_valid(out_dir, entries):
    """确认给定 catalog 条目对应的本地规则文件全部存在且字节大小一致。"""
    for entry in entries:
        rel = entry.get("path")
        expected_size = entry.get("size")
        if not rel or expected_size is None:
            return False
        p = out_dir / rel
        if not p.is_file():
            return False
        if p.stat().st_size != expected_size:
            return False
    return True


def _write_ruleset_results(source, results, out_dir, errors, dry_run=False, sha_by_rel=None):
    """执行路径撞名检查、规则解析去重、排序写盘并构造 catalog 条目。"""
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
        encoded_path = urllib.parse.quote(upstream_path, safe="/")
        entry = {
            "path": str(rel),
            "source": source.name,
            "format": fmt,
            "entry_count": len(body),
            "size": len(content),
            "upstream": f"https://github.com/{repo}/blob/{branch}/{encoded_path}",
            "unsupported_types": unsupported,
        }
        blob_sha = (sha_by_rel or {}).get(str(rel))
        if blob_sha:
            entry["sha"] = blob_sha
        entries.append(entry)
        if not dry_run:
            path.parent.mkdir(parents=True, exist_ok=True)
            # 内容没变就不动文件 —— 免得每次都产生一次无意义的时间戳 diff。
            if not path.exists() or path.read_bytes() != content:
                path.write_bytes(content)
    return entries


def fetch_source(source, downloader, out_dir, dry_run=False, use_cache=True,
                 existing_by_path=None, can_reuse=False, old_source_commits=None):
    """抓一个源, 返回 (条目列表, 错误列表, 预期路径集合, 目录树是否截断, 源版本信息)。"""
    files, truncated = source_files(source, use_cache=use_cache)
    expected_paths = set()
    seen_origin = {}
    reused = []
    to_fetch = []
    errors = []
    sha_by_rel = {}
    cfg_hash = source_config_hash(source)

    for item in files:
        repo, branch, upstream_path, _size, sha = item
        rel = local_path(source, repo, upstream_path)
        key = str(rel)
        origin = f"{repo}/{upstream_path}"
        if key in seen_origin:
            errors.append(f"路径冲突: {key} 同时对应 {seen_origin[key]} 和 {origin}")
            continue
        seen_origin[key] = origin
        expected_paths.add(key)
        sha_by_rel[key] = sha
        if can_reuse and existing_by_path and sha:
            old = existing_by_path.get(key)
            if (
                old
                and old.get("source") == source.name
                and old.get("sha") == sha
                and old.get("size") is not None
                and (out_dir / rel).is_file()
                and (out_dir / rel).stat().st_size == old.get("size")
            ):
                reused.append(old)
                continue
        to_fetch.append(item)

    log(f"{source.name}: 上游 {len(files)} 个文件 (增量复用 {len(reused)}, 拉取 {len(to_fetch)})")

    def handle(item):
        repo, branch, upstream_path, _size, sha = item
        encoded_path = urllib.parse.quote(upstream_path, safe="/")
        url = f"https://raw.githubusercontent.com/{repo}/{branch}/{encoded_path}"
        payload = downloader.get(url, blob_sha=sha)
        fmt = source.fmt
        if fmt == "mixed":
            fmt = detect_format(
                payload.decode("utf-8-sig", "ignore"), upstream_path)
        return (local_path(source, repo, upstream_path), repo, branch,
                upstream_path, payload, fmt)

    results = []
    if to_fetch:
        with concurrent.futures.ThreadPoolExecutor(WORKERS) as pool:
            futures = {pool.submit(handle, item): item for item in to_fetch}
            for future in concurrent.futures.as_completed(futures):
                repo, _branch, upstream_path, _size, _sha = futures[future]
                try:
                    results.append(future.result())
                except Exception as exc:
                    errors.append(f"{repo}/{upstream_path}: {exc}")

    new_entries = _write_ruleset_results(
        source, results, out_dir, errors, dry_run=dry_run, sha_by_rel=sha_by_rel)
    return reused + new_entries, errors, expected_paths, truncated, {"config_hash": cfg_hash}


def _matches_source_filter(source, upstream_path, prefix_no_slash):
    if prefix_no_slash and not upstream_path.startswith(f"{prefix_no_slash}/"):
        return False
    if source.extensions and not upstream_path.endswith(source.extensions):
        return False
    if any(bad in upstream_path for bad in source.exclude):
        return False
    return True


def _fetch_git_sparse_incremental(source, downloader, out_dir, repo, branch,
                                  prefix_no_slash, prev_sha, commit_sha,
                                  old_entries, dry_run=False):
    """通过 GitHub Compare API 仅拉取两次 commit 之间变动的规则文件。"""
    api = f"https://api.github.com/repos/{repo}/compare/{prev_sha}...{commit_sha}"
    resp = _github_api_json(api, retries=2)
    if resp.get("status") != "ahead":
        raise RuntimeError(f"compare status={resp.get('status')}")
    files = resp.get("files")
    if not isinstance(files, list) or len(files) >= 250:
        raise RuntimeError(f"compare files count invalid/too large: {len(files) if isinstance(files, list) else 'none'}")
    if len(resp.get("commits") or []) >= 250:
        raise RuntimeError("compare commits list truncated (>=250)")

    allowed_statuses = {"added", "modified", "removed", "renamed"}
    kept_by_path = {e["path"]: e for e in old_entries}
    fetch_items = []
    sha_by_rel = {}
    removed_count = 0

    for item in files:
        status = item.get("status")
        if status not in allowed_statuses:
            raise RuntimeError(f"unsupported compare status: {status}")
        prev_name = item.get("previous_filename")
        filename = item.get("filename") or ""
        if status in ("removed", "renamed"):
            target_rm = prev_name if status == "renamed" else filename
            if target_rm and _matches_source_filter(source, target_rm, prefix_no_slash):
                rm_rel = str(local_path(source, repo, target_rm))
                if kept_by_path.pop(rm_rel, None) is not None:
                    removed_count += 1
        if status in ("added", "modified", "renamed") and filename:
            if _matches_source_filter(source, filename, prefix_no_slash):
                rel = local_path(source, repo, filename)
                rel_str = str(rel)
                kept_by_path.pop(rel_str, None)
                blob_sha = item.get("sha") or ""
                sha_by_rel[rel_str] = blob_sha
                fetch_items.append((rel, filename, blob_sha))

    def handle(entry):
        rel, upstream_path, blob_sha = entry
        encoded_path = urllib.parse.quote(upstream_path, safe="/")
        url = f"https://raw.githubusercontent.com/{repo}/{commit_sha}/{encoded_path}"
        payload = downloader.get(url, blob_sha=blob_sha)
        fmt = source.fmt
        if fmt == "mixed":
            fmt = detect_format(payload.decode("utf-8-sig", "ignore"), upstream_path)
        return (rel, repo, branch, upstream_path, payload, fmt)

    results = []
    if fetch_items:
        with concurrent.futures.ThreadPoolExecutor(WORKERS) as pool:
            futures = [pool.submit(handle, it) for it in fetch_items]
            for future in concurrent.futures.as_completed(futures):
                results.append(future.result())

    errors = []
    new_entries = _write_ruleset_results(
        source, results, out_dir, errors, dry_run=dry_run, sha_by_rel=sha_by_rel)
    if errors:
        raise RuntimeError(errors[0])

    merged = list(kept_by_path.values()) + new_entries
    expected_paths = {e["path"] for e in merged}
    log(f"{source.name}: 上游 {len(merged)} 个文件 "
        f"(Compare 增量 {prev_sha[:8]}..{commit_sha[:8]}: 拉取 {len(fetch_items)}, 移除 {removed_count})")
    return merged, [], expected_paths


def fetch_git_sparse(source, downloader, out_dir, dry_run=False, use_cache=True,
                     existing_by_path=None, can_reuse=False, old_source_commits=None):
    """用 git 浅克隆 + 稀疏检出抓取大目录源, 支持 commit SHA 跳过与 Compare API 增量拉取。"""
    repo, branch, prefix = source.repos[0]
    prefix_no_slash = (prefix or "").rstrip("/")
    commit_sha = github_ref_sha(repo, branch, use_cache=use_cache)
    cfg_hash = source_config_hash(source)
    commit_info = {"sha": commit_sha, "config_hash": cfg_hash}

    old_entries = [
        e for e in (existing_by_path or {}).values()
        if e.get("source") == source.name
    ]
    old_commit = (old_source_commits or {}).get(source.name)

    if can_reuse and old_commit == commit_info and old_entries and _source_files_valid(out_dir, old_entries):
        log(f"{source.name}: 上游未变化 ({commit_sha[:12]}), 增量复用 {len(old_entries)} 个文件")
        return old_entries, [], {e["path"] for e in old_entries}, False, commit_info

    if (
        can_reuse
        and isinstance(old_commit, dict)
        and old_commit.get("config_hash") == cfg_hash
        and old_commit.get("sha")
        and old_commit.get("sha") != commit_sha
        and old_entries
        and _source_files_valid(out_dir, old_entries)
    ):
        prev_sha = old_commit["sha"]
        try:
            merged, errs, expected = _fetch_git_sparse_incremental(
                source, downloader, out_dir, repo, branch, prefix_no_slash,
                prev_sha, commit_sha, old_entries, dry_run=dry_run,
            )
            return merged, errs, expected, False, commit_info
        except Exception as exc:
            log(f"  {source.name}: Compare 增量回退至全量稀疏克隆 ({exc})")

    cache_dir = WORK / "cache"
    cache_path = cache_dir / f"sparse-{repo.replace('/', '__')}-{commit_sha}.tar.gz"
    actual_sha = commit_sha

    raw_items = []
    if use_cache and cache_path.exists() and cache_path.stat().st_size:
        with tarfile.open(cache_path, "r:gz") as tar:
            for member in tar.getmembers():
                if not member.isfile():
                    continue
                rel_name = member.name.lstrip("./")
                if prefix_no_slash and not rel_name.startswith(f"{prefix_no_slash}/"):
                    continue
                extracted = tar.extractfile(member)
                if extracted is None:
                    continue
                raw_items.append((rel_name, extracted.read()))
    else:
        with tempfile.TemporaryDirectory(prefix="surgerule_sparse_") as tmp_dir:
            tmp_path = Path(tmp_dir)
            env = dict(os.environ, GIT_TERMINAL_PROMPT="0")
            subprocess.run(
                ["git", "clone", "--quiet", "--depth", "1", "--filter=blob:none",
                 "--no-checkout", "--branch", branch,
                 f"https://github.com/{repo}.git", str(tmp_path)],
                check=True, env=env, timeout=180,
            )
            subprocess.run(
                ["git", "-C", str(tmp_path), "sparse-checkout", "init", "--cone"],
                check=True, env=env, timeout=60,
            )
            if prefix_no_slash:
                subprocess.run(
                    ["git", "-C", str(tmp_path), "sparse-checkout", "set", prefix_no_slash],
                    check=True, env=env, timeout=60,
                )
            subprocess.run(
                ["git", "-C", str(tmp_path), "checkout", "--quiet"],
                check=True, env=env, timeout=180,
            )
            actual_sha = subprocess.check_output(
                ["git", "-C", str(tmp_path), "rev-parse", "HEAD"],
                env=env, text=True, timeout=30,
            ).strip()

            target_root = tmp_path / prefix_no_slash if prefix_no_slash else tmp_path
            if not target_root.exists():
                raise RuntimeError(f"{repo}@{branch} 缺少目录 {prefix_no_slash}")

            for p in sorted(target_root.rglob("*")):
                if not p.is_file():
                    continue
                rel_sub = p.relative_to(tmp_path).as_posix()
                raw_items.append((rel_sub, p.read_bytes()))

            # 临时 CI Runner 无需浪费 6~10s 压缩不会持久化的 sparse tarball
            if use_cache and actual_sha and not os.environ.get("CI"):
                cache_dir.mkdir(parents=True, exist_ok=True)
                actual_cache = (
                    cache_dir / f"sparse-{repo.replace('/', '__')}-{actual_sha}.tar.gz"
                )
                tmp_fd, tmp_name = tempfile.mkstemp(
                    dir=cache_dir, prefix=f".sparse-{actual_sha}."
                )
                try:
                    os.close(tmp_fd)
                    with tarfile.open(tmp_name, "w:gz") as tar:
                        arc = prefix_no_slash if prefix_no_slash else "."
                        tar.add(target_root, arcname=arc)
                    os.replace(tmp_name, actual_cache)
                except Exception:
                    if os.path.exists(tmp_name):
                        os.unlink(tmp_name)
                    raise
                if actual_sha != commit_sha:
                    ref_cache = WORK / "trees" / f"{repo.replace('/', '__')}@{branch}.ref.json"
                    ref_cache.parent.mkdir(parents=True, exist_ok=True)
                    ref_cache.write_text(
                        json.dumps({"sha": actual_sha}), encoding="utf-8")
                    with _MEMO_LOCK:
                        _REF_MEMO[(repo, branch)] = actual_sha

    results = []
    expected_paths = set()
    for upstream_path, payload in raw_items:
        if source.extensions and not upstream_path.endswith(source.extensions):
            continue
        if any(bad in upstream_path for bad in source.exclude):
            continue
        fmt = source.fmt
        if fmt == "mixed":
            fmt = detect_format(
                payload.decode("utf-8-sig", "ignore"), upstream_path)
        rel = local_path(source, repo, upstream_path)
        expected_paths.add(str(rel))
        results.append((rel, repo, branch, upstream_path, payload, fmt))

    log(f"{source.name}: 上游 {len(results)} 个文件 (全量稀疏克隆)")
    errors = []
    entries = _write_ruleset_results(
        source, results, out_dir, errors, dry_run=dry_run)
    return entries, errors, expected_paths, False, {"sha": actual_sha, "config_hash": cfg_hash}


def fetch_v2fly(source, downloader, out_dir, dry_run=False, use_cache=True,
                existing_by_path=None, can_reuse=False, old_source_commits=None):
    """从 v2fly/domain-list-community 单次拉取 tarball 并按官方语义展开。"""
    repo, branch, _prefix = source.repos[0]
    commit_sha = github_ref_sha(repo, branch, use_cache=use_cache)
    cfg_hash = source_config_hash(source)
    commit_info = {"sha": commit_sha, "config_hash": cfg_hash}

    old_entries = [
        e for e in (existing_by_path or {}).values()
        if e.get("source") == source.name
    ]
    if (
        can_reuse
        and old_source_commits
        and old_source_commits.get(source.name) == commit_info
        and old_entries
        and _source_files_valid(out_dir, old_entries)
    ):
        log(f"{source.name}: 上游未变化 ({commit_sha[:12]}), 增量复用 {len(old_entries)} 个文件")
        return old_entries, [], {e["path"] for e in old_entries}, False, commit_info

    tar_url = f"https://codeload.github.com/{repo}/tar.gz/{commit_sha}"
    payload = downloader.get(tar_url, blob_sha=f"tarball-{commit_sha}", timeout=180)

    raw_files = {}
    with tarfile.open(fileobj=io.BytesIO(payload), mode="r:gz") as tar:
        for member in tar.getmembers():
            if not member.isfile() or "/data/" not in member.name:
                continue
            orig_name = member.name.split("/data/", 1)[1]
            if not orig_name:
                continue
            extracted = tar.extractfile(member)
            if extracted is None:
                continue
            raw_files[orig_name] = extracted.read().decode("utf-8-sig", "ignore")

    log(f"{source.name}: 上游 {len(raw_files)} 个分类文件")

    # 1) 装载阶段: 按官方 main.go 语义解析 entries, inclusions 和 &affiliation
    parsed_lists = {}
    orig_names = {}

    def ensure_list(key):
        if key not in parsed_lists:
            parsed_lists[key] = {"entries": [], "inclusions": []}
        return parsed_lists[key]

    for orig_name, content in raw_files.items():
        key = orig_name.upper()
        orig_names[key] = orig_name
        plist = ensure_list(key)
        for raw in content.splitlines():
            clean = raw.split("#", 1)[0].strip()
            if not clean:
                continue
            if ":" in clean:
                typ, rest = clean.split(":", 1)
                typ = typ.lower()
            else:
                typ, rest = "domain", clean
            parts = rest.split()
            if not parts:
                continue
            if typ == "include":
                target = parts[0].upper()
                must_attrs = set()
                ban_attrs = set()
                for part in parts[1:]:
                    if not part.startswith("@"):
                        continue
                    attr = part[1:].lower()
                    if attr.startswith("!"):
                        ban_attrs.add(attr[1:])
                    else:
                        must_attrs.add(attr)
                plist["inclusions"].append(
                    (target, frozenset(must_attrs), frozenset(ban_attrs)))
            elif typ in ("domain", "full", "keyword", "regexp"):
                val = parts[0] if typ == "regexp" else parts[0].lower()
                attrs = frozenset(
                    p[1:].lower() for p in parts[1:] if p.startswith("@"))
                affs = [
                    p[1:].upper() for p in parts[1:] if p.startswith("&")]
                entry = (typ, val, attrs)
                plist["entries"].append(entry)
                for aff in affs:
                    ensure_list(aff)["entries"].append(entry)

    # 2) 展开阶段: 带环检测与 memo, 与官方 resolveList / isMatchAttrFilters 对齐
    memo = {}

    def resolve(name_upper, visiting=None):
        if name_upper in memo:
            return memo[name_upper]
        visiting = visiting or set()
        if name_upper in visiting:
            raise RuntimeError(f"v2fly 存在循环 include: {name_upper}")
        if name_upper not in parsed_lists:
            raise RuntimeError(f"v2fly 找不到被 include 的列表: {name_upper}")
        next_visiting = visiting | {name_upper}
        plist = parsed_lists[name_upper]
        rough = set(plist["entries"])
        for target, must_attrs, ban_attrs in plist["inclusions"]:
            sub = resolve(target, next_visiting)
            if not must_attrs and not ban_attrs:
                rough.update(sub)
                continue
            for typ, val, e_attrs in sub:
                if not e_attrs:
                    if not must_attrs:
                        rough.add((typ, val, e_attrs))
                elif must_attrs.issubset(e_attrs) and ban_attrs.isdisjoint(e_attrs):
                    rough.add((typ, val, e_attrs))
        memo[name_upper] = rough
        return rough

    # 3) 渲染阶段: 输出 Surge RULE-SET 并构建索引
    entries = []
    errors = []
    expected_paths = set()
    for orig_name in sorted(raw_files):
        key = orig_name.upper()
        rel = local_path(source, repo, f"data/{orig_name}")
        expected_paths.add(str(rel))
        try:
            rough = resolve(key)
        except Exception as exc:
            errors.append(f"{repo}/data/{orig_name}: {exc}")
            continue

        body_set = set()
        has_regexp = False
        for typ, val, _attrs in rough:
            if typ == "domain":
                body_set.add(("DOMAIN-SUFFIX", val))
            elif typ == "full":
                body_set.add(("DOMAIN", val))
            elif typ == "keyword":
                body_set.add(("DOMAIN-KEYWORD", val))
            elif typ == "regexp":
                has_regexp = True

        body = sorted(body_set)
        unsupported = ["REGEXP"] if has_regexp else []
        encoded_orig = urllib.parse.quote(orig_name, safe="/")
        header = [
            f"# NAME: {orig_name}",
            f"# SOURCE: https://github.com/{repo}",
            f"# UPSTREAM: https://github.com/{repo}/blob/{branch}/data/{encoded_orig}",
        ]
        content = render(header, body, "ruleset")
        path = out_dir / rel
        entries.append({
            "path": str(rel),
            "source": source.name,
            "format": "ruleset",
            "entry_count": len(body),
            "size": len(content),
            "upstream": f"https://github.com/{repo}/blob/{branch}/data/{encoded_orig}",
            "unsupported_types": unsupported,
        })
        if not dry_run:
            path.parent.mkdir(parents=True, exist_ok=True)
            if not path.exists() or path.read_bytes() != content:
                path.write_bytes(content)

    return entries, errors, expected_paths, False, commit_info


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


def _prune_stale_cache(cache_dir, active_commits, touched_names, max_age_days=7):
    """全量更新成功后清理过期缓存文件, 防止 .work/cache 无限膨胀。"""
    if not cache_dir.exists():
        return 0
    active_shas = {
        info["sha"] for info in (active_commits or {}).values()
        if isinstance(info, dict) and info.get("sha")
    }
    cutoff = time.time() - max_age_days * 86400
    removed = 0
    for path in list(cache_dir.iterdir()):
        if not path.is_file():
            continue
        name = path.name
        if name.startswith("sparse-") and name.endswith(".tar.gz"):
            if not any(sha in name for sha in active_shas):
                path.unlink(missing_ok=True)
                removed += 1
        elif name.startswith("tarball-") and name.endswith(".bin"):
            if not any(sha in name for sha in active_shas):
                path.unlink(missing_ok=True)
                removed += 1
        elif name.endswith(".bin") and name not in touched_names:
            try:
                if path.stat().st_mtime < cutoff:
                    path.unlink(missing_ok=True)
                    removed += 1
            except OSError:
                pass
    return removed


def build_catalog(entries, out_dir, source_commits=None):
    by_source = {}
    for entry in entries:
        by_source.setdefault(entry["source"], []).append(entry)
    # 索引必须跟磁盘对得上 —— 用户加载的是 rules/ 下的文件。
    missing = [e["path"] for e in entries
               if not (out_dir / e["path"]).exists()]
    if missing:
        log(f"警告: {len(missing)} 个文件没落盘, 索引与实际不符")
    catalog = {
        "renderer_version": RENDERER_VERSION,
        "rule_count": len(entries),
        "total_entry_count": sum(e["entry_count"] for e in entries),
        "source_commits": dict(sorted((source_commits or {}).items())),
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
    parser.add_argument("--include-archived", action="store_true",
                        help="连同已归档上游一起重新拉取")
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
    old_renderer_version = None
    old_source_commits = {}
    catalog_path = out_dir / "catalog.json"
    if catalog_path.exists():
        try:
            old_catalog = json.loads(catalog_path.read_text(encoding="utf-8"))
            old_renderer_version = old_catalog.get("renderer_version")
            if isinstance(old_catalog.get("source_commits"), dict):
                old_source_commits = dict(old_catalog["source_commits"])
            for entry in old_catalog.get("rules", []):
                if "path" in entry:
                    existing_by_path[entry["path"]] = entry
        except Exception as exc:
            log(f"警告: 读取旧 catalog.json 失败 ({exc}), 将仅基于本轮结果重建")

    can_reuse = use_cache and (old_renderer_version == RENDERER_VERSION)
    source_commits = dict(old_source_commits)

    entries = []
    errors = []
    prune_prefixes = []
    prune_keep = set()
    tree_failed = False

    active_sources = []
    for source in sources:
        if source.archived and not args.source and not args.include_archived:
            dest_dir = out_dir / source.dest_prefix
            existing_count = sum(
                1 for e in existing_by_path.values()
                if e.get("source") == source.name and (out_dir / e["path"]).exists()
            )
            if existing_count > 0 and dest_dir.exists():
                log(f"{source.name}: 上游已归档, 跳过重复拉取 "
                    f"(保留本地 {existing_count} 个文件)")
                continue
        active_sources.append(source)

    def run_source(source):
        if source.kind == "v2fly":
            fetcher = fetch_v2fly
        elif source.kind == "git_sparse":
            fetcher = fetch_git_sparse
        else:
            fetcher = fetch_source
        return fetcher(
            source, downloader, out_dir,
            dry_run=args.dry_run, use_cache=use_cache,
            existing_by_path=existing_by_path,
            can_reuse=can_reuse,
            old_source_commits=old_source_commits,
        )

    results_by_name = {}
    if active_sources:
        with concurrent.futures.ThreadPoolExecutor(
            max_workers=min(SOURCE_WORKERS, len(active_sources))
        ) as pool:
            future_map = {pool.submit(run_source, src): src for src in active_sources}
            for future in concurrent.futures.as_completed(future_map):
                src = future_map[future]
                try:
                    results_by_name[src.name] = (True, future.result())
                except Exception as exc:
                    results_by_name[src.name] = (False, exc)

    for source in active_sources:
        ok, payload = results_by_name[source.name]
        if not ok:
            tree_failed = True
            errors.append(f"{source.name}: {payload}")
            log(f"  {source.name}: 拉取目录树失败 ({payload}), 保留已有本地文件")
            continue
        source_entries, source_errors, expected_paths, truncated, commit_info = payload
        entries += source_entries
        errors += source_errors
        if source_errors:
            log(f"  {source.name}: {len(source_errors)} 个文件下载失败")
        if commit_info is not None:
            source_commits[source.name] = commit_info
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
        catalog = build_catalog(catalog_entries, out_dir, source_commits=source_commits)
        log(f"catalog: {catalog['rule_count']} 个文件, "
            f"{catalog['total_entry_count']} 条规则")
        if removed:
            log(f"清理了 {len(removed)} 个上游已删除的文件")
        if not args.source and not tree_failed:
            pruned_cache = _prune_stale_cache(
                WORK / "cache", source_commits, downloader.touched_names)
            if pruned_cache:
                log(f"清理了 {pruned_cache} 个过期缓存文件")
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
