#!/usr/bin/env python3
"""从 MagicRule 抓取指定客户端的全部规则, 并生成目录索引。

用法:
    python3 fetch_magicrule.py                 # 抓取 Surge
    python3 fetch_magicrule.py QuantumultX    # 抓取其它客户端
    python3 fetch_magicrule.py Surge --force   # 忽略缓存, 全量重抓

上游现状 (2026-11-28 改版):
  * /data/index/<客户端>.json —— 规则清单索引, 公开可读;
  * 单条规则的 manifest 改由 POST /api/rule-manifest 发放, 必须先过
    Cloudflare Turnstile 人机校验, CI 拿不到规则文件本体。

所以规则内容改为从它的原始来源直接拉取 (见 surge/sources.json):
  * v2fly/domain-list-community 的分类文件;
  * 各家规则仓库的 raw 文件。

抓取原则:
  * 每份来源都拉下来, 用归一化后的内容与本地文件比对, 只有真的变了才写盘;
  * 单条规则失败不影响其它规则, 失败时保留本地旧文件;
  * 所有网络请求都有重试, 不会因为上游抖一下就整轮失败。
"""
import argparse
import concurrent.futures
import csv
import hashlib
import json
import threading
import re
import subprocess
import sys
import time
from pathlib import Path
from urllib.parse import quote

BASE = "https://magicrule.pages.dev"
INDEX_URL = f"{BASE}/data/index/{{client}}.json"
V2FLY_RAW = "https://raw.githubusercontent.com/v2fly/domain-list-community/master/data"
UA = (
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/120 Safari/537.36"
)
WORKERS = 12

# Surge 能识别的行类型 (上游 /data/meta/capabilities.json 里 Surge 的 line_type_options)。
# 不在表里的一律剔除 —— 出现会让整份规则集加载失败。
SUPPORTED_SURGE = {
    "DOMAIN", "DOMAIN-SUFFIX", "DOMAIN-KEYWORD", "USER-AGENT",
    "IP-CIDR", "IP-CIDR6", "IP-ASN", "DEST-PORT", "PROTOCOL",
    "AND", "OR", "NOT", "IN-PORT", "SRC-IP",
}
# 这三种 Surge 认, 但放在规则集里不合适:
#   URL-REGEX / PROCESS-NAME —— 上游原样带上会导致部分客户端加载失败;
#   GEOIP —— 全局规则, 由配置里的 GEOIP 行统一处理。
DROP_ALWAYS = {"URL-REGEX", "PROCESS-NAME", "GEOIP"}

# 头部注释里除这四个键之外的都是类型计数, 写盘时要重算。
META_KEYS = ("NAME", "AUTHOR", "REPO", "UPDATED")

ROOT = Path(__file__).resolve().parent.parent


class NoSource(RuntimeError):
    """这条规则还没反推出来源映射。

    和下载失败是两回事 —— 这是个结构性缺口 (上游这条规则是多家来源拼的,
    反推不出来), 每次跑都会命中, 不该当成"这轮跑崩了"。
    """

# 索引的降级链: GitHub Actions 的出口 IP 段会被 Cloudflare 直接 404
# (同一台机器上 curl 是 200, 所以是 IP 信誉问题, 不是地址写错)。
#   1) 直连
#   2) 走公共读代理 (返回带一段文本头, 要自己截出 JSON)
#   3) 用库里已提交的 catalog.json 当清单, 保证规则内容照常更新
INDEX_MIRRORS = (
    # x-return-format: text 让它原样返回正文, 不加这个头会时好时坏;
    # 浏览器 UA 会被它 403, 得用 curl 这种朴素 UA。
    {"prefix": "https://r.jina.ai/", "headers": {"x-return-format": "text"},
     "user_agent": "curl/8.7.1"},
)

# 镜像: 官方 CDN 偶尔慢到超时, 换同内容的 GitHub 仓库。
MIRRORS = (
    ("https://ruleset.skk.moe/",
     "https://raw.githubusercontent.com/SukkaLab/ruleset.skk.moe/master/"),
)


def log(message):
    print(message, flush=True)


def mirror(url):
    """把慢/不稳的官方地址换成同内容的镜像地址。"""
    for origin, mirror_url in MIRRORS:
        if url.startswith(origin):
            return mirror_url + url[len(origin):]
    return url


class Fetcher:
    """带磁盘缓存和重试的下载器。"""

    def __init__(self, cache_dir, refresh=False, conditional=False):
        self.cache_dir = cache_dir
        self.cache_dir.mkdir(parents=True, exist_ok=True)
        self.refresh = refresh
        self.conditional = conditional
        self.memo = {}
        self.inflight = {}
        self.guard = threading.Lock()

    def _cache_path(self, url):
        digest = hashlib.sha256(url.encode()).hexdigest()
        return self.cache_dir / (digest + ".bin")

    def _meta_path(self, url):
        digest = hashlib.sha256(url.encode()).hexdigest()
        return self.cache_dir / (digest + ".meta")

    def _head(self, url):
        """取 ETag / Last-Modified, 用来做条件请求。"""
        try:
            result = subprocess.run(
                ["curl", "-sSI", "--max-time", "30", "-A", UA, url],
                capture_output=True, timeout=40)
        except Exception:
            return {}
        if result.returncode != 0:
            return {}
        meta = {}
        for line in result.stdout.decode("utf-8", "ignore").splitlines():
            if ":" not in line:
                continue
            key, value = line.split(":", 1)
            key = key.strip().lower()
            if key in ("etag", "last-modified"):
                meta[key] = value.strip()
        return meta

    def _cached_if_unchanged(self, url, path):
        """条件请求: 服务器说没变就直接用缓存, 省掉整个正文下载。"""
        if not path.exists() or not path.stat().st_size:
            return None
        meta_path = self._meta_path(url)
        old = {}
        if meta_path.exists():
            for line in meta_path.read_text(encoding="utf-8").splitlines():
                if "=" in line:
                    key, value = line.split("=", 1)
                    old[key] = value
        if not old:
            return None
        new = self._head(url)
        if not new:
            return None
        for key in ("etag", "last-modified"):
            if old.get(key) and new.get(key) and old[key] == new[key]:
                return path.read_bytes()
        return None

    def get(self, url, retries=4, timeout=90):
        url = mirror(url)
        # 同一个地址只下载一次: 十几条规则常共用同一个来源文件。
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
            # 别的线程已经失败, 这里不用再等 —— 直接报错, 别把整轮拖死。
            raise RuntimeError(f"{url}: 同一来源被其它线程判定为下载失败")
        try:
            path = self._cache_path(url)
            if not self.refresh and path.exists() and path.stat().st_size:
                data = None
                if self.conditional:
                    data = self._cached_if_unchanged(url, path)
                else:
                    data = path.read_bytes()
                if data is None:
                    data = self._download(url, retries, timeout)
                    path.write_bytes(data)
                    if self.conditional:
                        self._save_meta(url)
            else:
                data = self._download(url, retries, timeout)
                path.write_bytes(data)
                if self.conditional:
                    self._save_meta(url)
            with self.guard:
                self.memo[url] = data
            return data
        finally:
            with self.guard:
                self.inflight.pop(url, None)
            event.set()

    def _save_meta(self, url):
        meta = self._head(url)
        if not meta:
            return
        self._meta_path(url).write_text(
            "".join(f"{key}={value}\n" for key, value in meta.items()),
            encoding="utf-8")

    def _download(self, url, retries, timeout):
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
            except Exception as exc:  # pragma: no cover - 防御
                last = str(exc)
            time.sleep(1.2 * (attempt + 1))
        raise RuntimeError(f"{url}: {last or '下载失败'}")

    def get_json(self, url, retries=4):
        import urllib.request
        request = urllib.request.Request(url, headers={"User-Agent": UA})
        last = None
        for attempt in range(retries):
            try:
                with urllib.request.urlopen(request, timeout=60) as response:
                    return json.loads(response.read())
            except Exception as exc:
                last = exc
                time.sleep(1.2 * (attempt + 1))
        raise RuntimeError(f"{url}: {last}")

    def get_index(self, client, retries=4):
        """取规则清单索引, 依次尝试直连和镜像。"""
        target = INDEX_URL.format(client=client)
        errors = []
        attempts = [("", {}, UA)] + [(m["prefix"], m.get("headers", {}),
                                     m.get("user_agent", UA))
                                 for m in INDEX_MIRRORS]
        for prefix, headers, user_agent in attempts:
            url = prefix + target
            try:
                text = self.get_text(url, retries=retries, headers=headers,
                                     user_agent=user_agent)
            except Exception as exc:
                errors.append(f"{url}: {exc}")
                continue
            start = text.find("{")
            if start < 0:
                errors.append(f"{url}: 返回内容不是 JSON")
                continue
            try:
                return json.loads(text[start:])
            except Exception as exc:
                errors.append(f"{url}: JSON 解析失败 {exc}")
        raise RuntimeError("; ".join(errors))

    def get_text(self, url, retries=4, timeout=90, headers=None, user_agent=UA):
        last = None
        for attempt in range(retries):
            try:
                command = ["curl", "-sSL", "--fail", "--max-time", str(timeout),
                           "--retry", "1", "--retry-delay", "1"]
                if user_agent:
                    command += ["-A", user_agent]
                for key, value in (headers or {}).items():
                    command += ["-H", f"{key}: {value}"]
                command.append(url)
                result = subprocess.run(command, capture_output=True,
                                        timeout=timeout + 15)
                if result.returncode == 0 and result.stdout:
                    return result.stdout.decode("utf-8", "ignore")
                last = result.stderr.decode("utf-8", "ignore")[:200]
            except Exception as exc:  # pragma: no cover - 防御
                last = str(exc)
            time.sleep(1.2 * (attempt + 1))
        raise RuntimeError(f"{url}: {last or '下载失败'}")


def safe_name(name):
    cleaned = re.sub(r"[\\/\x00-\x1f]", "_", name).strip()
    return cleaned or "unnamed"


def sha256_of(path):
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def parse_typed(payload):
    """解析规则文件正文, 返回 (类型, 值) 列表。"""
    entries = []
    for raw in payload.decode("utf-8", "ignore").splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or line.startswith(";"):
            continue
        # YAML 列表项: "- DOMAIN-SUFFIX,example.com"
        while line.startswith("-"):
            line = line[1:].strip()
        if "," not in line:
            continue
        kind, value = line.split(",", 1)
        kind = kind.strip().upper()
        value = value.strip()
        if not kind or not value:
            continue
        if kind in DROP_ALWAYS or kind not in SUPPORTED_SURGE:
            continue
        entries.append((kind, value))
    return entries


def parse_body(payload):
    """规则文件正文的所有有效行 (不做类型过滤)。"""
    lines = []
    for raw in payload.decode("utf-8", "ignore").splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        lines.append(line)
    return set(lines)


def normalize_value(value):
    """域名归一化: 小写 + 国际域名转 punycode。

    上游和各家来源对同一个国际化域名可能一个写中文、一个写 punycode
    (安居客.com / xn--49s2b31a.com), 直接比字符串会误判成"内容对不上",
    白白把规则冻在旧版本上。IP 和带端口的值不做处理。
    """
    value = value.strip().lower().rstrip(".")
    if value.startswith("*."):
        value = value[2:]
    # 纯 ASCII 的域名本来就是 punycode 形式, 不用再走一遍 IDNA 编码
    # (编码很贵, 1 万条规则反复算能把整轮拖成几分钟)。
    if not value or value.isascii():
        return value
    try:
        return ".".join(
            part.encode("idna").decode("ascii")
            if not part.startswith("xn--") else part
            for part in value.split(".")
        )
    except Exception:
        return value


def normalize_entry(kind, value):
    """只有域名类规则做归一化 —— 别的类型 (USER-AGENT 之类) 原样保留。"""
    if kind.startswith("DOMAIN"):
        return normalize_value(value)
    return value


def normalized_set(entries):
    """把 (类型, 值) 列表变成归一化后的集合, 用来比内容。"""
    return {(kind, normalize_entry(kind, value)) for kind, value in entries}


def v2fly_entries(fetcher, name, depth=0):
    """取 v2fly 分类文件, 并展开其中的 include: 指令。"""
    entries = []
    # 拿不到就直接报错 —— 少一条来源会让重建结果不完整, 不能悄悄写盘。
    payload = fetcher.get(f"{V2FLY_RAW}/{quote(name)}")
    for raw in payload.decode("utf-8", "ignore").splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("include:"):
            if depth < 4:
                entries += v2fly_entries(fetcher, v2fly_include_name(line), depth + 1)
            continue
        if line.startswith("regexp:"):
            continue
        # 属性(@cn 之类)不影响规则本身, 去掉即可。
        line = line.split()[0] if line.split() else ""
        if "@" in line:
            line = line.split("@", 1)[0]
        if not line:
            continue
        # full: 表示域名本身也要命中, 上游同时给 DOMAIN 和 DOMAIN-SUFFIX 两条。
        exact = line.startswith("full:")
        if exact:
            line = line[len("full:"):]
        elif line.startswith("domain:"):
            line = line[len("domain:"):]
            exact = True
        domain = line.lower()
        entries.append(("DOMAIN-SUFFIX", domain))
        if exact:
            entries.append(("DOMAIN", domain))
    return entries


def v2fly_include_name(line):
    """include 行可能带注释和属性, 只取文件名本身。"""
    name = line.split(":", 1)[1].strip()
    name = name.split("#", 1)[0].strip()
    name = name.split("@", 1)[0].strip()
    return name


def source_entries(fetcher, source):
    kind = source.get("kind")
    if kind == "v2fly":
        return v2fly_entries(fetcher, source["file"])
    if kind == "text":
        return parse_typed(fetcher.get(source["url"]))
    raise RuntimeError(f"未知来源类型: {kind}")


def read_header(path):
    header = {}
    if not path.exists():
        return header
    for raw in path.read_text(encoding="utf-8", errors="ignore").splitlines():
        if not raw.startswith("#"):
            break
        match = re.match(r"^#\s*([A-Z][A-Z0-9_-]*)\s*:\s*(.*)$", raw.strip())
        if match and match.group(1) in META_KEYS:
            header[match.group(1)] = match.group(2).strip()
    return header


def render(client, name, entries, old_header):
    """生成规则文件内容。头部沿用旧文件的 NAME/AUTHOR/REPO, 只更新 UPDATED 与类型计数。"""
    counts = {}
    for kind, _ in entries:
        counts[kind] = counts.get(kind, 0) + 1

    defaults = {"NAME": name, "AUTHOR": "MagicRule", "REPO": f"{BASE}/#/c/{client}"}
    header = [f"# {key}: {old_header.get(key) or defaults[key]}"
              for key in META_KEYS if key != "UPDATED"]
    header.append(f"# UPDATED: {time.strftime('%Y-%m-%d %H:%M:%S')}")
    for kind in sorted(counts):
        header.append(f"# {kind}: {counts[kind]}")

    body = [f"{kind},{value}" for kind, value in entries]
    return ("\n".join(header) + "\n\n" + "\n".join(body) + "\n").encode("utf-8")


def load_sources(client):
    path = ROOT / "surge" / "sources.json"
    if not path.exists():
        raise RuntimeError(
            f"缺少来源映射 {path}, 先运行 tools/build_sources.py 生成")
    data = json.loads(path.read_text(encoding="utf-8"))
    return data.get("clients", {}).get(client, {})


def load_index_from_catalog(client, out_dir):
    """索引拉不到时的兜底: 用库里已提交的 catalog.json 当清单。"""
    path = out_dir / "catalog.json"
    if not path.exists():
        raise RuntimeError(f"上游索引和本地 {path} 都拿不到清单")
    catalog = json.loads(path.read_text(encoding="utf-8"))
    rules = [{
        "id": rule.get("id", ""),
        "name": rule["name"],
        "chinese_name": rule.get("chinese_name") or "",
        "description": rule.get("description") or "",
        "rule_updated_at": rule.get("rule_updated_at") or "",
    } for rule in catalog.get("rules", [])]
    return {"client": client, "generated_at": catalog.get("generated_at", ""),
            "rules": rules}


def fetch_client(client, out_dir, work_dir, force=False, fast=False,
                 dry_run=False):
    rules_dir = out_dir / "rules"
    rules_dir.mkdir(parents=True, exist_ok=True)
    state_path = work_dir / "state.json"

    # 缓存目录与 build_sources.py 共用, 两个工具不用重复下载。
    # --fast 走条件请求: 服务器说没变就不重下正文。
    fetcher = Fetcher(ROOT / ".work" / "cache", refresh=force, conditional=fast)
    try:
        index = fetcher.get_index(client)
        log(f"上游索引可用: {index.get('generated_at', '')}")
    except Exception as exc:
        log(f"上游索引拉取失败 ({exc}), 改用本地 catalog 当清单")
        index = load_index_from_catalog(client, out_dir)
    rules = index["rules"]
    log(f"{client}: {len(rules)} 条规则 (上游索引 {index.get('generated_at', '')})")

    sources_map = load_sources(client)
    log(f"来源映射: {len(sources_map)} 条规则有可用来源")

    changed, removed, errors, no_source = [], [], [], []
    entries_by_name = {}

    def build_rule(rule):
        name = rule["name"]
        spec = sources_map.get(name)
        if not spec:
            raise NoSource("没有来源映射")
        entries = []
        for source in spec["sources"]:
            entries += source_entries(fetcher, source)
        # 域名统一写成 punycode —— 上游产物就是这个形式, 免得每次重建都在
        # 中文域名和 punycode 之间来回横跳。
        # 去重后按 (类型, 值) 排序 —— 上游产物也是这个顺序。
        unique = {(kind, normalize_entry(kind, value)) for kind, value in entries}
        return sorted(unique)

    with concurrent.futures.ThreadPoolExecutor(WORKERS) as pool:
        futures = {pool.submit(build_rule, rule): rule for rule in rules}
        for done, future in enumerate(concurrent.futures.as_completed(futures), 1):
            rule = futures[future]
            name = rule["name"]
            try:
                entries = future.result()
            except NoSource as exc:
                no_source.append(f"{name}: {exc}")
                continue
            except Exception as exc:
                errors.append(f"{name}: {exc}")
                continue
            if not entries:
                errors.append(f"{name}: 抓到的内容为空")
                continue
            entries_by_name[name] = entries
            if done % 200 == 0:
                log(f"  {done}/{len(rules)}")

    # 写盘: 只有内容真的变了才动文件。
    # 重建结果必须覆盖住上次的内容 —— 少一条就宁可保留旧文件, 也不让规则集缩水。
    frozen = []
    unchanged = 0
    for rule in rules:
        name = rule["name"]
        entries = entries_by_name.get(name)
        if entries is None:
            continue
        filename = safe_name(name) + ".list"
        path = rules_dir / filename
        if path.exists():
            old_entries = set(parse_typed(path.read_bytes()))
            new_entries = set(entries)
            old_body = parse_body(path.read_bytes())
            new_body = {f"{kind},{value}" for kind, value in entries}
            if old_body == new_body:
                # 内容没变就不动文件, 免得每次都产生一次无意义的时间戳 diff。
                unchanged += 1
                continue
            # 比"少了多少"时按归一化后的值算 —— 中文域名和 punycode 是同一个域名。
            old_norm = normalized_set(old_entries)
            new_norm = normalized_set(new_entries)
            missing = old_norm - new_norm
            if missing and len(missing) > max(1, len(old_norm) * 0.01):
                frozen.append(f"{name}(缺 {len(missing)}/{len(old_norm)})")
                continue
        payload = render(client, name, entries, read_header(path))
        old_digest = sha256_of(path) if path.exists() else None
        new_digest = hashlib.sha256(payload).hexdigest()
        if old_digest != new_digest:
            if not dry_run:
                path.write_bytes(payload)
            changed.append(f"{name}({'更新' if old_digest else '新增'})")

    # 上游已删除的规则, 同步清理本地文件。
    live_files = {safe_name(r["name"]) + ".list" for r in rules}
    existing_files = list(rules_dir.glob("*.list"))
    # 索引要是被截断了, 别把本地文件全删光。
    if existing_files and len(live_files) < len(existing_files) * 0.9:
        log(f"警告: 索引只给出 {len(live_files)} 条规则, 少于本地 {len(existing_files)} 条, 跳过清理")
    else:
        for path in existing_files:
            if path.name not in live_files:
                if not dry_run:
                    path.unlink()
                removed.append(path.stem)

    new_state = {}
    for rule in rules:
        name = rule["name"]
        spec = sources_map.get(name, {})
        new_state[name] = {
            "rule_updated_at": rule.get("rule_updated_at") or "",
            "sources": [s.get("url") or s.get("file") for s in spec.get("sources", [])],
        }
    if not dry_run:
        state_path.write_text(json.dumps(new_state, ensure_ascii=False, indent=1),
                              encoding="utf-8")

    log(f"完成: {len(entries_by_name)} 条, "
        f"{sum(len(v) for v in entries_by_name.values())} 行")
    log(f"更新 {len(changed)} 条, 删除 {len(removed)} 条, 失败 {len(errors)} 条")
    log(f"内容未变 {unchanged} 条")
    log(f"保留旧内容 {len(frozen)} 条 (重建结果覆盖不住上次内容)")
    log(f"缺来源映射 {len(no_source)} 条 (保留旧内容)")
    if changed:
        log("  " + ", ".join(sorted(changed)[:40]) + (" ..." if len(changed) > 40 else ""))
    if removed:
        log("  已删除: " + ", ".join(removed))
    if errors:
        log(f"失败明细 (前 20 条): {errors[:20]}")
    if no_source:
        log(f"  缺来源映射: {', '.join(sorted(no_source)[:20])}"
            + (" ..." if len(no_source) > 20 else ""))
    if frozen:
        log("  " + ", ".join(frozen[:20]) + (" ..." if len(frozen) > 20 else ""))
    return (changed, removed, errors, no_source, index, entries_by_name,
            sources_map)


def build_catalog(client, out_dir, index, entries_by_name, sources_map):
    entries = []
    rules_dir = out_dir / "rules"
    for rule in index["rules"]:
        name = rule["name"]
        path = rules_dir / f"{safe_name(name)}.list"
        if not path.exists():
            continue
        # 目录索引以落地文件为准 —— 用户加载的是 rules/ 下的文件,
        # 重建失败被保底的规则写盘的还是旧内容, 索引也得照实写。
        values = parse_typed(path.read_bytes())
        counts = {}
        for kind, _ in values:
            counts[kind] = counts.get(kind, 0) + 1
        spec = sources_map.get(name, {})
        providers = [s.get("url") for s in spec.get("sources", [])
                     if s.get("kind") == "text"]
        v2fly = [s.get("file") for s in spec.get("sources", [])
                 if s.get("kind") == "v2fly"]
        entries.append({
            "id": rule.get("id", ""),
            "name": name,
            "chinese_name": rule.get("chinese_name") or "",
            "description": rule.get("description") or "",
            "file": f"rules/{safe_name(name)}.list",
            "line_count": len(values),
            "type_counts": counts,
            "rule_updated_at": rule.get("rule_updated_at") or "",
            "rebuilt": name in entries_by_name,
            "providers": providers,
            "v2fly": v2fly,
            "source_url": f"{BASE}/#/c/{client}/r/{rule.get('id', '')}",
        })
    entries.sort(key=lambda e: e["name"].lower())
    catalog = {
        "source": f"{BASE}/#/c/{client}",
        "client": client,
        "generated_at": index.get("generated_at", ""),
        "rule_count": len(entries),
        "total_line_count": sum(e["line_count"] for e in entries),
        "rules": entries,
    }
    (out_dir / "catalog.json").write_text(
        json.dumps(catalog, ensure_ascii=False, indent=1), encoding="utf-8")
    with (out_dir / "catalog.csv").open("w", newline="", encoding="utf-8-sig") as handle:
        writer = csv.writer(handle)
        writer.writerow(["name", "chinese_name", "line_count", "type_counts",
                         "rule_updated_at", "file", "providers", "source_url"])
        for entry in entries:
            writer.writerow([
                entry["name"], entry["chinese_name"], entry["line_count"],
                ";".join(f"{k}:{v}" for k, v in entry["type_counts"].items()),
                entry["rule_updated_at"], entry["file"],
                ";".join(entry["providers"]), entry["source_url"],
            ])
    return catalog


def main():
    parser = argparse.ArgumentParser(description="抓取 MagicRule 规则集")
    parser.add_argument("client", nargs="?", default="Surge", help="客户端名称, 默认 Surge")
    parser.add_argument("--force", action="store_true", help="忽略缓存, 全量重抓")
    parser.add_argument("--fast", action="store_true",
                        help="条件请求: 带 ETag / Last-Modified 问一次, 没变就不重下正文")
    parser.add_argument("--dry-run", action="store_true",
                        help="只报告将要发生的变更, 不写盘")
    args = parser.parse_args()

    work_dir = ROOT / ".work" / args.client.lower()
    work_dir.mkdir(parents=True, exist_ok=True)
    out_dir = ROOT / args.client.lower()
    (changed, removed, errors, no_source, index, entries_by_name,
     sources_map) = fetch_client(
        args.client, out_dir, work_dir, force=args.force, fast=args.fast,
        dry_run=args.dry_run)
    if not args.dry_run:
        catalog = build_catalog(args.client, out_dir, index, entries_by_name, sources_map)
        log(f"catalog: {catalog['rule_count']} 条, {catalog['total_line_count']} 行")
    # 判失败只看真失败 (下载/解析挂了)。缺来源映射是结构性缺口, 每轮都在,
    # 拿它当失败会让 CI 天天红。
    # 阈值按规则总数给比例: 少量来源抽风不算事, 整体挂掉才算事。
    rule_count = len(index.get("rules", []))
    if errors and len(errors) > max(10, rule_count * 0.05):
        log(f"失败过多 ({len(errors)}/{rule_count}), 本轮视为失败")
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
