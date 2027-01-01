#!/usr/bin/env python3
"""按策略组汇总 SurgeRule 规则集, 生成 groups/ 与配套的 DMIT-Rules.conf。

用法:
    python3 build_groups.py

输入:
    SurgeRule/groups.json     策略组汇总清单
    SurgeRule/catalog.json    全量源索引 (用来识别来源文件格式)
    SurgeRule/rules/...       全量原始规则文件

输出:
    SurgeRule/groups/<组>.{conf,list}  合并去重后的策略组规则集
    SurgeRule/groups/manifest.json     汇总索引 (文件 / 条数 / 大小 / 来源)
    SurgeRule/groups/DMIT-Rules.conf   可直接替换 DMIT 配置第 8~10 节的规则段
"""
import argparse
import itertools
import json
import re
import socket
import sys
import urllib.parse
from datetime import datetime, timedelta, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
RAW_BASE = "https://raw.githubusercontent.com/shaoj0013/Surge/refs/heads/main/SurgeRule/groups"
DOMAIN_TYPES = {"DOMAIN", "DOMAIN-SUFFIX", "DOMAIN-KEYWORD", "DOMAIN-WILDCARD"}
IP_TYPES = {"IP-CIDR", "IP-CIDR6", "IP-ASN"}
REJECT_POLICIES = {"REJECT", "REJECT-DROP", "REJECT-NO-DROP", "REJECT-TINYGIF"}
PRE_MATCHING_UNSUPPORTED = {"URL-REGEX", "USER-AGENT", "PROCESS-NAME", "SCRIPT"}
CN_TZ = timezone(timedelta(hours=8))
UPDATED_PREFIX = "# UPDATED: "
_PURE_IP_OR_RE = re.compile(
    r"^\(\((?:(?:IP-ASN|IP-CIDR|IP-CIDR6),[^()]+)\)"
    r"(?:,\((?:(?:IP-ASN|IP-CIDR|IP-CIDR6),[^()]+)\))*\)$"
)
_INNER_IP_RE = re.compile(r"\((IP-ASN|IP-CIDR|IP-CIDR6),([^(),]+)")
_HAS_IP_TOKEN_RE = re.compile(r"\b(?:IP-CIDR6?|IP-ASN|GEOIP)\b", re.IGNORECASE)
_ANDROID_PKG_RE = re.compile(
    r"^(?:com|org|net|tv|tw|xyz|io|cn|me|jp|kr|hk|nekox|mega)"
    r"\.[a-z0-9_]+(?:\.[a-z0-9_]+)*$",
    re.IGNORECASE,
)
_HOST_URL_PREFIX_RE = re.compile(r"^\^https\?:(?://|\\\/\\\/)")
_HOST_URL_SUFFIX_RE = re.compile(r"(?:\(\?::\\d\+\)\?)?(?:\(\?:/\|\$\)|\$)$")
_WILDCARD_SAFE_RE = re.compile(r"^[a-z0-9.*?\-\[\]]+$")
_OPT_CLASS_RE = re.compile(r"(\[[a-zA-Z0-9\-]+\])\?")
_LITERAL_GROUP_RE = re.compile(r"\(([a-zA-Z0-9.\-]+(?:\|[a-zA-Z0-9.\-]+)+)\)")
_BAD_DOMAIN_CHARS_RE = re.compile(r"[*?, /]")

POLLUTION_GUARD = {
    "AI-Suite": {
        "amazonaws.com", "azureedge.net", "facebook.com", "fbcdn.net",
        "meta.com", "atmeta.com", "wp.com", "imgix.net", "workos.com",
        "arkoselabs.com", "statsigapi.net", "livekit.cloud",
    },
    "Domestic-DomainSet": {
        "ms", "akadns.net", "aavbook", "biqubao", "whzh",
        "ipify.org", "browserleaks.com",
    },
    "Apple-Services": {"akadns.net", "appledaily.com", "appledaily.com.hk", "appledaily.com.tw", "nextmedia.com"},
    "Apple-Push": {"akadns.net", "identity.apple.com"},
    "Microsoft": {"akadns.net", "edgesuite.net", "img-prod-cms-rt-microsoft-com"},
    "Crypto": {"myqcloud.com"},
    "Max": {"arkoselabs.com"},
    "Global-TV": {"llnwd.net"},
    "Proxy-Services": {
        "and", "ar", "au", "bo", "br", "co", "cu", "do", "ec", "eg",
        "gt", "hk", "ly", "mx", "my", "ni", "pa", "pe", "ph", "pk",
        "pr", "py", "sg", "sv", "tr", "tw", "ua", "uy", "vn",
    },
    "Proxy-Global-DomainSet": {"and", "prisoner-state-secret-journal-premier"},
    "AdBlock-DomainSet": {
        "featuregates.org", "spryptvqguhpwt", "xiaoqiang",
        "statsigapi.net", "events.statsigapi.net",
    },
    "AdBlock-Keyword": {
        "featuregates.org", "spryptvqguhpwt", "xiaoqiang",
        "statsigapi.net", "events.statsigapi.net",
    },
}


def _normalize_domain(val):
    """将含非 ASCII 字符的 IDN 域名统一转换为小写 Punycode ASCII; 失败返回 None。"""
    v = val.strip().lower()
    if not v or v.isascii():
        return v
    try:
        return v.encode("idna").decode("ascii").lower()
    except UnicodeError:
        return None


def _is_non_apple_process_name(val):
    """过滤在 macOS/iOS 上永不命中的 Windows (.exe) 与 Android/Java 包名 PROCESS-NAME。"""
    v = val.strip()
    vl = v.lower()
    if vl.endswith(".exe"):
        return True
    if not v.startswith("/") and not vl.startswith("com.apple."):
        if _ANDROID_PKG_RE.match(v):
            return True
    return False


def _convert_host_url_regex(pattern):
    """将仅匹配主机名的 URL-REGEX 转为免 MITM 生效的 DOMAIN/DOMAIN-WILDCARD 列表; 否则返回 None。"""
    m = _HOST_URL_PREFIX_RE.match(pattern)
    if not m:
        return None
    host = pattern[m.end():]
    host = _HOST_URL_SUFFIX_RE.sub("", host)
    # 先剥离常见无路径前缀 [^/:]*, 再拒绝含路径/查询斜杠的正则
    host = re.sub(r"^\[\^/:\]\*\(\^\|\\\.\)", "*", host)
    host = re.sub(r"^\[\^/:\]\*\.\+", "*", host)
    if "/" in host or "continue=" in host:
        return None

    # 归一化含 \. 的字符类后再保护字面量 \., 避免被 .+/.* 替换误吞
    host = host.replace(r"(---|\.)", "*")
    host = host.replace(r"[\w\-\.]+", "*")
    host = host.replace(r"\.", "\x00")
    host = host.replace(r"\S+", "*")
    host = host.replace(r"[\w\-]+", "*")
    host = host.replace(r"[0-9]+", "*")
    host = host.replace(r"[a-z]{2,6}", "*")
    host = re.sub(r"\\w\{\d+(?:,\d*)?\}", "*", host)
    host = host.replace(r"\d+", "*")
    host = host.replace(".+?", "*")
    host = host.replace(".+", "*")
    host = host.replace(".*", "*")
    host = re.sub(r"([a-zA-Z0-9])\+(?!\?)", r"\1*", host)
    host = host.replace("\x00", ".")

    # 展开少量可选字符类 [1-7]? 与纯字面分组 (a|b|c), 上限 16 条
    parts_templates = [host]
    opt_matches = list(_OPT_CLASS_RE.finditer(host))
    if len(opt_matches) > 2:
        return None
    for _ in opt_matches:
        next_list = []
        for tpl in parts_templates:
            mm = _OPT_CLASS_RE.search(tpl)
            if not mm:
                next_list.append(tpl)
                continue
            cls_tok = mm.group(1)
            next_list.append(tpl[:mm.start()] + tpl[mm.end():])
            next_list.append(tpl[:mm.start()] + cls_tok + tpl[mm.end():])
        parts_templates = next_list
        if len(parts_templates) > 16:
            return None

    expanded = []
    for tpl in parts_templates:
        grp_matches = list(_LITERAL_GROUP_RE.finditer(tpl))
        if not grp_matches:
            expanded.append(tpl)
            continue
        pieces = []
        pos = 0
        for gm in grp_matches:
            pieces.append([tpl[pos:gm.start()]])
            pieces.append(gm.group(1).split("|"))
            pos = gm.end()
        pieces.append([tpl[pos:]])
        total = 1
        for p in pieces:
            total *= len(p)
        if len(expanded) + total > 16:
            return None
        for combo in itertools.product(*pieces):
            expanded.append("".join(combo))

    results = []
    seen = set()
    for item in expanded:
        item = re.sub(r"\*+", "*", item).lower().strip()
        if (
            not item
            or "." not in item
            or item.startswith(".")
            or item.endswith(".")
            or not _WILDCARD_SAFE_RE.match(item)
        ):
            return None
        kind = "DOMAIN-WILDCARD" if any(c in item for c in "*?[") else "DOMAIN"
        key = (kind, item)
        if key not in seen:
            seen.add(key)
            results.append(key)
    return results or None


def _prune_redundant_keywords(kw_set):
    """移除同组内已被更短 DOMAIN-KEYWORD 完全包含的冗余长关键词。"""
    kept = []
    for kw in sorted(kw_set, key=lambda s: (len(s), s)):
        if not any(short in kw for short in kept):
            kept.append(kw)
    return kept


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


def _wildcard_covered_by_suffix(pattern, suffix_set):
    """若 DOMAIN-WILDCARD 最后一个通配标签之后的字面父域已在 suffix_set 中, 返回 True。"""
    if not suffix_set:
        return False
    labels = pattern.lower().split(".")
    last_wild = -1
    for i, lbl in enumerate(labels):
        if "*" in lbl or "?" in lbl or "[" in lbl:
            last_wild = i
    tail = labels[last_wild + 1:]
    if not tail:
        return False
    return any(".".join(tail[i:]) in suffix_set for i in range(len(tail)))


def _pattern_subsumes(q, p):
    """保守判断通配模式 q 的匹配集合是否完全覆盖模式 p (用于 UA/PN/WILDCARD 跨组去重)。

    只使用不会误判的规则: q == p、q == "*", 以及单字面段模式 (命中即包含某固定
    子串或受首/尾锚定约束):
      - q = "*R*": 凡命中 p 的串必含 p 的某个字面段, R 是其中一段的子串即覆盖;
      - q = "R*":  p 的首个字面段以 R 开头即覆盖 (凡命中 p 的串以该段开头);
      - q = "*R":  p 的末个字面段以 R 结尾即覆盖。
    多字面段模式 (如 "v*.x.com") 结构约束无法仅凭子串判定, 只做精确去重。
    含 ? / [] 的模式同样只做精确去重。
    """
    if q == p:
        return True
    if q == "*":
        return True
    if "?" in q or "[" in q or "?" in p or "[" in p:
        return False
    if "*" not in q:
        return False
    q_runs = [r for r in q.split("*") if r]
    if len(q_runs) != 1:
        return False
    run = q_runs[0]
    p_runs = p.split("*")
    if q.startswith("*") and q.endswith("*"):
        return any(run in rp for rp in p_runs)
    if q.endswith("*"):
        return bool(p_runs) and p_runs[0].startswith(run)
    if q.startswith("*"):
        return bool(p_runs) and p_runs[-1].endswith(run)
    return False


def load_source_entries(path, fmt):
    """读取单个规则文件, 返回归一化后的 [(TYPE, value)] 列表。"""
    entries = []
    text = path.read_text(encoding="utf-8-sig", errors="ignore")
    is_ascii = text.isascii()
    append = entries.append
    domain_types = DOMAIN_TYPES
    ip_types = IP_TYPES
    for raw in text.splitlines():
        line = raw.strip()
        if not line:
            continue
        c0 = line[0]
        if c0 == "#" or c0 == ";":
            continue
        if fmt == "domainset":
            if "//" in line:
                line = line.split("//", 1)[0].strip()
            if "#" in line:
                line = line.split("#", 1)[0].strip()
            if not line:
                continue
            if line[0] == ".":
                bare = line[1:]
                norm = bare.strip().lower() if is_ascii else _normalize_domain(bare)
                if norm is None:
                    print(f"警告: 跳过无效 IDN 域名 ({path.name}): {line}", file=sys.stderr)
                    continue
                if norm:
                    append(("DOMAIN-SUFFIX", norm))
                else:
                    append(("DOMAIN-SUFFIX", ""))
            else:
                norm = line.lower() if is_ascii else _normalize_domain(line)
                if norm is None:
                    print(f"警告: 跳过无效 IDN 域名 ({path.name}): {line}", file=sys.stderr)
                    continue
                append(("DOMAIN", norm))
            continue

        if c0 == "-":
            while line.startswith("-"):
                line = line[1:].strip()
        if "," not in line:
            continue
        kind, value = line.split(",", 1)
        kind = kind.strip().upper()
        value = value.strip()
        if kind not in ("URL-REGEX", "USER-AGENT", "AND", "OR", "NOT"):
            if "//" in value:
                value = value.split("//", 1)[0]
            if "#" in value:
                value = value.split("#", 1)[0]
            value = value.strip().rstrip(",").strip()
        if not kind or not value or kind == "GEOIP":
            continue
        if kind == "OR" and _PURE_IP_OR_RE.match(value):
            for sub_kind, sub_val in _INNER_IP_RE.findall(value):
                sub_val = sub_val.strip()
                if sub_val:
                    append((sub_kind.upper(), sub_val))
            continue
        if kind in domain_types:
            if "," in value:
                value = value.split(",", 1)[0]
            value = value.strip().lower()
            if kind in ("DOMAIN", "DOMAIN-SUFFIX"):
                if "*" in value or "?" in value:
                    kind = "DOMAIN-WILDCARD"
                elif not is_ascii:
                    norm = _normalize_domain(value)
                    if norm is None:
                        print(f"警告: 跳过无效 IDN 域名 ({path.name}): {value}", file=sys.stderr)
                        continue
                    value = norm
        elif kind in ip_types:
            if "," in value:
                value = value.split(",", 1)[0].strip()
        elif kind == "URL-REGEX":
            sanitized = _sanitize_url_regex(value)
            if sanitized is None:
                print(f"警告: 跳过无效 URL-REGEX ({path.name}): {value[:80]}",
                      file=sys.stderr)
                continue
            converted = _convert_host_url_regex(sanitized)
            if converted is not None:
                entries.extend(converted)
                continue
            value = sanitized
        append((kind, value))
    return entries


def _has_parent_suffix(domain, suffix_set):
    """用切片查找替代 split/join, 检查 domain 是否存在任意父级后缀命中 suffix_set。"""
    idx = domain.find(".")
    while idx != -1:
        if domain[idx + 1:] in suffix_set:
            return True
        idx = domain.find(".", idx + 1)
    return False


def prune_redundant_domains(exact_set, suffix_set):
    """移除被父级 DOMAIN-SUFFIX 完全覆盖的子级 DOMAIN-SUFFIX 与精确 DOMAIN。"""
    kept_suffix = set()
    for suf in suffix_set:
        if not _has_parent_suffix(suf, suffix_set):
            kept_suffix.add(suf)

    kept_exact = set()
    for dom in exact_set:
        if dom not in kept_suffix and not _has_parent_suffix(dom, kept_suffix):
            kept_exact.add(dom)
    return kept_exact, kept_suffix


class _WinIdx:
    """级联胜者索引: 排在前面的普通组与全部 pre-matching REJECT 组的匹配能力并集。"""

    __slots__ = ("ex", "sf", "kw", "ua", "pn", "ur", "wc")

    def __init__(self):
        self.ex = set()
        self.sf = set()
        self.kw = set()
        self.ua = set()
        self.pn = set()
        self.ur = set()
        self.wc = set()

    def merge(self, other):
        self.ex |= other.ex
        self.sf |= other.sf
        self.kw |= other.kw
        self.ua |= other.ua
        self.pn |= other.pn
        self.ur |= other.ur
        self.wc |= other.wc

    def clone(self):
        new = _WinIdx()
        new.merge(self)
        return new


def _index_lines(lines, fmt):
    """从一组输出行提取匹配能力索引, 供后续分组做跨组级联扣除。"""
    idx = _WinIdx()
    for line in lines:
        if fmt == "domainset":
            if line.startswith("."):
                idx.sf.add(line[1:])
            else:
                idx.ex.add(line)
            continue
        if "," not in line:
            continue
        kind, val = line.split(",", 1)
        if kind == "DOMAIN":
            idx.ex.add(val.lower())
        elif kind == "DOMAIN-SUFFIX":
            idx.sf.add(val.lower())
        elif kind == "DOMAIN-KEYWORD":
            idx.kw.add(val.lower())
        elif kind == "DOMAIN-WILDCARD":
            idx.wc.add(val.lower())
        elif kind == "USER-AGENT":
            idx.ua.add(val)
        elif kind == "PROCESS-NAME":
            idx.pn.add(val)
        elif kind == "URL-REGEX":
            idx.ur.add(val)
    return idx


def cascade_filter(lines, fmt, win):
    """剔除本组中已被胜者索引 win 完全覆盖的死规则 (按 DMIT-Rules.conf 顺序级联)。

    DOMAIN / DOMAIN-SUFFIX 做集合运算 (含父级后缀); DOMAIN-KEYWORD 做包含式;
    DOMAIN-WILDCARD 做后缀覆盖 + 模式包含; USER-AGENT / PROCESS-NAME 做精确+包含式;
    URL-REGEX 仅精确去重。KEYWORD→DOMAIN 因子串检查开销过大暂不参与。
    """
    ex, sf, kw = win.ex, win.sf, win.kw
    kept = []
    for line in lines:
        if fmt == "domainset":
            if line.startswith("."):
                val = line[1:]
                if val in sf or _has_parent_suffix(val, sf):
                    continue
            elif line in ex or line in sf or _has_parent_suffix(line, sf):
                continue
            kept.append(line)
            continue
        if "," not in line:
            kept.append(line)
            continue
        kind, val = line.split(",", 1)
        if kind == "DOMAIN":
            if val in ex or val in sf or _has_parent_suffix(val, sf):
                continue
        elif kind == "DOMAIN-SUFFIX":
            if val in sf or _has_parent_suffix(val, sf):
                continue
        elif kind == "DOMAIN-KEYWORD":
            if any(k2 in val for k2 in kw):
                continue
        elif kind == "DOMAIN-WILDCARD":
            if _wildcard_covered_by_suffix(val, sf) or any(
                _pattern_subsumes(q, val) for q in win.wc
            ):
                continue
        elif kind == "USER-AGENT":
            if val in win.ua or any(_pattern_subsumes(q, val) for q in win.ua):
                continue
        elif kind == "PROCESS-NAME":
            if val in win.pn or any(_pattern_subsumes(q, val) for q in win.pn):
                continue
        elif kind == "URL-REGEX":
            if val in win.ur:
                continue
        kept.append(line)
    return kept


def _parse_cidr_interval(val, af, bits):
    """将 IPv4/IPv6 CIDR 或裸 IP 解析为 (start, end) 整数闭区间; 无效返回 None。"""
    if "/" in val:
        addr_s, plen_s = val.split("/", 1)
        if not plen_s or not plen_s.isascii() or not plen_s.isdigit():
            return None
        plen = int(plen_s)
        if plen > bits or (len(plen_s) > 1 and plen_s[0] == "0"):
            return None
    else:
        addr_s = val
        plen = bits
    try:
        addr_int = int.from_bytes(socket.inet_pton(af, addr_s), "big")
    except OSError:
        return None
    if plen == bits:
        return (addr_int, addr_int)
    host_mask = (1 << (bits - plen)) - 1
    start = addr_int & ~host_mask
    return (start, start | host_mask)


def _is_strict_cidr(val, af, bits):
    """校验严格 CIDR 格式 (主机位必须全 0 且前缀合法)。"""
    if "/" not in val:
        return False
    addr_s, plen_s = val.split("/", 1)
    if not plen_s or not plen_s.isascii() or not plen_s.isdigit():
        return False
    plen = int(plen_s)
    if plen > bits or (len(plen_s) > 1 and plen_s[0] == "0"):
        return False
    try:
        addr_int = int.from_bytes(socket.inet_pton(af, addr_s), "big")
    except OSError:
        return False
    if plen == bits:
        return True
    host_mask = (1 << (bits - plen)) - 1
    return (addr_int & host_mask) == 0


def _merge_and_emit_cidrs(intervals, label, af, bits, byte_len, body_set):
    """合并重叠或相邻的整数区间并分解为最简 CIDR 字符串集合。"""
    if not intervals:
        return
    intervals.sort()
    cur_s, cur_e = intervals[0]
    merged = []
    for s, e in intervals[1:]:
        if s <= cur_e + 1:
            if e > cur_e:
                cur_e = e
        else:
            merged.append((cur_s, cur_e))
            cur_s, cur_e = s, e
    merged.append((cur_s, cur_e))

    full_block = 1 << bits
    inet_ntop = socket.inet_ntop
    add = body_set.add
    for cur, end in merged:
        while cur <= end:
            max_size = (cur & -cur) if cur else full_block
            rem = end - cur + 1
            limit = max_size if max_size < rem else rem
            shift = limit.bit_length() - 1
            plen = bits - shift
            add(f"{label},{inet_ntop(af, cur.to_bytes(byte_len, 'big'))}/{plen},no-resolve")
            cur += 1 << shift


def collapse_ip_rules(entries):
    """合并重叠/相邻 IPv4/IPv6 网段并对 IP-ASN 去重, 统一附加 ,no-resolve。"""
    v4_intervals = []
    v6_intervals = []
    body_set = set()
    af4, af6 = socket.AF_INET, socket.AF_INET6
    for kind, val in entries:
        if kind == "IP-CIDR":
            iv = _parse_cidr_interval(val, af4, 32)
            if iv is None:
                print(f"警告: 跳过无效 IP-CIDR: {val}", file=sys.stderr)
            else:
                v4_intervals.append(iv)
            continue
        elif kind == "IP-CIDR6":
            iv = _parse_cidr_interval(val, af6, 128)
            if iv is None:
                print(f"警告: 跳过无效 IP-CIDR6: {val}", file=sys.stderr)
            else:
                v6_intervals.append(iv)
            continue
        elif kind == "IP-ASN":
            if not val.isdigit():
                print(f"警告: 跳过无效 IP-ASN: {val}", file=sys.stderr)
                continue
        body_set.add(f"{kind},{val},no-resolve")

    _merge_and_emit_cidrs(v4_intervals, "IP-CIDR", af4, 32, 4, body_set)
    _merge_and_emit_cidrs(v6_intervals, "IP-CIDR6", af6, 128, 16, body_set)
    return sorted(body_set)


def covered_by_domainset(kind, value, ds_exact, ds_suffix):
    """判断一条 DOMAIN / DOMAIN-SUFFIX 是否已被 domainset 完全覆盖。"""
    v = value.lower()
    if kind == "DOMAIN":
        if v in ds_exact:
            return True
    elif kind != "DOMAIN-SUFFIX":
        return False
    return v in ds_suffix or _has_parent_suffix(v, ds_suffix)


def now_stamp():
    """返回 UTC+8 格式的时间字符串, 与仓库规则头保持一致。"""
    return datetime.now(CN_TZ).strftime("%Y-%m-%d %H:%M:%S UTC+8")


def split_updated(text):
    """拆分现有文件中的 # UPDATED: 时间头与稳定主体, 以便仅在内容实质变化时刷新时间。"""
    stamp = ""
    kept = []
    for line in text.splitlines():
        if not stamp and line.startswith(UPDATED_PREFIX):
            stamp = line[len(UPDATED_PREFIX):].strip()
        else:
            kept.append(line)
    body = "\n".join(kept) + ("\n" if kept else "")
    return stamp, body


def write_if_changed(path, data):
    """内容没变就不重写, 保持幂等。返回是否发生写入。"""
    if path.exists() and path.read_bytes() == data:
        return False
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)
    return True


def format_policy(policy):
    return f'"{policy}"' if " " in policy else policy


def build_dmit_conf(specs, manifest_by_name):
    """生成可直接替换 DMIT 配置第 8~10 节的公开规则引用片段。"""
    lines = [
        "# ==========================================",
        "# SurgeRule 策略组汇总引用 (自动生成, 仅替换原配置第 8~10 节)",
        "# 保留原配置第 1~7 节: 自建 VPS / 内网 / RustDesk / 手工媒体集 / Apple CN / Google Backup",
        "# ==========================================",
        "",
    ]
    current_section = None
    for spec in specs:
        if not spec.get("dmit_include", True):
            continue
        info = manifest_by_name[spec["name"]]
        if info["entry_count"] == 0:
            continue
        sec = spec.get("section") or info["policy"]
        if sec != current_section:
            if current_section is not None:
                lines.append("")
            lines.append(f"# --- {sec} ---")
            current_section = sec
        directive = "DOMAIN-SET" if info["format"] == "domainset" else "RULE-SET"
        encoded_file = urllib.parse.quote(info["file"])
        pol = format_policy(info["policy"])
        opts = "".join(f",{opt}" for opt in spec.get("options", ()))
        lines.append(f"{directive},{RAW_BASE}/{encoded_file},{pol}{opts}")

    lines.extend([
        "",
        "GEOIP,CN,Domestic,no-resolve",
        "",
        "# ==========================================",
        "# 10. 兜底",
        "# ==========================================",
        "FINAL,Others,dns-failed",
        "",
    ])
    return "\n".join(lines).encode("utf-8")


def validate_outputs(groups_dir, manifest, dmit_conf_bytes, lines_by_file=None):
    """构建后全量语法与引用一致性校验, 防止脏规则进入 groups/ 或 DMIT-Rules.conf。"""
    errors = []
    bad_dom_search = _BAD_DOMAIN_CHARS_RE.search
    af4, af6 = socket.AF_INET, socket.AF_INET6
    for entry in manifest["groups"]:
        fname = entry["file"]
        path = groups_dir / fname
        if not path.is_file():
            errors.append(f"{fname}: 文件不存在")
            continue
        fmt = entry["format"]
        if lines_by_file is not None and fname in lines_by_file:
            if path.stat().st_size != entry["size"]:
                errors.append(
                    f"{fname}: 文件大小不一致 (manifest={entry['size']}, actual={path.stat().st_size})"
                )
            lines = lines_by_file[fname]
        else:
            lines = [
                l.strip() for l in path.read_text(encoding="utf-8").splitlines()
                if l.strip() and not l.strip().startswith("#")
            ]
        if len(lines) != entry["entry_count"]:
            errors.append(
                f"{fname}: 条数不一致 (manifest={entry['entry_count']}, actual={len(lines)})"
            )
        guard = POLLUTION_GUARD.get(entry["name"], ())
        is_non_ip = entry["mode"] == "non_ip"
        for l in lines:
            if fmt == "domainset":
                if (
                    l == "."
                    or l[-1] == "."
                    or ".." in l
                    or not l.isascii()
                    or bad_dom_search(l)
                ):
                    errors.append(f"{fname}: 无效 DOMAIN-SET 行: {l}")
                    continue
                bare = l[1:] if l[0] == "." else l
                if guard and bare in guard:
                    errors.append(f"{fname}: 命中防污染护栏: {l}")
                continue
            if "," not in l:
                errors.append(f"{fname}: 缺少逗号分隔符: {l}")
                continue
            k, rest = l.split(",", 1)
            if is_non_ip and k in ("IP-CIDR", "IP-CIDR6", "IP-ASN", "GEOIP"):
                errors.append(f"{fname}: non_ip 分组禁止包含 IP 规则: {l}")
            if k == "PROCESS-NAME" and _is_non_apple_process_name(rest):
                errors.append(f"{fname}: 残留非 macOS/iOS 平台 PROCESS-NAME: {l}")
            if k in ("DOMAIN", "DOMAIN-SUFFIX"):
                if (
                    not rest
                    or rest[0] == "."
                    or rest[-1] == "."
                    or ".." in rest
                    or not rest.isascii()
                    or bad_dom_search(rest)
                ):
                    errors.append(f"{fname}: 无效域名规则: {l}")
                elif guard and rest in guard:
                    errors.append(f"{fname}: 命中防污染护栏: {l}")
            elif (
                k == "DOMAIN-KEYWORD"
                and guard
                and entry["policy"] in REJECT_POLICIES
                and any(rest in g for g in guard)
            ):
                errors.append(f"{fname}: DOMAIN-KEYWORD 命中防污染护栏: {l}")
            elif k == "IP-ASN":
                parts = rest.split(",")
                if len(parts) != 2 or not parts[0].isdigit() or parts[1] != "no-resolve":
                    errors.append(f"{fname}: 无效 IP-ASN 规则: {l}")
            elif k in ("IP-CIDR", "IP-CIDR6"):
                parts = rest.split(",")
                if len(parts) != 2 or parts[1] != "no-resolve":
                    errors.append(f"{fname}: 无效 CIDR 选项: {l}")
                    continue
                if k == "IP-CIDR":
                    if not _is_strict_cidr(parts[0], af4, 32):
                        errors.append(f"{fname}: 无效 CIDR 网段: {l}")
                elif not _is_strict_cidr(parts[0], af6, 128):
                    errors.append(f"{fname}: 无效 CIDR 网段: {l}")
            elif k == "URL-REGEX":
                try:
                    re.compile(rest)
                except re.error as exc:
                    errors.append(f"{fname}: 无效 URL-REGEX ({exc}): {l}")

    by_file = {e["file"]: e for e in manifest["groups"]}
    prefix = f"{RAW_BASE}/"
    for raw in dmit_conf_bytes.decode("utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or prefix not in line:
            continue
        parts = line.split(",")
        if len(parts) < 3 or not parts[1].startswith(prefix):
            errors.append(f"DMIT-Rules.conf: 异常引用行: {line}")
            continue
        directive = parts[0].strip()
        fname = urllib.parse.unquote(parts[1][len(prefix):])
        info = by_file.get(fname)
        if not info or info["entry_count"] == 0 or not (groups_dir / fname).is_file():
            errors.append(f"DMIT-Rules.conf: 引用不存在或为空文件: {fname}")
            continue
        expected_dir = "DOMAIN-SET" if info["format"] == "domainset" else "RULE-SET"
        if directive != expected_dir:
            errors.append(
                f"DMIT-Rules.conf: 指令不匹配 {fname} (期望 {expected_dir}, 实际 {directive})"
            )
        opts = [x.strip() for x in parts[3:]]
        if "pre-matching" in opts:
            pol = parts[2].strip().strip('"')
            if pol not in REJECT_POLICIES:
                errors.append(
                    f"DMIT-Rules.conf: pre-matching 仅允许 REJECT 系列策略: {line}"
                )
            if info["format"] == "ruleset":
                if lines_by_file is not None and fname in lines_by_file:
                    rule_lines = lines_by_file[fname]
                else:
                    rule_lines = (groups_dir / fname).read_text(encoding="utf-8").splitlines()
                for rl in rule_lines:
                    rs = rl.strip()
                    if rs and not rs.startswith("#") and "," in rs:
                        rk = rs.split(",", 1)[0].strip().upper()
                        if rk in PRE_MATCHING_UNSUPPORTED:
                            errors.append(
                                f"DMIT-Rules.conf: pre-matching 规则集 {fname} 含不支持的类型 {rk}: {rs}"
                            )

    if errors:
        print(f"错误: groups 输出校验失败 ({len(errors)} 项):", file=sys.stderr)
        for err in errors[:20]:
            print(f"  {err}", file=sys.stderr)
        return False
    return True


def build(base_dir):
    groups_path = base_dir / "groups.json"
    catalog_path = base_dir / "catalog.json"
    rules_dir = base_dir / "rules"
    groups_dir = base_dir / "groups"

    specs = json.loads(groups_path.read_text(encoding="utf-8")).get("groups", [])
    specs_by_name = {spec["name"]: spec for spec in specs}
    for spec in specs:
        ref_name = spec.get("sources_from")
        if ref_name:
            ref_spec = specs_by_name.get(ref_name)
            if ref_spec is None:
                print(
                    f"错误: 分组 {spec['name']} 的 sources_from 引用不存在或尚未定义: {ref_name}",
                    file=sys.stderr,
                )
                return 1
            spec["sources"] = list(ref_spec["sources"])
            if "exclude" not in spec and "exclude" in ref_spec:
                spec["exclude"] = list(ref_spec["exclude"])

    catalog = json.loads(catalog_path.read_text(encoding="utf-8"))
    fmt_by_rel = {r["path"]: r["format"] for r in catalog.get("rules", [])}

    # 逐分组检查源文件: 部分缺失时打印警告并跳过, 仅当整组来源全空时报错退出
    empty_groups = []
    for spec in specs:
        present = []
        for src in spec["sources"]:
            if (rules_dir / src).is_file():
                present.append(src)
            else:
                print(
                    f"警告: 分组 {spec['name']} 跳过缺失源文件: rules/{src}",
                    flush=True,
                )
        if not present:
            empty_groups.append(spec["name"])
        else:
            spec["sources"] = present
    if empty_groups:
        for gname in empty_groups:
            print(f"错误: 分组 {gname} 没有任何有效源文件", file=sys.stderr)
        return 1

    groups_dir.mkdir(parents=True, exist_ok=True)
    domainsets = {}
    source_cache = {}
    built = []

    for spec in specs:
        name = spec["name"]
        policy = spec["policy"]
        fmt = spec["format"]
        mode = spec["mode"]
        sources = spec["sources"]

        excl_bare = {
            x.strip().lower() for x in spec.get("exclude", ()) if "," not in x
        }
        excl_exact = set()
        for item in spec.get("exclude", ()):
            if "," in item:
                k, v = item.split(",", 1)
                excl_exact.add((k.strip().upper(), v.strip().lower()))

        raw_entries = []
        for src in sources:
            rel_key = f"rules/{src}"
            src_fmt = fmt_by_rel.get(rel_key)
            if src_fmt is None:
                src_fmt = "domainset" if src.endswith(".conf") else "ruleset"
            cache_key = (src, src_fmt)
            cached = source_cache.get(cache_key)
            if cached is None:
                cached = load_source_entries(rules_dir / src, src_fmt)
                source_cache[cache_key] = cached
            raw_entries.extend(cached)

        for extra_line in spec.get("extra", ()):
            if "," in extra_line:
                k, v = extra_line.split(",", 1)
                k, v = k.strip().upper(), v.strip()
                if k in DOMAIN_TYPES:
                    v = v.lower()
                if k in ("DOMAIN", "DOMAIN-SUFFIX"):
                    norm = _normalize_domain(v)
                    if norm is None:
                        print(f"警告: 跳过无效 IDN 域名 (extra:{name}): {v}", file=sys.stderr)
                        continue
                    v = norm
                raw_entries.append((k, v))

        has_pre_matching = "pre-matching" in spec.get("options", ())
        keep_types = spec.get("keep_types")
        drop_types = spec.get("drop_types")
        filtered = []
        for kind, val in raw_entries:
            if keep_types and kind not in keep_types:
                continue
            if drop_types and kind in drop_types:
                continue
            if mode == "non_ip" and (
                kind in IP_TYPES
                or kind == "GEOIP"
                or (kind in ("AND", "OR", "NOT") and _HAS_IP_TOKEN_RE.search(val))
            ):
                continue
            if mode == "ip_only" and kind not in IP_TYPES:
                continue
            if has_pre_matching and kind in PRE_MATCHING_UNSUPPORTED:
                continue
            if kind == "PROCESS-NAME" and _is_non_apple_process_name(val):
                continue
            if kind in ("DOMAIN", "DOMAIN-SUFFIX") and val.lower() in excl_bare:
                continue
            if (kind, val.lower()) in excl_exact:
                continue
            filtered.append((kind, val))

        sub_spec = spec.get("subtract_domainset")
        if isinstance(sub_spec, str):
            sub_names = [sub_spec]
        elif isinstance(sub_spec, list):
            sub_names = [s for s in sub_spec if s]
        else:
            sub_names = []
        sub_exact = set()
        sub_suffix = set()
        for sn in sub_names:
            ex_i, sf_i = domainsets.get(sn, (set(), set()))
            sub_exact |= ex_i
            sub_suffix |= sf_i

        if fmt == "domainset":
            exact_set = set()
            suffix_set = set()
            for kind, val in filtered:
                if (
                    not val
                    or val.startswith(".")
                    or val.endswith(".")
                    or ".." in val
                    or any(ch in val for ch in ("*", "?", " ", "/", ","))
                ):
                    continue
                if kind == "DOMAIN":
                    exact_set.add(val)
                elif kind == "DOMAIN-SUFFIX":
                    suffix_set.add(val)
            exact_set, suffix_set = prune_redundant_domains(exact_set, suffix_set)
            if sub_names:
                exact_set = {
                    v for v in exact_set
                    if not covered_by_domainset("DOMAIN", v, sub_exact, sub_suffix)
                }
                suffix_set = {
                    v for v in suffix_set
                    if not covered_by_domainset("DOMAIN-SUFFIX", v, sub_exact, sub_suffix)
                }
            domainsets[name] = (exact_set, suffix_set)
            lines_body = sorted({f".{v}" for v in suffix_set} | exact_set)
            filename = f"{name}.conf"
        elif mode == "ip_only":
            lines_body = collapse_ip_rules(filtered)
            filename = f"{name}.list"
        else:
            exact_set = set()
            suffix_set = set()
            other_set = set()
            for kind, val in filtered:
                if kind == "DOMAIN":
                    exact_set.add(val)
                elif kind == "DOMAIN-SUFFIX":
                    suffix_set.add(val)
                else:
                    other_set.add((kind, val))
            exact_set, suffix_set = prune_redundant_domains(exact_set, suffix_set)
            kw_set = {v for k, v in other_set if k == "DOMAIN-KEYWORD"}
            body_set = set()
            for kw in _prune_redundant_keywords(kw_set):
                body_set.add(f"DOMAIN-KEYWORD,{kw}")
            for k, v in other_set:
                if k == "DOMAIN-KEYWORD":
                    continue
                if k == "DOMAIN-WILDCARD":
                    if _wildcard_covered_by_suffix(v, suffix_set) or (
                        sub_names and _wildcard_covered_by_suffix(v, sub_suffix)
                    ):
                        continue
                body_set.add(f"{k},{v}")
            for val in exact_set:
                if not (sub_names and covered_by_domainset("DOMAIN", val, sub_exact, sub_suffix)):
                    body_set.add(f"DOMAIN,{val}")
            for val in suffix_set:
                if not (sub_names and covered_by_domainset("DOMAIN-SUFFIX", val, sub_exact, sub_suffix)):
                    body_set.add(f"DOMAIN-SUFFIX,{val}")
            lines_body = sorted(body_set)
            filename = f"{name}.list"

        built.append((spec, lines_body, filename, _index_lines(lines_body, fmt)))

    # 阶段 B: 按 DMIT-Rules.conf 顺序级联扣除跨组死规则后写盘。
    # pre-matching 组在全部常规规则之前生效: 普通组扣除「所有 pre 组并集 ∪ 更前的普通组」,
    # pre 组之间仅按顺序互相扣除。
    lines_by_file = {}
    manifest_entries = []
    manifest_by_name = {}
    written_count = 0
    expected_files = {"manifest.json", "DMIT-Rules.conf"}

    pre_union = _WinIdx()
    for spec, _body, _fname, idx in built:
        if "pre-matching" in spec.get("options", ()):
            pre_union.merge(idx)
    combined = pre_union.clone()
    pre_seen = _WinIdx()
    cascade_removed = 0

    for spec, body, filename, idx in built:
        name = spec["name"]
        policy = spec["policy"]
        fmt = spec["format"]
        mode = spec["mode"]
        sources = spec["sources"]
        is_pre = "pre-matching" in spec.get("options", ())
        win = pre_seen if is_pre else combined
        lines_body = cascade_filter(body, fmt, win)
        cascade_removed += len(body) - len(lines_body)
        if is_pre:
            pre_seen.merge(idx)
        else:
            combined.merge(idx)

        header = [
            f"# NAME: {name}",
            f"# POLICY: {policy}",
            f"# FORMAT: {fmt}",
            f"# MODE: {mode}",
            f"# COUNT: {len(lines_body)}",
            f"# SOURCES: {', '.join(sources)}",
        ]
        out_lines = header + [""] + lines_body
        stable_text = "\n".join(out_lines) + "\n"
        out_file = groups_dir / filename
        existing_stamp = ""
        existing_body = ""
        if out_file.exists():
            existing_stamp, existing_body = split_updated(out_file.read_text(encoding="utf-8"))

        if existing_stamp and existing_body == stable_text:
            updated_at = existing_stamp
            payload = out_file.read_bytes()
        else:
            updated_at = now_stamp()
            payload = f"{UPDATED_PREFIX}{updated_at}\n{stable_text}".encode("utf-8")

        expected_files.add(filename)
        lines_by_file[filename] = lines_body
        if write_if_changed(out_file, payload):
            written_count += 1

        entry = {
            "name": name,
            "file": filename,
            "policy": policy,
            "format": fmt,
            "mode": mode,
            "entry_count": len(lines_body),
            "size": len(payload),
            "updated_at": updated_at,
            "sources": sources,
        }
        if not spec.get("dmit_include", True):
            entry["compat"] = True
        manifest_entries.append(entry)
        manifest_by_name[name] = entry

    removed = []
    for path in sorted(groups_dir.iterdir()):
        if path.is_file() and path.name not in expected_files:
            path.unlink()
            removed.append(path.name)

    dmit_entries = [e for e in manifest_entries if not e.get("compat")]
    manifest = {
        "group_count": len(manifest_entries),
        "total_entry_count": sum(e["entry_count"] for e in manifest_entries),
        "dmit_group_count": len(dmit_entries),
        "dmit_entry_count": sum(e["entry_count"] for e in dmit_entries),
        "groups": manifest_entries,
    }
    manifest_bytes = json.dumps(
        manifest, ensure_ascii=False, indent=1).encode("utf-8")
    if write_if_changed(groups_dir / "manifest.json", manifest_bytes):
        written_count += 1

    conf_bytes = build_dmit_conf(specs, manifest_by_name)
    if write_if_changed(groups_dir / "DMIT-Rules.conf", conf_bytes):
        written_count += 1

    if not validate_outputs(groups_dir, manifest, conf_bytes, lines_by_file=lines_by_file):
        return 1

    print(
        f"groups: {manifest['group_count']} 个汇总文件 "
        f"(DMIT 活跃 {manifest['dmit_group_count']} 个 / {manifest['dmit_entry_count']} 条, "
        f"含兼容共 {manifest['total_entry_count']} 条) "
        f"(新增/更新 {written_count} 个, 清理 {len(removed)} 个, 级联去死规则 {cascade_removed} 条)",
        flush=True,
    )
    return 0


def main():
    parser = argparse.ArgumentParser(description="按策略组汇总 SurgeRule 规则集")
    parser.add_argument("--base", default=str(ROOT), help="SurgeRule 目录路径")
    args = parser.parse_args()
    return build(Path(args.base))


if __name__ == "__main__":
    sys.exit(main())
