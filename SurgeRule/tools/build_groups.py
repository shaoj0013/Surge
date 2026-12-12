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
import ipaddress
import json
import re
import sys
import urllib.parse
from datetime import datetime, timedelta, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
RAW_BASE = "https://raw.githubusercontent.com/shaoj0013/Surge/refs/heads/main/SurgeRule/groups"
DOMAIN_TYPES = {"DOMAIN", "DOMAIN-SUFFIX", "DOMAIN-KEYWORD", "DOMAIN-WILDCARD"}
IP_TYPES = {"IP-CIDR", "IP-CIDR6", "IP-ASN"}
CN_TZ = timezone(timedelta(hours=8))
UPDATED_PREFIX = "# UPDATED: "
_PURE_IP_OR_RE = re.compile(
    r"^\(\((?:(?:IP-ASN|IP-CIDR|IP-CIDR6),[^()]+)\)"
    r"(?:,\((?:(?:IP-ASN|IP-CIDR|IP-CIDR6),[^()]+)\))*\)$"
)
_INNER_IP_RE = re.compile(r"\((IP-ASN|IP-CIDR|IP-CIDR6),([^(),]+)")
_HAS_IP_TOKEN_RE = re.compile(r"\b(?:IP-CIDR6?|IP-ASN|GEOIP)\b", re.IGNORECASE)


def load_source_entries(path, fmt):
    """读取单个规则文件, 返回归一化后的 [(TYPE, value)] 列表。"""
    entries = []
    text = path.read_text(encoding="utf-8-sig", errors="ignore")
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or line.startswith(";"):
            continue
        if fmt == "domainset":
            line = line.split("//", 1)[0].split("#", 1)[0].strip()
            if not line:
                continue
            if line.startswith("."):
                entries.append(("DOMAIN-SUFFIX", line[1:].lower()))
            else:
                entries.append(("DOMAIN", line.lower()))
            continue

        while line.startswith("-"):
            line = line[1:].strip()
        if "," not in line:
            continue
        kind, value = line.split(",", 1)
        kind = kind.strip().upper()
        value = value.strip()
        if not kind or not value or kind == "GEOIP":
            continue
        if kind == "OR" and _PURE_IP_OR_RE.match(value):
            for sub_kind, sub_val in _INNER_IP_RE.findall(value):
                sub_val = sub_val.strip()
                if sub_val:
                    entries.append((sub_kind.upper(), sub_val))
            continue
        if kind in DOMAIN_TYPES:
            value = value.split(",", 1)[0].strip().lower()
        elif kind in IP_TYPES:
            value = value.split(",", 1)[0].strip()
        entries.append((kind, value))
    return entries


def prune_redundant_domains(exact_set, suffix_set):
    """移除被父级 DOMAIN-SUFFIX 完全覆盖的子级 DOMAIN-SUFFIX 与精确 DOMAIN。"""
    kept_suffix = set()
    for suf in suffix_set:
        parts = suf.split(".")
        if not any(".".join(parts[i:]) in suffix_set for i in range(1, len(parts))):
            kept_suffix.add(suf)

    kept_exact = set()
    for dom in exact_set:
        parts = dom.split(".")
        if not any(".".join(parts[i:]) in kept_suffix for i in range(len(parts))):
            kept_exact.add(dom)
    return kept_exact, kept_suffix


def collapse_ip_rules(entries):
    """合并重叠/相邻 IPv4/IPv6 网段并对 IP-ASN 去重, 统一附加 ,no-resolve。"""
    v4_nets = []
    v6_nets = []
    body_set = set()
    for kind, val in entries:
        if kind == "IP-CIDR":
            try:
                v4_nets.append(ipaddress.IPv4Network(val, strict=False))
                continue
            except ValueError:
                pass
        elif kind == "IP-CIDR6":
            try:
                v6_nets.append(ipaddress.IPv6Network(val, strict=False))
                continue
            except ValueError:
                pass
        body_set.add(f"{kind},{val},no-resolve")

    for net in ipaddress.collapse_addresses(v4_nets):
        body_set.add(f"IP-CIDR,{net},no-resolve")
    for net in ipaddress.collapse_addresses(v6_nets):
        body_set.add(f"IP-CIDR6,{net},no-resolve")
    return sorted(body_set)


def covered_by_domainset(kind, value, ds_exact, ds_suffix):
    """判断一条 DOMAIN / DOMAIN-SUFFIX 是否已被 domainset 完全覆盖。"""
    v = value.lower()
    if kind == "DOMAIN":
        if v in ds_exact:
            return True
    elif kind != "DOMAIN-SUFFIX":
        return False
    parts = v.split(".")
    return any(".".join(parts[i:]) in ds_suffix for i in range(len(parts)))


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


def build(base_dir):
    groups_path = base_dir / "groups.json"
    catalog_path = base_dir / "catalog.json"
    rules_dir = base_dir / "rules"
    groups_dir = base_dir / "groups"

    specs = json.loads(groups_path.read_text(encoding="utf-8")).get("groups", [])
    catalog = json.loads(catalog_path.read_text(encoding="utf-8"))
    fmt_by_rel = {r["path"]: r["format"] for r in catalog.get("rules", [])}

    # 先校验全部声明的来源文件是否存在, 缺任何一个立刻报错退出
    missing = []
    for spec in specs:
        for src in spec["sources"]:
            if not (rules_dir / src).is_file():
                missing.append((spec["name"], src))
    if missing:
        for gname, src in missing:
            print(f"错误: 分组 {gname} 引用的源文件不存在: rules/{src}",
                  file=sys.stderr)
        return 1

    groups_dir.mkdir(parents=True, exist_ok=True)
    domainsets = {}
    manifest_entries = []
    manifest_by_name = {}
    written_count = 0
    expected_files = {"manifest.json", "DMIT-Rules.conf"}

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
            raw_entries.extend(load_source_entries(rules_dir / src, src_fmt))

        for extra_line in spec.get("extra", ()):
            if "," in extra_line:
                k, v = extra_line.split(",", 1)
                k, v = k.strip().upper(), v.strip()
                if k in DOMAIN_TYPES:
                    v = v.lower()
                raw_entries.append((k, v))

        filtered = []
        for kind, val in raw_entries:
            if mode == "non_ip" and (
                kind in IP_TYPES
                or kind == "GEOIP"
                or (kind in ("AND", "OR", "NOT") and _HAS_IP_TOKEN_RE.search(val))
            ):
                continue
            if mode == "ip_only" and kind not in IP_TYPES:
                continue
            if kind in ("DOMAIN", "DOMAIN-SUFFIX") and val.lower() in excl_bare:
                continue
            if (kind, val.lower()) in excl_exact:
                continue
            filtered.append((kind, val))

        if fmt == "domainset":
            exact_set = set()
            suffix_set = set()
            for kind, val in filtered:
                if kind == "DOMAIN":
                    exact_set.add(val)
                elif kind == "DOMAIN-SUFFIX":
                    suffix_set.add(val)
            exact_set, suffix_set = prune_redundant_domains(exact_set, suffix_set)
            domainsets[name] = (exact_set, suffix_set)
            lines_body = sorted({f".{v}" for v in suffix_set} | exact_set)
            filename = f"{name}.conf"
        elif mode == "ip_only":
            lines_body = collapse_ip_rules(filtered)
            filename = f"{name}.list"
        else:
            sub_name = spec.get("subtract_domainset")
            ds_exact, ds_suffix = domainsets.get(sub_name, (set(), set()))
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
            body_set = {f"{k},{v}" for k, v in other_set}
            for val in exact_set:
                if not (sub_name and covered_by_domainset("DOMAIN", val, ds_exact, ds_suffix)):
                    body_set.add(f"DOMAIN,{val}")
            for val in suffix_set:
                if not (sub_name and covered_by_domainset("DOMAIN-SUFFIX", val, ds_exact, ds_suffix)):
                    body_set.add(f"DOMAIN-SUFFIX,{val}")
            lines_body = sorted(body_set)
            filename = f"{name}.list"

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
        manifest_entries.append(entry)
        manifest_by_name[name] = entry

    removed = []
    for path in sorted(groups_dir.iterdir()):
        if path.is_file() and path.name not in expected_files:
            path.unlink()
            removed.append(path.name)

    manifest = {
        "group_count": len(manifest_entries),
        "total_entry_count": sum(e["entry_count"] for e in manifest_entries),
        "groups": manifest_entries,
    }
    manifest_bytes = json.dumps(
        manifest, ensure_ascii=False, indent=1).encode("utf-8")
    if write_if_changed(groups_dir / "manifest.json", manifest_bytes):
        written_count += 1

    conf_bytes = build_dmit_conf(specs, manifest_by_name)
    if write_if_changed(groups_dir / "DMIT-Rules.conf", conf_bytes):
        written_count += 1

    print(
        f"groups: {manifest['group_count']} 个汇总文件, "
        f"{manifest['total_entry_count']} 条规则 "
        f"(新增/更新 {written_count} 个, 清理 {len(removed)} 个)",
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
