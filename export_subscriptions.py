#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
export_subscriptions.py - Export classified subscription links from measured nodes.

Reads:
  - subscription sources (mihomo_benchmark.SOURCES) -> full node configs
  - mihomo_results.json -> latency by (provider, name)
  - proxy_sources.txt -> raw http/socks proxies

Exports to gh-pages out/subs/:
  by-protocol/  : vless, vmess, ss, hysteria2, trojan, http-socks (clash + v2ray + singbox)
  by-region/    : hk, jp, us, sg, uk, de, ru, tw, other
  by-quality/   : fastest-50, all-verified
  by-client/    : clash.yaml, v2ray.txt (base64), singbox.json (full set)

Plus manifest.json and subscriptions.html (public subscription center).

Stdlib only. Runs in GitHub Actions.
"""

import base64
import json
import os
import re
import sys
import time
import urllib.parse
import urllib.request

SOURCES = {
    "v2rayfree": "https://raw.githubusercontent.com/free-nodes/v2rayfree/main/sub",
    "au1rxx": "https://github.com/Au1rxx/free-vpn-subscriptions/raw/main/output/clash.yaml",
    "tgparse": "https://raw.githubusercontent.com/Surfboardv2ray/TGParse/main/splitted/mixed",
    "pawdroid": "https://raw.githubusercontent.com/Pawdroid/Free-servers/main/sub",
    "pawdroid_cf": "https://sub.shadowsharing.com/sub",
    "anaer": "https://raw.githubusercontent.com/anaer/Sub/main/clash.yaml",
    "ermaozi": "https://raw.githubusercontent.com/ermaozi/get_subscribe/main/subscribe/clash.yml",
    "vxiaov": "https://raw.githubusercontent.com/vxiaov/free_proxies/main/clash/clash.provider.yaml",
    "free18": "https://raw.githubusercontent.com/free18/v2ray/main/c.yaml",
    "zhuhai_nodes": "https://raw.githubusercontent.com/zhuhaiuk/free-nodes/main/nodes.txt",
    "zhuhai_clash": "https://raw.githubusercontent.com/zhuhaiuk/free-nodes/main/clash_config.yaml",
    "au1_us": "https://raw.githubusercontent.com/Au1rxx/free-vpn-subscriptions/main/output/by-country/clash-US.yaml",
    "au1_jp": "https://raw.githubusercontent.com/Au1rxx/free-vpn-subscriptions/main/output/by-country/clash-JP.yaml",
    "au1_sg": "https://raw.githubusercontent.com/Au1rxx/free-vpn-subscriptions/main/output/by-country/clash-SG.yaml",
    "au1_hk": "https://raw.githubusercontent.com/Au1rxx/free-vpn-subscriptions/main/output/by-country/clash-HK.yaml",
}

REGION_MAP = {
    "au1_us": "US", "au1_jp": "JP", "au1_sg": "SG", "au1_hk": "HK",
}
REGION_PATTERNS = [
    ("HK", r"(?i)香港|hong\s?kong|\bHK\b"),
    ("JP", r"(?i)日本|japan|\bJP\b"),
    ("US", r"(?i)美国|united\s?states|\bUS\b|洛杉矶|纽约"),
    ("SG", r"(?i)新加坡|singapore|\bSG\b"),
    ("UK", r"(?i)英国|united\s?kingdom|\bUK\b|伦敦"),
    ("DE", r"(?i)德国|germany|\bDE\b|法兰克福"),
    ("RU", r"(?i)俄罗斯|russia|\bRU\b|莫斯科"),
    ("TW", r"(?i)台湾|taiwan|\bTW\b"),
    ("KR", r"(?i)韩国|korea|\bKR\b"),
]

# 常见国家码 -> 我们的地区代码
CC_MAP = {
    "HK": "HK", "JP": "JP", "US": "US", "SG": "SG", "GB": "UK", "UK": "UK",
    "DE": "DE", "RU": "RU", "TW": "TW", "KR": "KR", "CN": "CN", "CA": "CA",
    "FR": "FR", "NL": "NL", "AU": "AU", "IN": "IN", "IT": "IT", "CH": "CH",
    "SE": "SE", "FI": "FI", "PL": "PL", "ID": "ID", "TH": "TH", "VN": "VN",
    "TR": "TR", "BR": "BR", "MY": "MY", "PH": "PH", "IR": "IR", "UA": "UA",
}
PROTO_ORDER = ["Vless", "Vmess", "Shadowsocks", "Hysteria2", "Trojan",
               "Http", "Socks5", "AnyTLS", "Hysteria", "ShadowsocksR", "WireGuard"]


def fetch(url, timeout=30):
    try:
        req = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0 sub-export/1.0"})
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return r.read().decode("utf-8", "ignore")
    except Exception:
        return ""


def decode_b64(s):
    s = s.strip()
    s += "=" * (-len(s) % 4)
    try:
        return base64.b64decode(s.replace("-", "+").replace("_", "/")).decode("utf-8", "ignore")
    except Exception:
        return ""


# ---------- Clash YAML proxy parser (indentation aware) ----------
def parse_clash_proxies(text):
    """Parse a Clash YAML 'proxies:' list into dicts (handles inline {json} and block style)."""
    out = []
    lines = text.splitlines()
    in_proxies = False
    cur = None
    for line in lines:
        stripped = line.strip()
        if re.match(r"^proxies:\s*$", line) or line.startswith("proxies:"):
            in_proxies = True
            continue
        if not in_proxies:
            continue
        # top-level key ends proxies block
        if line and not line.startswith(" ") and not line.startswith("-") and not stripped.startswith("#"):
            if not re.match(r"^-\s", stripped):
                in_proxies = False
                continue
        if not stripped or stripped.startswith("#"):
            continue
        # inline JSON object: "- {...}"
        if stripped.startswith("-") and "{" in stripped:
            try:
                obj = json.loads(stripped[1:].strip())
                out.append(obj)
            except Exception:
                pass
            continue
        # block item start
        if stripped.startswith("- "):
            if cur:
                out.append(cur)
            cur = {}
            rest = stripped[2:].strip()
            if ":" in rest:
                k, v = rest.split(":", 1)
                cur[k.strip()] = v.strip().strip('"\'')
            continue
        if cur and ":" in stripped:
            k, v = stripped.split(":", 1)
            v = v.strip().strip('"\'')
            if v and not v.startswith("#"):
                cur[k.strip()] = v
    if cur:
        out.append(cur)
    return out


def normalize_type(t):
    if not t:
        return "Unknown"
    t = t.lower()
    mapping = {
        "ss": "Shadowsocks", "ssr": "ShadowsocksR", "vmess": "Vmess", "vless": "Vless",
        "trojan": "Trojan", "hysteria": "Hysteria", "hysteria2": "Hysteria2", "hy2": "Hysteria2",
        "tuic": "Tuic", "http": "Http", "https": "Http", "socks5": "Socks5", "socks": "Socks5",
        "anytls": "AnyTLS", "wireguard": "WireGuard",
    }
    return mapping.get(t, t.capitalize())


def load_delay_map(outdir="out"):
    """host:port -> min delay from sorted_proxies.yaml in outdir."""
    dm = {}
    # Layer1 sorted proxies has host:port-NAMEms entries
    for candidate in [os.path.join(outdir, "sorted_proxies.yaml"), "sorted_proxies.yaml"]:
        try:
            txt = open(candidate, encoding="utf-8").read()
            cur_name = None
            for line in txt.splitlines():
                mn = re.search(r'name:\s*"([^"]+?)-(\d+)ms"', line)
                if mn:
                    cur_name = int(mn.group(2))
                if cur_name is not None and line.strip().startswith("server:"):
                    host = line.strip().split(":", 1)[1].strip()
                    dm[host] = cur_name
                    cur_name = None
            if dm:
                break
        except Exception:
            pass
    return dm


GEO_CACHE_FILE = "geoip_cache.json"


def load_geo_cache():
    try:
        return json.load(open(GEO_CACHE_FILE, encoding="utf-8"))
    except Exception:
        return {}


def save_geo_cache(cache):
    try:
        json.dump(cache, open(GEO_CACHE_FILE, "w", encoding="utf-8"), ensure_ascii=False)
    except Exception:
        pass


def geoip_batch(servers, batch=100):
    """Batch query ip-api.com for country codes with persistent cache."""
    cache = load_geo_cache()
    result = {}
    todo = [s for s in dict.fromkeys(servers)
            if re.fullmatch(r"\d{1,3}(\.\d{1,3}){3}", s or "") and s not in cache][:8000]
    for i in range(0, len(todo), batch):
        chunk = todo[i:i+batch]
        payload = json.dumps([{"query": s, "fields": "status,countryCode"} for s in chunk]).encode()
        try:
            req = urllib.request.Request(
                "http://ip-api.com/batch?fields=status,countryCode",
                data=payload, headers={"Content-Type": "application/json"})
            with urllib.request.urlopen(req, timeout=20) as r:
                arr = json.loads(r.read())
            for s, item in zip(chunk, arr):
                if item.get("status") == "success":
                    cache[s] = item.get("countryCode")
        except Exception:
            pass
        if len(todo) > batch:
            time.sleep(1.5)
    save_geo_cache(cache)
    for s in dict.fromkeys(servers):
        if s in cache:
            result[s] = cache[s]
    return result


def detect_region(provider, name):
    if provider in REGION_MAP:
        return REGION_MAP[provider]
    for code, pat in REGION_PATTERNS:
        if re.search(pat, name or ""):
            return code
    return "OTHER"


def get_delay(delay_map, server, port):
    return delay_map.get(f"{server}:{port}") or delay_map.get(server)


def load_name_delay_map(outdir="out"):
    """name -> delay from mihomo_results.json (for encrypted protocols)."""
    dm = {}
    for candidate in [os.path.join(outdir, "mihomo_results.json"), "mihomo_results.json"]:
        try:
            data = json.load(open(candidate, encoding="utf-8"))
            for r in data.get("results", []):
                if r.get("alive") and r.get("delay_ms"):
                    dm[r["name"]] = r["delay_ms"]
            if dm:
                break
        except Exception:
            pass
    return dm


def collect_nodes(delay_map, name_delay_map=None, layer1_results=None):
    """Download all sources, parse into unified node dicts, dedup by server:port."""
    name_delay_map = name_delay_map or {}
    nodes = {}
    for provider, url in SOURCES.items():
        text = fetch(url)
        if not text:
            print(f"[export] skip empty {provider}", flush=True)
            continue
        # If Clash YAML, parse proxies
        clash = parse_clash_proxies(text)
        for c in clash:
            server = c.get("server")
            port = c.get("port")
            if not server or not port:
                continue
            typ = normalize_type(c.get("type"))
            key = f"{server}:{port}"
            if key not in nodes:
                nodes[key] = {"server": server, "port": int(port), "type": typ,
                              "name": c.get("name") or key, "provider": provider,
                              "clash": c, "delay": get_delay(delay_map, server, port) or name_delay_map.get(c.get("name") or "")}
        # If base64 subscription, decode and parse share URIs
        candidate = text
        first = text.strip().splitlines()[0] if text.strip() else ""
        if re.fullmatch(r"[A-Za-z0-9+/=_-]{100,}", first):
            candidate = decode_b64(first)
        for line in candidate.splitlines():
            m = re.match(r"^(ssr?|vless|vmess|trojan|hysteria2?|hy2|tuic|anytls|socks5?)://", line.strip(), re.I)
            if not m:
                continue
            uri = line.strip().split()[0]
            parsed = parse_share_uri(uri)
            if not parsed:
                continue
            key = f"{parsed['server']}:{parsed['port']}"
            if key not in nodes:
                parsed["provider"] = provider
                parsed["delay"] = get_delay(delay_map, parsed["server"], parsed["port"]) or name_delay_map.get(parsed.get("name") or "")
                nodes[key] = parsed

    # Merge Layer1 (proxy_sources.txt) bare proxies that passed real HTTP verification.
    # results.json entries have host/port/schemes/http_ok/tcp_ms and come from the
    # newly added CN-focused sources (Dahono countries/CN.txt, proxmint, etc.)
    if layer1_results:
        added = 0
        for r in layer1_results:
            host, port = r.get("host"), r.get("port")
            if not host or not port:
                continue
            # only include proxies that passed real HTTP check (or at least TCP)
            if r.get("http_ok") is False:
                continue
            schemes = r.get("schemes") or [r.get("scheme", "http")]
            bare = [s for s in schemes if s in ("http", "https", "socks5", "socks", "socks4")]
            if not bare:
                continue
            typ = "Socks5" if any(s.startswith("socks") for s in bare) else "Http"
            key = f"{host}:{port}"
            if key not in nodes:
                nodes[key] = {"server": host, "port": int(port), "type": typ,
                              "name": f"{host}:{port}", "provider": "layer1",
                              "delay": r.get("http_ms") or r.get("tcp_ms")}
                added += 1
        print(f"[export] merged {added} layer1 bare proxies", flush=True)
    return list(nodes.values())


def parse_share_uri(uri):
    try:
        m = re.match(r"^([a-z0-9+]+)://(.+)$", uri, re.I)
        if not m:
            return None
        scheme, rest = m.group(1).lower(), m.group(2)
        name = ""
        if "#" in rest:
            rest, name = rest.split("#", 1)
            try:
                name = urllib.parse.unquote(name)
            except Exception:
                pass
        if scheme in ("ss", "ssr"):
            # ss://base64@host:port or ss://method:pass@host:port
            if "@" in rest:
                userinfo, hostport = rest.rsplit("@", 1)
            else:
                return None
            if ":" not in hostport:
                return None
            host, port = hostport.rsplit(":", 1)
            port = re.sub(r"\D", "", port)
            if not port:
                return None
            return {"server": host, "port": int(port), "type": normalize_type(scheme),
                    "name": name or f"{scheme}-{host}", "uri": uri}
        # vless/vmess/trojan/hysteria/tuic
        userinfo = rest.split("?")[0]
        if ":" not in userinfo:
            return None
        host, port = userinfo.rsplit(":", 1)
        port = re.sub(r"\D", "", port)
        if not port:
            return None
        return {"server": host.strip("[]"), "port": int(port), "type": normalize_type(scheme),
                "name": name or f"{scheme}-{host}", "uri": uri}
    except Exception:
        return None


# ---------- Exporters ----------
def to_clash_yaml(nodes, group_name="AUTO"):
    lines = ["proxies:"]
    for n in nodes:
        c = n.get("clash")
        # skip incomplete wireguard (missing keys => mihomo rejects whole config)
        if (c and str(c.get("type","")).lower() == "wireguard") or str(n.get("type","")).lower() == "wireguard":
            continue
        if c:
            lines.append(f'  - name: "{sanitize(n["name"])}"')
            lines.append(f'    type: {c.get("type","http")}')
            lines.append(f'    server: {c.get("server")}')
            lines.append(f'    port: {c.get("port")}')
            bool_fields = {"tls", "skip-cert-verify", "udp"}
            for k in ("cipher", "password", "uuid", "alterId", "network", "tls", "servername",
                      "sni", "flow", "skip-cert-verify", "udp", "ws-path", "ws-opts", "headers",
                      "reality-opts", "client-fingerprint", "up", "down", "op", "plugin", "token"):
                if k in c and c[k] not in (None, ""):
                    v = c[k]
                    if k in bool_fields or (isinstance(v, str) and v.lower() in ("true", "false")):
                        bv = (v.lower() == "true") if isinstance(v, str) else bool(v)
                        bstr = "true" if bv else "false"
                        lines.append("    " + k + ": " + bstr)
                    else:
                        lines.append(f"    {k}: {json.dumps(v, ensure_ascii=False)}")
        else:
            typ = {"Shadowsocks": "ss", "Vless": "vless", "Vmess": "vmess", "Trojan": "trojan",
                   "Hysteria2": "hysteria2", "Socks5": "socks5", "Http": "http"}.get(n["type"], "http")
            lines.append(f'  - name: "{sanitize(n["name"])}"')
            lines.append(f"    type: {typ}")
            lines.append(f'    server: {n["server"]}')
            lines.append(f"    port: {n['port']}")
            lines.append("    # full params preserved via source subscription")
    lines.append("")
    lines.append("proxy-groups:")
    lines.append(f"  - name: \"{group_name}\"")
    lines.append("    type: url-test")
    lines.append("    proxies:")
    for n in nodes[:500]:
        lines.append(f'      - "{sanitize(n["name"])}"')
    lines.append("    url: http://www.gstatic.com/generate_204")
    lines.append("    interval: 300")
    lines.append("")
    lines.append("rules:")
    lines.append(f"  - MATCH,{group_name}")
    return "\n".join(lines) + "\n"


def to_v2ray_base64(nodes):
    uris = [n.get("uri") for n in nodes if n.get("uri")]
    return base64.b64encode("\n".join(uris).encode()).decode()


def to_singbox(nodes):
    """Best-effort sing-box outbounds for common protocols."""
    outbounds = []
    for n in nodes:
        c = n.get("clash") or {}
        typ = n["type"]
        tag = sanitize(n["name"])
        try:
            if typ == "Shadowsocks":
                outbounds.append({"type": "shadowsocks", "tag": tag, "server": n["server"],
                                  "server_port": n["port"], "method": c.get("cipher", "aes-256-gcm"),
                                  "password": c.get("password", "")})
            elif typ == "Vmess":
                outbounds.append({"type": "vmess", "tag": tag, "server": n["server"],
                                  "server_port": n["port"], "uuid": c.get("uuid", ""),
                                  "alter_id": int(c.get("alterId", 0) or 0)})
            elif typ == "Vless":
                ob = {"type": "vless", "tag": tag, "server": n["server"],
                      "server_port": n["port"], "uuid": c.get("uuid", "")}
                outbounds.append(ob)
            elif typ == "Trojan":
                outbounds.append({"type": "trojan", "tag": tag, "server": n["server"],
                                  "server_port": n["port"], "password": c.get("password", "")})
            elif typ == "Hysteria2":
                outbounds.append({"type": "hysteria2", "tag": tag, "server": n["server"],
                                  "server_port": n["port"], "password": c.get("password", ""),
                                  "up": c.get("up", "100 Mbps"), "down": c.get("down", "1 Gbps")})
            elif typ == "Socks5":
                outbounds.append({"type": "socks", "tag": tag, "server": n["server"],
                                  "server_port": n["port"]})
            elif typ == "Http":
                outbounds.append({"type": "http", "tag": tag, "server": n["server"],
                                  "server_port": n["port"]})
        except Exception:
            continue
    cfg = {"outbounds": outbounds + [{"type": "direct", "tag": "DIRECT"}],
           "route": {"rules": []}}
    return json.dumps(cfg, ensure_ascii=False, indent=1)


def sanitize(s):
    return re.sub(r'["\n\r]', " ", str(s or "node")).strip()[:80]


def write_subs(nodes, outdir):
    base = os.path.join(outdir, "subs")
    for d in ["by-protocol", "by-region", "by-quality", "by-client"]:
        os.makedirs(os.path.join(base, d), exist_ok=True)
    manifest = {"generated": "github-actions", "categories": {}}

    def emit(relpath, nodelist, label, formats=("clash", "v2ray", "singbox")):
        if not nodelist:
            return
        full = os.path.join(base, relpath)
        os.makedirs(os.path.dirname(full), exist_ok=True)
        urls = {}
        for fmt in formats:
            if fmt == "clash":
                open(full + ".yaml", "w", encoding="utf-8").write(
                    f"# {label} | {len(nodelist)} nodes\n" + to_clash_yaml(nodelist, label.replace(" ", "-")))
                urls["clash"] = f"subs/{relpath}.yaml"
            elif fmt == "v2ray" and any(n.get("uri") for n in nodelist):
                open(full + ".txt", "w", encoding="utf-8").write(to_v2ray_base64(nodelist))
                urls["v2ray"] = f"subs/{relpath}.txt"
            elif fmt == "singbox":
                open(full + ".json", "w", encoding="utf-8").write(to_singbox(nodelist))
                urls["singbox"] = f"subs/{relpath}.json"
        manifest["categories"][label] = {"count": len(nodelist), "urls": urls}

    # by protocol
    proto_count = {}
    for proto in PROTO_ORDER:
        subset = [n for n in nodes if n["type"] == proto]
        proto_count[proto] = len(subset)
        if subset:
            slug = proto.lower().replace("shadowsocks", "ss").replace(" ", "-")
            emit(f"by-protocol/{slug}", subset, f"协议-{proto}")

    # by region (GeoIP-backed: name/provider first, then IP geolocation for OTHER)
    geo = geoip_batch([n["server"] for n in nodes if detect_region(n.get("provider"), n["name"]) == "OTHER"])
    def node_region(n):
        r = detect_region(n.get("provider"), n["name"])
        if r == "OTHER":
            cc = geo.get(n["server"])
            if cc:
                return CC_MAP.get(cc, cc)
        return r
    # collect region codes present
    region_codes = ["HK", "JP", "US", "SG", "UK", "DE", "RU", "TW", "KR", "CN", "CA", "FR", "NL", "AU", "OTHER"]
    region_codes += sorted({node_region(n) for n in nodes} - set(region_codes))
    # build region buckets; small countries (<5 nodes) merge into OTHER
    region_buckets = {}
    for n in nodes:
        r = node_region(n)
        region_buckets.setdefault(r, []).append(n)
    merged_other = list(region_buckets.get("OTHER", []))
    for code, lst in list(region_buckets.items()):
        if code != "OTHER" and len(lst) < 5:
            merged_other.extend(lst)
            del region_buckets[code]
    region_buckets["OTHER"] = merged_other
    for code, subset in sorted(region_buckets.items()):
        if subset:
            emit(f"by-region/{code.lower()}", subset, f"地区-{code}")

    # by quality (use nodes that have a measured delay)
    with_delay = [n for n in nodes if n.get("delay")]
    verified = sorted(with_delay, key=lambda n: n["delay"])
    if verified:
        emit("by-quality/fastest-50", verified[:50], "质量-最快50")
        emit("by-quality/all-verified", verified, "质量-全部已验证")

    # by client full set
    emit("by-client/clash-all", nodes, "客户端-Clash全部", formats=("clash",))
    emit("by-client/v2ray-all", nodes, "客户端-V2Ray全部", formats=("v2ray",))
    emit("by-client/singbox-all", nodes, "客户端-singbox全部", formats=("singbox",))

    # ---- P3: plain-text scheme://host:port exports, split CN / global ----
    # Reuse the same GeoIP data computed for by-region above.
    def node_cc(n):
        r = detect_region(n.get("provider"), n["name"])
        if r == "CN":
            return "CN"
        if r != "OTHER":
            return r
        return CC_MAP.get(geo.get(n["server"]), geo.get(n["server"], ""))

    def is_cn(n):
        name = n.get("name") or ""
        # Explicitly exclude HK/TW/MO even if name contains "中国"
        if re.search(r"(?i)香港|hong\s?kong|\bHK\b|台湾|taiwan|\bTW\b|澳门|macau|\bMO\b", name):
            return False
        # Strict: only GeoIP CN code, or explicit mainland markers
        if geo.get(n["server"]) == "CN":
            return True
        if re.search(r"(?i)大陆|国内|mainland|china[-_ ]?mobile|china[-_ ]?unicom|china[-_ ]?telecom|\bCN\b", name):
            return True
        return False

    def to_scheme(n):
        typ = n.get("type", "")
        if "Socks5" in typ:
            return "socks5"
        if "Http" in typ:
            return "http"
        # encrypted protocols: emit their native scheme for clients that accept URIs
        return {
            "Vless": "vless", "Vmess": "vmess", "Shadowsocks": "ss",
            "ShadowsocksR": "ssr", "Trojan": "trojan", "Hysteria2": "hysteria2",
            "Hysteria": "hysteria", "AnyTLS": "anytls", "Tuic": "tuic",
            "WireGuard": "wireguard",
        }.get(typ, "http")

    def write_plain(path, nodelist):
        seen, lines = set(), []
        for n in nodelist:
            try:
                port = int(n["port"])
                if port < 2 or port > 65535:   # drop 0/1 and invalid ports
                    continue
            except (ValueError, TypeError):
                continue
            host = str(n["server"]).strip()
            if not host:
                continue
            line = f"{to_scheme(n)}://{host}:{port}"
            if line in seen:
                continue
            seen.add(line)
            lines.append(line)
        open(path, "w", encoding="utf-8").write("\n".join(lines) + ("\n" if lines else ""))
        return len(lines)

    cn_nodes = [n for n in nodes if is_cn(n)]
    global_nodes = [n for n in nodes if not is_cn(n)]
    n_cn = write_plain(os.path.join(outdir, "nodes-cn.txt"), cn_nodes)
    n_gl = write_plain(os.path.join(outdir, "nodes-global.txt"), global_nodes)
    # also put a copy inside subs/ for manifest exposure
    write_plain(os.path.join(base, "nodes-cn.txt"), cn_nodes)
    write_plain(os.path.join(base, "nodes-global.txt"), global_nodes)
    manifest["categories"]["文本-国内节点"] = {"count": n_cn, "urls": {"txt": "subs/nodes-cn.txt"}}
    manifest["categories"]["文本-国外节点"] = {"count": n_gl, "urls": {"txt": "subs/nodes-global.txt"}}
    print(f"[export] plain txt: CN={n_cn} GLOBAL={n_gl}", flush=True)

    json.dump(manifest, open(os.path.join(outdir, "manifest.json"), "w", encoding="utf-8"),
              ensure_ascii=False, indent=1)
    return manifest, proto_count


def write_html(manifest, outdir):
    cards = []
    for label, info in manifest["categories"].items():
        links = " · ".join(f'<a href="{u}">{k}</a>' for k, u in info["urls"].items())
        cards.append(f'<div class="card"><b>{label}</b> <span class="n">{info["count"]}</span><br>{links}</div>')
    html = f"""<!DOCTYPE html><html lang="zh-CN"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1"><title>订阅中心</title>
<style>body{{font-family:system-ui,sans-serif;background:#0d1117;color:#c9d1d9;margin:0;padding:20px}}
h1{{font-size:20px}}.grid{{display:grid;grid-template-columns:repeat(auto-fill,minmax(240px,1fr));gap:12px}}
.card{{background:#161b22;border:1px solid #30363d;padding:12px;border-radius:8px;font-size:13px}}
.n{{color:#3fb950}}a{{color:#58a6ff;margin-right:6px}}p{{color:#8b949e}}</style></head><body>
<h1>订阅中心 — 分类订阅链接</h1>
<p>全部为公共免费节点，测速筛选后分类导出。重要账号请走自有节点。每 6 小时自动更新。</p>
<div class="grid">{''.join(cards)}</div></body></html>"""
    open(os.path.join(outdir, "subscriptions.html"), "w", encoding="utf-8").write(html)


def main():
    outdir = sys.argv[1] if len(sys.argv) > 1 else "out"
    os.makedirs(outdir, exist_ok=True)
    delay_map = load_delay_map(outdir)
    name_delay_map = load_name_delay_map(outdir)
    print(f"[export] host delay: {len(delay_map)}, name delay: {len(name_delay_map)}", flush=True)
    # Load Layer1 verified bare proxies (from proxy_sources.txt, incl. CN-focused sources)
    layer1_results = []
    for candidate in [os.path.join(outdir, "results.json"), "results.json"]:
        try:
            data = json.load(open(candidate, encoding="utf-8"))
            layer1_results = data.get("results", [])
            if layer1_results:
                break
        except Exception:
            pass
    print(f"[export] layer1 results: {len(layer1_results)}", flush=True)
    nodes = collect_nodes(delay_map, name_delay_map, layer1_results)
    print(f"[export] parsed {len(nodes)} unique nodes", flush=True)
    manifest, proto_count = write_subs(nodes, outdir)
    write_html(manifest, outdir)
    print(f"[export] categories: {len(manifest['categories'])}", flush=True)
    print(f"[export] protocols: {proto_count}", flush=True)


if __name__ == "__main__":
    main()