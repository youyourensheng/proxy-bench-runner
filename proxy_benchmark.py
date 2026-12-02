#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
proxy_benchmark.py v3 - Server-side proxy benchmark (stdlib only)

v3 changes (P0 + P1):
  - sorted_proxies.yaml ONLY contains HTTP/SOCKS bare proxies (representable correctly)
  - New sorted_all_uris.txt + sorted_all_sub.txt: full-protocol raw URIs (base64)
  - New --verify-http mode: real HTTP connectivity check on tcp-alive bare proxies
  - Keep all raw URIs per deduped endpoint (v2 dropped them)
  - v2 kept: dedup by host:port, benchmark ALL, skip HTTP when TCP fails

Outputs:
  results.json          all results (structured, includes raws)
  sorted_proxies.yaml   Clash YAML: HTTP/SOCKS only (verified when --verify-http was run)
  sorted_all_uris.txt   raw URI list, all protocols, full params
  sorted_all_sub.txt    base64 subscription of sorted_all_uris.txt
  http_nodes.yaml       local proxy-provider file for mihomo step

Usage:
  python3 proxy_benchmark.py data/all.txt --tcp-only --workers 200 --limit 0 --outdir out/
  python3 proxy_benchmark.py --verify-http out/results.json --outdir out/ --workers 60
"""

import argparse
import base64
import concurrent.futures
import json
import os
import re
import socket
import time
import urllib.request

TEST_URL = "http://www.gstatic.com/generate_204"
SPEED_URLS = [
    "http://speed.cloudflare.com/__down?bytes=102400",
    "https://www.google.com",
    "http://www.gstatic.com/generate_204",
]
MIN_SPEED_BYTES = 1024
TCP_TIMEOUT = 3
HTTP_TIMEOUT = 8
BARE_SCHEMES = ("http", "https", "socks5", "socks")


def decode_b64(s, urlsafe=False):
    s = s.strip()
    s += "=" * (-len(s) % 4)
    try:
        if urlsafe:
            s = s.replace("-", "+").replace("_", "/")
        return base64.b64decode(s).decode("utf-8", "ignore")
    except Exception:
        return ""


def parse_entry(line):
    """Return (scheme, host, port, raw) or None."""
    line = line.strip()
    if not line or line.startswith("#") or line.startswith("proxies:"):
        return None
    if line.startswith("- "):
        line = line[2:].strip()
    if line.startswith("name:") or line.startswith("server:") or line.startswith("port:"):
        return None
    m = re.match(r"^([a-z0-9+]+)://([^?#\s]+)", line, re.I)
    if m:
        scheme, rest = m.group(1).lower(), m.group(2)
        rest = rest.split("@")[-1]
        hostport = rest.split("?")[0].split("#")[0]
        if ":" in hostport:
            host, port_s = hostport.rsplit(":", 1)
            port_s = re.sub(r"\D", "", port_s)
            if host and port_s:
                try:
                    p = int(port_s)
                    if 1 <= p <= 65535:
                        return scheme, host.strip("[]"), p, line
                except ValueError:
                    pass
    m = re.match(r"^(\d{1,3}(?:\.\d{1,3}){3}):(\d{2,5})$", line)
    if m:
        p = int(m.group(2))
        if 1 <= p <= 65535:
            return "http", m.group(1), p, line
    return None


def parse_clash_yaml(content):
    out = []
    servers = re.findall(r"^\s*server:\s*([^\s#]+)", content, re.M)
    ports = re.findall(r"^\s*port:\s*(\d+)", content, re.M)
    for h, p in zip(servers, ports):
        try:
            out.append(("clash", h.strip(), int(p), f"{h}:{p}"))
        except ValueError:
            pass
    return out


def norm_key(scheme, host, port):
    return f"{host.lower()}:{port}"


def load_entries(path=None, text=None):
    content = text.replace("\\n", "\n") if text else open(path, encoding="utf-8", errors="ignore").read()
    merged, order = {}, []

    def add(e):
        scheme, host, port, raw = e
        k = norm_key(scheme, host, port)
        if k not in merged:
            merged[k] = {"scheme": scheme, "host": host, "port": port,
                         "schemes": {scheme}, "raws": [raw], "count": 1}
            order.append(k)
        else:
            merged[k]["schemes"].add(scheme)
            if raw not in merged[k]["raws"]:
                merged[k]["raws"].append(raw)
            merged[k]["count"] += 1

    lines = []
    for line in content.splitlines():
        s = line.strip()
        if re.fullmatch(r"[A-Za-z0-9+/=_-]{100,}", s):
            dec = decode_b64(s, urlsafe=("-" in s or "_" in s))
            lines.extend(dec.splitlines())
        else:
            lines.append(line)
    for line in lines:
        e = parse_entry(line)
        if e:
            add(e)
    for e in parse_clash_yaml(content):
        add(e)
    return [merged[k] for k in order]


def tcp_latency(host, port, timeout=TCP_TIMEOUT):
    t0 = time.time()
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return int((time.time() - t0) * 1000)
    except Exception:
        return None


def http_probe(scheme, host, port, download=False):
    if scheme not in BARE_SCHEMES:
        return None, None, None
    px = f"{scheme}://{host}:{port}"
    opener = urllib.request.build_opener(
        urllib.request.ProxyHandler({"http": px, "https": px})
    )
    t0 = time.time()
    try:
        opener.open(TEST_URL, timeout=HTTP_TIMEOUT).read(64)
        ms = int((time.time() - t0) * 1000)
    except Exception:
        return False, None, None
    speed = None
    if download:
        best = (0, 0.0)
        for url in SPEED_URLS:
            try:
                t1 = time.time()
                data = opener.open(url, timeout=HTTP_TIMEOUT).read()
                el = time.time() - t1
                if len(data) > best[0]:
                    best = (len(data), el)
                if best[0] >= MIN_SPEED_BYTES:
                    break
            except Exception:
                continue
        if best[1] > 0 and best[0] > 0:
            speed = round(best[0] / 1024 / best[1], 1)
    return True, ms, speed


def bare_schemes_of(r):
    schemes = r.get("schemes") or [r.get("scheme", "")]
    return [s for s in schemes if s in BARE_SCHEMES]


def check(node, tcp_only=False, download=False):
    scheme, host, port = node["scheme"], node["host"], node["port"]
    lat = tcp_latency(host, port)
    r = {
        "scheme": scheme, "host": host, "port": port,
        "schemes": sorted(node["schemes"]), "raws": node.get("raws", []),
        "dup_count": node["count"],
        "tcp_ms": lat, "tcp_ok": lat is not None,
        "http_ok": None, "http_ms": None, "speed_kbps": None,
    }
    if lat is None:
        return r
    if not tcp_only:
        bare = bare_schemes_of(r)
        if bare:
            ok, hms, spd = http_probe(bare[0], host, port, download=download)
            r["http_ok"], r["http_ms"], r["speed_kbps"] = ok, hms, spd
    return r


def _write_clash_yaml(results, outdir, verified_only=False):
    """Write sorted_proxies.yaml with ONLY representable HTTP/SOCKS nodes."""
    if verified_only:
        selected = [r for r in results if r.get("http_ok") is True]
        selected.sort(key=lambda r: r.get("http_ms") or r.get("tcp_ms") or 999999)
        header = ["# 排序订阅 - 仅 HTTP/SOCKS 裸代理（已通过真实 HTTP 连通验证）",
                  "# 全协议订阅请用 sorted_all_sub.txt 或订阅中心", "proxies:"]
    else:
        selected = [r for r in results if r.get("tcp_ok") and bare_schemes_of(r)]
        selected.sort(key=lambda r: r.get("tcp_ms") or 999999)
        header = ["# 排序订阅 - 仅 HTTP/SOCKS 裸代理（参数完整，可直接导入）",
                  "# 全协议订阅请用 sorted_all_sub.txt 或订阅中心", "proxies:"]
    lines = list(header)
    for r in selected:
        bare = bare_schemes_of(r)
        typ = "socks5" if any(s.startswith("socks") for s in bare) else "http"
        label = r.get("http_ms") if verified_only else r.get("tcp_ms")
        lines.append(f'  - name: "{r["host"]}:{r["port"]}-{label}ms"')
        lines.append(f"    type: {typ}")
        lines.append(f"    server: {r['host']}")
        lines.append(f"    port: {r['port']}")
        lines.append("    udp: false")
    with open(f"{outdir}/sorted_proxies.yaml", "w", encoding="utf-8") as f:
        f.write("\n".join(lines) + "\n")
    return len(selected)


def write_outputs(results, outdir="."):
    os.makedirs(outdir, exist_ok=True)
    alive = [r for r in results if r["tcp_ok"]]
    alive.sort(key=lambda r: r["tcp_ms"])

    with open(f"{outdir}/results.json", "w", encoding="utf-8") as f:
        json.dump({"total": len(results), "tcp_alive": len(alive),
                   "results": sorted(results, key=lambda r: (r["tcp_ms"] is None, r["tcp_ms"] or 0))},
                  f, ensure_ascii=False, indent=1)

    # P0-1: honest sorted_proxies.yaml (HTTP/SOCKS only)
    n_clash = _write_clash_yaml(results, outdir, verified_only=False)

    # P0-1: full-protocol raw URIs with complete params
    uris, seen = [], set()
    for r in alive:
        for raw in r.get("raws", []):
            s = raw.strip()
            if "://" in s and not s.startswith("#") and s not in seen:
                seen.add(s)
                uris.append(s)
    with open(f"{outdir}/sorted_all_uris.txt", "w", encoding="utf-8") as f:
        f.write("\n".join(uris) + ("\n" if uris else ""))
    with open(f"{outdir}/sorted_all_sub.txt", "w", encoding="utf-8") as f:
        if uris:
            f.write(base64.b64encode("\n".join(uris).encode()).decode() + "\n")
        else:
            f.write("")

    # mihomo local proxy-provider file
    with open(f"{outdir}/http_nodes.yaml", "w", encoding="utf-8") as f:
        f.write("proxies:\n")
        n = 0
        for r in alive:
            scheme = r["scheme"]
            if scheme in BARE_SCHEMES:
                typ = "socks5" if scheme.startswith("socks") else "http"
                f.write(f'  - name: "H{n}-{r["host"]}"\n    type: {typ}\n'
                        f'    server: {r["host"]}\n    port: {r["port"]}\n    udp: false\n')
                n += 1
    return alive, n_clash, len(uris)


def verify_http(results_path, outdir=".", workers=60):
    """P0-2: real HTTP connectivity check on tcp-alive bare proxies."""
    with open(results_path, encoding="utf-8") as f:
        data = json.load(f)
    results = data.get("results", [])
    targets = [r for r in results if r.get("tcp_ok") and bare_schemes_of(r)]
    print(f"[INFO] HTTP-verify {len(targets)} tcp-alive bare proxies", flush=True)

    def do(r):
        scheme = bare_schemes_of(r)[0]
        ok, hms, _ = http_probe(scheme, r["host"], r["port"], download=False)
        r["http_ok"], r["http_ms"] = ok, hms
        return r

    t0 = time.time()
    done = 0
    with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as ex:
        for _ in ex.map(do, targets):
            done += 1
            if done % 500 == 0:
                print(f"[PROGRESS] http-verify {done}/{len(targets)} "
                      f"elapsed={int(time.time()-t0)}s", flush=True)
    verified = [r for r in targets if r.get("http_ok") is True]
    print(f"[INFO] HTTP verified: {len(verified)}/{len(targets)} "
          f"elapsed={int(time.time()-t0)}s", flush=True)

    with open(f"{outdir}/results.json", "w", encoding="utf-8") as f:
        json.dump(data, f, ensure_ascii=False, indent=1)
    n = _write_clash_yaml(results, outdir, verified_only=True)
    print(f"[OUTPUT] sorted_proxies.yaml now has {n} HTTP-verified proxies", flush=True)
    return len(verified), len(targets)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("file", nargs="?")
    ap.add_argument("--text")
    ap.add_argument("--tcp-only", action="store_true")
    ap.add_argument("--download", action="store_true")
    ap.add_argument("--workers", type=int, default=100)
    ap.add_argument("--limit", type=int, default=0, help="0 = ALL nodes")
    ap.add_argument("--outdir", default=".")
    ap.add_argument("--verify-http", metavar="RESULTS_JSON",
                    help="verify HTTP connectivity on tcp-alive bare proxies in RESULTS_JSON")
    args = ap.parse_args()

    if args.verify_http:
        v, t = verify_http(args.verify_http, args.outdir, args.workers)
        print(f"[DONE] verified {v}/{t}")
        return

    if not args.file and not args.text:
        ap.error("provide a file or --text or --verify-http")

    nodes = load_entries(args.file, args.text)
    print(f"[INFO] parsed+dedup {len(nodes)} unique nodes", flush=True)
    if args.limit > 0:
        nodes = nodes[:args.limit]
        print(f"[INFO] limited to {len(nodes)} nodes", flush=True)
    else:
        print(f"[INFO] benchmarking ALL {len(nodes)} nodes (workers={args.workers})", flush=True)

    t0 = time.time()
    results, done = [], 0
    with concurrent.futures.ThreadPoolExecutor(max_workers=args.workers) as ex:
        futs = {ex.submit(check, n, args.tcp_only, args.download): n for n in nodes}
        for fut in concurrent.futures.as_completed(futs):
            results.append(fut.result())
            done += 1
            if done % 500 == 0:
                print(f"[PROGRESS] {done}/{len(nodes)} elapsed={int(time.time()-t0)}s", flush=True)

    alive, n_clash, n_uri = write_outputs(results, args.outdir)
    http_ok = [r for r in results if r.get("http_ok") is True]
    print(f"\n[INFO] TCP alive: {len(alive)}/{len(results)}  "
          f"Clash bare proxies: {n_clash}  Full URIs: {n_uri}  "
          f"elapsed={int(time.time()-t0)}s")
    print("\n=== TOP 30 BY TCP LATENCY ===")
    print(f"{'scheme':10} {'host':28} {'port':7} {'tcp_ms':8}")
    for r in alive[:30]:
        print(f"{r['scheme']:10} {r['host'][:28]:28} {r['port']:<7} {r['tcp_ms']:<8}")
    print(f"\n[OUTPUT] results.json / sorted_proxies.yaml / sorted_all_sub.txt / "
          f"sorted_all_uris.txt / http_nodes.yaml in {args.outdir}")


if __name__ == "__main__":
    main()
