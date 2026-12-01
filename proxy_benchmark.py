#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
proxy_benchmark.py v2 - Server-side proxy benchmark (stdlib only)

v2 changes:
  - Dedup by normalized host:port (cross-protocol), keep all schemes seen
  - Benchmark ALL nodes by default (--limit 0 = no limit)
  - Skip HTTP probe entirely when TCP fails (major speedup)
  - Break speed-test endpoint loop as soon as enough bytes received
  - Emit structured results.json + sorted Clash YAML subscription

Outputs:
  report.txt            human-readable report
  results.json          all results (structured)
  sorted_proxies.yaml   Clash proxies sorted by TCP latency (reachable only)
  http_nodes.yaml       local proxy-provider file for mihomo step

Usage:
  python3 proxy_benchmark.py <file> [--download] [--workers 100] [--limit 0]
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
MIN_SPEED_BYTES = 1024  # stop fetching endpoints once we have this much
TCP_TIMEOUT = 3
HTTP_TIMEOUT = 8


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

    # Standard URI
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
    # bare ip:port
    m = re.match(r"^(\d{1,3}(?:\.\d{1,3}){3}):(\d{2,5})$", line)
    if m:
        p = int(m.group(2))
        if 1 <= p <= 65535:
            return "http", m.group(1), p, line
    # Clash YAML server/port paired lines
    return None


def parse_clash_yaml(content):
    """Extract (host, port) pairs from Clash YAML proxies block."""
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
    """Cross-protocol dedup key: same host:port == one endpoint."""
    return f"{host.lower()}:{port}"


def load_entries(path=None, text=None):
    content = text.replace("\\n", "\n") if text else open(path, encoding="utf-8", errors="ignore").read()
    merged = {}
    order = []

    def add(e):
        scheme, host, port, raw = e
        k = norm_key(scheme, host, port)
        if k not in merged:
            merged[k] = {"scheme": scheme, "host": host, "port": port,
                         "schemes": {scheme}, "raw": raw, "count": 1}
            order.append(k)
        else:
            merged[k]["schemes"].add(scheme)
            merged[k]["count"] += 1

    # collect all raw lines (decode base64 subscriptions)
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
    # Clash YAML style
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
    """HTTP connectivity + optional speed. Returns (ok, ms, speed_kbps)."""
    if scheme not in ("http", "https", "socks5", "socks"):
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
                    break  # early exit: enough data
            except Exception:
                continue
        if best[1] > 0 and best[0] > 0:
            speed = round(best[0] / 1024 / best[1], 1)
    return True, ms, speed


def check(node, tcp_only=False, download=False):
    scheme = node["scheme"]
    host = node["host"]
    port = node["port"]
    lat = tcp_latency(host, port)
    r = {
        "scheme": scheme, "host": host, "port": port,
        "schemes": sorted(node["schemes"]), "dup_count": node["count"],
        "tcp_ms": lat, "tcp_ok": lat is not None,
        "http_ok": None, "http_ms": None, "speed_kbps": None,
    }
    # KEY OPTIMIZATION: skip HTTP probe when TCP failed
    if lat is None:
        return r
    if not tcp_only and scheme in ("http", "https", "socks5", "socks"):
        ok, hms, spd = http_probe(scheme, host, port, download=download)
        r["http_ok"], r["http_ms"], r["speed_kbps"] = ok, hms, spd
    return r


def write_outputs(results, outdir="."):
    os.makedirs(outdir, exist_ok=True)
    alive = [r for r in results if r["tcp_ok"]]
    alive.sort(key=lambda r: r["tcp_ms"])

    # structured JSON
    with open(f"{outdir}/results.json", "w", encoding="utf-8") as f:
        json.dump({"total": len(results), "tcp_alive": len(alive),
                   "results": sorted(results, key=lambda r: (r["tcp_ms"] is None, r["tcp_ms"] or 0))},
                  f, ensure_ascii=False, indent=1)

    # sorted Clash subscription (reachable nodes only, prefer http/socks5 when available)
    lines = ["proxies:"]
    for r in alive:
        typ = "socks5" if "socks5" in r["schemes"] or "socks" in r["schemes"] else \
              ("http" if "http" in r["schemes"] or "https" in r["schemes"] else "http")
        lines.append(f'  - name: "{r["host"]}:{r["port"]}-{r["tcp_ms"]}ms"')
        lines.append(f"    type: {typ}")
        lines.append(f"    server: {r['host']}")
        lines.append(f"    port: {r['port']}")
        lines.append("    udp: false")
    with open(f"{outdir}/sorted_proxies.yaml", "w", encoding="utf-8") as f:
        f.write("\n".join(lines) + "\n")

    # mihomo local proxy-provider file (http/socks nodes with TCP alive)
    with open(f"{outdir}/http_nodes.yaml", "w", encoding="utf-8") as f:
        f.write("proxies:\n")
        n = 0
        for r in alive:
            if r["scheme"] in ("http", "https", "socks5", "socks"):
                typ = "socks5" if r["scheme"].startswith("socks") else "http"
                f.write(f'  - name: "H{n}-{r["host"]}"\n    type: {typ}\n'
                        f'    server: {r["host"]}\n    port: {r["port"]}\n    udp: false\n')
                n += 1
    return alive, n


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("file", nargs="?")
    ap.add_argument("--text")
    ap.add_argument("--tcp-only", action="store_true")
    ap.add_argument("--download", action="store_true")
    ap.add_argument("--workers", type=int, default=100)
    ap.add_argument("--limit", type=int, default=0, help="0 = ALL nodes")
    ap.add_argument("--outdir", default=".")
    args = ap.parse_args()

    if not args.file and not args.text:
        ap.error("provide a file or --text")

    nodes = load_entries(args.file, args.text)
    print(f"[INFO] parsed+dedup {len(nodes)} unique nodes", flush=True)
    if args.limit > 0:
        nodes = nodes[:args.limit]
        print(f"[INFO] limited to {len(nodes)} nodes", flush=True)
    else:
        print(f"[INFO] benchmarking ALL {len(nodes)} nodes (workers={args.workers})", flush=True)

    t0 = time.time()
    results = []
    done = 0
    with concurrent.futures.ThreadPoolExecutor(max_workers=args.workers) as ex:
        futs = {ex.submit(check, n, args.tcp_only, args.download): n for n in nodes}
        for fut in concurrent.futures.as_completed(futs):
            results.append(fut.result())
            done += 1
            if done % 500 == 0:
                print(f"[PROGRESS] {done}/{len(nodes)} elapsed={int(time.time()-t0)}s", flush=True)

    alive, http_n = write_outputs(results, args.outdir)
    http_ok = [r for r in results if r.get("http_ok") is True]

    print(f"\n[INFO] TCP alive: {len(alive)}/{len(results)}  "
          f"HTTP verified: {len(http_ok)}  elapsed={int(time.time()-t0)}s")
    print("\n=== TOP 30 BY TCP LATENCY ===")
    print(f"{'scheme':10} {'host':28} {'port':7} {'tcp_ms':8} {'http':6} {'http_ms':8} {'KB/s':9}")
    for r in alive[:30]:
        hok = "-" if r["http_ok"] is None else ("OK" if r["http_ok"] else "FAIL")
        print(f"{r['scheme']:10} {r['host'][:28]:28} {r['port']:<7} {r['tcp_ms']:<8} "
              f"{hok:6} {str(r['http_ms'] or '-'):8} {str(r['speed_kbps'] or '-'):9}")
    http_ok.sort(key=lambda r: r.get("http_ms") or 99999)
    print("\n=== HTTP VERIFIED (connectivity + speed), top 50 ===")
    for r in http_ok[:50]:
        print(f"{r['scheme']:10} {r['host'][:28]:28} {r['port']:<7} "
              f"http_ms={r['http_ms']} speed={r['speed_kbps']}KB/s")
    print(f"\n[OUTPUT] results.json / sorted_proxies.yaml / http_nodes.yaml "
          f"({http_n} http/socks nodes) in {args.outdir}")


if __name__ == "__main__":
    main()