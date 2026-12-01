#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
proxy_benchmark.py - Server-side proxy benchmark tool (stdlib only)

Features:
  1. TCP handshake latency (ms) - measures round-trip to node IP:Port
  2. HTTP connectivity - real request through HTTP/SOCKS proxy
  3. Download speed - measures bytes/sec through proxy
  4. Results sorted by latency, marked alive/dead

Input support:
  - Base64 subscription (v2rayfree / TGParse format)
  - Plain text ip:port (HTTP/SOCKS)
  - Standard proxy URI (http:// socks5:// ss:// vless:// etc.)

NOTE:
  - TCP latency measures "this host -> node entry", not the real exit
  - HTTP/speed test works for http/socks5 proxies only
  - Encrypted protocols (ss/vless/vmess/trojan) need a client core;
    this script extracts their host:port for TCP latency but skips HTTP test
  - For full-protocol latency use Clash/Mihomo url-test (clash_测速配置.yaml)

Usage:
  python3 proxy_benchmark.py <file> [--tcp-only] [--workers 50] [--limit 100]
  python3 proxy_benchmark.py --text "1.2.3.4:8080\n5.6.7.8:1080"
"""

import argparse
import base64
import concurrent.futures
import re
import socket
import sys
import time
import urllib.request
from urllib.parse import urlparse

TEST_URL = "http://www.gstatic.com/generate_204"
# 测速端点：多个候选，取能返回实际内容的
SPEED_URLS = [
    "http://speed.cloudflare.com/__down?bytes=102400",
    "https://www.google.com",
    "http://www.gstatic.com/generate_204",
]


def decode_b64(s):
    s = s.strip()
    s += "=" * (-len(s) % 4)
    try:
        return base64.b64decode(s).decode("utf-8", "ignore")
    except Exception:
        return ""


def parse_entry(line):
    """Return (scheme, host, port, raw) or None."""
    line = line.strip()
    if not line or line.startswith("#"):
        return None
    # Base64 blob: try decode if it looks like base64
    if re.fullmatch(r"[A-Za-z0-9+/=]+", line) and len(line) > 40:
        dec = decode_b64(line)
        if dec and ("://" in dec or ":" in dec):
            line = dec.strip().splitlines()[0]
    # Standard URI
    m = re.match(r"^([a-z0-9+]+)://(.+)$", line, re.I)
    if m:
        scheme, rest = m.group(1).lower(), m.group(2)
        # strip userinfo
        rest = rest.split("@")[-1]
        hostport = rest.split("?")[0].split("#")[0]
        if ":" in hostport:
            host, port = hostport.rsplit(":", 1)
            port = re.sub(r"\D", "", port)
            if port and host:
                try:
                    return scheme, host.strip("[]"), int(port), line
                except ValueError:
                    return None
    # bare ip:port
    m = re.match(r"^(\d{1,3}(?:\.\d{1,3}){3}):(\d{2,5})$", line)
    if m:
        return "http", m.group(1), int(m.group(2)), line
    return None


def tcp_latency(host, port, timeout=3):
    t0 = time.time()
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return int((time.time() - t0) * 1000)
    except Exception:
        return None


def http_probe_via(scheme, host, port, timeout=8, download=False):
    """Real HTTP request through http/socks proxy. Returns (ok, latency_ms, speed_kbps)."""
    if scheme not in ("http", "https", "socks5", "socks"):
        return None, None, None
    px = f"{scheme}://{host}:{port}"
    handler = urllib.request.ProxyHandler({"http": px, "https": px})
    opener = urllib.request.build_opener(handler)
    t0 = time.time()
    try:
        # 先测连通性延迟
        opener.open(TEST_URL, timeout=timeout).read(64)
        ms = int((time.time() - t0) * 1000)
        speed = None
        if download:
            # 再测下载速度：尝试多个端点，用返回内容最多的那个
            best = (0, 0.0)  # (bytes, elapsed)
            for url in SPEED_URLS:
                try:
                    t1 = time.time()
                    data = opener.open(url, timeout=timeout).read()
                    el = time.time() - t1
                    if len(data) > best[0]:
                        best = (len(data), el)
                except Exception:
                    continue
            if best[1] > 0 and best[0] > 0:
                speed = round(best[0] / 1024 / best[1], 1)
        return True, ms, speed
    except Exception:
        return False, None, None


def check(entry, tcp_only=False, download=False):
    scheme, host, port, raw = entry
    lat = tcp_latency(host, port)
    result = {"scheme": scheme, "host": host, "port": port, "tcp": lat}
    if not tcp_only and scheme in ("http", "https", "socks5", "socks"):
        ok, hms, speed = http_probe_via(scheme, host, port, download=download)
        result["http_ok"] = ok
        result["http_ms"] = hms
        result["speed_kbps"] = speed
    else:
        result["http_ok"] = None
    return result


def load_entries(path=None, text=None):
    if text:
        content = text.replace("\\n", "\n")
    else:
        content = open(path, encoding="utf-8", errors="ignore").read()
    entries = []
    seen = set()
    for line in content.splitlines():
        # A base64 subscription: one long line decoding to many URIs
        if re.fullmatch(r"[A-Za-z0-9+/=]+", line.strip()) and len(line.strip()) > 100:
            decoded = decode_b64(line)
            for sub in decoded.splitlines():
                e = parse_entry(sub)
                if e:
                    k = (e[0], e[1], e[2])
                    if k not in seen:
                        seen.add(k)
                        entries.append(e)
            continue
        e = parse_entry(line)
        if e:
            k = (e[0], e[1], e[2])
            if k not in seen:
                seen.add(k)
                entries.append(e)
    return entries


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("file", nargs="?")
    ap.add_argument("--text")
    ap.add_argument("--tcp-only", action="store_true")
    ap.add_argument("--download", action="store_true", help="measure download speed")
    ap.add_argument("--workers", type=int, default=50)
    ap.add_argument("--limit", type=int, default=100)
    args = ap.parse_args()

    if not args.file and not args.text:
        ap.error("provide a file or --text")

    entries = load_entries(args.file, args.text)
    print(f"[INFO] parsed {len(entries)} nodes")
    entries = entries[: args.limit]
    print(f"[INFO] benchmarking {len(entries)} nodes (workers={args.workers})...")

    results = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=args.workers) as ex:
        for r in ex.map(lambda e: check(e, args.tcp_only, args.download), entries):
            results.append(r)

    alive = [r for r in results if r["tcp"] is not None]
    alive.sort(key=lambda r: r["tcp"])
    print(f"[INFO] TCP alive: {len(alive)}/{len(results)}")

    print("\n=== TOP NODES BY TCP LATENCY ===")
    print(f"{'scheme':10} {'host':28} {'port':6} {'tcp_ms':8} {'http':6} {'http_ms':8} {'KB/s':8}")
    for r in alive[:30]:
        hok = "-" if r.get("http_ok") is None else ("OK" if r["http_ok"] else "FAIL")
        hms = r.get("http_ms") or "-"
        spd = r.get("speed_kbps") or "-"
        print(f"{r['scheme']:10} {r['host'][:28]:28} {r['port']:<6} "
              f"{r['tcp']:<8} {str(hok):6} {str(hms):8} {str(spd):8}")

    http_ok = [r for r in results if r.get("http_ok") is True]
    if http_ok:
        http_ok.sort(key=lambda r: (r.get("http_ms") or 9999))
        print("\n=== HTTP VERIFIED (connectivity + speed) ===")
        for r in http_ok[:20]:
            print(f"{r['scheme']:10} {r['host'][:28]:28} {r['port']:<6} "
                  f"http_ms={r.get('http_ms')} speed={r.get('speed_kbps')}KB/s")


if __name__ == "__main__":
    main()