#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
mihomo_benchmark.py - Full-protocol latency test using real mihomo core.

Uses mihomo's native proxy-provider (http type) to load subscriptions directly
(Base64 / Clash YAML), then runs health-check (url-test) on EVERY node across
all protocols (ss/vless/vmess/trojan/hysteria2/tuic/http/socks). This gives
real end-to-end latency, unlike TCP-only handshake tests.

Flow:
  1. Build mihomo config with 3 http proxy-providers (the free subscription sources)
  2. Launch mihomo with external-controller
  3. Call /providers/proxies/{name}/healthcheck for each provider
  4. Collect all node delays, sort, write mihomo_results.json + mihomo_report.txt

Usage:
  python3 mihomo_benchmark.py --mihomo ./mihomo --outdir .
"""

import argparse
import json
import os
import subprocess
import time
import urllib.parse
import urllib.request

API_PORT = 9097
API_SECRET = "bench"
TEST_URL = "http://www.gstatic.com/generate_204"

SOURCES = {
    "v2rayfree": "https://raw.githubusercontent.com/free-nodes/v2rayfree/main/sub",
    "au1rxx": "https://github.com/Au1rxx/free-vpn-subscriptions/raw/main/output/clash.yaml",
    "tgparse": "https://raw.githubusercontent.com/Surfboardv2ray/TGParse/main/splitted/mixed",
}


def build_config():
    providers = []
    for name, url in SOURCES.items():
        providers.append(f"""  {name}:
    type: http
    url: "{url}"
    path: ./provider_{name}.yaml
    interval: 0
    health-check:
      enable: true
      interval: 300
      timeout: 5000
      lazy: false
      url: {TEST_URL}""")
    provider_block = "\n".join(providers)
    use_block = "\n".join(f"      - {n}" for n in SOURCES)
    cfg = f"""port: 7898
socks-port: 7899
allow-lan: false
mode: rule
log-level: warning
external-controller: 127.0.0.1:{API_PORT}
secret: "{API_SECRET}"

proxy-providers:
{provider_block}

proxy-groups:
  - name: "AUTO"
    type: url-test
    use:
{use_block}
    url: {TEST_URL}
    interval: 300

rules:
  - MATCH, AUTO
"""
    with open("mihomo_config.yaml", "w", encoding="utf-8") as f:
        f.write(cfg)


def api(path, timeout=240):
    req = urllib.request.Request(f"http://127.0.0.1:{API_PORT}{path}",
                                 headers={"Authorization": f"Bearer {API_SECRET}"})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return json.loads(r.read())


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--mihomo", default="./mihomo")
    ap.add_argument("--outdir", default=".")
    ap.add_argument("--wait", type=int, default=40, help="seconds to wait for providers")
    args = ap.parse_args()

    build_config()
    os.makedirs(args.outdir, exist_ok=True)

    log = open("mihomo.log", "wb")
    proc = subprocess.Popen([args.mihomo, "-d", ".", "-c", "mihomo_config.yaml"],
                            stdout=log, stderr=subprocess.STDOUT)
    all_results = []
    try:
        for _ in range(30):
            try:
                api("/version", timeout=5); break
            except Exception:
                time.sleep(1)
        else:
            print("[mihomo] API did not start; see mihomo.log", flush=True)
            print(open("mihomo.log", errors="ignore").read()[-1000:]); return

        print(f"[mihomo] waiting {args.wait}s for providers to load...", flush=True)
        time.sleep(args.wait)

        for name in SOURCES:
            try:
                pinfo = api(f"/providers/proxies/{name}")
            except Exception as e:
                print(f"[mihomo] provider {name} error: {e}", flush=True); continue
            proxies = pinfo.get("proxies", [])
            print(f"[mihomo] {name}: {len(proxies)} proxies", flush=True)
            # trigger health check (tests all nodes)
            try:
                api(f"/providers/proxies/{name}/healthcheck?url={urllib.parse.quote(TEST_URL, safe='')}")
            except Exception as e:
                print(f"[mihomo] {name} healthcheck err: {e}", flush=True)
            # re-fetch to get updated delays
            try:
                pinfo = api(f"/providers/proxies/{name}")
            except Exception:
                pass
            for p in pinfo.get("proxies", []):
                hist = p.get("history") or []
                delay = hist[-1].get("delay") if hist else None
                all_results.append({
                    "provider": name,
                    "name": p.get("name"),
                    "type": p.get("type"),
                    "delay_ms": delay,
                    "alive": bool(delay),
                })

        all_results.sort(key=lambda r: (r["delay_ms"] is None, r["delay_ms"] or 999999))
        alive = [r for r in all_results if r["alive"]]
        print(f"[mihomo] FULL-PROTOCOL alive {len(alive)}/{len(all_results)}", flush=True)

        with open(f"{args.outdir}/mihomo_results.json", "w", encoding="utf-8") as f:
            json.dump({"total": len(all_results), "alive": len(alive),
                       "results": all_results}, f, ensure_ascii=False, indent=1)
        with open(f"{args.outdir}/mihomo_report.txt", "w", encoding="utf-8") as f:
            f.write(f"mihomo FULL-PROTOCOL benchmark (all protocols)\n")
            f.write(f"alive {len(alive)}/{len(all_results)}\n\n")
            f.write(f"{'delay_ms':>9}  {'type':14} {'provider':12} name\n")
            for r in alive[:200]:
                f.write(f"{r['delay_ms']:>9}  {str(r['type']):14} {r['provider']:12} {r['name']}\n")
    finally:
        proc.terminate()
        try: proc.wait(timeout=10)
        except Exception: proc.kill()
        log.close()


if __name__ == "__main__":
    main()