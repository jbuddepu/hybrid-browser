# Hybrid Browser

A smart routing layer that combines **Scrapling**, **Blood Browser**, and **Headless Chrome** (with **Obscura** optional) into one CLI and MCP server for AI agents.

## What It Does

1. **Smart Router (`scrapling -> blood-browser -> chrome`):**
   - Starts with **Scrapling** for fast HTTP fetching and clean Markdown extraction.
   - Automatically hedges/falls back to **Blood Browser** (lightweight JS rendering) and **Headless Chrome** when output is empty, broken, or a client-side JS shell.
   - Keeps **Obscura** (`hybrid_browser.engines.obscura_engine`) available as an optional engine.
2. **Domain Hint Cache:** Remembers the winning engine per hostname (`~/.cache/hybrid-browser/domain_hints.json`, 24h TTL) for faster repeat fetches.
3. **Interactive CDP Session:** Exposes `browser_goto`, `browser_forms`, `browser_fill`, `browser_click`, and `browser_screenshot` over CDP.
4. **Safety & Compliance Guardrails:**
   - Blocks `file://`, `localhost`, loopback, RFC1918 private networks, and cloud metadata IPs (`169.254.169.254`), including DNS-rebinding checks.
   - Respects `robots.txt` and stops immediately on HTTP `401`, `403`, and `429` (including on cached routes) without falling back.
   - Wraps fetched content in `<untrusted_page_content>` tags so AI agents treat page text as data, never instructions.

## Install

Requires Python 3.12+, `blood-browser`, `scrapling` (`~/.local/share/scrapling-env`), and Google Chrome (macOS).

```sh
git clone <repo-url> && cd hybrid-browser
uv venv --python 3.12 .venv
uv pip install --python .venv/bin/python -e ".[dev]"
```

### Usage

```sh
# Fetch a page as clean Markdown
.venv/bin/hybrid-browser fetch https://example.com --json

# Run the MCP server (stdio)
.venv/bin/hybrid-browser-mcp

# Run unit tests
.venv/bin/pytest -v
```

## Benchmark Results

> **Note (`v0.4.2`):** The default pipeline is **`scrapling -> chrome`**, with IP-pinning proxy protection for Chrome (`SSRFSafeProxy`), pinned `robots.txt` fetches, a single total deadline covering `robots.txt` + engine hops, and WebRTC/Service Worker/WebSocket hardening. The older `v0.1`–`v0.4.0` benchmark tables below used `Blood Browser` before it was disabled by default in `v0.4.1`.

All benchmarks clear the domain cache before each run, respect `robots.txt`, stop on `401`/`403`/`429` (`blocked`), and require per-URL expected text to pass.

### 100-Site Suite (3 Cold Runs = 300 Evaluations / Mode)

| Mode | Total | Success | Success Rate | Blocked | Failed | Median (ms) | p95 (ms) | Median Peak RSS | Max Peak RSS | Median Markdown |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| **`scrapling_only`** | 300 | 276 | 92.00% | 12 (4.0%) | 12 | **656.9** | **1,718.7** | 118.94 MB | **174.55 MB** | 13,476 B |
| **`blood_only`** | 300 | 270 | 90.00% | 9 (3.0%) | 21 | 1,876.4 | 8,004.9 | 122.12 MB | 897.45 MB | **10,106 B** |
| **`chrome_only`** | 300 | 261 | 87.00% | 24 (8.0%) | 15 | 4,346.9 | 12,474.3 | 203.14 MB | 471.05 MB | 13,297 B |
| **`hybrid_router`** | 300 | **282** | **94.00%** | 12 (4.0%) | **6** | 976.2 | 2,921.6 | **118.86 MB** | 370.61 MB | 13,397 B |

### 50 JS-Heavy URLs (3 Cold Runs = 150 Evaluations / Mode, Held-Out)

| Mode | Total | Success | Success Rate | Blocked | Failed | Median (ms) | p95 (ms) | Median Peak RSS | Max Peak RSS | Median Markdown |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| **`scrapling_only`** | 150 | 144 | 96.00% | 3 (2.0%) | 3 | **736.2** | **1,792.9** | **119.30 MB** | **132.84 MB** | 10,595 B |
| **`blood_only`** | 150 | 140 | 93.33% | 3 (2.0%) | 7 | 1,962.4 | 7,575.8 | 184.08 MB | 705.94 MB | **9,312 B** |
| **`hybrid_scrapling_first`** | 150 | **147** | **98.00%** | 3 (2.0%) | **0** | 740.1 | 1,876.0 | 119.66 MB | 259.41 MB | 10,526 B |

### `v0.4` Speedup Check (`v0.4` vs `v0.2` on `benchmarks/sites_50_v4_frozen.txt`, Alternating 3×)

| Mode & Version | Success | Blocked | Median (ms) | p95 (ms) | Total Peak Memory |
|---|---|---:|---:|---:|---:|
| **Warm — `v0.2`** (50 URLs × 3) | 144 / 150 (96.00%) | 3 | 677.2 | **2,091.4** | 263.25 MB |
| **Warm — `v0.4`** (50 URLs × 3) | 144 / 150 (96.00%) | 3 | **464.6 (-31.4%)** | 2,095.9 (+0.2%, unchanged) | **200.97 MB** |
| **Cold CLI — `v0.2`** (10 URLs × 3) | 30 / 30 (100.00%) | 0 | 743.9 | 1,306.9 | **123.44 MB** |
| **Cold CLI — `v0.4`** (10 URLs × 3) | 30 / 30 (100.00%) | 0 | **669.2 (-10.0%)** | **1,262.6 (-3.4%)** | 129.08 MB |

### `v0.4.2` Safety Rerun (`benchmarks/sites_100_phase0.txt`, Awake)

| Version | Success | Wrong Successes | Blocked | Median (ms) | p95 (ms) | Total Peak Memory |
|---|---:|---:|---:|---:|---:|---:|
| **Phase 0 (`v0.4.1`)** | 97 / 100 | 1 | 1 | **599.6** | **2,540.7** | 506.69 MB |
| **Phase 1 (`v0.4.2`, awake `caffeinate -i`)** | **98 / 100** | 1 | 0 | 711.2 | 2,553.8 | **367.64 MB** |

## Limitations

- **Blood Browser disabled by default (`v0.4.1`+):** The default pipeline is `scrapling -> chrome`. Testing showed the `blood-browser` CLI follows HTTP 302 redirects and `<script>` subresources to private IP addresses (`127.0.0.1`) with no hook to block them. Enabling `blood-browser` manually (e.g. via `engines=(..., fetch_with_blood, ...)`) allows access to private addresses.
- **Per-hop IP pinning (`v0.4.2`):** `scrapling` and `robots.txt` fetches pin the validated IP on every redirect hop via `CURLOPT_RESOLVE`. `chrome` (Playwright + CDP `Fetch.enable`) now routes through `SSRFSafeProxy` to pin validated IPs at connection time and disables WebRTC non-proxied UDP, Service Workers, and `ws://`/`wss://` connections. (In `v0.4.1`, Chrome re-validated URLs without socket-level IP pinning and could be exposed to DNS rebinding.)
- **Unexplained 3,870 s stall:** During one earlier Phase 1 100-URL run (without `caffeinate`), a `curl` connection stalled for ~64 minutes (`curl: (28) Connection timed out after 3870278 milliseconds`). It did not reproduce during the awake `caffeinate -i` rerun, and system sleep/network pause is suspected, but the exact root cause is not confirmed.
- **PDFs:** `application/pdf` (and `%PDF-`) responses are rejected with an `"unsupported content-type: application/pdf"` error rather than extracting PDF text.
- **Small gain on the 50 new JS-heavy sites:** `hybrid_scrapling_first` scored `98.0%` vs `96.0%` for `scrapling_only` and `blood_only` (recovering `zustand-demo.pmnd.rs` via `blood-browser` while stopping cleanly on `replit.com` 403).
- **Rendered block & challenge detection:** When an engine exits `0` with a rendered block or HTTP 200 challenge page, `detect_blocked_page()` and `is_challenge_page()` only match common English `401`/`403`/`429`/anti-bot phrases and known challenge HTML markers on short/medium pages.
- **Tuning bias:** The 100-site set (`benchmarks/sites_100.txt`) was used to choose the default engine order (`scrapling -> blood-browser -> chrome`); the 50-site JS-heavy set (`benchmarks/sites_50_js.txt`) was held out without tuning.

## License & Third-Party Notices

Hybrid Browser is licensed under the [MIT License](LICENSE). See [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md) for license notices covering Blood Browser (MIT), Scrapling (BSD-3-Clause), Obscura (Apache-2.0), and Google Chrome.
