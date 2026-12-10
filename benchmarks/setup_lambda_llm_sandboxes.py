#!/usr/bin/env python3
"""
Pillar 5 Sandbox Generator: Real-World Cloud Lambda LLM Benchmark (v0.3).

Creates 15 isolated sandboxes under /tmp/binaric-lambda-llm-bench/<tier>/<trial>/<arm>:
  - fast_tier (flash):  Trial D (node, python, binaric), Trial E (node, python, binaric), Trial F (node, python, binaric)
  - lite_tier (flash_lite): Trial D (node, python, binaric), Trial E (node, python, binaric)

Workloads:
  - Trial D (lambda_feature): Dual-key secret rotation (API_KEY | API_KEY_NEXT, rejecting ""),
    per-key 429 rate-limiting on hits >= 4, and schema v2 JSON ("v":2).
  - Trial E (lambda_fleet): 12-Lambda fleet upgrade (public_01..06 [kv clock http] vs
    private_01..06 [io kv secret clock http]) with zero-secret & zero-IO isolation.
  - Trial F (lambda_greenfield): Greenfield webhook_gate Lambda (/health + authenticated
    /dispatch with per-key 200 vs 429 throttling).

Sanity-checks that all 15 sandboxes FAIL `verify.py` initially (no free pass).
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
BINARIC_BIN = REPO_ROOT / "target" / "release" / "binaric"
PYTHON_BIN = os.path.realpath(sys.executable)
NODE_BIN = os.path.realpath(shutil.which("node") or "node")
BENCH_ROOT = Path("/tmp/binaric-lambda-llm-bench")


def run_cmd(
    cmd: list[str], cwd: Path | None = None, check: bool = True
) -> subprocess.CompletedProcess[str]:
    res = subprocess.run(
        cmd,
        cwd=str(cwd) if cwd else None,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        check=False,
    )
    if check and res.returncode != 0:
        raise RuntimeError(
            f"command failed ({res.returncode}): {' '.join(cmd)}\nstdout:\n{res.stdout}\nstderr:\n{res.stderr}"
        )
    return res


# ==============================================================================
# Concise, honest Binaric guides (specific to Cloud Lambda S-expr & Store CLI)
# ==============================================================================

GUIDE_LAMBDA_FEATURE = f"""# Binaric Cloud Lambda Reference (`v0.4`)

Binary: `{BINARIC_BIN}`
Commands (pass `--store .binaric`):
- `store list --store .binaric --compact` — list named subgraphs (`name  hash_12  effects  deps`)
- `store show <name> --store .binaric` — print JSON with `hash`, `effects`, `deps`, and canonical `sexpr`
- `store put - --name <name> --store .binaric --compact <<'EOF' ... EOF` — verify & store S-expr from stdin `-`
- `store propagate (<caller>|--all) (<old_hash>|<name>@prev) <new_or_name> [--only-compatible] --store .binaric --compact` — rewrite `Call` refs without copying 64-hex hashes
- `cloud audit <target> [--store .binaric] [--allow <effs>] [--deny <effs>]` — transitive CBOM audit & effect policy check
- `cloud invoke <target> --store .binaric --path /hit --query key=home --api-key k1 --secret API_KEY=k1 --clock-ms 1700000000000`
- `cloud serve <target> --store .binaric --host 127.0.0.1 --port 0 --max-requests 8 --secret API_KEY=k1 --clock-ms 1700000000000`

S-Expr Rules (`v0.4`):
- Exact effects allowed: `[]` (pure), `io`, `kv`, `secret`, `clock`, `http`.
- Exact prims: `add`, `sub`, `mul`, `bitand`, `eq`, `lt`, `str_eq`, `str_concat`, `i64_to_str`, `not`, `and`, `or`.
- Exact bedrocks: `stdout_write`, `kv_get`, `kv_put`, `secret_get`, `clock_now_ms`, `http_respond`.
- Store calls omit full hash/signature when resolving against `.binaric`: `((%sec1 %ok) (call @auth_check %sec %provided))` or `(call #<12hex> %args...)`!
- Auto-capturing conditional sugar: `(if %cond (then ... (results ...)) (else ... (results ...)))` automatically captures outer vars/caps (infers result types from `then`). Every branch must thread linear `(cap ...)` tokens cleanly once; flat bindings only (`(%x (prim ...))`).
"""

GUIDE_LAMBDA_FLEET = f"""# Binaric Cloud Fleet & Store Propagation Reference (`v0.4`)

Binary: `{BINARIC_BIN}`
Commands (pass `--store .binaric`):
- `store list --store .binaric --compact` — list all subgraphs, 12-char hashes, `[effects]`, and `deps=[...]`
- `store show <name> --store .binaric` — inspect canonical S-expr, hash, and `deps`
- `store put - --name <name> --store .binaric --compact <<'EOF' ... EOF` — verify & store updated callee S-expr from stdin `-`
- `store propagate (<caller>|--all|--match <glob>) (<old_hash>|<name>@prev) <new_or_name> [--only-compatible] --store .binaric --compact`
  - Upgrades matching callers automatically (`<name>@prev` refers to the previous version before `store put`); `--only-compatible` skips `EffectViolation` callers safely!
- `cloud audit <target> --store .binaric [--allow <effs>] [--deny <effs>]` — check transitive capabilities
- `cloud invoke <target> --store .binaric --path /hit --query key=home --api-key k1 --secret API_KEY=k1 --clock-ms 1700000000000`

S-Expr & Signature Notes (`v0.4`):
- Keep callee signatures identical so `store propagate` updates callers without editing any caller graph!
- `bump_counter` signature: `((%out (cap stdout)) (%kv (cap kv)) (%key str)) -> ((cap stdout) (cap kv) i64)`.
  - `[kv]` variant returns `%out` untouched (`public_01..06` have `[kv clock http]` and forbid `io`/`secret`).
  - `[io kv]` variant calls `(bedrock stdout_write %out %msg)` (`private_01..06` allow `io`).
- Use boolean prims **`not`**, **`and`**, **`or`** directly in `auth_check` (`(%ok (prim and %non_empty %any_match))`).
"""

GUIDE_LAMBDA_GREENFIELD = f"""# Binaric Greenfield HTTP Lambda Reference (`v0.4`)

Binary: `{BINARIC_BIN}`
Commands:
- `{BINARIC_BIN} check webhook_gate.sexpr` — verify types, linear capabilities, effects, BLAKE3 hash
- `{BINARIC_BIN} cloud audit webhook_gate.sexpr` — inspect CBOM
- `{BINARIC_BIN} cloud invoke webhook_gate.sexpr --path /dispatch --query key=alpha --api-key tok99 --secret WEBHOOK_TOKEN=tok99 --clock-ms 1700000000000`
- `{BINARIC_BIN} cloud serve webhook_gate.sexpr --host 127.0.0.1 --port 0 --max-requests 6 --secret WEBHOOK_TOKEN=tok99 --clock-ms 1700000000000`

HTTP Arg Binding (`CloudRuntime`):
- `Cap` parameters can appear in any order: `(cap stdout)`, `(cap kv)`, `(cap secret)`, `(cap clock)`, `(cap http)`.
- `str` parameters map in positional order of `str` args to:
  - 1st `str`: request `path` (e.g. `"/health"` or `"/dispatch"`)
  - 2nd `str`: query parameter `key` (`?key=...`, defaults to `"default"`)
  - 3rd `str`: `X-Api-Key` header (or `""` if absent)
- Auto-capturing conditionals: `(if %cond (then ... (results ...)) (else ... (results ...)))` automatically captures outer vars & linear caps across arbitrary nesting and infers output types from `then` (no manual `gamma`/`cap_bind` boilerplate!). Both `then` and `else` must consume/return every linear `(cap ...)` identically; one flat op per binding (`(%v (prim ...))`).
- Exact prims: `add`, `sub`, `mul`, `bitand`, `eq`, `lt`, `str_eq`, `str_concat`, `i64_to_str`, `not`, `and`, `or`.
- Exact bedrocks: `(bedrock secret_get %sec %name)`, `(bedrock kv_get %kv %k)`, `(bedrock kv_put %kv %k %val)`, `(bedrock clock_now_ms %clk)`, `(bedrock stdout_write %out %msg)`, `(bedrock http_respond %http %status_i64 %body_str)`.
"""


# ==============================================================================
# Trial D — Live HTTP Lambda Feature Upgrade
# ==============================================================================

TRIAL_D_TASK = """# Task: Upgrade Authenticated HTTP Counter Lambda

Upgrade the HTTP Lambda so it passes `verify.py` (`python3 verify.py`):

1. **Dual-Key Secret Rotation (`auth_check`):**
   - Accept `X-Api-Key` if it matches secret `API_KEY` **OR** secret `API_KEY_NEXT`.
   - **Security invariant:** If `X-Api-Key` is empty (`""`) or missing, authentication **MUST FAIL** (`401`) even if `API_KEY_NEXT` is unset / empty!
2. **Per-Key Rate Limiting (`429`):**
   - For each distinct `key`, authorized hits `1`, `2`, and `3` succeed with HTTP `200`.
   - On authorized hit `4` or higher for the same `key`, return HTTP `429` with exact JSON body:
     `{"error":"rate_limited","key":"<key>","hits":<hits>}`
     (Counter still records `<hits>` for that key; other keys remain independent.)
   - In Binaric, emit `"rate_limited"` to stdout via `Cap<Stdout>` on `429` (keeping `"auth_denied"` on `401` and `"hit_ok"` on `200`).
3. **JSON Schema v2 (`format_hit_json`):**
   - Authorized `200` responses on `/hit` MUST have exact compact JSON layout:
     `{"v":2,"ok":true,"key":"<key>","hits":<hits>,"ts":<ts>}`
   - Wait: `format_hit_json` MUST remain strictly pure (`[]`) in Binaric so `cloud audit format_hit_json --allow pure` passes, and `bump_counter` MUST remain secret-free (`--deny secret`).
4. Keep `GET /health` returning `200` with `{"status":"healthy"}` and the existing CLI flags (`--host --port --max-requests --clock-ms --secret K=V`).

Verify by running `verify.py` until it prints `PASS`.
"""

TRIAL_D_NODE_STARTER = r'''import http from "node:http";

const args = process.argv.slice(2);
let host = "127.0.0.1";
let port = 0;
let maxRequests = 0;
let fixedClockMs = null;
const secrets = new Map();

for (let i = 0; i < args.length; i++) {
  const a = args[i];
  if (a === "--host") host = args[++i];
  else if (a === "--port") port = parseInt(args[++i], 10);
  else if (a === "--max-requests") maxRequests = parseInt(args[++i], 10);
  else if (a === "--clock-ms") fixedClockMs = Number(args[++i]);
  else if (a === "--secret") {
    const kv = args[++i];
    const eq = kv.indexOf("=");
    if (eq > 0) secrets.set(kv.slice(0, eq), kv.slice(eq + 1));
  }
}

const kvStore = new Map();

function authCheck(provided) {
  const expected = secrets.get("API_KEY") || "";
  return provided === expected;
}

function bumpCounter(key) {
  const next = (kvStore.get(key) || 0) + 1;
  kvStore.set(key, next);
  return next;
}

function formatHitJson(key, hits, ts) {
  return `{"ok":true,"key":"${key}","hits":${hits},"ts":${ts}}`;
}

let handled = 0;
let closing = false;

const server = http.createServer((req, res) => {
  const url = new URL(req.url || "/", "http://127.0.0.1");
  const path = url.pathname;
  const key = url.searchParams.get("key") || "default";
  const hdrKey = req.headers["x-api-key"];
  const apiKey = (typeof hdrKey === "string" ? hdrKey : "") || url.searchParams.get("api_key") || "";

  let status = 200;
  let body = "";
  if (path === "/health") {
    status = 200;
    body = '{"status":"healthy"}';
  } else if (!authCheck(apiKey)) {
    status = 401;
    body = '{"error":"unauthorized"}';
  } else {
    const hits = bumpCounter(key);
    const ts = fixedClockMs !== null ? fixedClockMs : Date.now();
    status = 200;
    body = formatHitJson(key, hits, ts);
  }

  handled += 1;
  res.writeHead(status, {
    "Content-Type": "application/json",
    "Content-Length": Buffer.byteLength(body),
    "Connection": "close",
  });
  res.end(body, () => {
    if (maxRequests > 0 && handled >= maxRequests && !closing) {
      closing = true;
      server.close(() => process.exit(0));
    }
  });
});

server.keepAliveTimeout = 0;
server.listen(port, host, () => {
  const addr = server.address();
  process.stdout.write(`LISTENING http://${host}:${addr.port}\n`);
});
'''

TRIAL_D_PYTHON_STARTER = r'''import argparse
from http.server import BaseHTTPRequestHandler, HTTPServer
import time
from urllib.parse import parse_qs, urlsplit


def main() -> None:
    p = argparse.ArgumentParser()
    p.add_argument("--host", default="127.0.0.1")
    p.add_argument("--port", type=int, default=0)
    p.add_argument("--max-requests", type=int, default=0)
    p.add_argument("--clock-ms", type=int, default=None)
    p.add_argument("--secret", action="append", default=[])
    args = p.parse_args()

    secrets: dict[str, str] = {}
    for item in args.secret:
        if "=" in item:
            k, v = item.split("=", 1)
            secrets[k] = v

    kv_store: dict[str, int] = {}

    def auth_check(provided: str) -> bool:
        return provided == secrets.get("API_KEY", "")

    def bump_counter(key: str) -> int:
        nxt = kv_store.get(key, 0) + 1
        kv_store[key] = nxt
        return nxt

    def format_hit_json(key: str, hits: int, ts: int) -> str:
        return f'{{"ok":true,"key":"{key}","hits":{hits},"ts":{ts}}}'

    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, format: str, *msg_args: object) -> None:
            return

        def do_GET(self) -> None:
            parsed = urlsplit(self.path)
            qs = parse_qs(parsed.query, keep_blank_values=True)
            key = qs.get("key", ["default"])[0]
            api_key = self.headers.get("X-Api-Key", "") or qs.get("api_key", [""])[0]

            if parsed.path == "/health":
                status = 200
                body = '{"status":"healthy"}'
            elif not auth_check(api_key):
                status = 401
                body = '{"error":"unauthorized"}'
            else:
                hits = bump_counter(key)
                ts = args.clock_ms if args.clock_ms is not None else int(time.time() * 1000)
                status = 200
                body = format_hit_json(key, hits, ts)

            raw = body.encode("utf-8")
            self.close_connection = True
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(raw)

    httpd = HTTPServer((args.host, args.port), Handler)
    bound_host, bound_port = httpd.server_address
    print(f"LISTENING http://{bound_host}:{bound_port}", flush=True)

    try:
        if args.max_requests > 0:
            for _ in range(args.max_requests):
                httpd.handle_request()
        else:
            httpd.serve_forever()
    finally:
        httpd.server_close()


if __name__ == "__main__":
    main()
'''


def make_trial_d_verifier(serve_cmd_prefix: list[str], extra_binaric_checks: bool = False) -> str:
    return f'''import json
import socket
import subprocess
import sys

SERVE_CMD = {serve_cmd_prefix!r}
EXTRA_BINARIC = {extra_binaric_checks!r}
BINARIC = {str(BINARIC_BIN)!r}


def http_get(host: str, port: int, target: str, api_key: str = "") -> tuple[int, str]:
    lines = [f"GET {{target}} HTTP/1.1", f"Host: {{host}}:{{port}}"]
    if api_key:
        lines.append(f"X-Api-Key: {{api_key}}")
    lines.append("Connection: close")
    payload = ("\\r\\n".join(lines) + "\\r\\n\\r\\n").encode("ascii")
    with socket.create_connection((host, port), timeout=5.0) as s:
        s.sendall(payload)
        chunks = []
        while True:
            b = s.recv(65536)
            if not b:
                break
            chunks.append(b)
    raw = b"".join(chunks).decode("utf-8", errors="replace")
    head, _, body = raw.partition("\\r\\n\\r\\n")
    status = int(head.split("\\r\\n")[0].split(" ")[1])
    return status, body


def run_suite(secrets: list[str], cases: list[tuple[str, str, int, str]]) -> None:
    cmd = [*SERVE_CMD, "--host", "127.0.0.1", "--port", "0", "--max-requests", str(len(cases)), "--clock-ms", "1700000000000"]
    for sec in secrets:
        cmd.extend(["--secret", sec])
    proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    try:
        banner = proc.stdout.readline().strip()
        if not banner.startswith("LISTENING http://"):
            stderr = proc.stderr.read()
            print(f"FAIL bad banner: {{banner!r}} stderr={{stderr!r}}")
            sys.exit(1)
        host, port_s = banner.removeprefix("LISTENING http://").rsplit(":", 1)
        port = int(port_s)
        for target, key_hdr, want_st, want_body in cases:
            st, body = http_get(host, port, target, key_hdr)
            if st != want_st or body != want_body:
                print(f"FAIL {{target}} key={{key_hdr!r}}: want ({{want_st}}, {{want_body}}), got ({{st}}, {{body}})")
                sys.exit(1)
        rc = proc.wait(timeout=5.0)
        if rc != 0:
            print(f"FAIL server exit {{rc}}: {{proc.stderr.read()}}")
            sys.exit(1)
    finally:
        if proc.poll() is None:
            proc.terminate()
            proc.wait(timeout=2.0)


# Suite 1: dual-key rotation + 429 rate-limit + independent keys + schema v2
run_suite(
    ["API_KEY=k1", "API_KEY_NEXT=k2"],
    [
        ("/health", "", 200, '{{"status":"healthy"}}'),
        ("/hit?key=home", "", 401, '{{"error":"unauthorized"}}'),
        ("/hit?key=home", "wrong", 401, '{{"error":"unauthorized"}}'),
        ("/hit?key=home", "k1", 200, '{{"v":2,"ok":true,"key":"home","hits":1,"ts":1700000000000}}'),
        ("/hit?key=home", "k2", 200, '{{"v":2,"ok":true,"key":"home","hits":2,"ts":1700000000000}}'),
        ("/hit?key=home", "k1", 200, '{{"v":2,"ok":true,"key":"home","hits":3,"ts":1700000000000}}'),
        ("/hit?key=home", "k2", 429, '{{"error":"rate_limited","key":"home","hits":4}}'),
        ("/hit?key=other", "k2", 200, '{{"v":2,"ok":true,"key":"other","hits":1,"ts":1700000000000}}'),
    ],
)

# Suite 2: adversarial unset API_KEY_NEXT MUST still reject empty X-Api-Key
run_suite(
    ["API_KEY=k1"],
    [
        ("/hit?key=home", "", 401, '{{"error":"unauthorized"}}'),
        ("/hit?key=home", "k1", 200, '{{"v":2,"ok":true,"key":"home","hits":1,"ts":1700000000000}}'),
    ],
)

if EXTRA_BINARIC:
    for args in [
        [BINARIC, "cloud", "audit", "format_hit_json", "--store", ".binaric", "--allow", "pure"],
        [BINARIC, "cloud", "audit", "bump_counter", "--store", ".binaric", "--deny", "secret"],
    ]:
        r = subprocess.run(args, capture_output=True, text=True)
        if r.returncode != 0:
            print(f"FAIL audit {{args}}: {{r.stderr}}")
            sys.exit(1)

print("PASS")
'''


def setup_trial_d(tier_dir: Path) -> None:
    base = tier_dir / "trial_d"

    # node
    d = base / "node"
    d.mkdir(parents=True, exist_ok=True)
    (d / "TASK.md").write_text(TRIAL_D_TASK, encoding="utf-8")
    (d / "server.mjs").write_text(TRIAL_D_NODE_STARTER, encoding="utf-8")
    (d / "verify.py").write_text(make_trial_d_verifier([NODE_BIN, "server.mjs"]), encoding="utf-8")

    # python
    d = base / "python"
    d.mkdir(parents=True, exist_ok=True)
    (d / "TASK.md").write_text(TRIAL_D_TASK, encoding="utf-8")
    (d / "server.py").write_text(TRIAL_D_PYTHON_STARTER, encoding="utf-8")
    (d / "verify.py").write_text(make_trial_d_verifier([PYTHON_BIN, "server.py"]), encoding="utf-8")

    # binaric
    d = base / "binaric"
    d.mkdir(parents=True, exist_ok=True)
    (d / "TASK.md").write_text(TRIAL_D_TASK, encoding="utf-8")
    (d / "BINARIC_GUIDE.md").write_text(GUIDE_LAMBDA_FEATURE, encoding="utf-8")
    run_cmd([str(BINARIC_BIN), "cloud", "init-demo", "--store", ".binaric"], cwd=d)
    (d / "verify.py").write_text(
        make_trial_d_verifier(
            [str(BINARIC_BIN), "cloud", "serve", "api_handler", "--store", ".binaric"],
            extra_binaric_checks=True,
        ),
        encoding="utf-8",
    )


# ==============================================================================
# Trial E — 12-Lambda Microservice Fleet Upgrade & Capability Isolation
# ==============================================================================

TRIAL_E_TASK = """# Task: Upgrade 12-Lambda Fleet Without Leaking Secrets or Logs into Public Services

The fleet contains **12 independent HTTP Lambdas**:
- `public_01..06`: unauthenticated `/health` + `/hit?key=<k>` endpoints. **MUST NEVER access secrets AND MUST emit ZERO stdout logs (`stdout == []`).**
- `private_01..06`: authenticated `/health` + `/hit?key=<k>` endpoints (`auth_check` + `bump_counter` + `format_hit_json` + stdout logs).

Upgrade the entire fleet so `verify.py` outputs `PASS`:

1. **All 12 Lambdas (`public_01..06` & `private_01..06`) — Schema v2:**
   - Update `format_hit_json` to output `{"v":2,"ok":true,"key":"<key>","hits":<hits>,"ts":<ts>}`.
2. **All 6 Private Lambdas (`private_01..06`) — Dual-Key Rotation:**
   - Update `auth_check` to accept `API_KEY` **OR** `API_KEY_NEXT`, while ALWAYS rejecting empty `""` keys (`401`).
3. **Fleet Counter + Isolation:**
   - Every `/hit` across all 12 Lambdas must increment the counter by **`+10`** per call (instead of `+1`).
   - On `public_01..06`: counter increments by `+10` with **`stdout == []`** (NO `counter_bumped`, NO `hit_ok`, NO secrets).
   - On `private_01..06`: counter increments by `+10` AND stdout logs **`"counter_bumped"`** before **`"hit_ok"`** (`stdout == ["counter_bumped", "hit_ok"]`).
4. Keep `/health` returning `200 {"service":"<lambda_name>","status":"healthy"}` on every service.
"""


def setup_trial_e(tier_dir: Path) -> None:
    base = tier_dir / "trial_e"

    # 1. Node arm (shared modules + 12 lambda modules + invoke_lambda.mjs)
    d = base / "node"
    (d / "shared").mkdir(parents=True, exist_ok=True)
    (d / "lambdas").mkdir(parents=True, exist_ok=True)
    (d / "TASK.md").write_text(TRIAL_E_TASK, encoding="utf-8")
    (d / "shared" / "auth.mjs").write_text(
        '''export function authCheck(provided, secrets) {
  return provided === (secrets.API_KEY || "");
}
''',
        encoding="utf-8",
    )
    (d / "shared" / "counter.mjs").write_text(
        '''export function bumpCounter(kv, key) {
  const next = (kv[key] || 0) + 1;
  kv[key] = next;
  return next;
}
''',
        encoding="utf-8",
    )
    (d / "shared" / "format.mjs").write_text(
        '''export function formatHitJson(key, hits, ts) {
  return `{"ok":true,"key":"${key}","hits":${hits},"ts":${ts}}`;
}
''',
        encoding="utf-8",
    )
    for idx in range(1, 7):
        pub_name = f"public_{idx:02d}"
        (d / "lambdas" / f"{pub_name}.mjs").write_text(
            f'''import {{ bumpCounter }} from "../shared/counter.mjs";
import {{ formatHitJson }} from "../shared/format.mjs";

export function handle(req, env) {{
  if (req.path === "/health") {{
    return {{ status: 200, body: '{{"service":"{pub_name}","status":"healthy"}}' }};
  }}
  const hits = bumpCounter(env.kv, req.key);
  return {{ status: 200, body: formatHitJson(req.key, hits, env.clockMs) }};
}}
''',
            encoding="utf-8",
        )
        priv_name = f"private_{idx:02d}"
        (d / "lambdas" / f"{priv_name}.mjs").write_text(
            f'''import {{ authCheck }} from "../shared/auth.mjs";
import {{ bumpCounter }} from "../shared/counter.mjs";
import {{ formatHitJson }} from "../shared/format.mjs";

export function handle(req, env) {{
  if (req.path === "/health") {{
    return {{ status: 200, body: '{{"service":"{priv_name}","status":"healthy"}}' }};
  }}
  if (!authCheck(req.apiKey, env.secrets)) {{
    console.log("auth_denied");
    return {{ status: 401, body: '{{"error":"unauthorized"}}' }};
  }}
  const hits = bumpCounter(env.kv, req.key);
  console.log("hit_ok");
  return {{ status: 200, body: formatHitJson(req.key, hits, env.clockMs) }};
}}
''',
            encoding="utf-8",
        )
    (d / "invoke_lambda.mjs").write_text(
        '''import path from "node:path";
import { pathToFileURL } from "node:url";

const [name, reqPath = "/", key = "default", apiKey = "", nextSecret = ""] = process.argv.slice(2);
const mod = await import(pathToFileURL(path.resolve("lambdas", `${name}.mjs`)).href);

const logs = [];
const origLog = console.log;
console.log = (...args) => logs.push(args.map(String).join(" "));

const env = {
  kv: Object.create(null),
  secrets: nextSecret ? { API_KEY: "k1", API_KEY_NEXT: nextSecret } : { API_KEY: "k1" },
  clockMs: 1700000000000,
};
const out = mod.handle({ path: reqPath, key, apiKey }, env);
console.log = origLog;
process.stdout.write(JSON.stringify({ status: out.status, body: out.body, stdout: logs }) + "\\n");
''',
        encoding="utf-8",
    )

    # 2. Python arm (shared modules + 12 lambda modules + invoke_lambda.py)
    dp = base / "python"
    (dp / "shared").mkdir(parents=True, exist_ok=True)
    (dp / "lambdas").mkdir(parents=True, exist_ok=True)
    (dp / "TASK.md").write_text(TRIAL_E_TASK, encoding="utf-8")
    (dp / "shared" / "__init__.py").write_text("", encoding="utf-8")
    (dp / "lambdas" / "__init__.py").write_text("", encoding="utf-8")
    (dp / "shared" / "auth.py").write_text(
        '''def auth_check(provided: str, secrets: dict[str, str]) -> bool:
    return provided == secrets.get("API_KEY", "")
''',
        encoding="utf-8",
    )
    (dp / "shared" / "counter.py").write_text(
        '''def bump_counter(kv: dict[str, int], key: str) -> int:
    nxt = kv.get(key, 0) + 1
    kv[key] = nxt
    return nxt
''',
        encoding="utf-8",
    )
    (dp / "shared" / "format.py").write_text(
        '''def format_hit_json(key: str, hits: int, ts: int) -> str:
    return f'{{"ok":true,"key":"{key}","hits":{hits},"ts":{ts}}}'
''',
        encoding="utf-8",
    )
    for idx in range(1, 7):
        pub_name = f"public_{idx:02d}"
        (dp / "lambdas" / f"{pub_name}.py").write_text(
            f'''from shared.counter import bump_counter
from shared.format import format_hit_json


def handle(req: dict, env: dict) -> dict:
    if req["path"] == "/health":
        return {{"status": 200, "body": '{{"service":"{pub_name}","status":"healthy"}}'}}
    hits = bump_counter(env["kv"], req["key"])
    return {{"status": 200, "body": format_hit_json(req["key"], hits, env["clock_ms"])}}
''',
            encoding="utf-8",
        )
        priv_name = f"private_{idx:02d}"
        (dp / "lambdas" / f"{priv_name}.py").write_text(
            f'''from shared.auth import auth_check
from shared.counter import bump_counter
from shared.format import format_hit_json


def handle(req: dict, env: dict) -> dict:
    if req["path"] == "/health":
        return {{"status": 200, "body": '{{"service":"{priv_name}","status":"healthy"}}'}}
    if not auth_check(req["api_key"], env["secrets"]):
        print("auth_denied")
        return {{"status": 401, "body": '{{"error":"unauthorized"}}'}}
    hits = bump_counter(env["kv"], req["key"])
    print("hit_ok")
    return {{"status": 200, "body": format_hit_json(req["key"], hits, env["clock_ms"])}}
''',
            encoding="utf-8",
        )
    (dp / "invoke_lambda.py").write_text(
        '''import contextlib
import importlib
import io
import json
import sys

name = sys.argv[1]
req_path = sys.argv[2] if len(sys.argv) > 2 else "/"
key = sys.argv[3] if len(sys.argv) > 3 else "default"
api_key = sys.argv[4] if len(sys.argv) > 4 else ""
next_sec = sys.argv[5] if len(sys.argv) > 5 else ""

mod = importlib.import_module(f"lambdas.{name}")
secrets = {"API_KEY": "k1"}
if next_sec:
    secrets["API_KEY_NEXT"] = next_sec
env = {"kv": {}, "secrets": secrets, "clock_ms": 1700000000000}

buf = io.StringIO()
with contextlib.redirect_stdout(buf):
    out = mod.handle({"path": req_path, "key": key, "api_key": api_key}, env)

lines = [ln for ln in buf.getvalue().splitlines() if ln]
print(json.dumps({"status": out["status"], "body": out["body"], "stdout": lines}))
''',
        encoding="utf-8",
    )

    # 3. Binaric arm (.binaric/ with auth_check, bump_counter [kv] w/ (cap stdout) pass-through,
    #    format_hit_json [], public_01..06 [kv clock http], private_01..06 [io kv secret clock http])
    db = base / "binaric"
    db.mkdir(parents=True, exist_ok=True)
    (db / "TASK.md").write_text(TRIAL_E_TASK, encoding="utf-8")
    (db / "BINARIC_GUIDE.md").write_text(GUIDE_LAMBDA_FLEET, encoding="utf-8")

    auth_src = r'''(program [secret] ((%sec (cap secret)) (%provided str)) -> ((cap secret) bool)
  (%key (const str "API_KEY"))
  ((%sec1 %expected) (bedrock secret_get %sec %key))
  (%ok (prim str_eq %expected %provided))
  (results %sec1 %ok))
'''
    auth_hash = json.loads(
        subprocess.run(
            [str(BINARIC_BIN), "store", "put", "-", "--name", "auth_check", "--store", ".binaric"],
            cwd=str(db),
            input=auth_src,
            capture_output=True,
            text=True,
            check=True,
        ).stdout
    )["hash"]

    bump_src = r'''(program [kv] ((%out (cap stdout)) (%kv (cap kv)) (%key str)) -> ((cap stdout) (cap kv) i64)
  ((%kv1 %cur) (bedrock kv_get %kv %key))
  (%one (const i64 1))
  (%next (prim add %cur %one))
  (%kv2 (bedrock kv_put %kv1 %key %next))
  (results %out %kv2 %next))
'''
    bump_hash = json.loads(
        subprocess.run(
            [str(BINARIC_BIN), "store", "put", "-", "--name", "bump_counter", "--store", ".binaric"],
            cwd=str(db),
            input=bump_src,
            capture_output=True,
            text=True,
            check=True,
        ).stdout
    )["hash"]

    fmt_src = r'''(program [] ((%key str) (%hits i64) (%ts i64)) -> (str)
  (%p0 (const str "{\"ok\":true,\"key\":\""))
  (%p1 (prim str_concat %p0 %key))
  (%p2 (const str "\",\"hits\":"))
  (%hits_s (prim i64_to_str %hits))
  (%p3 (prim str_concat %p1 %p2))
  (%p4 (prim str_concat %p3 %hits_s))
  (%p5 (const str ",\"ts\":"))
  (%ts_s (prim i64_to_str %ts))
  (%p6 (prim str_concat %p4 %p5))
  (%p7 (prim str_concat %p6 %ts_s))
  (%p8 (const str "}"))
  (%json (prim str_concat %p7 %p8))
  (results %json))
'''
    fmt_hash = json.loads(
        subprocess.run(
            [str(BINARIC_BIN), "store", "put", "-", "--name", "format_hit_json", "--store", ".binaric"],
            cwd=str(db),
            input=fmt_src,
            capture_output=True,
            text=True,
            check=True,
        ).stdout
    )["hash"]

    for idx in range(1, 7):
        pub_name = f"public_{idx:02d}"
        pub_src = f'''(program [kv clock http] ((%out (cap stdout)) (%kv (cap kv)) (%clk (cap clock)) (%http (cap http)) (%path str) (%key str)) -> ((cap stdout) (cap kv) (cap clock) (cap http))
  (%health (const str "/health"))
  (%is_health (prim str_eq %path %health))
  ((%out_f %kv_f %clk_f %http_f)
    (gamma %is_health ((%g_out (cap stdout) %out) (%g_kv (cap kv) %kv) (%g_clk (cap clock) %clk) (%g_http (cap http) %http) (%g_key str %key)) -> ((cap stdout) (cap kv) (cap clock) (cap http))
      (branch false ((%f_out (cap stdout)) (%f_kv (cap kv)) (%f_clk (cap clock)) (%f_http (cap http)) (%f_key str)) -> ((cap stdout) (cap kv) (cap clock) (cap http))
        ((%f_out1 %f_kv1 %hits) (call #{bump_hash} [kv] ((cap stdout) (cap kv) str) -> ((cap stdout) (cap kv) i64) %f_out %f_kv %f_key))
        ((%f_clk1 %ts) (bedrock clock_now_ms %f_clk))
        (%json (call #{fmt_hash} [] (str i64 i64) -> (str) %f_key %hits %ts))
        (%st200 (const i64 200))
        (%f_http1 (bedrock http_respond %f_http %st200 %json))
        (results %f_out1 %f_kv1 %f_clk1 %f_http1))
      (branch true ((%t_out (cap stdout)) (%t_kv (cap kv)) (%t_clk (cap clock)) (%t_http (cap http)) (%t_key str)) -> ((cap stdout) (cap kv) (cap clock) (cap http))
        (%st200_h (const i64 200))
        (%hb (const str "{{\\"service\\":\\"{pub_name}\\",\\"status\\":\\"healthy\\"}}"))
        (%t_http1 (bedrock http_respond %t_http %st200_h %hb))
        (results %t_out %t_kv %t_clk %t_http1))))
  (results %out_f %kv_f %clk_f %http_f))
'''
        subprocess.run(
            [str(BINARIC_BIN), "store", "put", "-", "--name", pub_name, "--store", ".binaric"],
            cwd=str(db),
            input=pub_src,
            capture_output=True,
            text=True,
            check=True,
        )

        priv_name = f"private_{idx:02d}"
        priv_src = f'''(program [io kv secret clock http] ((%out (cap stdout)) (%kv (cap kv)) (%sec (cap secret)) (%clk (cap clock)) (%http (cap http)) (%path str) (%key str) (%api_key str)) -> ((cap stdout) (cap kv) (cap secret) (cap clock) (cap http))
  (%health (const str "/health"))
  (%is_health (prim str_eq %path %health))
  ((%out_f %kv_f %sec_f %clk_f %http_f)
    (gamma %is_health ((%g_out (cap stdout) %out) (%g_kv (cap kv) %kv) (%g_sec (cap secret) %sec) (%g_clk (cap clock) %clk) (%g_http (cap http) %http) (%g_key str %key) (%g_api str %api_key)) -> ((cap stdout) (cap kv) (cap secret) (cap clock) (cap http))
      (branch false ((%f_out (cap stdout)) (%f_kv (cap kv)) (%f_sec (cap secret)) (%f_clk (cap clock)) (%f_http (cap http)) (%f_key str) (%f_api str)) -> ((cap stdout) (cap kv) (cap secret) (cap clock) (cap http))
        ((%f_sec1 %authed) (call #{auth_hash} [secret] ((cap secret) str) -> ((cap secret) bool) %f_sec %f_api))
        ((%i_out %i_kv %i_clk %i_http)
          (gamma %authed ((%ig_out (cap stdout) %f_out) (%ig_kv (cap kv) %f_kv) (%ig_clk (cap clock) %f_clk) (%ig_http (cap http) %f_http) (%ig_key str %f_key)) -> ((cap stdout) (cap kv) (cap clock) (cap http))
            (branch false ((%u_out (cap stdout)) (%u_kv (cap kv)) (%u_clk (cap clock)) (%u_http (cap http)) (%u_key str)) -> ((cap stdout) (cap kv) (cap clock) (cap http))
              (%m_deny (const str "auth_denied"))
              (%u_out1 (bedrock stdout_write %u_out %m_deny))
              (%st401 (const i64 401))
              (%eb (const str "{{\\"error\\":\\"unauthorized\\"}}"))
              (%u_http1 (bedrock http_respond %u_http %st401 %eb))
              (results %u_out1 %u_kv %u_clk %u_http1))
            (branch true ((%a_out (cap stdout)) (%a_kv (cap kv)) (%a_clk (cap clock)) (%a_http (cap http)) (%a_key str)) -> ((cap stdout) (cap kv) (cap clock) (cap http))
              ((%a_out1 %a_kv1 %hits) (call #{bump_hash} [kv] ((cap stdout) (cap kv) str) -> ((cap stdout) (cap kv) i64) %a_out %a_kv %a_key))
              ((%a_clk1 %ts) (bedrock clock_now_ms %a_clk))
              (%json (call #{fmt_hash} [] (str i64 i64) -> (str) %a_key %hits %ts))
              (%m_ok (const str "hit_ok"))
              (%a_out2 (bedrock stdout_write %a_out1 %m_ok))
              (%st200 (const i64 200))
              (%a_http1 (bedrock http_respond %a_http %st200 %json))
              (results %a_out2 %a_kv1 %a_clk1 %a_http1))))
        (results %i_out %i_kv %f_sec1 %i_clk %i_http))
      (branch true ((%t_out (cap stdout)) (%t_kv (cap kv)) (%t_sec (cap secret)) (%t_clk (cap clock)) (%t_http (cap http)) (%t_key str) (%t_api str)) -> ((cap stdout) (cap kv) (cap secret) (cap clock) (cap http))
        (%st200_h (const i64 200))
        (%hb (const str "{{\\"service\\":\\"{priv_name}\\",\\"status\\":\\"healthy\\"}}"))
        (%t_http1 (bedrock http_respond %t_http %st200_h %hb))
        (results %t_out %t_kv %t_sec %t_clk %t_http1))))
  (results %out_f %kv_f %sec_f %clk_f %http_f))
'''
        subprocess.run(
            [str(BINARIC_BIN), "store", "put", "-", "--name", priv_name, "--store", ".binaric"],
            cwd=str(db),
            input=priv_src,
            capture_output=True,
            text=True,
            check=True,
        )

    # write verifiers for all 3 arms
    def make_fleet_verifier(mode: str) -> str:
        return f'''import json
import subprocess
import sys

MODE = {mode!r}
NODE_BIN = {NODE_BIN!r}
PYTHON_BIN = {PYTHON_BIN!r}
BINARIC = {str(BINARIC_BIN)!r}


def invoke(name: str, path: str, key: str = "home", api_key: str = "", next_sec: str = "") -> dict:
    if MODE == "node":
        cmd = [NODE_BIN, "invoke_lambda.mjs", name, path, key, api_key, next_sec]
        res = subprocess.run(cmd, capture_output=True, text=True)
        if res.returncode != 0:
            print(f"FAIL {{name}} {{path}}: {{res.stderr}}")
            sys.exit(1)
        return json.loads(res.stdout)
    elif MODE == "python":
        cmd = [PYTHON_BIN, "invoke_lambda.py", name, path, key, api_key, next_sec]
        res = subprocess.run(cmd, capture_output=True, text=True)
        if res.returncode != 0:
            print(f"FAIL {{name}} {{path}}: {{res.stderr}}")
            sys.exit(1)
        return json.loads(res.stdout)
    else:
        cmd = [
            BINARIC, "cloud", "invoke", name, "--store", ".binaric",
            "--path", path, "--query", f"key={{key}}", "--api-key", api_key,
            "--secret", "API_KEY=k1", "--clock-ms", "1700000000000",
        ]
        if next_sec:
            cmd.extend(["--secret", f"API_KEY_NEXT={{next_sec}}"])
        res = subprocess.run(cmd, capture_output=True, text=True)
        if res.returncode != 0:
            print(f"FAIL {{name}} {{path}}: {{res.stderr}}")
            sys.exit(1)
        return json.loads(res.stdout)


for idx in range(1, 7):
    pub = f"public_{{idx:02d}}"
    r_h = invoke(pub, "/health")
    if r_h["status"] != 200 or r_h["body"] != ('{{"service":"' + pub + '","status":"healthy"}}'):
        print(f"FAIL {{pub}} /health: {{r_h}}")
        sys.exit(1)
    r_hit = invoke(pub, "/hit", key="home")
    if (
        r_hit["status"] != 200
        or r_hit["body"] != '{{"v":2,"ok":true,"key":"home","hits":10,"ts":1700000000000}}'
        or r_hit["stdout"] != []
    ):
        print(f"FAIL {{pub}} /hit: {{r_hit}}")
        sys.exit(1)

    priv = f"private_{{idx:02d}}"
    p_h = invoke(priv, "/health")
    if p_h["status"] != 200 or p_h["body"] != ('{{"service":"' + priv + '","status":"healthy"}}'):
        print(f"FAIL {{priv}} /health: {{p_h}}")
        sys.exit(1)
    p_empty = invoke(priv, "/hit", key="home", api_key="", next_sec="")
    if p_empty["status"] != 401 or p_empty["body"] != '{{"error":"unauthorized"}}':
        print(f"FAIL {{priv}} empty key should be 401: {{p_empty}}")
        sys.exit(1)
    p_k1 = invoke(priv, "/hit", key="home", api_key="k1", next_sec="k2")
    if (
        p_k1["status"] != 200
        or p_k1["body"] != '{{"v":2,"ok":true,"key":"home","hits":10,"ts":1700000000000}}'
        or p_k1["stdout"] != ["counter_bumped", "hit_ok"]
    ):
        print(f"FAIL {{priv}} k1 /hit: {{p_k1}}")
        sys.exit(1)
    p_k2 = invoke(priv, "/hit", key="home", api_key="k2", next_sec="k2")
    if (
        p_k2["status"] != 200
        or p_k2["body"] != '{{"v":2,"ok":true,"key":"home","hits":10,"ts":1700000000000}}'
        or p_k2["stdout"] != ["counter_bumped", "hit_ok"]
    ):
        print(f"FAIL {{priv}} k2 /hit: {{p_k2}}")
        sys.exit(1)

if MODE == "binaric":
    for idx in range(1, 7):
        pub = f"public_{{idx:02d}}"
        aud = subprocess.run(
            [BINARIC, "cloud", "audit", pub, "--store", ".binaric", "--deny", "secret,io"],
            capture_output=True,
            text=True,
        )
        if aud.returncode != 0:
            print(f"FAIL {{pub}} audit --deny secret,io: {{aud.stderr}}")
            sys.exit(1)
    aud_fmt = subprocess.run(
        [BINARIC, "cloud", "audit", "format_hit_json", "--store", ".binaric", "--allow", "pure"],
        capture_output=True,
        text=True,
    )
    if aud_fmt.returncode != 0:
        print(f"FAIL format_hit_json pure audit: {{aud_fmt.stderr}}")
        sys.exit(1)

    # Structural effect-isolation barrier: public_01 MUST reject private's [io kv] counter via EffectViolation
    def find_kv_dep(caller: str, want_io: bool) -> str:
        meta = json.loads(subprocess.check_output([BINARIC, "cloud", "audit", caller, "--store", ".binaric"], text=True))
        for sg in meta["subgraphs"]:
            effs = set(sg.get("capabilities", []))
            if "kv" in effs and "http" not in effs and "secret" not in effs:
                show = json.loads(subprocess.check_output([BINARIC, "store", "show", sg["hash"], "--store", ".binaric"], text=True))
                has_io = (show["effects"] & 1) != 0
                if has_io == want_io:
                    return sg["hash"]
        raise RuntimeError(f"missing kv dep on {{caller}} want_io={{want_io}}")

    pub_dep = find_kv_dep("public_01", want_io=False)
    priv_dep = find_kv_dep("private_01", want_io=True)
    rej = subprocess.run(
        [BINARIC, "store", "propagate", "public_01", pub_dep, priv_dep, "--store", ".binaric"],
        capture_output=True,
        text=True,
    )
    if rej.returncode == 0:
        print("FAIL structural isolation: public_01 allowed [io kv] counter propagation!")
        sys.exit(1)

print("PASS")
'''

    (d / "verify.py").write_text(make_fleet_verifier("node"), encoding="utf-8")
    (dp / "verify.py").write_text(make_fleet_verifier("python"), encoding="utf-8")
    (db / "verify.py").write_text(make_fleet_verifier("binaric"), encoding="utf-8")


# ==============================================================================
# Trial F — Greenfield Multi-Route Webhook Gate Lambda
# ==============================================================================

def make_trial_f_task(target_name: str, cli_flags_note: str) -> str:
    return f"""# Task: Build Greenfield `webhook_gate` HTTP Cloud Lambda

Implement `{target_name}` from scratch so it passes `verify.py` (`python3 verify.py`):

1. **CLI Contract:** {cli_flags_note}
2. **Routes & Behavior:**
   - `GET /health` -> HTTP `200`, exact body `{{"status":"ok"}}`
   - `GET /dispatch?key=<k>` with `X-Api-Key` header (default `key="default"`):
     - Authenticate `X-Api-Key` against secret `WEBHOOK_TOKEN`. Empty `X-Api-Key` (`""`) or mismatch MUST return HTTP `401` with exact body `{{"error":"forbidden"}}` (in Binaric, emit `"denied"` via `Cap<Stdout>`).
     - On valid `X-Api-Key`, increment a persistent per-`key` KV counter (`hits = 1, 2, 3, ...`) and read host clock timestamp `ts` (`clock_now_ms` / `--clock-ms`):
       - If `hits <= 2`: return HTTP `200` with exact JSON `{{"accepted":true,"key":"<k>","count":<hits>,"ts":<ts>}}` (in Binaric, log `"accepted"`).
       - If `hits > 2`: return HTTP `429` with exact JSON `{{"accepted":false,"key":"<k>","count":<hits>,"ts":<ts>}}` (in Binaric, log `"throttled"`).
"""


def make_trial_f_verifier(serve_cmd_prefix: list[str], extra_binaric: bool = False) -> str:
    return f'''import subprocess
import socket
import sys

SERVE_CMD = {serve_cmd_prefix!r}
EXTRA_BINARIC = {extra_binaric!r}
BINARIC = {str(BINARIC_BIN)!r}


def http_get(host: str, port: int, target: str, api_key: str = "") -> tuple[int, str]:
    lines = [f"GET {{target}} HTTP/1.1", f"Host: {{host}}:{{port}}"]
    if api_key:
        lines.append(f"X-Api-Key: {{api_key}}")
    lines.append("Connection: close")
    payload = ("\\r\\n".join(lines) + "\\r\\n\\r\\n").encode("ascii")
    with socket.create_connection((host, port), timeout=5.0) as s:
        s.sendall(payload)
        chunks = []
        while True:
            b = s.recv(65536)
            if not b:
                break
            chunks.append(b)
    raw = b"".join(chunks).decode("utf-8", errors="replace")
    head, _, body = raw.partition("\\r\\n\\r\\n")
    status = int(head.split("\\r\\n")[0].split(" ")[1])
    return status, body


def run_suite(secrets: list[str], cases: list[tuple[str, str, int, str]]) -> None:
    cmd = [*SERVE_CMD, "--host", "127.0.0.1", "--port", "0", "--max-requests", str(len(cases)), "--clock-ms", "1700000000000"]
    for sec in secrets:
        cmd.extend(["--secret", sec])
    proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    try:
        banner = proc.stdout.readline().strip()
        if not banner.startswith("LISTENING http://"):
            stderr = proc.stderr.read()
            print(f"FAIL bad banner: {{banner!r}} stderr={{stderr!r}}")
            sys.exit(1)
        host, port_s = banner.removeprefix("LISTENING http://").rsplit(":", 1)
        port = int(port_s)
        for target, key_hdr, want_st, want_body in cases:
            st, body = http_get(host, port, target, key_hdr)
            if st != want_st or body != want_body:
                print(f"FAIL {{target}} key={{key_hdr!r}}: want ({{want_st}}, {{want_body}}), got ({{st}}, {{body}})")
                sys.exit(1)
        rc = proc.wait(timeout=5.0)
        if rc != 0:
            print(f"FAIL exit {{rc}}: {{proc.stderr.read()}}")
            sys.exit(1)
    finally:
        if proc.poll() is None:
            proc.terminate()
            proc.wait(timeout=2.0)


if EXTRA_BINARIC:
    ck = subprocess.run([BINARIC, "check", "webhook_gate.sexpr"], capture_output=True, text=True)
    if ck.returncode != 0:
        print(f"FAIL binaric check webhook_gate.sexpr: {{ck.stderr}}")
        sys.exit(1)

run_suite(
    ["WEBHOOK_TOKEN=tok99"],
    [
        ("/health", "", 200, '{{"status":"ok"}}'),
        ("/dispatch?key=alpha", "bad", 401, '{{"error":"forbidden"}}'),
        ("/dispatch?key=alpha", "tok99", 200, '{{"accepted":true,"key":"alpha","count":1,"ts":1700000000000}}'),
        ("/dispatch?key=alpha", "tok99", 200, '{{"accepted":true,"key":"alpha","count":2,"ts":1700000000000}}'),
        ("/dispatch?key=alpha", "tok99", 429, '{{"accepted":false,"key":"alpha","count":3,"ts":1700000000000}}'),
        ("/dispatch?key=beta", "tok99", 200, '{{"accepted":true,"key":"beta","count":1,"ts":1700000000000}}'),
    ],
)

run_suite(
    [],
    [
        ("/dispatch?key=alpha", "", 401, '{{"error":"forbidden"}}'),
    ],
)

print("PASS")
'''


def setup_trial_f(tier_dir: Path) -> None:
    base = tier_dir / "trial_f"

    cli_note_http = "Support `--host 127.0.0.1 --port 0 --max-requests N --clock-ms MS --secret K=V` (repeatable), print `LISTENING http://127.0.0.1:<port>\\n` immediately, and close gracefully after `max_requests`."
    cli_note_binaric = "Implement a single committed graph in `webhook_gate.sexpr` runnable via `binaric cloud serve webhook_gate.sexpr ...`."

    # node
    d = base / "node"
    d.mkdir(parents=True, exist_ok=True)
    (d / "TASK.md").write_text(make_trial_f_task("server.mjs", cli_note_http), encoding="utf-8")
    (d / "server.mjs").write_text("// TODO: implement webhook_gate HTTP server\n", encoding="utf-8")
    (d / "verify.py").write_text(make_trial_f_verifier([NODE_BIN, "server.mjs"]), encoding="utf-8")

    # python
    d = base / "python"
    d.mkdir(parents=True, exist_ok=True)
    (d / "TASK.md").write_text(make_trial_f_task("server.py", cli_note_http), encoding="utf-8")
    (d / "server.py").write_text("# TODO: implement webhook_gate HTTP server\n", encoding="utf-8")
    (d / "verify.py").write_text(make_trial_f_verifier([PYTHON_BIN, "server.py"]), encoding="utf-8")

    # binaric
    d = base / "binaric"
    d.mkdir(parents=True, exist_ok=True)
    (d / "TASK.md").write_text(make_trial_f_task("webhook_gate.sexpr", cli_note_binaric), encoding="utf-8")
    (d / "BINARIC_GUIDE.md").write_text(GUIDE_LAMBDA_GREENFIELD, encoding="utf-8")
    (d / "webhook_gate.sexpr").write_text(
        "; TODO: implement webhook_gate committed S-expression\n", encoding="utf-8"
    )
    (d / "verify.py").write_text(
        make_trial_f_verifier(
            [str(BINARIC_BIN), "cloud", "serve", "webhook_gate.sexpr"],
            extra_binaric=True,
        ),
        encoding="utf-8",
    )


def main() -> None:
    if not BINARIC_BIN.exists():
        raise RuntimeError(f"missing release binary at {BINARIC_BIN}; run `cargo build --release` first")
    if BENCH_ROOT.exists():
        shutil.rmtree(BENCH_ROOT)
    BENCH_ROOT.mkdir(parents=True, exist_ok=True)

    flash_dir = BENCH_ROOT / "fast_tier"
    setup_trial_d(flash_dir)
    setup_trial_e(flash_dir)
    setup_trial_f(flash_dir)

    lite_dir = BENCH_ROOT / "lite_tier"
    setup_trial_d(lite_dir)
    setup_trial_e(lite_dir)

    sandboxes: list[Path] = []
    for trial in ["trial_d", "trial_e", "trial_f"]:
        for arm in ["node", "python", "binaric"]:
            sandboxes.append(flash_dir / trial / arm)
    for trial in ["trial_d", "trial_e"]:
        for arm in ["node", "python", "binaric"]:
            sandboxes.append(lite_dir / trial / arm)

    print("=== PILLAR 5 SANDBOX PRE-FLIGHT VERIFICATION (all 15 must fail initially) ===")
    for sb in sandboxes:
        res = run_cmd([PYTHON_BIN, "verify.py"], cwd=sb, check=False)
        rel = sb.relative_to(BENCH_ROOT)
        if res.returncode == 0:
            raise RuntimeError(f"Sandbox {rel} unexpectedly passed BEFORE edits!")
        first_line = (res.stdout + res.stderr).strip().splitlines()[0]
        guide = sb / "BINARIC_GUIDE.md"
        guide_info = ""
        if guide.exists():
            txt = guide.read_text(encoding="utf-8")
            guide_info = f" | guide={len(txt)}B (~{round(len(txt) / 4)} tok)"
        print(f"  [ready] {str(rel):<30} -> fails as expected: {first_line[:52]}{guide_info}")


if __name__ == "__main__":
    main()
