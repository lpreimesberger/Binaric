#!/usr/bin/env python3
"""
Pillar 4: Project Binaric v0.3 Live HTTP Cloud Function / Lambda Benchmark.

Compares the identical 4-route authenticated KV-counter Lambda across:
  - Binaric HTTP Micro-Runner (`binaric cloud serve --engine birc`)
  - Binaric HTTP Micro-Runner (`binaric cloud serve --engine interp`)
  - Binaric LLVM 18 Native ELF (`binaric compile api_handler`)
  - Node.js v22 (`http.createServer` + oneshot CLI)
  - Python 3.12 (`http.server.HTTPServer` + oneshot CLI, direct CPython binary)

Measures:
  1. HTTP server cold-boot latency (process spawn -> first HTTP 200 OK body)
  2. Warm HTTP/1.1 request latency & throughput + in-process `X-Binaric-Exec-Us`
  3. Single-shot invocation cold-start latency (`api_handler /hit`)
  4. Deployable payload bytes & live HTTP server Peak RSS (KB)
  5. Transitive CBOM attestation & capability policy enforcement

Strict HTTP status + body equivalence is asserted before timing.
"""

from __future__ import annotations

import json
import os
import platform
import re
import shutil
import socket
import statistics
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent
BINARIC_BIN = REPO_ROOT / "target" / "release" / "binaric"
PYTHON_BIN = os.path.realpath(sys.executable)
NODE_BIN = os.path.realpath(shutil.which("node") or "node")
TMP_DIR = Path("/tmp/binaric-lambda-bench")
OUT_JSON = Path(__file__).resolve().parent / "results" / "lambda.json"
FIXED_CLOCK_MS = 1_700_000_000_000
API_SECRET = "s3cr3t"


def run_cmd(
    cmd: list[str], cwd: Path | None = None, env: dict[str, str] | None = None
) -> subprocess.CompletedProcess[str]:
    merged_env = os.environ.copy()
    if env:
        merged_env.update(env)
    res = subprocess.run(
        cmd,
        cwd=str(cwd) if cwd else None,
        env=merged_env,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        check=False,
    )
    if res.returncode != 0:
        raise RuntimeError(
            f"command failed ({res.returncode}): {' '.join(cmd)}\nstdout:\n{res.stdout}\nstderr:\n{res.stderr}"
        )
    return res


def stats_ms(samples_ns: list[int]) -> dict[str, float]:
    ms = sorted(s / 1_000_000.0 for s in samples_ns)
    n = len(ms)
    p95_idx = min(n - 1, max(0, int(round(0.95 * (n - 1)))))
    return {
        "runs": n,
        "min_ms": round(ms[0], 3),
        "median_ms": round(statistics.median(ms), 3),
        "mean_ms": round(statistics.mean(ms), 3),
        "p95_ms": round(ms[p95_idx], 3),
        "max_ms": round(ms[-1], 3),
    }


def stats_us(samples_us: list[int]) -> dict[str, float | int]:
    vals = sorted(samples_us)
    n = len(vals)
    p95_idx = min(n - 1, max(0, int(round(0.95 * (n - 1)))))
    return {
        "runs": n,
        "min_us": vals[0],
        "median_us": round(float(statistics.median(vals)), 2),
        "mean_us": round(float(statistics.mean(vals)), 2),
        "p95_us": vals[p95_idx],
        "max_us": vals[-1],
    }


def http_get(
    host: str,
    port: int,
    target: str,
    api_key: str = "",
    timeout: float = 5.0,
) -> tuple[int, dict[str, str], str]:
    req_lines = [
        f"GET {target} HTTP/1.1",
        f"Host: {host}:{port}",
    ]
    if api_key:
        req_lines.append(f"X-Api-Key: {api_key}")
    req_lines.append("Connection: close")
    payload = ("\r\n".join(req_lines) + "\r\n\r\n").encode("ascii")

    with socket.create_connection((host, port), timeout=timeout) as sock:
        sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        sock.settimeout(timeout)
        sock.sendall(payload)
        chunks: list[bytes] = []
        while True:
            buf = sock.recv(65536)
            if not buf:
                break
            chunks.append(buf)

    raw = b"".join(chunks).decode("utf-8", errors="replace")
    head, _, body = raw.partition("\r\n\r\n")
    head_lines = head.split("\r\n")
    status_parts = head_lines[0].split(" ", 2)
    status = int(status_parts[1])
    headers: dict[str, str] = {}
    for line in head_lines[1:]:
        if ":" in line:
            k, v = line.split(":", 1)
            headers[k.strip().lower()] = v.strip()
    return status, headers, body


def parse_listening_banner(line: str) -> tuple[str, int]:
    line = line.strip()
    prefix = "LISTENING http://"
    if not line.startswith(prefix):
        raise RuntimeError(f"unexpected LISTENING banner: {line!r}")
    host_port = line[len(prefix) :]
    host, port_s = host_port.rsplit(":", 1)
    return host, int(port_s)


def stop_process(proc: subprocess.Popen[str]) -> None:
    if proc.poll() is not None:
        return
    try:
        proc.terminate()
        proc.wait(timeout=2.0)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.wait(timeout=2.0)


NODE_SERVER_JS = r'''import http from "node:http";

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
  } else if (apiKey !== (secrets.get("API_KEY") || "")) {
    status = 401;
    body = '{"error":"unauthorized"}';
  } else {
    const hits = (kvStore.get(key) || 0) + 1;
    kvStore.set(key, hits);
    const ts = fixedClockMs !== null ? fixedClockMs : Date.now();
    status = 200;
    body = `{"ok":true,"key":"${key}","hits":${hits},"ts":${ts}}`;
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

NODE_ONESHOT_JS = r'''const [path = "/", key = "default", apiKey = ""] = process.argv.slice(2);
const expected = process.env.BINARIC_SECRET_API_KEY || "";
const clockEnv = process.env.BINARIC_CLOCK_MS || "";
const ts = clockEnv ? Number(clockEnv) : Date.now();

if (path === "/health") {
  process.stdout.write('HTTP 200\n{"status":"healthy"}\n');
} else if (apiKey !== expected) {
  process.stdout.write('auth_denied\nHTTP 401\n{"error":"unauthorized"}\n');
} else {
  const hits = 1;
  process.stdout.write(`hit_ok\nHTTP 200\n{"ok":true,"key":"${key}","hits":${hits},"ts":${ts}}\n`);
}
'''

PYTHON_SERVER_PY = r'''import argparse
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

    secrets = {}
    for item in args.secret:
        if "=" in item:
            k, v = item.split("=", 1)
            secrets[k] = v

    kv_store: dict[str, int] = {}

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
            elif api_key != secrets.get("API_KEY", ""):
                status = 401
                body = '{"error":"unauthorized"}'
            else:
                hits = kv_store.get(key, 0) + 1
                kv_store[key] = hits
                ts = args.clock_ms if args.clock_ms is not None else int(time.time() * 1000)
                status = 200
                body = f'{{"ok":true,"key":"{key}","hits":{hits},"ts":{ts}}}'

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

PYTHON_ONESHOT_PY = r'''import os
import sys
import time


def main() -> None:
    path = sys.argv[1] if len(sys.argv) > 1 else "/"
    key = sys.argv[2] if len(sys.argv) > 2 else "default"
    api_key = sys.argv[3] if len(sys.argv) > 3 else ""

    expected = os.environ.get("BINARIC_SECRET_API_KEY", "")
    clock_env = os.environ.get("BINARIC_CLOCK_MS", "")
    ts = int(clock_env) if clock_env else int(time.time() * 1000)

    if path == "/health":
        sys.stdout.write('HTTP 200\n{"status":"healthy"}\n')
    elif api_key != expected:
        sys.stdout.write('auth_denied\nHTTP 401\n{"error":"unauthorized"}\n')
    else:
        hits = 1
        sys.stdout.write(f'hit_ok\nHTTP 200\n{{"ok":true,"key":"{key}","hits":{hits},"ts":{ts}}}\n')


if __name__ == "__main__":
    main()
'''


def setup_artifacts() -> dict[str, Any]:
    if TMP_DIR.exists():
        shutil.rmtree(TMP_DIR)
    TMP_DIR.mkdir(parents=True, exist_ok=True)
    OUT_JSON.parent.mkdir(parents=True, exist_ok=True)

    store_dir = TMP_DIR / "store"
    init_out = json.loads(
        run_cmd([str(BINARIC_BIN), "cloud", "init-demo", "--store", str(store_dir)]).stdout
    )
    audit_api = json.loads(
        run_cmd(
            [str(BINARIC_BIN), "cloud", "audit", "api_handler", "--store", str(store_dir)]
        ).stdout
    )
    audit_pure = json.loads(
        run_cmd(
            [
                str(BINARIC_BIN),
                "cloud",
                "audit",
                "format_hit_json",
                "--store",
                str(store_dir),
                "--allow",
                "pure",
            ]
        ).stdout
    )
    deny_res = subprocess.run(
        [
            str(BINARIC_BIN),
            "cloud",
            "audit",
            "api_handler",
            "--store",
            str(store_dir),
            "--deny",
            "secret",
        ],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        check=False,
    )
    if deny_res.returncode == 0 or "CBOM policy violation" not in deny_res.stderr:
        raise RuntimeError(
            f"expected api_handler --deny secret rejection, got rc={deny_res.returncode} stderr={deny_res.stderr!r}"
        )

    elf_path = TMP_DIR / "api_handler_elf"
    compile_rep = json.loads(
        run_cmd(
            [
                str(BINARIC_BIN),
                "compile",
                "api_handler",
                "-o",
                str(elf_path),
                "--store",
                str(store_dir),
            ]
        ).stdout
    )
    elf_stripped = TMP_DIR / "api_handler_elf_stripped"
    run_cmd(["strip", "-o", str(elf_stripped), str(elf_path)])

    node_server = TMP_DIR / "server.mjs"
    node_server.write_text(NODE_SERVER_JS, encoding="utf-8")
    node_oneshot = TMP_DIR / "oneshot.mjs"
    node_oneshot.write_text(NODE_ONESHOT_JS, encoding="utf-8")

    py_server = TMP_DIR / "server.py"
    py_server.write_text(PYTHON_SERVER_PY, encoding="utf-8")
    py_oneshot = TMP_DIR / "oneshot.py"
    py_oneshot.write_text(PYTHON_ONESHOT_PY, encoding="utf-8")

    return {
        "store_dir": store_dir,
        "init_out": init_out,
        "audit_api": audit_api,
        "audit_pure": audit_pure,
        "deny_secret_stderr": deny_res.stderr.strip(),
        "elf_path": elf_path,
        "elf_stripped": elf_stripped,
        "compile_rep": compile_rep,
        "node_server": node_server,
        "node_oneshot": node_oneshot,
        "py_server": py_server,
        "py_oneshot": py_oneshot,
    }


def make_server_cmd(rt_name: str, artifacts: dict[str, Any], max_requests: int) -> list[str]:
    common = [
        "--host",
        "127.0.0.1",
        "--port",
        "0",
        "--max-requests",
        str(max_requests),
        "--secret",
        f"API_KEY={API_SECRET}",
        "--clock-ms",
        str(FIXED_CLOCK_MS),
    ]
    if rt_name == "binaric_serve_birc":
        return [
            str(BINARIC_BIN),
            "cloud",
            "serve",
            "api_handler",
            "--store",
            str(artifacts["store_dir"]),
            "--engine",
            "birc",
            *common,
        ]
    if rt_name == "binaric_serve_interp":
        return [
            str(BINARIC_BIN),
            "cloud",
            "serve",
            "api_handler",
            "--store",
            str(artifacts["store_dir"]),
            "--engine",
            "interp",
            *common,
        ]
    if rt_name == "node_http":
        return [NODE_BIN, str(artifacts["node_server"]), *common]
    if rt_name == "python_http":
        return [PYTHON_BIN, str(artifacts["py_server"]), *common]
    raise ValueError(f"unknown server runtime: {rt_name}")


def verify_equivalence(artifacts: dict[str, Any]) -> None:
    expected_http = [
        ("/health", "", 200, '{"status":"healthy"}'),
        ("/hit?key=home", "wrong", 401, '{"error":"unauthorized"}'),
        ("/hit?key=home", API_SECRET, 200, f'{{"ok":true,"key":"home","hits":1,"ts":{FIXED_CLOCK_MS}}}'),
        ("/hit?key=home", API_SECRET, 200, f'{{"ok":true,"key":"home","hits":2,"ts":{FIXED_CLOCK_MS}}}'),
    ]

    for rt in ["binaric_serve_birc", "binaric_serve_interp", "node_http", "python_http"]:
        cmd = make_server_cmd(rt, artifacts, max_requests=4)
        proc = subprocess.Popen(
            cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True
        )
        try:
            assert proc.stdout is not None
            banner = proc.stdout.readline()
            host, port = parse_listening_banner(banner)
            for path, key_hdr, exp_status, exp_body in expected_http:
                st, hdrs, body = http_get(host, port, path, api_key=key_hdr)
                if st != exp_status or body != exp_body:
                    raise RuntimeError(
                        f"HTTP equivalence mismatch on {rt} {path}: got ({st}, {body!r}), expected ({exp_status}, {exp_body!r})"
                    )
                if rt.startswith("binaric_serve") and "x-binaric-exec-us" not in hdrs:
                    raise RuntimeError(f"missing X-Binaric-Exec-Us on {rt}: {hdrs}")
            rc = proc.wait(timeout=5.0)
            if rc != 0:
                stderr = proc.stderr.read() if proc.stderr else ""
                raise RuntimeError(f"{rt} exited with {rc}: {stderr}")
        finally:
            stop_process(proc)

    oneshot_env = {
        "BINARIC_SECRET_API_KEY": API_SECRET,
        "BINARIC_CLOCK_MS": str(FIXED_CLOCK_MS),
    }
    oneshot_cmds = {
        "binaric_llvm_elf": [str(artifacts["elf_path"])],
        "node_oneshot": [NODE_BIN, str(artifacts["node_oneshot"])],
        "python_oneshot": [PYTHON_BIN, str(artifacts["py_oneshot"])],
    }
    for vector in [("/health", "home", ""), ("/hit", "home", "wrong"), ("/hit", "home", API_SECRET)]:
        outputs = {}
        for name, base_cmd in oneshot_cmds.items():
            outputs[name] = run_cmd([*base_cmd, *vector], env=oneshot_env).stdout.rstrip("\n")
        unique = set(outputs.values())
        if len(unique) != 1:
            raise RuntimeError(f"oneshot equivalence mismatch on {vector}: {outputs}")


def bench_server_cold_boot(rt_name: str, artifacts: dict[str, Any], warmup: int, runs: int) -> dict[str, float]:
    cmd = make_server_cmd(rt_name, artifacts, max_requests=1)
    samples: list[int] = []
    for i in range(warmup + runs):
        t0 = time.perf_counter_ns()
        proc = subprocess.Popen(
            cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True
        )
        try:
            assert proc.stdout is not None
            banner = proc.stdout.readline()
            host, port = parse_listening_banner(banner)
            st, _, body = http_get(host, port, "/health")
            t1 = time.perf_counter_ns()
            if st != 200 or body != '{"status":"healthy"}':
                raise RuntimeError(f"unexpected cold-boot response from {rt_name}: {st} {body!r}")
            rc = proc.wait(timeout=5.0)
            if rc != 0:
                stderr = proc.stderr.read() if proc.stderr else ""
                raise RuntimeError(f"cold-boot server {rt_name} exited {rc}: {stderr}")
        finally:
            stop_process(proc)
        if i >= warmup:
            samples.append(t1 - t0)
    return stats_ms(samples)


def bench_warm_http(
    rt_name: str, artifacts: dict[str, Any], warmup: int, runs: int
) -> dict[str, Any]:
    total = warmup + runs
    cmd = make_server_cmd(rt_name, artifacts, max_requests=total)
    proc = subprocess.Popen(
        cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True
    )
    lat_ns: list[int] = []
    exec_us_list: list[int] = []
    routes = [
        ("/health", ""),
        ("/hit?key=home", "wrong"),
        ("/hit?key=home", API_SECRET),
    ]
    try:
        assert proc.stdout is not None
        banner = proc.stdout.readline()
        host, port = parse_listening_banner(banner)

        for i in range(warmup):
            target, key_hdr = routes[i % len(routes)]
            st, _, _ = http_get(host, port, target, api_key=key_hdr)
            if st not in (200, 401):
                raise RuntimeError(f"unexpected status during warmup: {st}")

        t_wall0 = time.perf_counter_ns()
        for i in range(runs):
            target, key_hdr = routes[i % len(routes)]
            t0 = time.perf_counter_ns()
            st, hdrs, _ = http_get(host, port, target, api_key=key_hdr)
            t1 = time.perf_counter_ns()
            if st not in (200, 401):
                raise RuntimeError(f"unexpected status during warm run: {st}")
            lat_ns.append(t1 - t0)
            if "x-binaric-exec-us" in hdrs:
                exec_us_list.append(int(hdrs["x-binaric-exec-us"]))
        t_wall1 = time.perf_counter_ns()

        rc = proc.wait(timeout=5.0)
        if rc != 0:
            stderr = proc.stderr.read() if proc.stderr else ""
            raise RuntimeError(f"warm server {rt_name} exited {rc}: {stderr}")
    finally:
        stop_process(proc)

    elapsed_s = max(1e-9, (t_wall1 - t_wall0) / 1e9)
    out: dict[str, Any] = {
        **stats_ms(lat_ns),
        "req_per_sec": round(runs / elapsed_s, 1),
    }
    if exec_us_list:
        out["in_process_exec_us"] = stats_us(exec_us_list)
    return out


def time_oneshot(cmd: list[str], env: dict[str, str], warmup: int, runs: int) -> dict[str, float]:
    merged_env = os.environ.copy()
    merged_env.update(env)
    for _ in range(warmup):
        run_cmd(cmd, env=env)
    samples: list[int] = []
    for _ in range(runs):
        t0 = time.perf_counter_ns()
        res = subprocess.run(
            cmd,
            env=merged_env,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
            text=True,
            check=False,
        )
        t1 = time.perf_counter_ns()
        if res.returncode != 0:
            raise RuntimeError(f"oneshot command failed ({res.returncode}): {cmd}\n{res.stderr}")
        samples.append(t1 - t0)
    return stats_ms(samples)


def measure_server_peak_rss_kb(rt_name: str, artifacts: dict[str, Any], runs: int = 5) -> dict[str, int]:
    time_bin = shutil.which("/usr/bin/time") or shutil.which("time")
    if not time_bin or not Path(time_bin).exists():
        return {"error": -1}
    cmd = make_server_cmd(rt_name, artifacts, max_requests=10)
    rss_values: list[int] = []
    for _ in range(runs):
        proc = subprocess.Popen(
            [time_bin, "-v", *cmd],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        try:
            assert proc.stdout is not None
            banner = proc.stdout.readline()
            host, port = parse_listening_banner(banner)
            for idx in range(10):
                if idx == 0:
                    http_get(host, port, "/health")
                else:
                    http_get(host, port, "/hit?key=home", api_key=API_SECRET)
            rc = proc.wait(timeout=10.0)
            stderr = proc.stderr.read() if proc.stderr else ""
            if rc != 0:
                raise RuntimeError(f"/usr/bin/time failed on {rt_name} ({rc}): {stderr}")
            m = re.search(r"Maximum resident set size \(kbytes\):\s*(\d+)", stderr)
            if not m:
                raise RuntimeError(f"could not parse RSS from:\n{stderr}")
            rss_values.append(int(m.group(1)))
        finally:
            stop_process(proc)

    return {
        "runs": runs,
        "median_kb": int(statistics.median(rss_values)),
        "min_kb": min(rss_values),
        "max_kb": max(rss_values),
    }


def main() -> None:
    if not BINARIC_BIN.exists():
        raise RuntimeError(f"missing release binary at {BINARIC_BIN}; run `cargo build --release` first")

    artifacts = setup_artifacts()
    try:
        verify_equivalence(artifacts)

        cold_boot = {
            rt: bench_server_cold_boot(rt, artifacts, warmup=2, runs=10)
            for rt in ["binaric_serve_birc", "binaric_serve_interp", "node_http", "python_http"]
        }

        warm_http = {
            rt: bench_warm_http(rt, artifacts, warmup=20, runs=200)
            for rt in ["binaric_serve_birc", "binaric_serve_interp", "node_http", "python_http"]
        }

        oneshot_env = {
            "BINARIC_SECRET_API_KEY": API_SECRET,
            "BINARIC_CLOCK_MS": str(FIXED_CLOCK_MS),
        }
        oneshot_cold_start = {
            "binaric_llvm_elf": time_oneshot(
                [str(artifacts["elf_path"]), "/hit", "home", API_SECRET], oneshot_env, warmup=3, runs=20
            ),
            "node_oneshot": time_oneshot(
                [NODE_BIN, str(artifacts["node_oneshot"]), "/hit", "home", API_SECRET],
                oneshot_env,
                warmup=3,
                runs=20,
            ),
            "python_oneshot": time_oneshot(
                [PYTHON_BIN, str(artifacts["py_oneshot"]), "/hit", "home", API_SECRET],
                oneshot_env,
                warmup=3,
                runs=20,
            ),
        }

        peak_rss_kb = {
            rt: measure_server_peak_rss_kb(rt, artifacts, runs=5)
            for rt in ["binaric_serve_birc", "binaric_serve_interp", "node_http", "python_http"]
        }

        audit_api = artifacts["audit_api"]
        audit_pure = artifacts["audit_pure"]
        payload_sizes_bytes = {
            "birc_total_exec_bytes": audit_api["total_birc_exec_bytes"],
            "birc_subgraphs": [
                {
                    "name": s.get("name"),
                    "birc_exec_bytes": s["birc_exec_bytes"],
                    "capabilities": s["capabilities"],
                }
                for s in audit_api["subgraphs"]
            ],
            "binaric_elf": artifacts["elf_path"].stat().st_size,
            "binaric_elf_stripped": artifacts["elf_stripped"].stat().st_size,
            "node_server_script": artifacts["node_server"].stat().st_size,
            "python_server_script": artifacts["py_server"].stat().st_size,
        }

        cpu_model = "unknown"
        try:
            for line in Path("/proc/cpuinfo").read_text().splitlines():
                if line.startswith("model name"):
                    cpu_model = line.split(":", 1)[1].strip()
                    break
        except OSError:
            pass

        result = {
            "environment": {
                "os": platform.platform(),
                "cpu_model": cpu_model,
                "logical_cpus": os.cpu_count(),
                "python": run_cmd([PYTHON_BIN, "--version"]).stdout.strip(),
                "node": run_cmd([NODE_BIN, "--version"]).stdout.strip(),
                "clang": run_cmd(["clang", "--version"]).stdout.splitlines()[0].strip(),
            },
            "workload": {
                "name": "api_handler_4subgraph_lambda",
                "routes": ["/health", "/hit (401 auth_denied)", "/hit (200 KV bump + JSON)"],
                "subgraphs": len(audit_api["subgraphs"]),
                "combined_effects": audit_api["combined_effects_names"],
                "required_capabilities": audit_api["required_capabilities"],
                "cbom_policy_checks": {
                    "api_handler_deny_secret_rejected": True,
                    "api_handler_deny_secret_error": artifacts["deny_secret_stderr"],
                    "format_hit_json_allow_pure_passed": audit_pure["policy"] == "PASS",
                },
            },
            "server_cold_boot": cold_boot,
            "warm_http": warm_http,
            "oneshot_cold_start": oneshot_cold_start,
            "payload_sizes_bytes": payload_sizes_bytes,
            "server_peak_rss_kb": peak_rss_kb,
        }

        OUT_JSON.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")

        print("=== PILLAR 4: HTTP SERVER COLD-BOOT TO FIRST 200 OK (10 runs) ===")
        for rt, s in cold_boot.items():
            print(f"  {rt:<22} median={s['median_ms']:>7.3f} ms  p95={s['p95_ms']:>7.3f} ms")

        print("\n=== PILLAR 4: WARM HTTP/1.1 LATENCY & REQ/S (200 reqs) ===")
        for rt, s in warm_http.items():
            extra = ""
            if "in_process_exec_us" in s:
                ex = s["in_process_exec_us"]
                extra = f"  exec_us(med={ex['median_us']}, p95={ex['p95_us']})"
            print(
                f"  {rt:<22} median={s['median_ms']:>6.3f} ms  p95={s['p95_ms']:>6.3f} ms  req/s={s['req_per_sec']:>8.1f}{extra}"
            )

        print("\n=== PILLAR 4: SINGLE-SHOT INVOCATION COLD START (20 runs) ===")
        for rt, s in oneshot_cold_start.items():
            print(f"  {rt:<22} median={s['median_ms']:>7.3f} ms  p95={s['p95_ms']:>7.3f} ms")

        print("\n=== PILLAR 4: PAYLOAD BYTES & SERVER PEAK RSS (KB) ===")
        print(
            f"  BIRC total exec={payload_sizes_bytes['birc_total_exec_bytes']} B | "
            f"ELF={payload_sizes_bytes['binaric_elf']} B (stripped={payload_sizes_bytes['binaric_elf_stripped']} B)"
        )
        for rt, s in peak_rss_kb.items():
            print(f"  {rt:<22} median={s.get('median_kb', -1)} KB")

        print(f"\nWrote {OUT_JSON}")
    finally:
        if TMP_DIR.exists():
            shutil.rmtree(TMP_DIR, ignore_errors=True)


if __name__ == "__main__":
    main()
