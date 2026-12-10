#!/usr/bin/env python3
"""
Pillar 5 Evaluator: Parses all 15 LLM Lambda trial transcripts across fast (flash)
and lite (flash_lite) tiers, independently verifies every sandbox via verify.py,
and benchmarks the resulting deployed HTTP Lambdas (cold-boot latency, server peak RSS,
and Binaric CBOM / BIRC payload size).

Emits sanitized JSON (never exposing local usernames or raw model codenames) to
benchmarks/results/lambda_llm_trials.json.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import socket
import statistics
import subprocess
import sys
import time
from datetime import datetime
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_BINARIC = REPO_ROOT / "target" / "release" / "binaric"
DEFAULT_BENCH_ROOT = Path("/tmp/binaric-lambda-llm-bench")
DEFAULT_OUT = Path(__file__).resolve().parent / "results" / "lambda_llm_trials.json"
PYTHON_BIN = os.path.realpath(sys.executable)
NODE_BIN = os.path.realpath(shutil.which("node") or "node")


def parse_iso(ts: str) -> datetime:
    if ts.endswith("Z"):
        ts = ts[:-1] + "+00:00"
    return datetime.fromisoformat(ts)


def stats_ms(samples_ns: list[int]) -> dict[str, float]:
    ms = sorted(s / 1_000_000.0 for s in samples_ns)
    n = len(ms)
    p95_idx = min(n - 1, max(0, int(round(0.95 * (n - 1)))))
    return {
        "runs": n,
        "min_ms": round(ms[0], 3),
        "median_ms": round(statistics.median(ms), 3),
        "p95_ms": round(ms[p95_idx], 3),
        "max_ms": round(ms[-1], 3),
    }


def http_get(host: str, port: int, target: str, api_key: str = "") -> tuple[int, str]:
    lines = [f"GET {target} HTTP/1.1", f"Host: {host}:{port}"]
    if api_key:
        lines.append(f"X-Api-Key: {api_key}")
    lines.append("Connection: close")
    payload = ("\r\n".join(lines) + "\r\n\r\n").encode("ascii")
    with socket.create_connection((host, port), timeout=5.0) as sock:
        sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        sock.settimeout(5.0)
        sock.sendall(payload)
        chunks: list[bytes] = []
        while True:
            b = sock.recv(65536)
            if not b:
                break
            chunks.append(b)
    raw = b"".join(chunks).decode("utf-8", errors="replace")
    head, _, body = raw.partition("\r\n\r\n")
    status = int(head.split("\r\n")[0].split(" ")[1])
    return status, body


def parse_listening_banner(line: str) -> tuple[str, int]:
    line = line.strip()
    prefix = "LISTENING http://"
    if not line.startswith(prefix):
        raise RuntimeError(f"unexpected LISTENING banner: {line!r}")
    host, port_s = line[len(prefix) :].rsplit(":", 1)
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


def parse_single_transcript(path: Path) -> dict[str, Any]:
    rows = [json.loads(ln) for ln in path.read_text(encoding="utf-8").splitlines() if ln.strip()]
    planner_rows = [r for r in rows if r.get("type") == "PLANNER_RESPONSE"]
    if not planner_rows:
        raise RuntimeError(f"no PLANNER_RESPONSE rows in {path}")

    models = {r.get("model", "") for r in planner_rows}
    step_by_idx = {r["step_index"]: r for r in rows if "step_index" in r}

    turns_to_pass: int | None = None
    for t_idx, pr in enumerate(planner_rows, start=1):
        tcs = pr.get("tool_calls") or []
        saw_verify = any(
            tc.get("name") == "run_command" and "verify.py" in str(tc.get("args", {}).get("CommandLine", ""))
            for tc in tcs
        )
        if not saw_verify:
            continue
        for s_idx in range(pr["step_index"] + 1, pr["step_index"] + len(tcs) + 4):
            nxt = step_by_idx.get(s_idx)
            if not nxt or nxt.get("type") == "PLANNER_RESPONSE":
                break
            content = str(nxt.get("content", ""))
            if "Command exited with code 0" in content and "PASS" in content:
                turns_to_pass = t_idx
                break
        if turns_to_pass is not None:
            break

    total_tool_calls = sum(len(r.get("tool_calls") or []) for r in planner_rows)
    work_tool_calls = sum(
        sum(1 for tc in (r.get("tool_calls") or []) if tc.get("name") != "send_message")
        for r in planner_rows
    )

    turn1_system_input = int(planner_rows[0].get("input_tokens", 0))
    task_delta_input = sum(int(r.get("input_tokens", 0)) for r in planner_rows[1:])
    total_fresh_input = turn1_system_input + task_delta_input
    cache_read = sum(int(r.get("cache_read_tokens", 0)) for r in planner_rows)
    output_tokens = sum(int(r.get("output_tokens", 0)) for r in planner_rows)

    first_ts = parse_iso(rows[0]["created_at"])
    last_ts = parse_iso(planner_rows[-1]["created_at"])
    wall_seconds = round((last_ts - first_ts).total_seconds(), 2)

    return {
        "_models_seen": sorted(models),
        "turns": len(planner_rows),
        "turns_to_pass": turns_to_pass,
        "total_tool_calls": total_tool_calls,
        "work_tool_calls": work_tool_calls,
        "turn1_system_input_tokens": turn1_system_input,
        "task_delta_input_tokens": task_delta_input,
        "total_fresh_input_tokens": total_fresh_input,
        "cache_read_tokens": cache_read,
        "output_tokens": output_tokens,
        "round_trip_work_tokens": task_delta_input + output_tokens,
        "wall_seconds": wall_seconds,
    }


def make_deployed_cmd(
    trial: str, arm: str, sandbox: Path, binaric_bin: Path, max_requests: int
) -> tuple[list[str], str, list[tuple[str, str]]]:
    if trial == "trial_d":
        common = [
            "--host", "127.0.0.1", "--port", "0", "--max-requests", str(max_requests),
            "--clock-ms", "1700000000000", "--secret", "API_KEY=k1", "--secret", "API_KEY_NEXT=k2",
        ]
        if arm == "node":
            cmd = [NODE_BIN, "server.mjs", *common]
        elif arm == "python":
            cmd = [PYTHON_BIN, "server.py", *common]
        else:
            cmd = [str(binaric_bin), "cloud", "serve", "api_handler", "--store", ".binaric", *common]
        reqs = [("/health", ""), ("/hit?key=home", "k1"), ("/hit?key=home", "k2"), ("/hit?key=home", "k1"), ("/hit?key=home", "k2")]
        return cmd, '{"status":"healthy"}', reqs

    if trial == "trial_f":
        common = [
            "--host", "127.0.0.1", "--port", "0", "--max-requests", str(max_requests),
            "--clock-ms", "1700000000000", "--secret", "WEBHOOK_TOKEN=tok99",
        ]
        if arm == "node":
            cmd = [NODE_BIN, "server.mjs", *common]
        elif arm == "python":
            cmd = [PYTHON_BIN, "server.py", *common]
        else:
            cmd = [str(binaric_bin), "cloud", "serve", "webhook_gate.sexpr", *common]
        reqs = [("/health", ""), ("/dispatch?key=alpha", "tok99"), ("/dispatch?key=alpha", "tok99"), ("/dispatch?key=alpha", "tok99"), ("/dispatch?key=beta", "tok99")]
        return cmd, '{"status":"ok"}', reqs

    raise ValueError(f"unsupported deployed trial: {trial}")


def benchmark_deployed_arm(
    trial: str, arm: str, sandbox: Path, binaric_bin: Path
) -> dict[str, Any]:
    cmd1, want_health, _ = make_deployed_cmd(trial, arm, sandbox, binaric_bin, max_requests=1)
    samples_ns: list[int] = []
    for i in range(6):
        t0 = time.perf_counter_ns()
        proc = subprocess.Popen(
            cmd1, cwd=str(sandbox), stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True
        )
        try:
            assert proc.stdout is not None
            host, port = parse_listening_banner(proc.stdout.readline())
            st, body = http_get(host, port, "/health")
            t1 = time.perf_counter_ns()
            if st != 200 or body != want_health:
                raise RuntimeError(f"unexpected health on {trial}/{arm}: {st} {body!r}")
            rc = proc.wait(timeout=5.0)
            if rc != 0:
                raise RuntimeError(f"deployed {trial}/{arm} exited {rc}")
        finally:
            stop_process(proc)
        if i >= 1:
            samples_ns.append(t1 - t0)

    rss_info: dict[str, int] = {"error": -1}
    time_bin = shutil.which("/usr/bin/time") or shutil.which("time")
    if time_bin and Path(time_bin).exists():
        cmd5, _, reqs = make_deployed_cmd(trial, arm, sandbox, binaric_bin, max_requests=5)
        rss_vals: list[int] = []
        for _ in range(3):
            proc = subprocess.Popen(
                [time_bin, "-v", *cmd5],
                cwd=str(sandbox),
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            )
            try:
                assert proc.stdout is not None
                host, port = parse_listening_banner(proc.stdout.readline())
                for path, hdr in reqs:
                    http_get(host, port, path, api_key=hdr)
                rc = proc.wait(timeout=10.0)
                stderr = proc.stderr.read() if proc.stderr else ""
                if rc != 0:
                    raise RuntimeError(f"/usr/bin/time failed on {trial}/{arm}: {stderr}")
                m = re.search(r"Maximum resident set size \(kbytes\):\s*(\d+)", stderr)
                if m:
                    rss_vals.append(int(m.group(1)))
            finally:
                stop_process(proc)
        if rss_vals:
            rss_info = {
                "runs": len(rss_vals),
                "median_kb": int(statistics.median(rss_vals)),
                "min_kb": min(rss_vals),
                "max_kb": max(rss_vals),
            }

    out: dict[str, Any] = {
        "trial": trial,
        "arm": arm,
        "http_cold_boot": stats_ms(samples_ns),
        "server_peak_rss_kb": rss_info,
    }
    if arm == "binaric":
        audit_cmd = (
            [str(binaric_bin), "cloud", "audit", "api_handler", "--store", ".binaric"]
            if trial == "trial_d"
            else [str(binaric_bin), "cloud", "audit", "webhook_gate.sexpr"]
        )
        cbom = json.loads(subprocess.check_output(audit_cmd, cwd=str(sandbox), text=True))
        out["birc_total_exec_bytes"] = cbom["total_birc_exec_bytes"]
        out["cbom_subgraphs"] = len(cbom["subgraphs"])
        out["cbom_policy"] = cbom["policy"]
    return out


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--manifest", required=True)
    parser.add_argument("--brain-dir", default=os.environ.get("BINARIC_BRAIN_DIR", ""))
    parser.add_argument("--bench-root", default=str(DEFAULT_BENCH_ROOT))
    parser.add_argument("--binaric-bin", default=str(DEFAULT_BINARIC))
    parser.add_argument("--out", default=str(DEFAULT_OUT))
    args = parser.parse_args()

    if not args.brain_dir:
        raise RuntimeError("pass --brain-dir or set BINARIC_BRAIN_DIR")

    brain_dir = Path(args.brain_dir)
    bench_root = Path(args.bench_root)
    binaric_bin = Path(args.binaric_bin)
    out_path = Path(args.out)
    out_path.parent.mkdir(parents=True, exist_ok=True)

    manifest = json.loads(Path(args.manifest).read_text(encoding="utf-8"))
    models_by_tier: dict[str, set[str]] = {}
    records: list[dict[str, Any]] = []

    for item in manifest:
        tier = item["tier"]
        trial = item["trial"]
        arm = item["arm"]
        conv_id = item["conversation_id"]
        sandbox = bench_root / tier / trial / arm
        transcript = brain_dir / conv_id / ".system_generated" / "logs" / "transcript.jsonl"
        if not transcript.exists():
            raise RuntimeError(f"missing transcript: {transcript}")

        ver = subprocess.run(
            [PYTHON_BIN, "verify.py"],
            cwd=str(sandbox),
            capture_output=True,
            text=True,
            check=False,
        )
        stdout_lines = [ln.strip() for ln in ver.stdout.splitlines() if ln.strip()]
        verified_pass = ver.returncode == 0 and bool(stdout_lines) and stdout_lines[-1] == "PASS"

        parsed = parse_single_transcript(transcript)
        models_by_tier.setdefault(tier, set()).update(parsed.pop("_models_seen"))
        if not verified_pass:
            parsed["turns_to_pass"] = None

        entry: dict[str, Any] = {
            "tier": tier,
            "trial": trial,
            "arm": arm,
            "verified_pass": verified_pass,
            **parsed,
        }
        if not verified_pass:
            err_msg = (ver.stdout.strip() + "\n" + ver.stderr.strip()).strip().splitlines()
            entry["verify_failure"] = err_msg[0][:180] if err_msg else f"rc={ver.returncode}"

        guide_path = sandbox / "BINARIC_GUIDE.md"
        if guide_path.exists():
            txt = guide_path.read_text(encoding="utf-8")
            entry["guide_bytes"] = len(txt)
            entry["guide_est_tokens"] = round(len(txt) / 4.0)

        records.append(entry)

    deployed_runtime: list[dict[str, Any]] = []
    for rec in records:
        if rec["tier"] == "fast_tier" and rec["trial"] in ("trial_d", "trial_f") and rec["verified_pass"]:
            sb = bench_root / rec["tier"] / rec["trial"] / rec["arm"]
            deployed_runtime.append(benchmark_deployed_arm(rec["trial"], rec["arm"], sb, binaric_bin))

    payload = {
        "methodology": {
            "fast_tier_all_same_model": len(models_by_tier.get("fast_tier", set())) == 1,
            "lite_tier_all_same_model": len(models_by_tier.get("lite_tier", set())) == 1,
            "sandbox_isolation": "Dedicated workspace per arm under /tmp; zero repo source access.",
            "token_definitions": {
                "turn1_system_input_tokens": "Initial uncached prompt + system instructions on Turn 1",
                "task_delta_input_tokens": "Fresh uncached input tokens on Turns 2..K (tool outputs & edits)",
                "round_trip_work_tokens": "task_delta_input_tokens + output_tokens",
                "cache_read_tokens": "Prompt-cached prefix tokens reused across turns",
            },
        },
        "arms": records,
        "deployed_runtime_fast_tier": deployed_runtime,
    }

    out_path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")

    print("=== PILLAR 5: REAL-WORLD CLOUD LAMBDA LLM TRIALS ===")
    print(
        f"Model uniformity -> fast_tier: {payload['methodology']['fast_tier_all_same_model']}, "
        f"lite_tier: {payload['methodology']['lite_tier_all_same_model']}"
    )
    print(
        f"{'Tier/Trial/Arm':<28} {'Pass':>5} {'Turns':>5} {'Tools':>5} {'DeltaIn':>8} {'OutTok':>7} {'WorkTok':>8} {'CacheIn':>8} {'Wall(s)':>7}"
    )
    for r in records:
        lbl = f"{r['tier']}/{r['trial']}/{r['arm']}"
        print(
            f"{lbl:<28} {str(r['verified_pass']):>5} {r['turns']:>5} {r['work_tool_calls']:>5} "
            f"{r['task_delta_input_tokens']:>8} {r['output_tokens']:>7} {r['round_trip_work_tokens']:>8} "
            f"{r['cache_read_tokens']:>8} {r['wall_seconds']:>7.1f}"
        )

    print("\n=== DEPLOYED LLM-AUTHORED LAMBDA RUNTIME (fast_tier) ===")
    for d in deployed_runtime:
        boot = d["http_cold_boot"]
        rss = d["server_peak_rss_kb"].get("median_kb", -1)
        extra = f" | BIRC={d['birc_total_exec_bytes']}B CBOM={d['cbom_policy']}" if "birc_total_exec_bytes" in d else ""
        print(f"  {d['trial']}/{d['arm']:<10} boot_med={boot['median_ms']:>6.3f} ms (p95={boot['p95_ms']:>6.3f} ms) | RSS={rss} KB{extra}")

    print(f"\nWrote {out_path}")


if __name__ == "__main__":
    main()
