#!/usr/bin/env python3
"""
Pillar 5 Evaluator: Parses all 15 LLM Lambda trial transcripts across fast (flash)
and lite (flash_lite) tiers, independently verifies every sandbox via verify.py,
and benchmarks the resulting deployed HTTP Lambdas (cold-boot latency, server peak RSS,
and Binaric CBOM / BIRC payload size).

Emits sanitized JSON (never exposing local usernames or raw model codenames) to
--out (default benchmarks/results/lambda_llm_trials.json; never overwrite archived runs,
pass e.g. --out benchmarks/results/lambda_llm_trials_v019.json).

Repeats: sandboxes may be <root>/<tier>/<trial>/<arm>/rep<k> (setup --repeats N>1) or the
legacy <root>/<tier>/<trial>/<arm>. Per-rep rows are kept in "arms"; per (tier,trial,arm)
aggregates in "aggregates"; Binaric/Python and Binaric/Node ratios in "tier_summary".

Transcripts are found either via --manifest (+ --brain-dir; items {tier,trial,arm,rep?,
conversation_id}) or, with no manifest, at
  <root>/transcripts/<tier>__<trial>__<arm>__rep<k>.jsonl   (override with --transcripts-dir)
Missing transcripts are reported and skipped. `--selftest` runs a built-in check.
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
TIER_TRIALS = {
    "fast_tier": ["trial_d", "trial_e", "trial_f"],
    "lite_tier": ["trial_d", "trial_e"],
}
ARMS = ["python", "node", "binaric"]
AGG_FIELDS = [
    "turns", "turns_to_pass", "total_tool_calls", "round_trip_work_tokens",
    "output_tokens", "wall_seconds",
]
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


def sandbox_path(root: Path, tier: str, trial: str, arm: str, rep: int) -> Path:
    rp = root / tier / trial / arm / f"rep{rep}"
    return rp if rp.exists() else root / tier / trial / arm


def describe(vals: list[float]) -> dict[str, Any] | None:
    if not vals:
        return None
    return {
        "n": len(vals),
        "mean": round(statistics.mean(vals), 2),
        "median": round(statistics.median(vals), 2),
        "min": min(vals),
        "max": max(vals),
        "stdev": round(statistics.stdev(vals), 2) if len(vals) > 1 else None,
    }


def aggregate(records: list[dict[str, Any]]) -> list[dict[str, Any]]:
    groups: dict[tuple[str, str, str], list[dict[str, Any]]] = {}
    for r in records:
        groups.setdefault((r["tier"], r["trial"], r["arm"]), []).append(r)
    out = []
    for (tier, trial, arm), rs in groups.items():
        row: dict[str, Any] = {
            "tier": tier, "trial": trial, "arm": arm,
            "n": len(rs),
            "passes": sum(1 for r in rs if r["verified_pass"]),
            "pass_rate": round(sum(1 for r in rs if r["verified_pass"]) / len(rs), 3),
        }
        for f in AGG_FIELDS:
            # turns_to_pass is None for non-passing reps, so it covers passing reps only.
            row[f] = describe([r[f] for r in rs if r.get(f) is not None])
        out.append(row)
    return out


def _ratio(a: float | None, b: float | None) -> float | None:
    return round(a / b, 3) if a is not None and b else None


def tier_summary(aggs: list[dict[str, Any]], records: list[dict[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    tiers = sorted({a["tier"] for a in aggs})
    for tier in tiers:
        entry: dict[str, Any] = {}
        for base in ("python", "node"):
            per_trial = {}
            for a in aggs:
                if a["tier"] != tier or a["arm"] != "binaric":
                    continue
                b = next((x for x in aggs if x["tier"] == tier and x["trial"] == a["trial"] and x["arm"] == base), None)
                if not b:
                    continue
                per_trial[a["trial"]] = {
                    "turns_mean_ratio": _ratio((a["turns"] or {}).get("mean"), (b["turns"] or {}).get("mean")),
                    "work_tokens_mean_ratio": _ratio(
                        (a["round_trip_work_tokens"] or {}).get("mean"),
                        (b["round_trip_work_tokens"] or {}).get("mean"),
                    ),
                }

            def pooled(arm: str, f: str) -> float | None:
                v = [r[f] for r in records if r["tier"] == tier and r["arm"] == arm]
                return statistics.mean(v) if v else None

            def geomean(key: str) -> float | None:
                v = [t[key] for t in per_trial.values() if t[key]]
                return round(statistics.geometric_mean(v), 3) if v else None

            entry[f"binaric_over_{base}"] = {
                "per_trial": per_trial,
                "geomean_of_trial_ratios": {
                    "turns": geomean("turns_mean_ratio"),
                    "work_tokens": geomean("work_tokens_mean_ratio"),
                },
                "pooled_mean_ratio": {
                    "turns": _ratio(pooled("binaric", "turns"), pooled(base, "turns")),
                    "work_tokens": _ratio(
                        pooled("binaric", "round_trip_work_tokens"), pooled(base, "round_trip_work_tokens")
                    ),
                },
            }
        out[tier] = entry
    return out


def collect_records(
    root: Path,
    cells: list[dict[str, Any]],
    models_by_tier: dict[str, list[str]],
) -> tuple[list[dict[str, Any]], list[str]]:
    """cells: [{tier,trial,arm,rep,transcript:Path}]. Returns (records, missing_messages)."""
    records: list[dict[str, Any]] = []
    missing: list[str] = []
    for c in cells:
        tier, trial, arm, rep = c["tier"], c["trial"], c["arm"], c["rep"]
        label = f"{tier}/{trial}/{arm}/rep{rep}"
        transcript = c["transcript"]
        sandbox = sandbox_path(root, tier, trial, arm, rep)
        if not transcript.exists():
            missing.append(f"{label}: missing transcript {transcript}")
            continue
        if not sandbox.exists():
            missing.append(f"{label}: missing sandbox {sandbox}")
            continue
        try:
            parsed = parse_single_transcript(transcript)
        except Exception as e:  # malformed transcript must not crash the run
            missing.append(f"{label}: unparsable transcript ({e})")
            continue
        ver = subprocess.run(
            [PYTHON_BIN, "verify.py"], cwd=str(sandbox), capture_output=True, text=True, check=False
        )
        lines = [ln.strip() for ln in ver.stdout.splitlines() if ln.strip()]
        verified_pass = ver.returncode == 0 and bool(lines) and lines[-1] == "PASS"

        known = models_by_tier.setdefault(tier, [])
        idxs = []
        for m in parsed.pop("_models_seen"):
            if m not in known:
                known.append(m)
            idxs.append(known.index(m) + 1)
        if not verified_pass:
            parsed["turns_to_pass"] = None
        entry: dict[str, Any] = {
            "tier": tier, "trial": trial, "arm": arm, "rep": rep,
            "verified_pass": verified_pass,
            "models": [f"{tier}_model_{i}" for i in sorted(idxs)],
            **parsed,
        }
        if not verified_pass:
            err = (ver.stdout.strip() + "\n" + ver.stderr.strip()).strip().splitlines()
            entry["verify_failure"] = err[0][:180] if err else f"rc={ver.returncode}"
        guide = sandbox / "BINARIC_GUIDE.md"
        if guide.exists():
            txt = guide.read_text(encoding="utf-8")
            entry["guide_bytes"] = len(txt)
            entry["guide_est_tokens"] = round(len(txt) / 4.0)
        entry["_sandbox"] = sandbox
        records.append(entry)
    return records, missing


def discover_cells(root: Path, tdir: Path) -> list[dict[str, Any]]:
    cells = []
    for tier, trials in TIER_TRIALS.items():
        for trial in trials:
            for arm in ARMS:
                base = root / tier / trial / arm
                reps = sorted(int(p.name[3:]) for p in base.glob("rep[0-9]*")) if base.exists() else []
                for rep in reps or [1]:
                    cells.append({
                        "tier": tier, "trial": trial, "arm": arm, "rep": rep,
                        "transcript": tdir / f"{tier}__{trial}__{arm}__rep{rep}.jsonl",
                    })
    return cells


def build_payload(records, aggs, models_by_tier, missing, deployed) -> dict[str, Any]:
    records = [{k: v for k, v in r.items() if not k.startswith("_")} for r in records]
    return {
        "methodology": {
            "fast_tier_all_same_model": len(models_by_tier.get("fast_tier", [])) == 1,
            "lite_tier_all_same_model": len(models_by_tier.get("lite_tier", [])) == 1,
            "distinct_models_per_tier": {t: len(m) for t, m in models_by_tier.items()},
            "sandbox_isolation": "Dedicated workspace per arm/rep under /tmp; zero repo source access.",
            "aggregation_notes": (
                "Aggregates cover all reps (pass and fail) except turns_to_pass, which covers "
                "passing reps only. stdev is the sample stdev (null when n<2). Ratios are "
                "Binaric / baseline of per-cell means; geomean_of_trial_ratios averages the "
                "per-trial ratios, pooled_mean_ratio pools all reps in the tier."
            ),
            "token_definitions": {
                "turn1_system_input_tokens": "Initial uncached prompt + system instructions on Turn 1",
                "task_delta_input_tokens": "Fresh uncached input tokens on Turns 2..K (tool outputs & edits)",
                "round_trip_work_tokens": "task_delta_input_tokens + output_tokens",
                "cache_read_tokens": "Prompt-cached prefix tokens reused across turns",
            },
        },
        "missing_transcripts": missing,
        "arms": records,
        "aggregates": aggs,
        "tier_summary": tier_summary(aggs, records),
        "deployed_runtime_fast_tier": deployed,
    }


def print_report(payload: dict[str, Any]) -> None:
    print("=== PILLAR 5: REAL-WORLD CLOUD LAMBDA LLM TRIALS ===")
    print(f"Distinct models per tier: {payload['methodology']['distinct_models_per_tier']}")
    if payload["missing_transcripts"]:
        print(f"\nMISSING / SKIPPED ({len(payload['missing_transcripts'])}):")
        for m in payload["missing_transcripts"]:
            print(f"  - {m}")
    print(
        f"\n{'Tier/Trial/Arm/Rep':<32} {'Pass':>5} {'Turns':>5} {'Tools':>5} {'OutTok':>7} {'WorkTok':>8} {'Wall(s)':>7}"
    )
    for r in payload["arms"]:
        lbl = f"{r['tier']}/{r['trial']}/{r['arm']}/r{r['rep']}"
        print(
            f"{lbl:<32} {str(r['verified_pass']):>5} {r['turns']:>5} {r['work_tool_calls']:>5} "
            f"{r['output_tokens']:>7} {r['round_trip_work_tokens']:>8} {r['wall_seconds']:>7.1f}"
        )
    print("\n=== AGGREGATES (turns / work tokens: mean [min-max] sd) ===")
    for a in payload["aggregates"]:
        def fmt(d: dict[str, Any] | None) -> str:
            if not d:
                return "n/a"
            sd = "-" if d["stdev"] is None else f"{d['stdev']:.1f}"
            return f"{d['mean']:.1f} [{d['min']}-{d['max']}] sd={sd}"
        lbl = f"{a['tier']}/{a['trial']}/{a['arm']}"
        print(f"{lbl:<30} pass={a['passes']}/{a['n']} turns={fmt(a['turns'])} work={fmt(a['round_trip_work_tokens'])}")
    print("\n=== TIER SUMMARY (Binaric / baseline; <1 favours Binaric) ===")
    for tier, e in payload["tier_summary"].items():
        for k, v in e.items():
            print(f"{tier} {k}: geomean {v['geomean_of_trial_ratios']} pooled {v['pooled_mean_ratio']}")
    dep = payload["deployed_runtime_fast_tier"]
    if dep:
        print("\n=== DEPLOYED LLM-AUTHORED LAMBDA RUNTIME (fast_tier) ===")
        for d in dep:
            boot = d["http_cold_boot"]
            rss = d["server_peak_rss_kb"].get("median_kb", -1)
            extra = f" | BIRC={d['birc_total_exec_bytes']}B CBOM={d['cbom_policy']}" if "birc_total_exec_bytes" in d else ""
            print(f"  {d['trial']}/{d['arm']:<10} rep{d.get('rep', 1)} boot_med={boot['median_ms']:>6.3f} ms | RSS={rss} KB{extra}")


def selftest() -> None:
    import tempfile

    def planner(step, ts, model, in_t, out_t, cmd=None):
        tcs = [{"name": "run_command", "args": {"CommandLine": cmd}}] if cmd else []
        return {"type": "PLANNER_RESPONSE", "step_index": step, "created_at": ts, "model": model,
                "input_tokens": in_t, "cache_read_tokens": 0, "output_tokens": out_t, "tool_calls": tcs}

    def gen(step, ts, content):
        return {"type": "GENERIC", "step_index": step, "created_at": ts, "content": content}

    with tempfile.TemporaryDirectory() as td:
        root = Path(td)
        tdir = root / "transcripts"
        tdir.mkdir()
        # rep1: 3 turns, passes at turn 3. work = (200+300) + (10+20+30) = 560
        rows1 = [
            planner(1, "2026-01-01T00:00:00Z", "m-secret", 1000, 10),
            planner(2, "2026-01-01T00:00:10Z", "m-secret", 200, 20),
            planner(3, "2026-01-01T00:00:30Z", "m-secret", 300, 30, "python3 verify.py"),
            gen(4, "2026-01-01T00:00:31Z", "Command exited with code 0\nPASS"),
        ]
        # rep2: 5 turns, passes at turn 5. work = (100*4) + (1+2+3+4+5) = 415
        rows2 = [planner(1, "2026-01-01T01:00:00Z", "m-secret", 1000, 1)]
        for k in range(2, 5):
            rows2.append(planner(k, f"2026-01-01T01:00:{k:02d}Z", "m-secret", 100, k))
        rows2.append(planner(5, "2026-01-01T01:01:00Z", "m-secret", 100, 5, "python3 verify.py"))
        rows2.append(gen(6, "2026-01-01T01:01:01Z", "Command exited with code 0\nPASS"))
        for rep, rows in ((1, rows1), (2, rows2)):
            (tdir / f"fast_tier__trial_d__binaric__rep{rep}.jsonl").write_text(
                "\n".join(json.dumps(r) for r in rows) + "\n", encoding="utf-8")
            sb = root / "fast_tier" / "trial_d" / "binaric" / f"rep{rep}"
            sb.mkdir(parents=True)
            (sb / "verify.py").write_text('print("PASS")\n', encoding="utf-8")
        cells = [
            {"tier": "fast_tier", "trial": "trial_d", "arm": "binaric", "rep": k,
             "transcript": tdir / f"fast_tier__trial_d__binaric__rep{k}.jsonl"} for k in (1, 2, 3)
        ]
        models: dict[str, list[str]] = {}
        recs, missing = collect_records(root, cells, models)
        assert len(recs) == 2 and len(missing) == 1 and "rep3" in missing[0], (recs, missing)
        aggs = aggregate(recs)
        a = aggs[0]
        assert a["n"] == 2 and a["pass_rate"] == 1.0
        assert a["turns"]["mean"] == 4.0 and a["turns"]["min"] == 3 and a["turns"]["max"] == 5
        assert a["turns"]["median"] == 4.0 and a["turns"]["stdev"] == round(statistics.stdev([3, 5]), 2)
        assert a["turns_to_pass"]["mean"] == 4.0
        assert a["round_trip_work_tokens"]["mean"] == (560 + 415) / 2, a["round_trip_work_tokens"]
        assert a["output_tokens"]["min"] == 15 and a["output_tokens"]["max"] == 60
        assert a["wall_seconds"]["min"] == 30.0 and a["wall_seconds"]["max"] == 60.0
        assert a["total_tool_calls"]["mean"] == 1.0
        assert models == {"fast_tier": ["m-secret"]}
        payload = build_payload(recs, aggs, models, missing, [])
        assert "m-secret" not in json.dumps(payload)
        assert payload["arms"][0]["models"] == ["fast_tier_model_1"]
        # ratio path: python arm = 2x turns, 4x work tokens of the binaric cell above
        fake = [dict(a, arm="python", turns=dict(a["turns"], mean=8.0),
                     round_trip_work_tokens=dict(a["round_trip_work_tokens"], mean=1950.0))]
        ts = tier_summary(aggs + fake, recs + [dict(r, arm="python", turns=8, round_trip_work_tokens=1950) for r in recs])
        r = ts["fast_tier"]["binaric_over_python"]
        assert r["per_trial"]["trial_d"] == {"turns_mean_ratio": 0.5, "work_tokens_mean_ratio": 0.25}, r
        assert r["geomean_of_trial_ratios"] == {"turns": 0.5, "work_tokens": 0.25}
        assert r["pooled_mean_ratio"] == {"turns": 0.5, "work_tokens": 0.25}
        print_report(payload)
    print("\nSELFTEST OK")


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--manifest", default="", help="optional JSON list of {tier,trial,arm,rep?,conversation_id}")
    parser.add_argument("--brain-dir", default=os.environ.get("BINARIC_BRAIN_DIR", ""))
    parser.add_argument("--root", "--bench-root", dest="root", default=str(DEFAULT_BENCH_ROOT))
    parser.add_argument("--transcripts-dir", default="", help="default <root>/transcripts")
    parser.add_argument("--binaric-bin", default=str(DEFAULT_BINARIC))
    parser.add_argument("--out", default=str(DEFAULT_OUT))
    parser.add_argument("--skip-deployed", action="store_true")
    parser.add_argument("--selftest", action="store_true")
    args = parser.parse_args()

    if args.selftest:
        selftest()
        return

    root = Path(args.root)
    binaric_bin = Path(args.binaric_bin)
    out_path = Path(args.out)
    out_path.parent.mkdir(parents=True, exist_ok=True)

    if args.manifest:
        if not args.brain_dir:
            raise RuntimeError("--manifest needs --brain-dir or BINARIC_BRAIN_DIR")
        brain = Path(args.brain_dir)
        cells = [
            {
                "tier": it["tier"], "trial": it["trial"], "arm": it["arm"], "rep": int(it.get("rep", 1)),
                "transcript": brain / it["conversation_id"] / ".system_generated" / "logs" / "transcript.jsonl",
            }
            for it in json.loads(Path(args.manifest).read_text(encoding="utf-8"))
        ]
    else:
        cells = discover_cells(root, Path(args.transcripts_dir) if args.transcripts_dir else root / "transcripts")

    models_by_tier: dict[str, list[str]] = {}
    records, missing = collect_records(root, cells, models_by_tier)

    deployed: list[dict[str, Any]] = []
    if not args.skip_deployed:
        for rec in records:
            if rec["tier"] == "fast_tier" and rec["trial"] in ("trial_d", "trial_f") and rec["verified_pass"]:
                try:
                    d = benchmark_deployed_arm(rec["trial"], rec["arm"], rec["_sandbox"], binaric_bin)
                    d["rep"] = rec["rep"]
                    deployed.append(d)
                except Exception as e:
                    missing.append(f"deployed benchmark failed for {rec['trial']}/{rec['arm']}/rep{rec['rep']}: {e}")
    for rec in records:
        rec.pop("_sandbox", None)

    aggs = aggregate(records)
    payload = build_payload(records, aggs, models_by_tier, missing, deployed)
    out_path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    print_report(payload)
    print(f"\nWrote {out_path}")


if __name__ == "__main__":
    main()
