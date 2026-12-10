#!/usr/bin/env python3
"""
Pillar 3 Aggregator: Parses subagent transcripts, verifies all 10 sandboxes
independently, records session telemetry and guide overhead, and emits
sanitized benchmark metrics to benchmarks/results/llm_trials.json.
"""

from __future__ import annotations

import argparse
import json
import os
import subprocess
from datetime import datetime
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_BINARIC = REPO_ROOT / "target" / "release" / "binaric"
DEFAULT_BENCH_ROOT = Path("/tmp/binaric-llm-bench")
DEFAULT_OUT = Path(__file__).resolve().parent / "results" / "llm_trials.json"


def parse_iso(ts: str) -> datetime:
    if ts.endswith("Z"):
        ts = ts[:-1] + "+00:00"
    return datetime.fromisoformat(ts)


def parse_single_transcript(path: Path) -> dict:
    rows = [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]
    planner_rows = [r for r in rows if r.get("type") == "PLANNER_RESPONSE"]
    if not planner_rows:
        raise RuntimeError(f"no PLANNER_RESPONSE rows found in {path}")

    models = {r.get("model", "") for r in planner_rows}
    step_by_idx = {r["step_index"]: r for r in rows if "step_index" in r}

    turns_to_pass = len(planner_rows)
    for t_idx, pr in enumerate(planner_rows, start=1):
        tcs = pr.get("tool_calls") or []
        saw_verify = any(
            tc.get("name") == "run_command" and "verify.py" in str(tc.get("args", {}).get("CommandLine", ""))
            for tc in tcs
        )
        if not saw_verify:
            continue
        # Check subsequent GENERIC tool output steps before the next PLANNER_RESPONSE
        for s_idx in range(pr["step_index"] + 1, pr["step_index"] + len(tcs) + 2):
            nxt = step_by_idx.get(s_idx)
            if not nxt or nxt.get("type") == "PLANNER_RESPONSE":
                break
            content = str(nxt.get("content", ""))
            if "Command exited with code 0" in content and "PASS" in content:
                turns_to_pass = t_idx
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


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--manifest", required=True, help="JSON mapping list of {trial, arm, conversation_id, session_file?}")
    parser.add_argument("--brain-dir", default=os.environ.get("BINARIC_BRAIN_DIR", ""), help="Session brain log root")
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
    all_models: set[str] = set()
    records: list[dict] = []

    for item in manifest:
        trial = item["trial"]
        arm = item["arm"]
        conv_id = item["conversation_id"]
        sandbox = bench_root / trial / arm
        transcript_path = brain_dir / conv_id / ".system_generated" / "logs" / "transcript.jsonl"
        if not transcript_path.exists():
            raise RuntimeError(f"missing transcript: {transcript_path}")

        ver = subprocess.run(
            ["python3", "verify.py"],
            cwd=str(sandbox),
            capture_output=True,
            text=True,
            check=False,
        )
        verified_pass = ver.returncode == 0 and ver.stdout.strip().splitlines()[-1] == "PASS"

        parsed = parse_single_transcript(transcript_path)
        all_models.update(parsed.pop("_models_seen"))

        entry: dict = {
            "trial": trial,
            "arm": arm,
            "verified_pass": verified_pass,
            **parsed,
        }

        guide_path = sandbox / "BINARIC_GUIDE.md"
        if guide_path.exists():
            txt = guide_path.read_text(encoding="utf-8")
            entry["guide_bytes"] = len(txt)
            entry["guide_est_tokens"] = round(len(txt) / 4.0)

        session_file = item.get("session_file")
        if session_file:
            show = subprocess.run(
                [str(binaric_bin), "session", "show", str(sandbox / session_file)],
                capture_output=True,
                text=True,
                check=True,
            )
            entry["session_telemetry"] = json.loads(show.stdout)["telemetry"]

        records.append(entry)

    payload = {
        "methodology": {
            "model_tier": "controlled_identical_flash_tier",
            "all_arms_same_model": len(all_models) == 1,
            "sandbox_isolation": "Dedicated workspace per arm under /tmp; zero repo source access.",
            "token_definitions": {
                "turn1_system_input_tokens": "Initial uncached prompt + system instructions on Turn 1",
                "task_delta_input_tokens": "Fresh uncached input tokens on Turns 2..K (tool outputs & edits)",
                "round_trip_work_tokens": "task_delta_input_tokens + output_tokens",
                "cache_read_tokens": "Prompt-cached prefix tokens reused across turns",
            },
        },
        "arms": records,
    }

    out_path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")

    print("=== PILLAR 3: LIVE FLASH LLM BENCHMARK SUMMARY ===")
    print(f"All arms identical model: {payload['methodology']['all_arms_same_model']}")
    print(
        f"{'Trial/Arm':<26} {'Pass':>4} {'Turns':>5} {'Tools':>5} {'DeltaIn':>8} {'OutTok':>7} {'WorkTok':>8} {'CacheIn':>8} {'Wall(s)':>7}"
    )
    for r in records:
        label = f"{r['trial']}/{r['arm']}"
        print(
            f"{label:<26} {str(r['verified_pass']):>4} {r['turns']:>5} {r['work_tool_calls']:>5} "
            f"{r['task_delta_input_tokens']:>8} {r['output_tokens']:>7} {r['round_trip_work_tokens']:>8} "
            f"{r['cache_read_tokens']:>8} {r['wall_seconds']:>7.2f}"
        )
    print(f"\nWrote {out_path}")


if __name__ == "__main__":
    main()
