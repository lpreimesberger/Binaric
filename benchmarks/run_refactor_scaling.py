#!/usr/bin/env python3
"""
Pillar 2: Multi-Caller Cloud Refactor & Effect-Leak Scaling Benchmark.

Scales across N = 1, 5, 10, 25, 50 cloud handlers calling shared `route_score`
with signature (i64, Cap<Stdout>) -> (i64, Cap<Stdout>):
  - route_score_v1 (PURE): x * 2 + 1
  - route_score_v2 (PURE): x * 3 + 7
  - route_score_v3 ([io], SAME type signature): x * 3 + 7 + stdout_write("debug")

Demonstrates and measures:
  1. Source/audit surface scaling (Python & Rust caller files O(N) vs Binaric O(1) helper)
  2. Structural selective propagation wall time across N callers (v1 -> v2)
  3. Automatic static effect-leak rejection on PURE handlers vs silent leak in Rust -O & Python
"""

from __future__ import annotations

import json
import math
import shutil
import subprocess
import time
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
BINARIC_BIN = REPO_ROOT / "target" / "release" / "binaric"
TMP_DIR = Path("/tmp/binaric-scaling-bench")
OUT_JSON = Path(__file__).resolve().parent / "results" / "scaling.json"


def run_cmd(cmd: list[str], cwd: Path | None = None, check: bool = True) -> subprocess.CompletedProcess[str]:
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


def route_score_v1_sexpr() -> str:
    return """(program [] ((%x i64) (%out (cap stdout))) -> (i64 (cap stdout))
  (%two (const i64 2))
  (%one (const i64 1))
  (%mul (prim mul %x %two))
  (%res (prim add %mul %one))
  (results %res %out))
"""


def route_score_v2_sexpr() -> str:
    return """(program [] ((%x i64) (%out (cap stdout))) -> (i64 (cap stdout))
  (%three (const i64 3))
  (%seven (const i64 7))
  (%mul (prim mul %x %three))
  (%res (prim add %mul %seven))
  (results %res %out))
"""


def route_score_v3_sexpr() -> str:
    return """(program [io] ((%x i64) (%out (cap stdout))) -> (i64 (cap stdout))
  (%three (const i64 3))
  (%seven (const i64 7))
  (%mul (prim mul %x %three))
  (%res (prim add %mul %seven))
  (%dbg (const str "debug"))
  (%out1 (bedrock stdout_write %out %dbg))
  (results %res %out1))
"""


def handler_sexpr(idx: int, v1_hash: str, is_pure: bool) -> str:
    if is_pure:
        return f"""(program [] ((%x i64) (%out (cap stdout))) -> (i64 (cap stdout))
  ((%s %out1) (call #{v1_hash} [] (i64 (cap stdout)) -> (i64 (cap stdout)) %x %out))
  (%bias (const i64 {idx}))
  (%res (prim add %s %bias))
  (results %res %out1))
"""
    return f"""(program [io] ((%x i64) (%out (cap stdout))) -> (i64 (cap stdout))
  ((%s %out1) (call #{v1_hash} [] (i64 (cap stdout)) -> (i64 (cap stdout)) %x %out))
  (%bias (const i64 {idx}))
  (%res (prim add %s %bias))
  (%tag (const str "handled_{idx}"))
  (%out2 (bedrock stdout_write %out1 %tag))
  (results %res %out2))
"""


def py_route_score(version: int) -> str:
    if version == 1:
        return """def route_score(x: int, out):
    \"\"\"PURE contract: must NOT write to stdout.\"\"\"
    return (x * 2 + 1, out)
"""
    if version == 2:
        return """def route_score(x: int, out):
    \"\"\"PURE contract: must NOT write to stdout.\"\"\"
    return (x * 3 + 7, out)
"""
    return """def route_score(x: int, out):
    \"\"\"v3 accidentally writes debug log despite identical signature!\"\"\"
    out.write("debug")
    return (x * 3 + 7, out)
"""


def py_handler(idx: int, is_pure: bool) -> str:
    if is_pure:
        return f"""from route_score import route_score

def handler_{idx:02d}(x: int, out):
    # PURE contract: no stdout side effects allowed
    s, out1 = route_score(x, out)
    return (s + {idx}, out1)
"""
    return f"""from route_score import route_score

def handler_{idx:02d}(x: int, out):
    # IO handler: logs handling tag
    s, out1 = route_score(x, out)
    out2 = out1.write("handled_{idx}")
    return (s + {idx}, out2)
"""


def rs_route_score(version: int) -> str:
    header = """pub struct StdoutCap;

impl StdoutCap {
    pub fn write(self, msg: &str) -> Self {
        println!("{msg}");
        self
    }
}

"""
    if version == 1:
        return header + """pub fn route_score(x: i64, out: StdoutCap) -> (i64, StdoutCap) {
    (x * 2 + 1, out)
}
"""
    if version == 2:
        return header + """pub fn route_score(x: i64, out: StdoutCap) -> (i64, StdoutCap) {
    (x * 3 + 7, out)
}
"""
    return header + """pub fn route_score(x: i64, out: StdoutCap) -> (i64, StdoutCap) {
    let out1 = out.write("debug");
    (x * 3 + 7, out1)
}
"""


def rs_handler(idx: int, is_pure: bool) -> str:
    if is_pure:
        return f"""use crate::route_score::{{route_score, StdoutCap}};

// PURE handler contract: must not perform stdout writes
pub fn handler_{idx:02d}(x: i64, out: StdoutCap) -> (i64, StdoutCap) {{
    let (s, out1) = route_score(x, out);
    (s + {idx}, out1)
}}
"""
    return f"""use crate::route_score::{{route_score, StdoutCap}};

// IO handler contract: writes tag to stdout
pub fn handler_{idx:02d}(x: i64, out: StdoutCap) -> (i64, StdoutCap) {{
    let (s, out1) = route_score(x, out);
    let out2 = out1.write("handled_{idx}");
    (s + {idx}, out2)
}}
"""


def bench_n(n: int) -> dict:
    case_dir = TMP_DIR / f"n_{n}"
    case_dir.mkdir(parents=True, exist_ok=True)
    pure_count = math.ceil(n / 2)
    io_count = n - pure_count

    # ------------------------------------------------------------------
    # 1. Binaric store setup + propagation timing
    # ------------------------------------------------------------------
    store_dir = case_dir / "binaric_store"
    sexpr_dir = case_dir / "sexpr"
    sexpr_dir.mkdir()

    v1_file = sexpr_dir / "route_score_v1.sexpr"
    v2_file = sexpr_dir / "route_score_v2.sexpr"
    v3_file = sexpr_dir / "route_score_v3.sexpr"
    v1_file.write_text(route_score_v1_sexpr(), encoding="utf-8")
    v2_file.write_text(route_score_v2_sexpr(), encoding="utf-8")
    v3_file.write_text(route_score_v3_sexpr(), encoding="utf-8")

    v1_hash = json.loads(
        run_cmd([str(BINARIC_BIN), "store", "put", str(v1_file), "--name", "route_score", "--store", str(store_dir)]).stdout
    )["hash"]
    v2_hash = json.loads(
        run_cmd([str(BINARIC_BIN), "store", "put", str(v2_file), "--store", str(store_dir)]).stdout
    )["hash"]
    v3_hash = json.loads(
        run_cmd([str(BINARIC_BIN), "store", "put", str(v3_file), "--store", str(store_dir)]).stdout
    )["hash"]

    handler_names: list[tuple[str, bool]] = []
    for i in range(1, n + 1):
        is_pure = i <= pure_count
        name = f"handler_{i:02d}"
        hf = sexpr_dir / f"{name}.sexpr"
        hf.write_text(handler_sexpr(i, v1_hash, is_pure), encoding="utf-8")
        run_cmd([str(BINARIC_BIN), "store", "put", str(hf), "--name", name, "--store", str(store_dir)])
        handler_names.append((name, is_pure))

    # v1 -> v2 propagation across all N handlers
    t0 = time.perf_counter_ns()
    v1_to_v2_ok = 0
    for name, _is_pure in handler_names:
        res = run_cmd(
            [str(BINARIC_BIN), "store", "propagate", name, v1_hash, v2_hash, "--store", str(store_dir)],
            check=True,
        )
        if res.returncode == 0:
            v1_to_v2_ok += 1
    v1_to_v2_ms = round((time.perf_counter_ns() - t0) / 1_000_000.0, 2)
    assert v1_to_v2_ok == n

    # Verify v2 execution value on handler_01(x=5): 5*3 + 7 + 1 = 23, stdout=[]
    h1_run = json.loads(
        run_cmd([str(BINARIC_BIN), "store", "run", "handler_01", "5", "cap:stdout", "--store", str(store_dir)]).stdout
    )
    assert h1_run["stdout"] == [] and h1_run["results"][0] == "I64(23)", h1_run

    # v2 -> v3 propagation attempt (v3 adds [io] while keeping identical types)
    t1 = time.perf_counter_ns()
    pure_rejected = 0
    io_accepted = 0
    silent_leaks = 0
    for name, is_pure in handler_names:
        res = run_cmd(
            [str(BINARIC_BIN), "store", "propagate", name, v2_hash, v3_hash, "--store", str(store_dir)],
            check=False,
        )
        if is_pure:
            if res.returncode != 0 and "effect violation" in res.stderr.lower():
                pure_rejected += 1
            else:
                silent_leaks += 1
        else:
            if res.returncode == 0:
                io_accepted += 1
            else:
                raise RuntimeError(f"expected IO handler {name} to accept v3: {res.stderr}")
    v2_to_v3_ms = round((time.perf_counter_ns() - t1) / 1_000_000.0, 2)

    assert pure_rejected == pure_count, f"pure_rejected={pure_rejected} != {pure_count}"
    assert io_accepted == io_count, f"io_accepted={io_accepted} != {io_count}"
    assert silent_leaks == 0

    # Verify handler_01 is STILL pure and unmodified after rejected v3 attempt
    h1_after = json.loads(
        run_cmd([str(BINARIC_BIN), "store", "run", "handler_01", "5", "cap:stdout", "--store", str(store_dir)]).stdout
    )
    assert h1_after["stdout"] == [] and h1_after["results"][0] == "I64(23)", h1_after

    # ------------------------------------------------------------------
    # 2. Equivalent Python & Rust multi-file workspaces (audit surface + v3 leak check)
    # ------------------------------------------------------------------
    py_dir = case_dir / "py_ws"
    py_dir.mkdir()
    (py_dir / "route_score.py").write_text(py_route_score(1), encoding="utf-8")
    py_caller_bytes = 0
    for i in range(1, n + 1):
        txt = py_handler(i, i <= pure_count)
        (py_dir / f"handler_{i:02d}.py").write_text(txt, encoding="utf-8")
        py_caller_bytes += len(txt)

    (py_dir / "check_leak.py").write_text(
        """class StdoutCap:
    def __init__(self):
        self.lines = []
    def write(self, msg: str):
        self.lines.append(msg)
        return self

from handler_01 import handler_01
cap = StdoutCap()
val, cap = handler_01(5, cap)
print(f"{val}|{'/'.join(cap.lines)}")
""",
        encoding="utf-8",
    )
    # Upgrade Python route_score to v3 and verify handler_01 silently leaks "debug"
    (py_dir / "route_score.py").write_text(py_route_score(3), encoding="utf-8")
    py_v3_res = run_cmd(["python3", "check_leak.py"], cwd=py_dir, check=False)
    py_silent_leak = py_v3_res.returncode == 0 and py_v3_res.stdout.strip() == "23|debug"
    assert py_silent_leak, f"expected Python silent leak, got: {py_v3_res.stdout} / {py_v3_res.stderr}"

    rs_dir = case_dir / "rs_ws"
    rs_dir.mkdir()
    (rs_dir / "route_score.rs").write_text(rs_route_score(1), encoding="utf-8")
    rs_caller_bytes = 0
    mods = ["mod route_score;"]
    for i in range(1, n + 1):
        txt = rs_handler(i, i <= pure_count)
        (rs_dir / f"handler_{i:02d}.rs").write_text(txt, encoding="utf-8")
        rs_caller_bytes += len(txt)
        mods.append(f"mod handler_{i:02d};")

    (rs_dir / "main.rs").write_text(
        "\n".join(mods)
        + """

fn main() {
    let out = route_score::StdoutCap;
    let (v, _out) = handler_01::handler_01(5, out);
    println!("{v}");
}
""",
        encoding="utf-8",
    )
    # Upgrade Rust route_score to v3 (exact same Rust signature!), compile rustc -O, and observe silent leak
    (rs_dir / "route_score.rs").write_text(rs_route_score(3), encoding="utf-8")
    rs_bin = rs_dir / "app"
    rs_comp = run_cmd(["rustc", "-O", "main.rs", "-o", str(rs_bin)], cwd=rs_dir, check=False)
    rs_compile_ok = rs_comp.returncode == 0
    rs_run = run_cmd([str(rs_bin)], check=False)
    rs_silent_leak = rs_compile_ok and rs_run.returncode == 0 and rs_run.stdout.strip() == "debug\n23"
    assert rs_silent_leak, f"expected Rust silent leak, got compile={rs_comp.returncode} out={rs_run.stdout!r}"

    v2_bytes = len(route_score_v2_sexpr())
    py_v2_bytes = len(py_route_score(2))
    rs_v2_bytes = len(rs_route_score(2))

    return {
        "n_callers": n,
        "pure_callers": pure_count,
        "io_callers": io_count,
        "audit_surface": {
            "python_callers_bytes": py_caller_bytes,
            "python_callers_est_tokens": round(py_caller_bytes / 4.0),
            "python_total_with_helper_bytes": py_caller_bytes + py_v2_bytes,
            "python_total_est_tokens": round((py_caller_bytes + py_v2_bytes) / 4.0),
            "rust_callers_bytes": rs_caller_bytes,
            "rust_callers_est_tokens": round(rs_caller_bytes / 4.0),
            "rust_total_with_helper_bytes": rs_caller_bytes + rs_v2_bytes,
            "rust_total_est_tokens": round((rs_caller_bytes + rs_v2_bytes) / 4.0),
            "binaric_edited_helper_bytes": v2_bytes,
            "binaric_edited_helper_est_tokens": round(v2_bytes / 4.0),
        },
        "binaric_propagation": {
            "v1_to_v2_ok": v1_to_v2_ok,
            "v1_to_v2_ms": v1_to_v2_ms,
            "v2_to_v3_ms": v2_to_v3_ms,
            "pure_callers_rejected": pure_rejected,
            "io_callers_accepted": io_accepted,
            "silent_effect_leaks": silent_leaks,
        },
        "text_baseline_v3_check": {
            "rust_opt_compile_exit_zero": rs_compile_ok,
            "rust_silent_leak_observed": rs_silent_leak,
            "python_run_exit_zero": py_v3_res.returncode == 0,
            "python_silent_leak_observed": py_silent_leak,
        },
    }


def main() -> None:
    if not BINARIC_BIN.exists():
        raise RuntimeError(f"release binary missing at {BINARIC_BIN}; run `cargo build --release` first")
    if TMP_DIR.exists():
        shutil.rmtree(TMP_DIR)
    TMP_DIR.mkdir(parents=True, exist_ok=True)
    OUT_JSON.parent.mkdir(parents=True, exist_ok=True)

    rows = [bench_n(n) for n in (1, 5, 10, 25, 50)]
    payload = {
        "notes": {
            "token_estimate_formula": "chars / 4 (byte count == char count for ASCII source)",
            "contract": "route_score has signature (i64, Cap<Stdout>) -> (i64, Cap<Stdout>) across v1/v2 (PURE) and v3 (IO).",
        },
        "scaling": rows,
    }
    OUT_JSON.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")

    print("=== PILLAR 2: MULTI-CALLER REFACTOR & EFFECT-LEAK SCALING ===")
    print(
        f"{'N':>4} {'Pure':>5} {'IO':>4} | {'Py Audit':>10} {'Rs Audit':>10} {'Bin Helper':>11} | {'v1->v2':>9} {'v2->v3 Rej':>11} {'Leaks(Bin/Rs/Py)':>17}"
    )
    for r in rows:
        a = r["audit_surface"]
        p = r["binaric_propagation"]
        t = r["text_baseline_v3_check"]
        leaks_str = f"{p['silent_effect_leaks']}/{'YES' if t['rust_silent_leak_observed'] else 'NO'}/{'YES' if t['python_silent_leak_observed'] else 'NO'}"
        print(
            f"{r['n_callers']:>4} {r['pure_callers']:>5} {r['io_callers']:>4} | "
            f"{a['python_total_est_tokens']:>6} tok {a['rust_total_est_tokens']:>6} tok {a['binaric_edited_helper_est_tokens']:>7} tok | "
            f"{p['v1_to_v2_ms']:>6.1f} ms {p['pure_callers_rejected']:>5}/{r['pure_callers']:<5} {leaks_str:>17}"
        )
    print(f"\nWrote {OUT_JSON}")


if __name__ == "__main__":
    main()
