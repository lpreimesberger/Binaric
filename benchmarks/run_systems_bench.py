#!/usr/bin/env python3
"""
Pillar 1: Project Binaric v0.2 Systems & Cloud-Function Runtime Benchmark.

Measures across Binaric LLVM 18 ELF, Binaric BIRC Bytecode VM (CLI), Rust 1.89 (-O),
Node.js v22, and Python 3.12:
  1. Cold-start process latency (hello_loop(3), handle_request("hits"))
  2. Compute throughput (sum_to_n(1_000_000), lcg_mix(10_000_000))
  3. Inner-loop verify / compile latency (hello_loop)
  4. Deployable artifact byte sizes & peak RSS (KB)

Bit-for-bit output equivalence is asserted across all runtimes before timing.
"""

from __future__ import annotations

import json
import os
import platform
import re
import shutil
import statistics
import subprocess
import sys
import time
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
BINARIC_BIN = REPO_ROOT / "target" / "release" / "binaric"
PYTHON_BIN = os.path.realpath(sys.executable)
NODE_BIN = os.path.realpath(shutil.which("node") or "node")
TMP_DIR = Path("/tmp/binaric-sys-bench")
OUT_JSON = Path(__file__).resolve().parent / "results" / "systems.json"


def run_cmd(cmd: list[str], cwd: Path | None = None) -> subprocess.CompletedProcess[str]:
    res = subprocess.run(
        cmd,
        cwd=str(cwd) if cwd else None,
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


def time_command(
    cmd: list[str], warmup: int, runs: int, cwd: Path | None = None
) -> dict[str, float]:
    for _ in range(warmup):
        run_cmd(cmd, cwd=cwd)
    samples: list[int] = []
    for _ in range(runs):
        t0 = time.perf_counter_ns()
        res = subprocess.run(
            cmd,
            cwd=str(cwd) if cwd else None,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
            text=True,
            check=False,
        )
        t1 = time.perf_counter_ns()
        if res.returncode != 0:
            raise RuntimeError(
                f"timed command failed ({res.returncode}): {' '.join(cmd)}\nstderr:\n{res.stderr}"
            )
        samples.append(t1 - t0)
    return stats_ms(samples)


def measure_peak_rss_kb(cmd: list[str], runs: int = 5) -> dict[str, int | float]:
    time_bin = shutil.which("/usr/bin/time") or shutil.which("time")
    if not time_bin or not Path(time_bin).exists():
        return {"error": -1}
    rss_values: list[int] = []
    for _ in range(runs):
        res = subprocess.run(
            [time_bin, "-v", *cmd],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
            text=True,
            check=False,
        )
        if res.returncode != 0:
            raise RuntimeError(f"/usr/bin/time failed on {cmd}: {res.stderr}")
        m = re.search(r"Maximum resident set size \(kbytes\):\s*(\d+)", res.stderr)
        if not m:
            raise RuntimeError(f"could not parse RSS from:\n{res.stderr}")
        rss_values.append(int(m.group(1)))
    return {
        "runs": runs,
        "median_kb": int(statistics.median(rss_values)),
        "min_kb": min(rss_values),
        "max_kb": max(rss_values),
    }


def extract_hello_loop_sexpr() -> str:
    res = run_cmd([str(BINARIC_BIN), "demo"])
    marker = "Canonical S-Expr:\n"
    idx = res.stdout.find(marker)
    if idx < 0:
        raise RuntimeError("could not find Canonical S-Expr in `binaric demo` output")
    tail = res.stdout[idx + len(marker) :]
    end_idx = tail.find("\nrun(n=0)")
    if end_idx < 0:
        raise RuntimeError("could not find end of S-Expr in `binaric demo` output")
    return tail[:end_idx].strip() + "\n"


def format_birc_json_output(raw_json: str) -> str:
    data = json.loads(raw_json)
    lines = list(data.get("stdout", []))
    for r in data.get("results", []):
        if r.startswith("I64(") and r.endswith(")"):
            lines.append(r[4:-1])
        elif r.startswith("Bool(") and r.endswith(")"):
            lines.append(r[5:-1])
        elif r.startswith("Str(") and r.endswith(")"):
            lines.append(json.loads(r[4:-1]))
        elif r.startswith("Cap("):
            continue
        else:
            lines.append(r)
    return "\n".join(lines)


def setup_sources() -> dict[str, dict[str, Path]]:
    if TMP_DIR.exists():
        shutil.rmtree(TMP_DIR)
    TMP_DIR.mkdir(parents=True, exist_ok=True)
    OUT_JSON.parent.mkdir(parents=True, exist_ok=True)

    store_dir = TMP_DIR / "store"
    files: dict[str, dict[str, Path]] = {}

    # ------------------------------------------------------------------
    # 1. hello_loop
    # ------------------------------------------------------------------
    hello_dir = TMP_DIR / "hello_loop"
    hello_dir.mkdir()
    hello_sexpr = hello_dir / "hello_loop.sexpr"
    hello_sexpr.write_text(extract_hello_loop_sexpr(), encoding="utf-8")

    hello_rs = hello_dir / "hello_loop.rs"
    hello_rs.write_text(
        """use std::env;
fn main() {
    let n: i64 = env::args().nth(1).expect("n").parse().expect("i64");
    if n > 0 {
        for i in 0..n {
            if (i & 1) == 0 {
                println!("hello");
            } else {
                println!("world");
            }
        }
    }
}
""",
        encoding="utf-8",
    )

    hello_py = hello_dir / "hello_loop.py"
    hello_py.write_text(
        """import sys
n = int(sys.argv[1])
if n > 0:
    for i in range(n):
        print("hello" if (i & 1) == 0 else "world")
""",
        encoding="utf-8",
    )

    hello_mjs = hello_dir / "hello_loop.mjs"
    hello_mjs.write_text(
        """const n = Number(process.argv[2]);
if (n > 0) {
    for (let i = 0; i < n; i++) {
        console.log((i & 1) === 0 ? "hello" : "world");
    }
}
""",
        encoding="utf-8",
    )
    files["hello_loop"] = {
        "dir": hello_dir,
        "sexpr": hello_sexpr,
        "rs": hello_rs,
        "py": hello_py,
        "mjs": hello_mjs,
        "binaric_elf": hello_dir / "hello_binaric",
        "rust_elf": hello_dir / "hello_rust",
        "rust_dbg": hello_dir / "hello_rust_dbg",
    }

    # ------------------------------------------------------------------
    # 2. bump_counter + handle_request
    # ------------------------------------------------------------------
    req_dir = TMP_DIR / "handle_request"
    req_dir.mkdir()
    bump_sexpr = req_dir / "bump_counter.sexpr"
    bump_sexpr.write_text(
        """(program [kv] ((%kv (cap kv)) (%key str)) -> ((cap kv) i64)
  ((%kv1 %cur) (bedrock kv_get %kv %key))
  (%one (const i64 1))
  (%next (prim add %cur %one))
  (%kv2 (bedrock kv_put %kv1 %key %next))
  (results %kv2 %next))
""",
        encoding="utf-8",
    )
    put_res = run_cmd(
        [
            str(BINARIC_BIN),
            "store",
            "put",
            str(bump_sexpr),
            "--name",
            "bump_counter",
            "--store",
            str(store_dir),
        ]
    )
    bump_hash = json.loads(put_res.stdout)["hash"]

    req_sexpr = req_dir / "handle_request.sexpr"
    req_sexpr.write_text(
        f"""(program [io kv] ((%out (cap stdout)) (%kv (cap kv)) (%key str)) -> ((cap stdout) (cap kv) i64)
  ((%kv1 %cnt) (call #{bump_hash} [kv] ((cap kv) str) -> ((cap kv) i64) %kv %key))
  (%one (const i64 1))
  (%is_repeat (prim lt %one %cnt))
  (%out1
    (gamma %is_repeat ((%g_out (cap stdout) %out)) -> ((cap stdout))
      (branch false ((%f_out (cap stdout))) -> ((cap stdout))
        (%m0 (const str "first"))
        (%w0 (bedrock stdout_write %f_out %m0))
        (results %w0))
      (branch true ((%t_out (cap stdout))) -> ((cap stdout))
        (%m1 (const str "repeat"))
        (%w1 (bedrock stdout_write %t_out %m1))
        (results %w1))))
  (results %out1 %kv1 %cnt))
""",
        encoding="utf-8",
    )
    run_cmd(
        [
            str(BINARIC_BIN),
            "store",
            "put",
            str(req_sexpr),
            "--name",
            "handle_request",
            "--store",
            str(store_dir),
        ]
    )

    req_rs = req_dir / "handle_request.rs"
    req_rs.write_text(
        """use std::collections::HashMap;
use std::env;

fn bump_counter(kv: &mut HashMap<String, i64>, key: &str) -> i64 {
    let cur = *kv.get(key).unwrap_or(&0);
    let next = cur + 1;
    kv.insert(key.to_string(), next);
    next
}

fn handle_request(kv: &mut HashMap<String, i64>, key: &str) -> i64 {
    let cnt = bump_counter(kv, key);
    if cnt > 1 {
        println!("repeat");
    } else {
        println!("first");
    }
    cnt
}

fn main() {
    let key = env::args().nth(1).expect("key");
    let mut kv = HashMap::new();
    let cnt = handle_request(&mut kv, &key);
    println!("{cnt}");
}
""",
        encoding="utf-8",
    )

    req_py = req_dir / "handle_request.py"
    req_py.write_text(
        """import sys

def bump_counter(kv: dict[str, int], key: str) -> int:
    nxt = kv.get(key, 0) + 1
    kv[key] = nxt
    return nxt

def handle_request(kv: dict[str, int], key: str) -> int:
    cnt = bump_counter(kv, key)
    print("repeat" if cnt > 1 else "first")
    return cnt

kv: dict[str, int] = {}
print(handle_request(kv, sys.argv[1]))
""",
        encoding="utf-8",
    )

    req_mjs = req_dir / "handle_request.mjs"
    req_mjs.write_text(
        """function bumpCounter(kv, key) {
    const nxt = (kv.get(key) ?? 0) + 1;
    kv.set(key, nxt);
    return nxt;
}

function handleRequest(kv, key) {
    const cnt = bumpCounter(kv, key);
    console.log(cnt > 1 ? "repeat" : "first");
    return cnt;
}

const kv = new Map();
console.log(handleRequest(kv, process.argv[2]));
""",
        encoding="utf-8",
    )
    files["handle_request"] = {
        "dir": req_dir,
        "store": store_dir,
        "sexpr": req_sexpr,
        "rs": req_rs,
        "py": req_py,
        "mjs": req_mjs,
        "binaric_elf": req_dir / "handle_request_binaric",
        "rust_elf": req_dir / "handle_request_rust",
    }

    # ------------------------------------------------------------------
    # 3. sum_to_n
    # ------------------------------------------------------------------
    sum_dir = TMP_DIR / "sum_to_n"
    sum_dir.mkdir()
    sum_sexpr = sum_dir / "sum_to_n.sexpr"
    sum_sexpr.write_text(
        """(program [] ((%n i64)) -> (i64)
  (%zero (const i64 0))
  (%pos (prim lt %zero %n))
  (%res
    (gamma %pos ((%g_n i64 %n)) -> (i64)
      (branch false ((%f_n i64)) -> (i64)
        (%z (const i64 0))
        (results %z))
      (branch true ((%t_n i64)) -> (i64)
        (%acc0 (const i64 0))
        ((%out_n %out_acc)
          (theta ((%l_n i64 %t_n) (%l_acc i64 %acc0))
            (%z0 (const i64 0))
            (%one (const i64 1))
            (%next_n (prim sub %l_n %one))
            (%cont (prim lt %z0 %next_n))
            (%next_acc (prim add %l_acc %l_n))
            (results %cont %next_n %next_acc)))
        (results %out_acc))))
  (results %res))
""",
        encoding="utf-8",
    )

    sum_rs = sum_dir / "sum_to_n.rs"
    sum_rs.write_text(
        """use std::env;
fn main() {
    let n: i64 = env::args().nth(1).expect("n").parse().expect("i64");
    let mut acc: i64 = 0;
    if n > 0 {
        let mut i = n;
        while i > 0 {
            acc = acc.wrapping_add(i);
            i -= 1;
        }
    }
    println!("{acc}");
}
""",
        encoding="utf-8",
    )

    sum_py = sum_dir / "sum_to_n.py"
    sum_py.write_text(
        """import sys
n = int(sys.argv[1])
acc = 0
if n > 0:
    for i in range(1, n + 1):
        acc += i
print(acc)
""",
        encoding="utf-8",
    )

    sum_mjs = sum_dir / "sum_to_n.mjs"
    sum_mjs.write_text(
        """const n = Number(process.argv[2]);
let acc = 0;
if (n > 0) {
    for (let i = 1; i <= n; i++) {
        acc += i;
    }
}
console.log(acc);
""",
        encoding="utf-8",
    )
    files["sum_to_n"] = {
        "dir": sum_dir,
        "sexpr": sum_sexpr,
        "rs": sum_rs,
        "py": sum_py,
        "mjs": sum_mjs,
        "binaric_elf": sum_dir / "sum_to_n_binaric",
        "rust_elf": sum_dir / "sum_to_n_rust",
    }

    # ------------------------------------------------------------------
    # 4. lcg_mix (non-SCEV-foldable 31-bit LCG state machine)
    # ------------------------------------------------------------------
    lcg_dir = TMP_DIR / "lcg_mix"
    lcg_dir.mkdir()
    lcg_sexpr = lcg_dir / "lcg_mix.sexpr"
    lcg_sexpr.write_text(
        """(program [] ((%n i64)) -> (i64)
  (%zero (const i64 0))
  (%seed (const i64 123456789))
  (%pos (prim lt %zero %n))
  (%res
    (gamma %pos ((%g_n i64 %n) (%g_seed i64 %seed)) -> (i64)
      (branch false ((%f_n i64) (%f_seed i64)) -> (i64)
        (results %f_seed))
      (branch true ((%t_n i64) (%t_seed i64)) -> (i64)
        (%i0 (const i64 0))
        ((%out_n %out_i %out_x)
          (theta ((%l_n i64 %t_n) (%l_i i64 %i0) (%l_x i64 %t_seed))
            (%a (const i64 1664525))
            (%c (const i64 1013904223))
            (%mask (const i64 2147483647))
            (%one (const i64 1))
            (%mul (prim mul %l_x %a))
            (%add (prim add %mul %c))
            (%next_x (prim bitand %add %mask))
            (%next_i (prim add %l_i %one))
            (%cont (prim lt %next_i %l_n))
            (results %cont %l_n %next_i %next_x)))
        (results %out_x))))
  (results %res))
""",
        encoding="utf-8",
    )

    lcg_rs = lcg_dir / "lcg_mix.rs"
    lcg_rs.write_text(
        """use std::env;
fn main() {
    let n: i64 = env::args().nth(1).expect("n").parse().expect("i64");
    let mut x: i64 = 123456789;
    if n > 0 {
        for _ in 0..n {
            x = (x.wrapping_mul(1664525).wrapping_add(1013904223)) & 2147483647;
        }
    }
    println!("{x}");
}
""",
        encoding="utf-8",
    )

    lcg_py = lcg_dir / "lcg_mix.py"
    lcg_py.write_text(
        """import sys
n = int(sys.argv[1])
x = 123456789
if n > 0:
    for _ in range(n):
        x = (x * 1664525 + 1013904223) & 2147483647
print(x)
""",
        encoding="utf-8",
    )

    lcg_mjs = lcg_dir / "lcg_mix.mjs"
    lcg_mjs.write_text(
        """const n = Number(process.argv[2]);
let x = 123456789;
if (n > 0) {
    for (let i = 0; i < n; i++) {
        x = (x * 1664525 + 1013904223) & 2147483647;
    }
}
console.log(x);
""",
        encoding="utf-8",
    )
    files["lcg_mix"] = {
        "dir": lcg_dir,
        "sexpr": lcg_sexpr,
        "rs": lcg_rs,
        "py": lcg_py,
        "mjs": lcg_mjs,
        "binaric_elf": lcg_dir / "lcg_mix_binaric",
        "rust_elf": lcg_dir / "lcg_mix_rust",
    }

    return files


def main() -> None:
    if not BINARIC_BIN.exists():
        raise RuntimeError(f"release binary missing at {BINARIC_BIN}; run `cargo build --release` first")

    files = setup_sources()

    # Compile Binaric ELFs and Rust ELFs
    hello = files["hello_loop"]
    req = files["handle_request"]
    sum_w = files["sum_to_n"]
    lcg = files["lcg_mix"]

    run_cmd([str(BINARIC_BIN), "compile", str(hello["sexpr"]), "-o", str(hello["binaric_elf"])])
    run_cmd(["rustc", "-O", str(hello["rs"]), "-o", str(hello["rust_elf"])])
    run_cmd(["rustc", str(hello["rs"]), "-o", str(hello["rust_dbg"])])

    run_cmd([
        str(BINARIC_BIN), "compile", "handle_request",
        "--store", str(req["store"]), "-o", str(req["binaric_elf"]),
    ])
    run_cmd(["rustc", "-O", str(req["rs"]), "-o", str(req["rust_elf"])])

    run_cmd([str(BINARIC_BIN), "compile", str(sum_w["sexpr"]), "-o", str(sum_w["binaric_elf"])])
    run_cmd(["rustc", "-O", str(sum_w["rs"]), "-o", str(sum_w["rust_elf"])])

    run_cmd([str(BINARIC_BIN), "compile", str(lcg["sexpr"]), "-o", str(lcg["binaric_elf"])])
    run_cmd(["rustc", "-O", str(lcg["rs"]), "-o", str(lcg["rust_elf"])])

    # Create stripped copies for size comparison
    hello_binaric_strip = hello["dir"] / "hello_binaric_stripped"
    hello_rust_strip = hello["dir"] / "hello_rust_stripped"
    shutil.copy2(hello["binaric_elf"], hello_binaric_strip)
    shutil.copy2(hello["rust_elf"], hello_rust_strip)
    run_cmd(["strip", str(hello_binaric_strip), str(hello_rust_strip)])

    # Verify bit-for-bit output equivalence on every workload
    def check_outputs(name: str, cmds: dict[str, list[str]], birc_keys: set[str] | None = None) -> str:
        outputs: dict[str, str] = {}
        for rt, cmd in cmds.items():
            raw = run_cmd(cmd).stdout
            norm = format_birc_json_output(raw) if (birc_keys and rt in birc_keys) else raw.strip()
            outputs[rt] = norm
        unique = set(outputs.values())
        if len(unique) != 1:
            raise AssertionError(f"Output mismatch on {name}: {outputs}")
        return next(iter(unique))

    eq_hello = check_outputs(
        "hello_loop(3)",
        {
            "binaric_elf": [str(hello["binaric_elf"]), "3"],
            "binaric_birc": [str(BINARIC_BIN), "bytecode", str(hello["sexpr"]), "--run", "3", "cap:stdout"],
            "rust": [str(hello["rust_elf"]), "3"],
            "node": [NODE_BIN, str(hello["mjs"]), "3"],
            "python": [PYTHON_BIN, str(hello["py"]), "3"],
        },
        birc_keys={"binaric_birc"},
    )
    assert eq_hello == "hello\nworld\nhello", f"unexpected hello_loop output: {eq_hello!r}"

    eq_req = check_outputs(
        "handle_request(hits)",
        {
            "binaric_elf": [str(req["binaric_elf"]), "hits"],
            "binaric_birc": [
                str(BINARIC_BIN), "bytecode", "handle_request",
                "--store", str(req["store"]), "--run", "cap:stdout", "cap:kv", "hits",
            ],
            "rust": [str(req["rust_elf"]), "hits"],
            "node": [NODE_BIN, str(req["mjs"]), "hits"],
            "python": [PYTHON_BIN, str(req["py"]), "hits"],
        },
        birc_keys={"binaric_birc"},
    )
    assert eq_req == "first\n1", f"unexpected handle_request output: {eq_req!r}"

    eq_sum_100 = check_outputs(
        "sum_to_n(100)",
        {
            "binaric_elf": [str(sum_w["binaric_elf"]), "100"],
            "binaric_birc": [str(BINARIC_BIN), "bytecode", str(sum_w["sexpr"]), "--run", "100"],
            "rust": [str(sum_w["rust_elf"]), "100"],
            "node": [NODE_BIN, str(sum_w["mjs"]), "100"],
            "python": [PYTHON_BIN, str(sum_w["py"]), "100"],
        },
        birc_keys={"binaric_birc"},
    )
    assert eq_sum_100 == "5050", f"unexpected sum_to_n(100): {eq_sum_100!r}"

    eq_sum_1m = check_outputs(
        "sum_to_n(1_000_000)",
        {
            "binaric_elf": [str(sum_w["binaric_elf"]), "1000000"],
            "rust": [str(sum_w["rust_elf"]), "1000000"],
            "node": [NODE_BIN, str(sum_w["mjs"]), "1000000"],
            "python": [PYTHON_BIN, str(sum_w["py"]), "1000000"],
        },
    )
    assert eq_sum_1m == "500000500000", f"unexpected sum_to_n(1_000_000): {eq_sum_1m!r}"

    eq_lcg_1k = check_outputs(
        "lcg_mix(1000)",
        {
            "binaric_elf": [str(lcg["binaric_elf"]), "1000"],
            "binaric_birc": [str(BINARIC_BIN), "bytecode", str(lcg["sexpr"]), "--run", "1000"],
            "rust": [str(lcg["rust_elf"]), "1000"],
            "node": [NODE_BIN, str(lcg["mjs"]), "1000"],
            "python": [PYTHON_BIN, str(lcg["py"]), "1000"],
        },
        birc_keys={"binaric_birc"},
    )

    eq_lcg_10m = check_outputs(
        "lcg_mix(10_000_000)",
        {
            "binaric_elf": [str(lcg["binaric_elf"]), "10000000"],
            "rust": [str(lcg["rust_elf"]), "10000000"],
            "node": [NODE_BIN, str(lcg["mjs"]), "10000000"],
            "python": [PYTHON_BIN, str(lcg["py"]), "10000000"],
        },
    )

    # Emit LLVM IR for sum_to_n and compile -O2 -S to check SCEV folding honestly
    sum_ll = run_cmd([str(BINARIC_BIN), "emit-ll", str(sum_w["sexpr"])]).stdout
    sum_ll_path = sum_w["dir"] / "sum_to_n.ll"
    sum_ll_path.write_text(sum_ll, encoding="utf-8")
    sum_opt_ir = run_cmd(["clang", "-Wno-override-module", "-O2", "-S", "-emit-llvm", str(sum_ll_path), "-o", "-"]).stdout
    sum_scev_folded = ("t5_loop:" not in sum_opt_ir) and ("t5_loop.preheader:" in sum_opt_ir or "mul i65" in sum_opt_ir)

    # ------------------------------------------------------------------
    # Benchmark runs
    # ------------------------------------------------------------------
    cold_start = {
        "hello_loop_3": {
            "binaric_elf": time_command([str(hello["binaric_elf"]), "3"], warmup=3, runs=30),
            "binaric_birc_cli": time_command(
                [str(BINARIC_BIN), "bytecode", str(hello["sexpr"]), "--run", "3", "cap:stdout"],
                warmup=3,
                runs=30,
            ),
            "rust_opt": time_command([str(hello["rust_elf"]), "3"], warmup=3, runs=30),
            "node_v22": time_command([NODE_BIN, str(hello["mjs"]), "3"], warmup=3, runs=30),
            "python_3_12": time_command([PYTHON_BIN, str(hello["py"]), "3"], warmup=3, runs=30),
        },
        "handle_request_hits": {
            "binaric_elf": time_command([str(req["binaric_elf"]), "hits"], warmup=3, runs=30),
            "binaric_birc_cli": time_command(
                [
                    str(BINARIC_BIN), "bytecode", "handle_request",
                    "--store", str(req["store"]), "--run", "cap:stdout", "cap:kv", "hits",
                ],
                warmup=3,
                runs=30,
            ),
            "rust_opt": time_command([str(req["rust_elf"]), "hits"], warmup=3, runs=30),
            "node_v22": time_command([NODE_BIN, str(req["mjs"]), "hits"], warmup=3, runs=30),
            "python_3_12": time_command([PYTHON_BIN, str(req["py"]), "hits"], warmup=3, runs=30),
        },
    }

    compute = {
        "lcg_mix_10m": {
            "expected_output": eq_lcg_10m,
            "binaric_elf": time_command([str(lcg["binaric_elf"]), "10000000"], warmup=2, runs=10),
            "rust_opt": time_command([str(lcg["rust_elf"]), "10000000"], warmup=2, runs=10),
            "node_v22": time_command([NODE_BIN, str(lcg["mjs"]), "10000000"], warmup=2, runs=10),
            "python_3_12": time_command([PYTHON_BIN, str(lcg["py"]), "10000000"], warmup=2, runs=10),
        },
        "lcg_mix_1k_birc_cli": {
            "expected_output": eq_lcg_1k,
            "binaric_birc_cli": time_command(
                [str(BINARIC_BIN), "bytecode", str(lcg["sexpr"]), "--run", "1000"], warmup=2, runs=10
            ),
        },
        "sum_to_n_1m": {
            "expected_output": eq_sum_1m,
            "binaric_llvm_scev_folded_o1": sum_scev_folded,
            "binaric_elf": time_command([str(sum_w["binaric_elf"]), "1000000"], warmup=2, runs=10),
            "rust_opt": time_command([str(sum_w["rust_elf"]), "1000000"], warmup=2, runs=10),
            "node_v22": time_command([NODE_BIN, str(sum_w["mjs"]), "1000000"], warmup=2, runs=10),
            "python_3_12": time_command([PYTHON_BIN, str(sum_w["py"]), "1000000"], warmup=2, runs=10),
        },
    }

    verify_compile_latency = {
        "binaric_check_hello": time_command(
            [str(BINARIC_BIN), "check", str(hello["sexpr"])], warmup=2, runs=10
        ),
        "binaric_bytecode_hello": time_command(
            [str(BINARIC_BIN), "bytecode", str(hello["sexpr"])], warmup=2, runs=10
        ),
        "binaric_compile_hello": time_command(
            [str(BINARIC_BIN), "compile", str(hello["sexpr"]), "-o", str(hello["dir"] / "tmp_out")],
            warmup=2,
            runs=10,
        ),
        "rustc_debug_hello": time_command(
            ["rustc", str(hello["rs"]), "-o", str(hello["dir"] / "tmp_rs_dbg")],
            warmup=2,
            runs=10,
        ),
        "rustc_opt_hello": time_command(
            ["rustc", "-O", str(hello["rs"]), "-o", str(hello["dir"] / "tmp_rs_opt")],
            warmup=2,
            runs=10,
        ),
        "node_check_hello": time_command(
            [NODE_BIN, "--check", str(hello["mjs"])], warmup=2, runs=10
        ),
        "python_py_compile_hello": time_command(
            [PYTHON_BIN, "-m", "py_compile", str(hello["py"])], warmup=2, runs=10
        ),
    }

    # Artifact sizes
    birc_hello_info = json.loads(run_cmd([str(BINARIC_BIN), "bytecode", str(hello["sexpr"])]).stdout)
    birc_req_info = json.loads(
        run_cmd([str(BINARIC_BIN), "bytecode", "handle_request", "--store", str(req["store"])]).stdout
    )
    birc_sum_info = json.loads(run_cmd([str(BINARIC_BIN), "bytecode", str(sum_w["sexpr"])]).stdout)
    birc_lcg_info = json.loads(run_cmd([str(BINARIC_BIN), "bytecode", str(lcg["sexpr"])]).stdout)

    python_real = Path(PYTHON_BIN)
    node_real = Path(NODE_BIN)

    artifact_sizes_bytes = {
        "hello_loop": {
            "binaric_birc_exec": birc_hello_info["exec_bytes"],
            "binaric_birc_full": birc_hello_info["full_bytes_with_sourcemap"],
            "binaric_elf": hello["binaric_elf"].stat().st_size,
            "binaric_elf_stripped": hello_binaric_strip.stat().st_size,
            "rust_opt_elf": hello["rust_elf"].stat().st_size,
            "rust_opt_elf_stripped": hello_rust_strip.stat().st_size,
            "node_script": hello["mjs"].stat().st_size,
            "python_script": hello["py"].stat().st_size,
            "binaric_sexpr": hello["sexpr"].stat().st_size,
        },
        "handle_request": {
            "binaric_birc_exec": birc_req_info["exec_bytes"],
            "binaric_birc_full": birc_req_info["full_bytes_with_sourcemap"],
            "binaric_elf": req["binaric_elf"].stat().st_size,
            "rust_opt_elf": req["rust_elf"].stat().st_size,
            "node_script": req["mjs"].stat().st_size,
            "python_script": req["py"].stat().st_size,
        },
        "sum_to_n": {
            "binaric_birc_exec": birc_sum_info["exec_bytes"],
            "binaric_birc_full": birc_sum_info["full_bytes_with_sourcemap"],
            "binaric_elf": sum_w["binaric_elf"].stat().st_size,
            "rust_opt_elf": sum_w["rust_elf"].stat().st_size,
        },
        "lcg_mix": {
            "binaric_birc_exec": birc_lcg_info["exec_bytes"],
            "binaric_birc_full": birc_lcg_info["full_bytes_with_sourcemap"],
            "binaric_elf": lcg["binaric_elf"].stat().st_size,
            "rust_opt_elf": lcg["rust_elf"].stat().st_size,
        },
        "host_runtime_binaries": {
            "binaric_cli_release": BINARIC_BIN.stat().st_size,
            "node_binary": node_real.stat().st_size,
            "python3_binary": python_real.stat().st_size,
        },
    }

    peak_rss_kb = {
        "hello_loop_3": {
            "binaric_elf": measure_peak_rss_kb([str(hello["binaric_elf"]), "3"]),
            "binaric_birc_cli": measure_peak_rss_kb(
                [str(BINARIC_BIN), "bytecode", str(hello["sexpr"]), "--run", "3", "cap:stdout"]
            ),
            "rust_opt": measure_peak_rss_kb([str(hello["rust_elf"]), "3"]),
            "node_v22": measure_peak_rss_kb([NODE_BIN, str(hello["mjs"]), "3"]),
            "python_3_12": measure_peak_rss_kb([PYTHON_BIN, str(hello["py"]), "3"]),
        }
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
            "rustc": run_cmd(["rustc", "--version"]).stdout.strip(),
            "clang": run_cmd(["clang", "--version"]).stdout.splitlines()[0].strip(),
            "python": run_cmd(["python3", "--version"]).stdout.strip(),
            "node": run_cmd(["node", "--version"]).stdout.strip(),
        },
        "cold_start": cold_start,
        "compute": compute,
        "verify_compile_latency": verify_compile_latency,
        "artifact_sizes_bytes": artifact_sizes_bytes,
        "peak_rss_kb": peak_rss_kb,
    }

    OUT_JSON.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")

    # Print crisp terminal summary
    print("=== PILLAR 1: COLD-START LATENCY (median ms, 30 runs) ===")
    for workload, table in cold_start.items():
        print(f"\n[{workload}]")
        for rt, s in table.items():
            print(f"  {rt:<20} median={s['median_ms']:>7.3f} ms  p95={s['p95_ms']:>7.3f} ms")

    print("\n=== PILLAR 1: COMPUTE THROUGHPUT (median ms, 10 runs) ===")
    for workload, table in compute.items():
        print(f"\n[{workload}]")
        for rt, s in table.items():
            if isinstance(s, dict):
                print(f"  {rt:<20} median={s['median_ms']:>7.3f} ms  p95={s['p95_ms']:>7.3f} ms")
            else:
                print(f"  {rt}={s}")

    print("\n=== PILLAR 1: VERIFY / COMPILE LATENCY (hello_loop, median ms, 10 runs) ===")
    for step_name, s in verify_compile_latency.items():
        print(f"  {step_name:<25} median={s['median_ms']:>7.3f} ms  p95={s['p95_ms']:>7.3f} ms")

    print("\n=== PILLAR 1: PEAK RSS (hello_loop 3, median KB) ===")
    for rt, s in peak_rss_kb["hello_loop_3"].items():
        print(f"  {rt:<20} median={s.get('median_kb', -1)} KB")

    print(f"\nWrote {OUT_JSON}")


if __name__ == "__main__":
    main()
