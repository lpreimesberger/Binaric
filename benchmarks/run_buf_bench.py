#!/usr/bin/env python3
"""
Pillar 7 Benchmark: Linear Byte-Buffer (`Buf`) Primitives -> Native LLVM 18 ELF.

Measures the `v0.8a` Buf primops (`buf_new`, `buf_of_bytes`, `buf_len`, `buf_get`,
`buf_set`, `buf_write`, `buf_read`, `buf_freeze`) lowered through `binaric compile`
to standalone native ELF binaries, asserting **3-way equivalence** across the
RVSDG interpreter, the `BIRC` bytecode VM, and LLVM 18 native ELF, and comparing
in-place byte-buffer throughput against Rust 1.89 (`rustc -O`) and Python 3.12.

Workloads:
  - `upper`: ASCII upper-case via `buf_of_bytes` + `buf_get`/`buf_set` theta loop + `buf_freeze`.
  - `reverse`: reverse via `buf_new` + `bytes_at`/`buf_set` theta loop + `buf_freeze`.

Both exercise the mutable linear `Buf` in a tight RVSDG `theta` loop (the same
shape as the Pillar 6 `sensor_filter` DSP loop), so they measure the native-ELF
lowering of the Buf primops rather than just process spawn.
"""

from __future__ import annotations

import json
import os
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
# NB: `rustc` is invoked by name (not realpath'd) so the rustup shim proxies to the
# real toolchain; realpath resolves the shim to the rustup binary and breaks `-O`.
RUSTC_BIN = "rustc"
TMP_DIR = Path("/tmp/binaric-buf-bench")
OUT_JSON = Path(__file__).resolve().parent / "results" / "buf_native.json"

# Fuel note: the CLI interpreter/BIRC VM default to DEFAULT_FUEL = 10_000. The
# `upper`/`reverse` theta loops cost ~9-10 primops per byte, so the interpreter
# and BIRC VM are cross-checked at a small input; the native ELF (no fuel bound)
# runs the large-input throughput case.
SMALL_INPUT_BYTES = 256
LARGE_INPUT_BYTES = 32 * 1024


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
            f"command failed ({res.returncode}): {' '.join(map(str, cmd))}\n"
            f"stdout:\n{res.stdout}\nstderr:\n{res.stderr}"
        )
    return res


def stats_ms(samples_ns: list[int]) -> dict[str, float]:
    ms = sorted(s / 1_000_000.0 for s in samples_ns)
    n = len(ms)
    p95_idx = min(n - 1, max(0, int(round(0.95 * (n - 1)))))
    return {
        "median_ms": round(statistics.median(ms), 3),
        "p95_ms": round(ms[p95_idx], 3),
        "min_ms": round(ms[0], 3),
        "max_ms": round(ms[-1], 3),
    }


def time_command(cmd: list[str], warmup: int = 2, runs: int = 10) -> dict[str, float]:
    for _ in range(warmup):
        run_cmd(cmd)
    samples: list[int] = []
    for _ in range(runs):
        t0 = time.perf_counter_ns()
        run_cmd(cmd)
        t1 = time.perf_counter_ns()
        samples.append(t1 - t0)
    return stats_ms(samples)


# ---------------------------------------------------------------------------
# Workload S-expressions (Binaric native-ELF lowering of the Buf primops)
# ---------------------------------------------------------------------------

UPPER_SEXPR = """(program [] ((%in bytes)) -> (bytes)
  (%n (prim bytes_len %in))
  (%k0 (const i64 0))
  (%b0 (prim buf_of_bytes %in))
  (%has (prim lt %k0 %n))
  (%res
    (gamma %has ((%g_b buf %b0) (%g_in bytes %in) (%g_n i64 %n)) -> (bytes)
      (branch false ((%f_b buf) (%f_in bytes) (%f_n i64)) -> (bytes)
        (%f_out (prim buf_freeze %f_b))
        (results %f_out))
      (branch true ((%t_b buf) (%t_in bytes) (%t_n i64)) -> (bytes)
        (%z (const i64 0))
        ((%l_b %l_in %l_n %l_i)
          (theta ((%b buf %t_b) (%in_v bytes %t_in) (%n_v i64 %t_n) (%i_v i64 %z))
            (%k1 (const i64 1))
            (%k32 (const i64 32))
            (%k96 (const i64 96))
            (%k123 (const i64 123))
            ((%b_g %ok %x) (prim buf_get %b %i_v))
            (%gt (prim lt %k96 %x))
            (%lt (prim lt %x %k123))
            (%is (prim and %gt %lt))
            (%y
              (if %is
                (then (%u (prim sub %x %k32)) (results %u))
                (else (results %x))))
            ((%b_s %ok2) (prim buf_set %b_g %i_v %y))
            (%next (prim add %i_v %k1))
            (%cont (prim lt %next %n_v))
            (results %cont %b_s %in_v %n_v %next)))
        (%t_out (prim buf_freeze %l_b))
        (results %t_out))))
  (results %res))
"""

REVERSE_SEXPR = """(program [] ((%in bytes)) -> (bytes)
  (%n (prim bytes_len %in))
  (%k0 (const i64 0))
  (%k1 (const i64 1))
  ((%okn %b0) (prim buf_new %n %k0))
  (%has (prim lt %k0 %n))
  (%res
    (gamma %has ((%g_b buf %b0) (%g_in bytes %in) (%g_n i64 %n)) -> (bytes)
      (branch false ((%f_b buf) (%f_in bytes) (%f_n i64)) -> (bytes)
        (%f_out (prim buf_freeze %f_b))
        (results %f_out))
      (branch true ((%t_b buf) (%t_in bytes) (%t_n i64)) -> (bytes)
        (%z (const i64 0))
        ((%l_b %l_in %l_n %l_i)
          (theta ((%b buf %t_b) (%in_v bytes %t_in) (%n_v i64 %t_n) (%i_v i64 %z))
            (%k1 (const i64 1))
            (%m1 (prim sub %n_v %k1))
            (%src (prim sub %m1 %i_v))
            ((%okb %x) (prim bytes_at %in_v %src))
            ((%b_s %ok2) (prim buf_set %b %i_v %x))
            (%next (prim add %i_v %k1))
            (%cont (prim lt %next %n_v))
            (results %cont %b_s %in_v %n_v %next)))
        (%t_out (prim buf_freeze %l_b))
        (results %t_out))))
  (results %res))
"""


def rust_upper_source() -> str:
    return r'''use std::env;

fn hex_val(c: u8) -> u8 {
    match c {
        b'0'..=b'9' => c - b'0',
        b'a'..=b'f' => c - b'a' + 10,
        b'A'..=b'F' => c - b'A' + 10,
        _ => 0,
    }
}
fn decode_hex(s: &str) -> Vec<u8> {
    let b = s.as_bytes();
    (0..b.len() / 2).map(|i| (hex_val(b[2 * i]) << 4) | hex_val(b[2 * i + 1])).collect()
}
fn encode_hex(v: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(v.len() * 2);
    for &x in v {
        s.push(HEX[(x >> 4) as usize] as char);
        s.push(HEX[(x & 15) as usize] as char);
    }
    s
}

fn main() {
    let hexs = env::args().nth(1).expect("hex input");
    let mut data = decode_hex(&hexs);
    for b in &mut data {
        if (97..=122).contains(b) {
            *b -= 32;
        }
    }
    print!("{}", encode_hex(&data));
}
'''


def rust_reverse_source() -> str:
    return r'''use std::env;

fn hex_val(c: u8) -> u8 {
    match c {
        b'0'..=b'9' => c - b'0',
        b'a'..=b'f' => c - b'a' + 10,
        b'A'..=b'F' => c - b'A' + 10,
        _ => 0,
    }
}
fn decode_hex(s: &str) -> Vec<u8> {
    let b = s.as_bytes();
    (0..b.len() / 2).map(|i| (hex_val(b[2 * i]) << 4) | hex_val(b[2 * i + 1])).collect()
}
fn encode_hex(v: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(v.len() * 2);
    for &x in v {
        s.push(HEX[(x >> 4) as usize] as char);
        s.push(HEX[(x & 15) as usize] as char);
    }
    s
}

fn main() {
    let hexs = env::args().nth(1).expect("hex input");
    let mut data = decode_hex(&hexs);
    data.reverse();
    print!("{}", encode_hex(&data));
}
'''


PY_UPPER = """import sys\n\ndata = bytes.fromhex(sys.argv[1])\nsys.stdout.write(bytes((c - 32) if 97 <= c <= 122 else c for c in data).hex())\n"""
PY_REVERSE = """import sys\n\ndata = bytes.fromhex(sys.argv[1])\nsys.stdout.write(data[::-1].hex())\n"""


def normalize_binaric_output(raw: str) -> str:
    """Canonicalize the three Binaric backend output formats to a lowercase hex string."""
    raw = raw.strip()
    # Native ELF: #x"<hex>"
    m = re.fullmatch(r'#x"([0-9a-fA-F]*)"', raw)
    if m:
        return m.group(1).lower()
    # Interpreter: results=[Bytes([72, 69, ...])]
    m = re.search(r"results=\[Bytes\(\[([0-9, ]*)\]\)\]", raw)
    if m:
        ints = [int(x) for x in m.group(1).split(",") if x.strip()]
        return bytes(ints).hex()
    # BIRC VM: JSON with results: ["Bytes(#x\"<hex>\")"]
    try:
        d = json.loads(raw)
        r = d["results"][0]
        m = re.search(r'#x"([0-9a-fA-F]*)"', r)
        if m:
            return m.group(1).lower()
    except (json.JSONDecodeError, KeyError, IndexError, TypeError):
        pass
    raise ValueError(f"unrecognized Binaric output: {raw!r}")


def build_workload(name: str, sexpr: str, rust_src: str, py_src: str) -> dict:
    d = TMP_DIR / name
    d.mkdir(parents=True, exist_ok=True)

    sexpr_path = d / f"{name}.sexpr"
    sexpr_path.write_text(sexpr, encoding="utf-8")

    rs_path = d / f"{name}.rs"
    rs_path.write_text(rust_src, encoding="utf-8")

    py_path = d / f"{name}.py"
    py_path.write_text(py_src, encoding="utf-8")

    elf = d / f"{name}_binaric_elf"
    rust_elf = d / f"{name}_rust_elf"

    run_cmd([str(BINARIC_BIN), "compile", str(sexpr_path), "-o", str(elf)])
    run_cmd([str(RUSTC_BIN), "-O", str(rs_path), "-o", str(rust_elf)])

    # Stripped ELF for size comparison
    elf_stripped = d / f"{name}_binaric_elf_stripped"
    shutil.copy2(elf, elf_stripped)
    run_cmd(["strip", str(elf_stripped)])

    birc_info = json.loads(run_cmd([str(BINARIC_BIN), "bytecode", str(sexpr_path)]).stdout)

    store_dir = d / "store"
    bnr_path = d / f"{name}.bnr"
    run_cmd([str(BINARIC_BIN), "store", "put", str(sexpr_path), "--name", name, "--store", str(store_dir)])
    run_cmd([str(BINARIC_BIN), "store", "export", name, "-o", str(bnr_path), "--store", str(store_dir)])

    return {
        "name": name,
        "dir": d,
        "sexpr": sexpr_path,
        "bnr": bnr_path,
        "elf": elf,
        "elf_stripped": elf_stripped,
        "rust_elf": rust_elf,
        "py": py_path,
        "birc_exec_bytes": birc_info["exec_bytes"],
        "birc_full_bytes": birc_info["full_bytes_with_sourcemap"],
        "elf_bytes": elf.stat().st_size,
        "elf_stripped_bytes": elf_stripped.stat().st_size,
        "num_instrs": birc_info["num_instrs"],
        "num_regs": birc_info["num_regs"],
    }


def reference_python(data: bytes, name: str) -> bytes:
    if name == "upper":
        return bytes((c - 32) if 97 <= c <= 122 else c for c in data)
    if name == "reverse":
        return data[::-1]
    raise ValueError(name)


def check_equivalence(w: dict, data: bytes, data_hex: str, large: bool = False) -> str:
    """Assert interp == BIRC VM == native ELF == Rust -O == Python, return hex."""
    if large:
        cmds = {
            "binaric_interp": [
                str(BINARIC_BIN),
                "run",
                str(w["bnr"]),
                "--engine",
                "interp",
                "--fuel",
                "unlimited",
                f'#x"{data_hex}"',
            ],
            "binaric_birc": [
                str(BINARIC_BIN),
                "run",
                str(w["bnr"]),
                "--engine",
                "birc",
                "--fuel",
                "unlimited",
                f'#x"{data_hex}"',
            ],
            "binaric_elf": [str(w["elf"]), f'#x"{data_hex}"'],
            "rust_opt": [str(w["rust_elf"]), data_hex],
            "python_3_12": [PYTHON_BIN, str(w["py"]), data_hex],
        }
    else:
        cmds = {
            "binaric_interp": [str(BINARIC_BIN), "run", str(w["sexpr"]), f'#x"{data_hex}"'],
            "binaric_birc": [str(BINARIC_BIN), "bytecode", str(w["sexpr"]), "--run", f'#x"{data_hex}"'],
            "binaric_elf": [str(w["elf"]), f'#x"{data_hex}"'],
            "rust_opt": [str(w["rust_elf"]), data_hex],
            "python_3_12": [PYTHON_BIN, str(w["py"]), data_hex],
        }
    norm: dict[str, str] = {}
    for rt, cmd in cmds.items():
        res = run_cmd(cmd)
        # The CLI interpreter (`binaric run`) writes its `results=[Bytes([...])]`
        # line to STDERR (stdout is empty); BIRC and native ELF write to stdout.
        raw = (res.stdout + res.stderr).strip()
        norm[rt] = (
            normalize_binaric_output(raw) if rt.startswith("binaric") else raw.lower()
        )
    want = reference_python(data, w["name"]).hex()
    if any(v != want for v in norm.values()):
        raise AssertionError(f"output mismatch on {w['name']}: want {want}, got {norm}")
    return want


def make_input(size: int) -> bytes:
    pat = b"The quick brown fox jumps over the lazy dog 1234567890!@#$%^&*()\n"
    return (pat * (size // len(pat) + 1))[:size]


def main() -> None:
    if not BINARIC_BIN.exists():
        raise RuntimeError(f"release binary missing at {BINARIC_BIN}; run `cargo build --release` first")
    if TMP_DIR.exists():
        shutil.rmtree(TMP_DIR)
    TMP_DIR.mkdir(parents=True, exist_ok=True)

    upper = build_workload("upper", UPPER_SEXPR, rust_upper_source(), PY_UPPER)
    reverse = build_workload("reverse", REVERSE_SEXPR, rust_reverse_source(), PY_REVERSE)

    small = make_input(SMALL_INPUT_BYTES)
    large = make_input(LARGE_INPUT_BYTES)

    results: dict = {
        "methodology": {
            "pillar": 7,
            "description": "Buf (linear byte-buffer) primops -> native LLVM 18 ELF; 3-way equivalence + throughput",
            "rustc": RUSTC_BIN,
            "python": PYTHON_BIN,
            "small_input_bytes": SMALL_INPUT_BYTES,
            "large_input_bytes": LARGE_INPUT_BYTES,
            "fuel_note": "small-input CLI checks use DEFAULT_FUEL=10_000; large-input binaric_birc/binaric_interp run .bnr with --fuel unlimited; native ELF has no fuel bound",
            "runs": {"throughput_warmup": 2, "throughput_runs": 10},
        },
        "workloads": {},
    }

    for w in (upper, reverse):
        name = w["name"]
        # 3-way (actually 5-way, incl. Rust/Python references) equivalence at small input
        small_hex = small.hex()
        eq = check_equivalence(w, small, small_hex)

        # Throughput at large input (native ELF has no fuel bound; .bnr uses --fuel unlimited)
        large_hex = large.hex()
        check_equivalence(w, large, large_hex, large=True)
        throughput = {
            "binaric_elf": time_command([str(w["elf"]), f'#x"{large_hex}"'], warmup=2, runs=10),
            "binaric_birc": time_command(
                [
                    str(BINARIC_BIN),
                    "run",
                    str(w["bnr"]),
                    "--engine",
                    "birc",
                    "--fuel",
                    "unlimited",
                    f'#x"{large_hex}"',
                ],
                warmup=2,
                runs=10,
            ),
            "binaric_interp": time_command(
                [
                    str(BINARIC_BIN),
                    "run",
                    str(w["bnr"]),
                    "--engine",
                    "interp",
                    "--fuel",
                    "unlimited",
                    f'#x"{large_hex}"',
                ],
                warmup=2,
                runs=10,
            ),
            "rust_opt": time_command([str(w["rust_elf"]), large_hex], warmup=2, runs=10),
            "python_3_12": time_command([PYTHON_BIN, str(w["py"]), large_hex], warmup=2, runs=10),
        }
        # BIRC VM + interpreter CLI at the small (fuel-bounded) input
        birc_cli = time_command(
            [str(BINARIC_BIN), "bytecode", str(w["sexpr"]), "--run", f'#x"{small_hex}"'],
            warmup=2,
            runs=10,
        )
        interp_cli = time_command(
            [str(BINARIC_BIN), "run", str(w["sexpr"]), f'#x"{small_hex}"'],
            warmup=2,
            runs=10,
        )

        results["workloads"][name] = {
            "equivalence_small_input": eq,
            "birc_exec_bytes": w["birc_exec_bytes"],
            "birc_full_bytes": w["birc_full_bytes"],
            "elf_bytes": w["elf_bytes"],
            "elf_stripped_bytes": w["elf_stripped_bytes"],
            "num_instrs": w["num_instrs"],
            "num_regs": w["num_regs"],
            "throughput_large_input_ms": throughput,
            "small_input_birc_cli_ms": birc_cli,
            "small_input_interp_cli_ms": interp_cli,
        }

    OUT_JSON.parent.mkdir(parents=True, exist_ok=True)
    OUT_JSON.write_text(json.dumps(results, indent=1) + "\n", encoding="utf-8")
    print(json.dumps(results, indent=1))


if __name__ == "__main__":
    main()
