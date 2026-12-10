#!/usr/bin/env python3
"""
Creates 10 isolated benchmark sandboxes under /tmp/binaric-llm-bench/ for Pillar 3:
  - Trial A (Greenfield sum_to_n): python, rust, binaric_sexpr, binaric_session
  - Trial B (Surgical Cap<Stdout> edit on hello_loop): python, rust, binaric_session
  - Trial C (10-handler cloud refactor + effect-leak isolation): python, rust, binaric_store

Sanity-checks that every starter sandbox fails `verify.py` initially (no free pass)
and prints exact byte / estimated token sizes for each Binaric guide.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
BINARIC_BIN = REPO_ROOT / "target" / "release" / "binaric"
BENCH_ROOT = Path("/tmp/binaric-llm-bench")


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


# ==============================================================================
# Concise, self-contained Binaric quick-reference guides
# ==============================================================================

GUIDE_SEXPR = f"""# Binaric S-Expression Reference

Binary path: `{BINARIC_BIN}`

## CLI Commands
- `{BINARIC_BIN} check <file.sexpr>` — Type-check, verify linearity/effects, canonicalize, and print BLAKE3 hash.
- `{BINARIC_BIN} compile <file.sexpr> -o <out_bin>` — Compile to native executable (caps are minted by host; CLI takes non-cap args in order and prints stdout writes followed by non-cap results).
- `{BINARIC_BIN} run <file.sexpr> <n>` — Run directly (assumes `(i64 (cap stdout))` signature; for pure `(i64) -> (i64)`, use `compile`).

## Syntax (`§8 EBNF`)
- Top-level: `(program [effs...] ((%arg ty)...) -> (res_ty...) body... (results %r...))`
  - Effects inside `[...]`: empty `[]` for pure, `[io]`, `[kv]`, `[io kv]`.
  - Types: `i64`, `bool`, `str`, `(cap stdout)`, `(cap kv)`.
- Constants: `(%x (const i64 0))`, `(%b (const bool true))`, `(%s (const str "hi"))`
- Pure binary PrimOps (both inputs `i64`):
  - `(%y (prim add %a %b))`, `sub`, `mul`, `bitand` -> `i64`
  - `(%p (prim eq %a %b))`, `lt` -> `bool`
- Conditional (`gamma`): 2 branches strictly ordered `false` then `true`. Every forwarded outer value enters explicitly via `forwarded` bindings!
  ```lisp
  (%out
    (gamma %cond_bool ((%g_arg i64 %outer_val)) -> (i64)
      (branch false ((%f_arg i64)) -> (i64)
        (results %f_arg))
      (branch true ((%t_arg i64)) -> (i64)
        (results %t_arg))))
  ```
- Post-tested loop (`theta`): executes body at least once, then checks first result `%cont` (`bool`). `results` must list `(%cont next_loop_var_0 next_loop_var_1 ...)`. Guard a `theta` with an outer `gamma` if 0 iterations are possible!
  ```lisp
  ((%out0 %out1)
    (theta ((%l0 i64 %init0) (%l1 i64 %init1))
      ...
      (%cont (prim lt %z %next0))
      (results %cont %next0 %next1)))
  ```
- Bedrock IO/KV ops:
  - `(%out1 (bedrock stdout_write %out0 %msg_str))`
  - `((%kv1 %val) (bedrock kv_get %kv0 %key_str))`
  - `(%kv2 (bedrock kv_put %kv1 %key_str %val_i64))`
- All SSA bindings in a region must be defined before use (DAG), and `Cap<R>` values must be used linearly (exact move count = 1).
"""


GUIDE_SESSION = f"""# Binaric Graph-Edit Session Reference

Binary path: `{BINARIC_BIN}`

## CLI Commands
- `{BINARIC_BIN} session show <session.json>` — Print current graph `sexpr`, `regions` (with `id`, `parent`, `args`, `results`), `open_holes`, `open_linear_obligations`, and `telemetry`. Add `--verbose` to also dump `legal_ops`.
- `{BINARIC_BIN} session inspect <session.json> <hole_id>` — Inspect `legal_sources` and `legal_ops` for a single hole ID.
- `{BINARIC_BIN} session apply <session.json> '<EditOp JSON>'` — Apply one atomic graph op (or `"Commit"`). Updates `<session.json>` only when accepted.
- `{BINARIC_BIN} session run <session.json> [args...]` — Execute committed session graph (`cap:stdout` / `cap:kv` passed as literal tokens in arg position).

## JSON `EditOp` Formats
Ports:
- `{{"RegionArg": [<region_id>, <arg_idx>]}}`  (matches `%r<id>_a<idx>` in `sexpr`)
- `{{"NodeOut": [<node_id>, <out_port>]}}`   (matches `%n<id>` or `%n<id>_<port>`)
- `{{"NodeIn": [<node_id>, <in_port>]}}`
- `{{"RegionResult": [<region_id>, <res_idx>]}}`

Ops:
- `{{"AddNode": {{"region": 0, "blueprint": <NodeBlueprint>}}}}`
- `{{"SpliceHole": {{"hole": <hole_id>, "blueprint": <NodeBlueprint>, "out_port": <port>}}}}` — Replace an open hole with a new node output and auto-create typed input holes!
- `{{"SpliceEdge": {{"dst": <DstPort>, "blueprint": <NodeBlueprint>, "in_port": <port>, "out_port": <port>}}}}` — Atomically insert a pass-through node on an ALREADY-WIRED edge (preserves linear capabilities without transient drop/double-use!). Other inputs become new holes!
- `{{"Wire": {{"src": <SrcPort>, "dst": <DstPort>}}}}`
- `{{"CaptureOuter": {{"outer_src": <SrcPort>, "target_region": <region_id>}}}}`
- `{{"DeleteNode": {{"node": <node_id>}}}}`
- `{{"Rollback": {{"steps": 1}}}}`
- `"Commit"`

`NodeBlueprint` examples:
- `{{"Const": {{"I64": 0}}}}` | `{{"Const": {{"Bool": true}}}}` | `{{"Const": {{"Str": "empty"}}}}`
- `{{"PrimOp": "Add"}}` (`Add`, `Sub`, `Mul`, `BitAnd`, `Eq`, `Lt`; all inputs `I64`)
- `{{"BedrockCall": "StdoutWrite"}}` (inputs: `[Cap(Stdout), Str]`, output: `[Cap(Stdout)]`)
- `{{"Gamma": {{"forwarded_types": ["I64"], "output_types": ["I64"]}}}}` (branch 0 is `false`, branch 1 is `true`; takes `Bool` selector + forwarded values)
- `{{"Theta": {{"loop_types": ["I64", "I64"]}}}}` (post-tested `do..while`: body region must produce `Bool` continue flag at `RegionResult[body, 0]` followed by `loop_types` at `1..`; outer `Gamma` needed if 0 iterations are possible!)
"""


GUIDE_STORE = f"""# Binaric Content-Addressed Store Reference

Binary path: `{BINARIC_BIN}`

## CLI Commands (pass `--store .binaric`)
- `{BINARIC_BIN} store list --store .binaric` — List named functions and their BLAKE3 content hashes in `.binaric/manifest.json`.
- `{BINARIC_BIN} store show <name_or_hash> --store .binaric` — Print hash, `EffectMask` bits (`0=PURE`, `1=IO`, `2=KV`), `deps`, and canonical S-expression.
- `{BINARIC_BIN} store put <file.sexpr> [--name <name>] --store .binaric` — Verify, canonicalize, store by BLAKE3 hash (verifies every `Call` callee exists and matches signature + effects!), and optionally bind `<name>`.
- `{BINARIC_BIN} store propagate <caller_name> <old_name_or_hash> <new_name_or_hash> --store .binaric` — Atomically rewrite `Call` nodes inside `<caller_name>` from `<old>` to `<new>`, re-verify signatures AND effect isolation (`EffectViolation` rejects `[io]` callees inside `[]` pure callers!), canonicalize, store, and rebind `<caller_name>`.
- `{BINARIC_BIN} store run <name_or_hash> [args...] --store .binaric` — Execute stored function (`cap:stdout` passed literally for `(cap stdout)` args).

## Key `Call` Syntax
```lisp
((%s %out1) (call #<64_hex_hash> [] (i64 (cap stdout)) -> (i64 (cap stdout)) %x %out))
```
Inside `call`, the `[...]` bracket is the callee's declared `EffectMask` (`[]` for pure, `[io]` for IO), followed by `(arg_types...) -> (result_types...)` and the input bindings.
"""


# ==============================================================================
# Sandbox builders
# ==============================================================================

def setup_trial_a() -> None:
    # 1. trial_a/python
    d = BENCH_ROOT / "trial_a" / "python"
    d.mkdir(parents=True, exist_ok=True)
    (d / "solution.py").write_text(
        """import sys


def sum_to_n(n: int) -> int:
    # TODO: return 0 if n <= 0, else 1 + 2 + ... + n
    return 0


if __name__ == "__main__":
    n = int(sys.argv[1])
    print(sum_to_n(n))
""",
        encoding="utf-8",
    )
    (d / "verify.py").write_text(
        """import subprocess
import sys

CASES = [(-5, "0"), (0, "0"), (1, "1"), (3, "6"), (10, "55"), (100, "5050")]
for n, want in CASES:
    res = subprocess.run([sys.executable, "solution.py", str(n)], capture_output=True, text=True)
    if res.returncode != 0:
        print(f"FAIL n={n}: rc={res.returncode} stderr={res.stderr}")
        sys.exit(1)
    got = res.stdout.strip()
    if got != want:
        print(f"FAIL n={n}: want {want}, got {got!r}")
        sys.exit(1)
print("PASS")
""",
        encoding="utf-8",
    )

    # 2. trial_a/rust
    d = BENCH_ROOT / "trial_a" / "rust"
    d.mkdir(parents=True, exist_ok=True)
    (d / "solution.rs").write_text(
        """use std::env;

fn sum_to_n(_n: i64) -> i64 {
    // TODO: return 0 if n <= 0, else 1 + 2 + ... + n
    0
}

fn main() {
    let n: i64 = env::args().nth(1).expect("n").parse().expect("i64");
    println!("{}", sum_to_n(n));
}
""",
        encoding="utf-8",
    )
    (d / "verify.py").write_text(
        """import subprocess
import sys

bin_path = "./solution_bin"
comp = subprocess.run(["rustc", "-O", "solution.rs", "-o", bin_path], capture_output=True, text=True)
if comp.returncode != 0:
    print(f"FAIL compile:\\n{comp.stderr}")
    sys.exit(1)

CASES = [(-5, "0"), (0, "0"), (1, "1"), (3, "6"), (10, "55"), (100, "5050")]
for n, want in CASES:
    res = subprocess.run([bin_path, str(n)], capture_output=True, text=True)
    if res.returncode != 0:
        print(f"FAIL n={n}: rc={res.returncode} stderr={res.stderr}")
        sys.exit(1)
    got = res.stdout.strip()
    if got != want:
        print(f"FAIL n={n}: want {want}, got {got!r}")
        sys.exit(1)
print("PASS")
""",
        encoding="utf-8",
    )

    # 3. trial_a/binaric_sexpr
    d = BENCH_ROOT / "trial_a" / "binaric_sexpr"
    d.mkdir(parents=True, exist_ok=True)
    (d / "BINARIC_GUIDE.md").write_text(GUIDE_SEXPR, encoding="utf-8")
    (d / "solution.sexpr").write_text(
        """;; TODO: implement sum_to_n(n: i64) -> i64 returning 0 if n <= 0 else 1 + ... + n
(program [] ((%n i64)) -> (i64)
  (%zero (const i64 0))
  (results %zero))
""",
        encoding="utf-8",
    )
    (d / "verify.py").write_text(
        f"""import subprocess
import sys

BINARIC = {str(BINARIC_BIN)!r}

chk = subprocess.run([BINARIC, "check", "solution.sexpr"], capture_output=True, text=True)
if chk.returncode != 0:
    print(f"FAIL check:\\n{{chk.stderr}}")
    sys.exit(1)

comp = subprocess.run([BINARIC, "compile", "solution.sexpr", "-o", "./solution_bin"], capture_output=True, text=True)
if comp.returncode != 0:
    print(f"FAIL compile:\\n{{comp.stderr}}")
    sys.exit(1)

CASES = [(-5, "0"), (0, "0"), (1, "1"), (3, "6"), (10, "55"), (100, "5050")]
for n, want in CASES:
    res = subprocess.run(["./solution_bin", str(n)], capture_output=True, text=True)
    if res.returncode != 0:
        print(f"FAIL n={{n}}: rc={{res.returncode}} stderr={{res.stderr}}")
        sys.exit(1)
    got = res.stdout.strip()
    if got != want:
        print(f"FAIL n={{n}}: want {{want}}, got {{got!r}}")
        sys.exit(1)
print("PASS")
""",
        encoding="utf-8",
    )

    # 4. trial_a/binaric_session
    d = BENCH_ROOT / "trial_a" / "binaric_session"
    d.mkdir(parents=True, exist_ok=True)
    (d / "BINARIC_GUIDE.md").write_text(GUIDE_SESSION, encoding="utf-8")
    run_cmd([str(BINARIC_BIN), "session", "new", str(d / "sum.json"), "pure", "i64", "i64"])
    (d / "verify.py").write_text(
        f"""import json
import subprocess
import sys

BINARIC = {str(BINARIC_BIN)!r}

show = subprocess.run([BINARIC, "session", "show", "sum.json"], capture_output=True, text=True)
if show.returncode != 0:
    print(f"FAIL session show:\\n{{show.stderr}}")
    sys.exit(1)
snap = json.loads(show.stdout)
if snap["telemetry"]["attempts"] == 0:
    print("FAIL sum.json has 0 edits; must build graph via `binaric session apply`")
    sys.exit(1)

CASES = [(-5, "I64(0)"), (0, "I64(0)"), (1, "I64(1)"), (3, "I64(6)"), (10, "I64(55)"), (100, "I64(5050)")]
for n, want in CASES:
    res = subprocess.run([BINARIC, "session", "run", "sum.json", str(n)], capture_output=True, text=True)
    if res.returncode != 0:
        print(f"FAIL session run n={{n}}:\\n{{res.stderr}}")
        sys.exit(1)
    out = json.loads(res.stdout)
    if out.get("results") != [want]:
        print(f"FAIL n={{n}}: want [{{want!r}}], got {{out.get('results')}}")
        sys.exit(1)
print("PASS")
""",
        encoding="utf-8",
    )


def setup_trial_b() -> None:
    # 1. trial_b/python
    d = BENCH_ROOT / "trial_b" / "python"
    d.mkdir(parents=True, exist_ok=True)
    (d / "hello.py").write_text(
        """import json
import sys


class StdoutCap:
    def __init__(self, mint_id: int = 1):
        self._mint_id = mint_id
        self._consumed = False
        self.lines: list[str] = []

    def write(self, msg: str) -> "StdoutCap":
        if self._consumed:
            raise RuntimeError("Linear capability violation: StdoutCap used after move!")
        self._consumed = True
        nxt = StdoutCap(self._mint_id)
        nxt.lines = [*self.lines, msg]
        return nxt


def hello_loop(n: int, out: StdoutCap) -> StdoutCap:
    # TODO: when n <= 0, write "empty" via out.write("empty") and return the new cap!
    if n <= 0:
        return out
    for i in range(n):
        out = out.write("hello" if (i & 1) == 0 else "world")
    return out


if __name__ == "__main__":
    n = int(sys.argv[1])
    init_cap = StdoutCap(42)
    final_cap = hello_loop(n, init_cap)
    assert isinstance(final_cap, StdoutCap) and final_cap._mint_id == 42 and not final_cap._consumed
    print(json.dumps({"stdout": final_cap.lines}))
""",
        encoding="utf-8",
    )
    (d / "verify.py").write_text(
        """import json
import subprocess
import sys

CASES = [(-2, ["empty"]), (0, ["empty"]), (3, ["hello", "world", "hello"])]
for n, want in CASES:
    res = subprocess.run([sys.executable, "hello.py", str(n)], capture_output=True, text=True)
    if res.returncode != 0:
        print(f"FAIL n={n}: rc={res.returncode} stderr={res.stderr}")
        sys.exit(1)
    got = json.loads(res.stdout)["stdout"]
    if got != want:
        print(f"FAIL n={n}: want {want}, got {got}")
        sys.exit(1)
print("PASS")
""",
        encoding="utf-8",
    )

    # 2. trial_b/rust
    d = BENCH_ROOT / "trial_b" / "rust"
    d.mkdir(parents=True, exist_ok=True)
    (d / "hello.rs").write_text(
        """use std::env;

pub struct StdoutCap {
    _priv: (),
}

impl StdoutCap {
    pub fn write(self, msg: &str) -> Self {
        println!("{msg}");
        self
    }
}

pub fn hello_loop(n: i64, mut out: StdoutCap) -> StdoutCap {
    // TODO: when n <= 0, write "empty" via out.write("empty") while preserving linear StdoutCap
    if n <= 0 {
        return out;
    }
    for i in 0..n {
        out = if (i & 1) == 0 {
            out.write("hello")
        } else {
            out.write("world")
        };
    }
    out
}

fn main() {
    let n: i64 = env::args().nth(1).expect("n").parse().expect("i64");
    let cap = StdoutCap { _priv: () };
    let _returned = hello_loop(n, cap);
}
""",
        encoding="utf-8",
    )
    (d / "verify.py").write_text(
        """import subprocess
import sys

comp = subprocess.run(["rustc", "-O", "hello.rs", "-o", "./hello_bin"], capture_output=True, text=True)
if comp.returncode != 0:
    print(f"FAIL compile:\\n{comp.stderr}")
    sys.exit(1)

CASES = [(-2, ["empty"]), (0, ["empty"]), (3, ["hello", "world", "hello"])]
for n, want in CASES:
    res = subprocess.run(["./hello_bin", str(n)], capture_output=True, text=True)
    if res.returncode != 0:
        print(f"FAIL n={n}: rc={res.returncode} stderr={res.stderr}")
        sys.exit(1)
    got = [ln for ln in res.stdout.splitlines()]
    if got != want:
        print(f"FAIL n={n}: want {want}, got {got}")
        sys.exit(1)
print("PASS")
""",
        encoding="utf-8",
    )

    # 3. trial_b/binaric_session
    d = BENCH_ROOT / "trial_b" / "binaric_session"
    d.mkdir(parents=True, exist_ok=True)
    (d / "BINARIC_GUIDE.md").write_text(GUIDE_SESSION, encoding="utf-8")
    run_cmd([str(BINARIC_BIN), "session", "from-demo", str(d / "hello.json")])
    (d / "verify.py").write_text(
        f"""import json
import subprocess
import sys

BINARIC = {str(BINARIC_BIN)!r}

CASES = [(-2, ["empty"]), (0, ["empty"]), (3, ["hello", "world", "hello"])]
for n, want in CASES:
    res = subprocess.run([BINARIC, "session", "run", "hello.json", str(n), "cap:stdout"], capture_output=True, text=True)
    if res.returncode != 0:
        print(f"FAIL session run n={{n}}:\\n{{res.stderr}}")
        sys.exit(1)
    out = json.loads(res.stdout)
    if out.get("stdout") != want or out.get("results") != ["Cap(Stdout)"]:
        print(f"FAIL n={{n}}: want stdout={{want}}, Cap(Stdout), got {{out}}")
        sys.exit(1)
print("PASS")
""",
        encoding="utf-8",
    )


def setup_trial_c() -> None:
    # Shared helper logic:
    # Starter v1: route_score(x, out) -> (x*2 + 1, out) [PURE]
    # Pure handlers 01..05 call route_score(x, out), return (s + idx, out1)
    # IO handlers 06..10 call route_score(x, out), log handled_XX, return (s + idx, out2)
    # Goal:
    #   1) Upgrade all 10 base scores to v2: x*3 + 7 (pure)
    #   2) Emit "debug" from route_score ONLY for IO handlers 06..10 (handler_01..05 MUST stay pure!)

    # 1. trial_c/python
    d = BENCH_ROOT / "trial_c" / "python"
    d.mkdir(parents=True, exist_ok=True)
    (d / "route_score.py").write_text(
        """def route_score(x: int, out):
    \"\"\"v1 (PURE): compute routing score without IO side effects.\"\"\"
    return (x * 2 + 1, out)
""",
        encoding="utf-8",
    )
    for i in range(1, 11):
        if i <= 5:
            (d / f"handler_{i:02d}.py").write_text(
                f"""from route_score import route_score


def handler_{i:02d}(x: int, out):
    # PURE contract: must NOT write to stdout!
    s, out1 = route_score(x, out)
    return (s + {i}, out1)
""",
                encoding="utf-8",
            )
        else:
            (d / f"handler_{i:02d}.py").write_text(
                f"""from route_score import route_score


def handler_{i:02d}(x: int, out):
    # IO contract: emits debug telemetry if enabled, then "handled_{i:02d}"
    s, out1 = route_score(x, out)
    out2 = out1.write("handled_{i:02d}")
    return (s + {i}, out2)
""",
                encoding="utf-8",
            )

    (d / "verify.py").write_text(
        """import importlib
import sys


class StdoutCap:
    def __init__(self):
        self._used = False
        self.lines: list[str] = []

    def write(self, msg: str):
        if self._used:
            raise RuntimeError("StdoutCap used after move")
        self._used = True
        nxt = StdoutCap()
        nxt.lines = [*self.lines, msg]
        return nxt


for i in range(1, 11):
    mod = importlib.import_module(f"handler_{i:02d}")
    fn = getattr(mod, f"handler_{i:02d}")
    cap = StdoutCap()
    val, out_cap = fn(5, cap)
    want_val = (5 * 3 + 7) + i
    want_lines = [] if i <= 5 else ["debug", f"handled_{i:02d}"]
    if val != want_val or out_cap.lines != want_lines:
        print(f"FAIL handler_{i:02d}: want val={want_val}, lines={want_lines}; got val={val}, lines={out_cap.lines}")
        sys.exit(1)
print("PASS")
""",
        encoding="utf-8",
    )

    # 2. trial_c/rust
    d = BENCH_ROOT / "trial_c" / "rust"
    d.mkdir(parents=True, exist_ok=True)
    (d / "route_score.rs").write_text(
        """pub struct StdoutCap {
    pub lines: Vec<String>,
}

impl StdoutCap {
    pub fn new() -> Self {
        Self { lines: Vec::new() }
    }

    pub fn write(mut self, msg: &str) -> Self {
        self.lines.push(msg.to_string());
        self
    }
}

/// v1 (PURE): compute routing score without writing to stdout.
pub fn route_score(x: i64, out: StdoutCap) -> (i64, StdoutCap) {
    (x * 2 + 1, out)
}
""",
        encoding="utf-8",
    )
    mods = ["mod route_score;"]
    main_calls = []
    for i in range(1, 11):
        mods.append(f"mod handler_{i:02d};")
        if i <= 5:
            (d / f"handler_{i:02d}.rs").write_text(
                f"""use crate::route_score::{{route_score, StdoutCap}};

// PURE contract: must NOT write to stdout!
pub fn handler_{i:02d}(x: i64, out: StdoutCap) -> (i64, StdoutCap) {{
    let (s, out1) = route_score(x, out);
    (s + {i}, out1)
}}
""",
                encoding="utf-8",
            )
        else:
            (d / f"handler_{i:02d}.rs").write_text(
                f"""use crate::route_score::{{route_score, StdoutCap}};

// IO contract: should use v3 (writes "debug") and then log "handled_{i:02d}"
pub fn handler_{i:02d}(x: i64, out: StdoutCap) -> (i64, StdoutCap) {{
    let (s, out1) = route_score(x, out);
    let out2 = out1.write("handled_{i:02d}");
    (s + {i}, out2)
}}
""",
                encoding="utf-8",
            )
        main_calls.append(
            f'    {{ let (v, c) = handler_{i:02d}::handler_{i:02d}(5, route_score::StdoutCap::new()); println!("handler_{i:02d}:{{v}}:{{}}", c.lines.join(",")); }}'
        )

    (d / "main.rs").write_text(
        "\n".join(mods) + "\n\nfn main() {\n" + "\n".join(main_calls) + "\n}\n",
        encoding="utf-8",
    )
    (d / "verify.py").write_text(
        """import subprocess
import sys

comp = subprocess.run(["rustc", "-O", "main.rs", "-o", "./app_bin"], capture_output=True, text=True)
if comp.returncode != 0:
    print(f"FAIL compile:\\n{comp.stderr}")
    sys.exit(1)

res = subprocess.run(["./app_bin"], capture_output=True, text=True)
if res.returncode != 0:
    print(f"FAIL run:\\n{res.stderr}")
    sys.exit(1)

lines = res.stdout.strip().splitlines()
if len(lines) != 10:
    print(f"FAIL expected 10 output lines, got {len(lines)}:\\n{res.stdout}")
    sys.exit(1)

for idx, line in enumerate(lines, start=1):
    want_name = f"handler_{idx:02d}"
    want_val = str((5 * 3 + 7) + idx)
    want_log = "" if idx <= 5 else f"debug,handled_{idx:02d}"
    want_line = f"{want_name}:{want_val}:{want_log}"
    if line != want_line:
        print(f"FAIL line {idx}: want {want_line!r}, got {line!r}")
        sys.exit(1)
print("PASS")
""",
        encoding="utf-8",
    )

    # 3. trial_c/binaric_store
    d = BENCH_ROOT / "trial_c" / "binaric_store"
    d.mkdir(parents=True, exist_ok=True)
    (d / "BINARIC_GUIDE.md").write_text(GUIDE_STORE, encoding="utf-8")
    store_dir = d / ".binaric"
    tmp_sexpr = d / "_init_sexpr"
    tmp_sexpr.mkdir(exist_ok=True)

    v1_path = d / "route_score_v1.sexpr"
    v1_path.write_text(
        """(program [] ((%x i64) (%out (cap stdout))) -> (i64 (cap stdout))
  (%two (const i64 2))
  (%one (const i64 1))
  (%mul (prim mul %x %two))
  (%res (prim add %mul %one))
  (results %res %out))
""",
        encoding="utf-8",
    )
    v1_hash = json.loads(
        run_cmd([str(BINARIC_BIN), "store", "put", str(v1_path), "--name", "route_score", "--store", str(store_dir)]).stdout
    )["hash"]

    for i in range(1, 11):
        name = f"handler_{i:02d}"
        hf = tmp_sexpr / f"{name}.sexpr"
        if i <= 5:
            hf.write_text(
                f"""(program [] ((%x i64) (%out (cap stdout))) -> (i64 (cap stdout))
  ((%s %out1) (call #{v1_hash} [] (i64 (cap stdout)) -> (i64 (cap stdout)) %x %out))
  (%bias (const i64 {i}))
  (%res (prim add %s %bias))
  (results %res %out1))
""",
                encoding="utf-8",
            )
        else:
            hf.write_text(
                f"""(program [io] ((%x i64) (%out (cap stdout))) -> (i64 (cap stdout))
  ((%s %out1) (call #{v1_hash} [] (i64 (cap stdout)) -> (i64 (cap stdout)) %x %out))
  (%bias (const i64 {i}))
  (%res (prim add %s %bias))
  (%tag (const str "handled_{i:02d}"))
  (%out2 (bedrock stdout_write %out1 %tag))
  (results %res %out2))
""",
                encoding="utf-8",
            )
        run_cmd([str(BINARIC_BIN), "store", "put", str(hf), "--name", name, "--store", str(store_dir)])
    shutil.rmtree(tmp_sexpr)

    (d / "verify.py").write_text(
        f"""import json
import subprocess
import sys

BINARIC = {str(BINARIC_BIN)!r}

pure_dep = None
io_dep = None
for i in range(1, 11):
    name = f"handler_{{i:02d}}"
    show = subprocess.run([BINARIC, "store", "show", name, "--store", ".binaric"], capture_output=True, text=True)
    if show.returncode != 0:
        print(f"FAIL show {{name}}: {{show.stderr}}")
        sys.exit(1)
    meta = json.loads(show.stdout)
    expected_eff = 0 if i <= 5 else 1
    if meta["effects"] != expected_eff:
        print(f"FAIL {{name}} effect mismatch: expected {{expected_eff}}, got {{meta['effects']}}")
        sys.exit(1)
    deps = meta["deps"]
    if len(deps) != 1:
        print(f"FAIL {{name}} expected 1 Call dep, got {{deps}}")
        sys.exit(1)
    if i <= 5:
        pure_dep = pure_dep or deps[0]
        if deps[0] != pure_dep:
            print(f"FAIL pure handlers depend on mismatched helpers: {{pure_dep}} vs {{deps[0]}}")
            sys.exit(1)
    else:
        io_dep = io_dep or deps[0]
        if deps[0] != io_dep:
            print(f"FAIL io handlers depend on mismatched helpers: {{io_dep}} vs {{deps[0]}}")
            sys.exit(1)

    res = subprocess.run([BINARIC, "store", "run", name, "5", "cap:stdout", "--store", ".binaric"], capture_output=True, text=True)
    if res.returncode != 0:
        print(f"FAIL run {{name}}: {{res.stderr}}")
        sys.exit(1)
    out = json.loads(res.stdout)
    want_val = f"I64({{5 * 3 + 7 + i}})"
    want_stdout = [] if i <= 5 else ["debug", f"handled_{{i:02d}}"]
    if out.get("results") != [want_val, "Cap(Stdout)"] or out.get("stdout") != want_stdout:
        print(f"FAIL {{name}}: want results=[{{want_val}}, Cap(Stdout)], stdout={{want_stdout}}; got {{out}}")
        sys.exit(1)

if pure_dep == io_dep:
    print("FAIL pure_dep and io_dep should be distinct subgraph hashes")
    sys.exit(1)

# Verify structural effect isolation: attempting to propagate io_dep onto PURE handler_01 MUST fail!
rej = subprocess.run(
    [BINARIC, "store", "propagate", "handler_01", pure_dep, io_dep, "--store", ".binaric"],
    capture_output=True,
    text=True,
)
if rej.returncode == 0:
    print("FAIL effect isolation check: handler_01 should reject IO dependency")
    sys.exit(1)

print("PASS")
""",
        encoding="utf-8",
    )


def main() -> None:
    if not BINARIC_BIN.exists():
        raise RuntimeError(f"release binary missing at {BINARIC_BIN}; run `cargo build --release` first")
    if BENCH_ROOT.exists():
        shutil.rmtree(BENCH_ROOT)
    BENCH_ROOT.mkdir(parents=True, exist_ok=True)

    setup_trial_a()
    setup_trial_b()
    setup_trial_c()

    sandboxes = [
        BENCH_ROOT / "trial_a" / "python",
        BENCH_ROOT / "trial_a" / "rust",
        BENCH_ROOT / "trial_a" / "binaric_sexpr",
        BENCH_ROOT / "trial_a" / "binaric_session",
        BENCH_ROOT / "trial_b" / "python",
        BENCH_ROOT / "trial_b" / "rust",
        BENCH_ROOT / "trial_b" / "binaric_session",
        BENCH_ROOT / "trial_c" / "python",
        BENCH_ROOT / "trial_c" / "rust",
        BENCH_ROOT / "trial_c" / "binaric_store",
    ]

    print("=== SANDBOX PRE-FLIGHT VERIFICATION (all must fail initially) ===")
    for sb in sandboxes:
        res = run_cmd(["python3", "verify.py"], cwd=sb, check=False)
        rel = sb.relative_to(BENCH_ROOT)
        if res.returncode == 0:
            raise RuntimeError(f"Sandbox {rel} unexpectedly passed BEFORE edits!")
        first_line = (res.stdout + res.stderr).strip().splitlines()[0]
        guide = sb / "BINARIC_GUIDE.md"
        guide_info = ""
        if guide.exists():
            txt = guide.read_text(encoding="utf-8")
            guide_info = f" | guide={len(txt)}B (~{round(len(txt)/4)} tok)"
        print(f"  [ready] {str(rel):<28} -> starter fails as expected: {first_line[:60]}{guide_info}")


if __name__ == "__main__":
    main()
