#!/usr/bin/env python3
"""
Pillar 6 Benchmark: Embedded / ESP32-Class #![no_std] XIP BIRC VM,
Bare-Metal RISC-V32 QEMU Execution & Subgraph OTA Hot-Swap vs Native C (-Os).
"""

import json
import math
import statistics
import subprocess
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
BINARIC_BIN = ROOT / "target" / "release" / "binaric"
FW_RUST_DIR = ROOT / "firmware" / "rv32-qemu"
FW_C_DIR = ROOT / "firmware" / "c-baseline"
FIXTURES_DIR = FW_RUST_DIR / "fixtures"
RESULTS_PATH = ROOT / "benchmarks" / "results" / "embed.json"

RUNS = 5


def run_cmd(cmd, cwd=ROOT, check=True):
    res = subprocess.run(cmd, cwd=cwd, text=True, capture_output=True)
    if check and res.returncode != 0:
        raise RuntimeError(
            f"command failed ({res.returncode}): {' '.join(map(str, cmd))}\n"
            f"stdout:\n{res.stdout}\nstderr:\n{res.stderr}"
        )
    return res


def parse_elf_size_a(elf_path: Path) -> dict:
    res = run_cmd(["riscv64-unknown-elf-size", "-A", str(elf_path)])
    sections = {}
    for line in res.stdout.splitlines():
        parts = line.split()
        if len(parts) >= 2 and parts[0].startswith("."):
            try:
                sections[parts[0]] = int(parts[1])
            except ValueError:
                pass
    text = sections.get(".text", 0)
    rodata = sections.get(".rodata", 0)
    data = sections.get(".data", 0)
    bss = sections.get(".bss", 0)
    stack = sections.get(".stack", 0)
    flash_bytes = text + rodata + data
    static_sram_bytes = data + bss
    return {
        "path": str(elf_path.relative_to(ROOT)),
        "text": text,
        "rodata": rodata,
        "data": data,
        "bss": bss,
        "stack_reserved": stack,
        "flash_bytes": flash_bytes,
        "static_sram_bytes": static_sram_bytes,
    }


def pct95(vals: list[float]) -> float:
    s = sorted(vals)
    idx = min(len(s) - 1, math.ceil(0.95 * len(s)) - 1)
    return s[idx]


def run_qemu_suite(elf_path: Path, runs: int = RUNS) -> dict:
    wall_ms = []
    payload = None
    cmd = [
        "qemu-system-riscv32",
        "-machine",
        "virt",
        "-nographic",
        "-bios",
        "none",
        "-icount",
        "shift=0",
        "-kernel",
        str(elf_path),
    ]
    for _ in range(runs):
        t0 = time.perf_counter()
        res = subprocess.run(cmd, cwd=ROOT, text=True, capture_output=True, timeout=15)
        t1 = time.perf_counter()
        if res.returncode != 0:
            raise RuntimeError(
                f"QEMU run failed ({res.returncode}) for {elf_path}:\n{res.stdout}\n{res.stderr}"
            )
        wall_ms.append((t1 - t0) * 1000.0)
        bench_line = None
        for line in res.stdout.splitlines():
            if line.startswith("BENCH_JSON:"):
                bench_line = line[len("BENCH_JSON:") :]
                break
        if not bench_line:
            raise RuntimeError(f"missing BENCH_JSON line in QEMU output:\n{res.stdout}")
        parsed = json.loads(bench_line)
        if parsed.get("status") != "PASS":
            raise RuntimeError(f"QEMU run reported non-PASS: {parsed}")
        if payload is None:
            payload = parsed
        else:
            # Verify architectural minstret is strictly deterministic under -icount shift=0
            for k in ("ctrl_1000_minstret", "filter_minstret", "filter_result", "peak_stack_bytes"):
                if parsed[k] != payload[k]:
                    raise RuntimeError(f"non-deterministic {k}: {parsed[k]} != {payload[k]}")
    return {
        "runs": runs,
        "qemu_wall_ms_median": round(statistics.median(wall_ms), 3),
        "qemu_wall_ms_p95": round(pct95(wall_ms), 3),
        "metrics": payload,
    }


def us_at_mhz(insns: float, mhz: float) -> float:
    return round(insns / mhz, 3)


def main() -> None:
    print("[1/5] Building release binaric and exporting BIRC fixtures...")
    run_cmd(["cargo", "build", "--release"])
    run_cmd([str(BINARIC_BIN), "embed", "export", str(FIXTURES_DIR)])
    fixtures_meta = json.loads((FIXTURES_DIR / "fixtures_meta.json").read_text())

    print("[2/5] Building Rust #![no_std] RV32IMC / RV32IMAC firmwares...")
    run_cmd([
        "cargo", "build", "--manifest-path", str(FW_RUST_DIR / "Cargo.toml"),
        "--target", "riscv32imac-unknown-none-elf", "--release",
    ])
    run_cmd([
        "cargo", "build", "--manifest-path", str(FW_RUST_DIR / "Cargo.toml"),
        "--bin", "vm_size_probe", "--target", "riscv32imc-unknown-none-elf", "--release",
    ])
    run_cmd([
        "cargo", "build", "--manifest-path", str(FW_RUST_DIR / "Cargo.toml"),
        "--bin", "vm_size_probe", "--target", "riscv32imac-unknown-none-elf", "--release",
    ])

    print("[3/5] Building freestanding C (-Os) RV32IMC / RV32IMAC baselines...")
    c_build = FW_C_DIR / "build"
    c_build.mkdir(parents=True, exist_ok=True)
    for march, out_name in [
        ("rv32imc_zicsr", "c_bench_rv32imc.elf"),
        ("rv32imac_zicsr", "c_bench_rv32imac.elf"),
    ]:
        run_cmd([
            "riscv64-unknown-elf-gcc",
            f"-march={march}",
            "-mabi=ilp32",
            "-Os",
            "-ffreestanding",
            "-nostdlib",
            "-nostartfiles",
            f"-Wl,-T,{FW_C_DIR / 'linker.ld'}",
            "-Wl,--no-warn-rwx-segments",
            str(FW_C_DIR / "start.S"),
            str(FW_C_DIR / "main.c"),
            "-lgcc",
            "-o",
            str(c_build / out_name),
        ])

    print("[4/5] Measuring ELF section footprints via riscv64-unknown-elf-size -A...")
    sizes = {
        "vm_size_probe_rv32imc": parse_elf_size_a(
            FW_RUST_DIR / "target" / "riscv32imc-unknown-none-elf" / "release" / "vm_size_probe"
        ),
        "vm_size_probe_rv32imac": parse_elf_size_a(
            FW_RUST_DIR / "target" / "riscv32imac-unknown-none-elf" / "release" / "vm_size_probe"
        ),
        "binaric_rv32_bench": parse_elf_size_a(
            FW_RUST_DIR / "target" / "riscv32imac-unknown-none-elf" / "release" / "rv32-qemu"
        ),
        "c_baseline_rv32imc": parse_elf_size_a(c_build / "c_bench_rv32imc.elf"),
        "c_baseline_rv32imac": parse_elf_size_a(c_build / "c_bench_rv32imac.elf"),
    }

    print("[5/5] Executing Binaric XIP VM vs Native C on qemu-system-riscv32 (-icount shift=0)...")
    binaric_run = run_qemu_suite(
        FW_RUST_DIR / "target" / "riscv32imac-unknown-none-elf" / "release" / "rv32-qemu"
    )
    c_run = run_qemu_suite(c_build / "c_bench_rv32imac.elf")

    bm = binaric_run["metrics"]
    cm = c_run["metrics"]

    assert bm["filter_result"] == fixtures_meta["golden_sensor_filter_42_1000"] == cm["filter_result"]
    assert bm["guards_rejected"] == 3

    b_ctrl_per_tick = bm["ctrl_1000_minstret"] / 1000.0
    c_ctrl_per_tick = cm["ctrl_1000_minstret"] / 1000.0
    b_filter_insns = bm["filter_minstret"]
    c_filter_insns = cm["filter_minstret"]

    b_probe_flash = sizes["vm_size_probe_rv32imc"]["flash_bytes"]
    c_imc_flash = sizes["c_baseline_rv32imc"]["flash_bytes"]

    summary = {
        "target_host_tools": {
            "qemu": run_cmd(["qemu-system-riscv32", "--version"]).stdout.splitlines()[0],
            "gcc": run_cmd(["riscv64-unknown-elf-gcc", "--version"]).stdout.splitlines()[0],
            "targets": ["riscv32imc-unknown-none-elf", "riscv32imac-unknown-none-elf"],
            "note": "No physical Espressif USB device was enumerated on the host during this run; live execution used qemu-system-riscv32 (-machine virt -icount shift=0), and RV32IMC sizes were measured with riscv64-unknown-elf-size.",
        },
        "fixtures": fixtures_meta,
        "elf_sizes": sizes,
        "qemu_runs": {
            "binaric_rv32imac": binaric_run,
            "c_baseline_rv32imac": c_run,
        },
        "derived_comparisons": {
            "vm_probe_rv32imc_flash_bytes": b_probe_flash,
            "vm_probe_rv32imc_static_sram_bytes": sizes["vm_size_probe_rv32imc"]["static_sram_bytes"],
            "binaric_bench_total_sram_with_peak_stack_bytes": (
                sizes["binaric_rv32_bench"]["static_sram_bytes"] + bm["peak_stack_bytes"]
            ),
            "c_bench_total_sram_with_peak_stack_bytes": (
                sizes["c_baseline_rv32imac"]["static_sram_bytes"] + cm["peak_stack_bytes"]
            ),
            "ctrl_tick_v2_binaric_minstret_per_tick": b_ctrl_per_tick,
            "ctrl_tick_v2_c_minstret_per_tick": c_ctrl_per_tick,
            "ctrl_tick_v2_ratio_vm_vs_c": round(b_ctrl_per_tick / c_ctrl_per_tick, 2),
            "ctrl_tick_v2_binaric_us_160mhz_1ipc": us_at_mhz(b_ctrl_per_tick, 160.0),
            "ctrl_tick_v2_binaric_us_240mhz_1ipc": us_at_mhz(b_ctrl_per_tick, 240.0),
            "ctrl_tick_v2_c_us_240mhz_1ipc": us_at_mhz(c_ctrl_per_tick, 240.0),
            "sensor_filter_binaric_minstret": b_filter_insns,
            "sensor_filter_c_minstret": c_filter_insns,
            "sensor_filter_ratio_vm_vs_c": round(b_filter_insns / c_filter_insns, 1),
            "sensor_filter_binaric_ms_240mhz_1ipc": round(b_filter_insns / 240_000.0, 3),
            "sensor_filter_c_us_240mhz_1ipc": us_at_mhz(c_filter_insns, 240.0),
            "pure_ota_duty_v2_bytes": bm["duty_v2_bytes"],
            "pure_ota_validate_swap_minstret": bm["pure_ota_minstret"],
            "pure_ota_validate_swap_us_240mhz_1ipc": us_at_mhz(bm["pure_ota_minstret"], 240.0),
            "stateful_ota_ctrl_v2_bytes": bm["ctrl_v2_bytes"],
            "stateful_midframe_plus_ota_minstret": bm["stateful_midframe_plus_ota_minstret"],
            "stateful_midframe_plus_ota_us_240mhz_1ipc": us_at_mhz(
                bm["stateful_midframe_plus_ota_minstret"], 240.0
            ),
            "ota_delta_reduction_vs_minimal_c_elf_duty_v2": round(
                c_imc_flash / bm["duty_v2_bytes"], 1
            ),
            "ota_delta_reduction_vs_minimal_c_elf_ctrl_v2": round(
                c_imc_flash / bm["ctrl_v2_bytes"], 1
            ),
        },
        "published_external_references": {
            "micropython_esp32_flash_approx_bytes": "600000-1500000 (standard ESP32 MicroPython binary image)",
            "wamr_classic_interp_flash_approx_bytes": "50000-85000 (WebAssembly Micro Runtime classic interpreter)",
            "esp_idf_ota_app_partition_approx_bytes": "250000-1048576 (full ESP-IDF FreeRTOS + Wi-Fi/OTA firmware image)",
        },
    }

    RESULTS_PATH.parent.mkdir(parents=True, exist_ok=True)
    RESULTS_PATH.write_text(json.dumps(summary, indent=2) + "\n")
    print(f"\nSaved Pillar 6 results to {RESULTS_PATH}")
    print(json.dumps(summary["derived_comparisons"], indent=2))


if __name__ == "__main__":
    main()
