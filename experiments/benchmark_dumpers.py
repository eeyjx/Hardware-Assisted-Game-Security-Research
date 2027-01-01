#!/usr/bin/env python3
"""
Controlled head-to-head benchmark harness comparing:
  - cs2-dumper-cpp-standalone (C++20, native Win32)
  - upstream a2x/cs2-dumper (Rust, memflow + pelite)

Measures on Windows using kernel-level Win32 APIs (no third-party packages):
  1. End-to-end wall-clock execution time (ms) via perf_counter
  2. Kernel + User CPU time (ms) via GetProcessTimes
  3. Exact process-lifetime Peak Working Set & Peak Private/Commit memory (MiB)
     via GetProcessMemoryInfo (PROCESS_MEMORY_COUNTERS_EX) before CloseHandle
  4. Static binary size (MiB) and SHA-256 hash
  5. Symbol-level output parity via analyze_version_drift.py

Benchmark protocol:
  - Both tools run against the same live process with identical output types
    (default: `-f hpp,json -n`) into clean per-run output directories.
  - Warm-up runs are discarded.
  - Measured rounds alternate execution order (AB on odd rounds, BA on even
    rounds) to cancel OS cache / temporal ordering bias.

Examples:
  # Run 20 interleaved benchmark rounds against live offline cs2.exe
  python experiments/benchmark_dumpers.py run ^
    --standalone projects/cs2-dumper-cpp-standalone/build/Release/cs2-dumper.exe ^
    --upstream tools/a2x-cs2-dumper.exe ^
    --runs 20 --warmup 2 --out-dir results/benchmark

  # Run built-in Windows self-test (no CS2 required)
  python experiments/benchmark_dumpers.py self-test
"""

from __future__ import annotations

import argparse
import csv
import ctypes
import hashlib
import json
import math
import os
import shlex
import shutil
import statistics
import subprocess
import sys
import tempfile
import time
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

# Ensure sibling import of analyze_version_drift works regardless of CWD
_SCRIPT_DIR = Path(__file__).resolve().parent
if str(_SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(_SCRIPT_DIR))

import analyze_version_drift as drift_mod  # noqa: E402


# Win32 process creation + kernel memory/time measurement (ctypes, stdlib only)
if sys.platform == "win32":
    from ctypes import wintypes

    # Win32 flags for CreateFileW / CreateProcessW / WaitForSingleObject
    INFINITE = 0xFFFFFFFF
    WAIT_OBJECT_0 = 0x00000000
    STARTF_USESTDHANDLES = 0x00000100  # redirect child stdout/stderr to our log file handle
    CREATE_NO_WINDOW = 0x08000000      # avoid flashing a console window per round
    GENERIC_WRITE = 0x40000000
    FILE_SHARE_READ = 0x00000001
    FILE_SHARE_WRITE = 0x00000002
    CREATE_ALWAYS = 2
    FILE_ATTRIBUTE_NORMAL = 0x00000080

    # Struct layouts mirror WinBase.h / Psapi.h (must match exact field order and C types on x64).
    class SECURITY_ATTRIBUTES(ctypes.Structure):
        _fields_ = [
            ("nLength", wintypes.DWORD),
            ("lpSecurityDescriptor", wintypes.LPVOID),
            ("bInheritHandle", wintypes.BOOL),
        ]

    class STARTUPINFOW(ctypes.Structure):
        _fields_ = [
            ("cb", wintypes.DWORD),
            ("lpReserved", wintypes.LPWSTR),
            ("lpDesktop", wintypes.LPWSTR),
            ("lpTitle", wintypes.LPWSTR),
            ("dwX", wintypes.DWORD),
            ("dwY", wintypes.DWORD),
            ("dwXSize", wintypes.DWORD),
            ("dwYSize", wintypes.DWORD),
            ("dwXCountChars", wintypes.DWORD),
            ("dwYCountChars", wintypes.DWORD),
            ("dwFillAttribute", wintypes.DWORD),
            ("dwFlags", wintypes.DWORD),
            ("wShowWindow", wintypes.WORD),
            ("cbReserved2", wintypes.WORD),
            ("lpReserved2", ctypes.POINTER(ctypes.c_byte)),
            ("hStdInput", wintypes.HANDLE),
            ("hStdOutput", wintypes.HANDLE),
            ("hStdError", wintypes.HANDLE),
        ]

    class PROCESS_INFORMATION(ctypes.Structure):
        _fields_ = [
            ("hProcess", wintypes.HANDLE),
            ("hThread", wintypes.HANDLE),
            ("dwProcessId", wintypes.DWORD),
            ("dwThreadId", wintypes.DWORD),
        ]

    # PeakWorkingSetSize = max resident RAM; PeakPagefileUsage = max private commit charge.
    class PROCESS_MEMORY_COUNTERS_EX(ctypes.Structure):
        _fields_ = [
            ("cb", wintypes.DWORD),
            ("PageFaultCount", wintypes.DWORD),
            ("PeakWorkingSetSize", ctypes.c_size_t),
            ("WorkingSetSize", ctypes.c_size_t),
            ("QuotaPeakPagedPoolUsage", ctypes.c_size_t),
            ("QuotaPagedPoolUsage", ctypes.c_size_t),
            ("QuotaPeakNonPagedPoolUsage", ctypes.c_size_t),
            ("QuotaNonPagedPoolUsage", ctypes.c_size_t),
            ("PagefileUsage", ctypes.c_size_t),
            ("PeakPagefileUsage", ctypes.c_size_t),
            ("PrivateUsage", ctypes.c_size_t),
        ]

    class FILETIME(ctypes.Structure):
        _fields_ = [
            ("dwLowDateTime", wintypes.DWORD),
            ("dwHighDateTime", wintypes.DWORD),
        ]

    _kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    _psapi = ctypes.WinDLL("psapi", use_last_error=True)

    _kernel32.CreateFileW.argtypes = [
        wintypes.LPCWSTR,
        wintypes.DWORD,
        wintypes.DWORD,
        ctypes.POINTER(SECURITY_ATTRIBUTES),
        wintypes.DWORD,
        wintypes.DWORD,
        wintypes.HANDLE,
    ]
    _kernel32.CreateFileW.restype = wintypes.HANDLE

    _kernel32.CreateProcessW.argtypes = [
        wintypes.LPCWSTR,
        wintypes.LPWSTR,
        ctypes.POINTER(SECURITY_ATTRIBUTES),
        ctypes.POINTER(SECURITY_ATTRIBUTES),
        wintypes.BOOL,
        wintypes.DWORD,
        wintypes.LPVOID,
        wintypes.LPCWSTR,
        ctypes.POINTER(STARTUPINFOW),
        ctypes.POINTER(PROCESS_INFORMATION),
    ]
    _kernel32.CreateProcessW.restype = wintypes.BOOL

    _kernel32.WaitForSingleObject.argtypes = [wintypes.HANDLE, wintypes.DWORD]
    _kernel32.WaitForSingleObject.restype = wintypes.DWORD

    _kernel32.GetExitCodeProcess.argtypes = [
        wintypes.HANDLE,
        ctypes.POINTER(wintypes.DWORD),
    ]
    _kernel32.GetExitCodeProcess.restype = wintypes.BOOL

    _kernel32.GetProcessTimes.argtypes = [
        wintypes.HANDLE,
        ctypes.POINTER(FILETIME),
        ctypes.POINTER(FILETIME),
        ctypes.POINTER(FILETIME),
        ctypes.POINTER(FILETIME),
    ]
    _kernel32.GetProcessTimes.restype = wintypes.BOOL

    _kernel32.TerminateProcess.argtypes = [wintypes.HANDLE, wintypes.UINT]
    _kernel32.TerminateProcess.restype = wintypes.BOOL

    _kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
    _kernel32.CloseHandle.restype = wintypes.BOOL

    _psapi.GetProcessMemoryInfo.argtypes = [
        wintypes.HANDLE,
        ctypes.POINTER(PROCESS_MEMORY_COUNTERS_EX),
        wintypes.DWORD,
    ]
    _psapi.GetProcessMemoryInfo.restype = wintypes.BOOL


@dataclass
class RunSample:
    round_index: int
    order_in_round: int
    tool: str
    exit_code: int
    wall_ms: float
    cpu_ms: float
    user_ms: float
    kernel_ms: float
    peak_ws_bytes: int
    peak_commit_bytes: int
    peak_ws_mib: float
    peak_commit_mib: float
    page_faults: int
    log_tail: str = ""


def _filetime_to_ms(ft: Any) -> float:
    """Convert a Win32 FILETIME (100-nanosecond ticks split into low/high DWORDs) to milliseconds."""
    ticks = (int(ft.dwHighDateTime) << 32) | int(ft.dwLowDateTime)
    return ticks / 10_000.0


def _sha256_file(path: Path) -> str:
    """Stream a binary file in 64 KiB chunks and return its hex SHA-256 digest."""
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def run_measured_process(
    cmd: Sequence[str],
    cwd: Path,
    log_path: Path,
    timeout_s: float = 120.0,
) -> Tuple[int, float, float, float, int, int, int, str]:
    """
    Launch a Windows child process and capture exact OS-recorded peak memory
    and CPU times after process exit, before closing the process handle.

    Why raw Win32 `CreateProcessW` instead of `subprocess.run`: Python's
    `subprocess` closes the Win32 `hProcess` handle as soon as the child exits,
    which makes it impossible to query exact lifetime `PeakWorkingSetSize` and
    `PeakPagefileUsage` via `GetProcessMemoryInfo` after termination.
    """
    if sys.platform != "win32":
        raise RuntimeError(
            "Kernel peak memory measurement requires Windows (Win32 GetProcessMemoryInfo)."
        )

    # CreateProcessW may mutate the command-line buffer in place, so pass a writable unicode buffer.
    cmdline = subprocess.list2cmdline(list(cmd))
    cmdline_buf = ctypes.create_unicode_buffer(cmdline)

    # Mark the log file handle inheritable so the child process can write stdout/stderr to it
    # directly without risking a full pipe buffer deadlock.
    sa = SECURITY_ATTRIBUTES()
    sa.nLength = ctypes.sizeof(SECURITY_ATTRIBUTES)
    sa.lpSecurityDescriptor = None
    sa.bInheritHandle = True

    log_path.parent.mkdir(parents=True, exist_ok=True)
    log_handle = _kernel32.CreateFileW(
        str(log_path),
        GENERIC_WRITE,
        FILE_SHARE_READ | FILE_SHARE_WRITE,
        ctypes.byref(sa),
        CREATE_ALWAYS,
        FILE_ATTRIBUTE_NORMAL,
        None,
    )
    invalid_handle = wintypes.HANDLE(-1).value
    if log_handle == invalid_handle or log_handle is None:
        raise OSError(
            f"CreateFileW failed for {log_path} (error {ctypes.get_last_error()})"
        )

    si = STARTUPINFOW()
    si.cb = ctypes.sizeof(STARTUPINFOW)
    si.dwFlags = STARTF_USESTDHANDLES
    si.hStdInput = None
    si.hStdOutput = log_handle
    si.hStdError = log_handle

    pi = PROCESS_INFORMATION()

    # Measure wall time tightly around CreateProcessW -> WaitForSingleObject completion.
    t0 = time.perf_counter()
    created = _kernel32.CreateProcessW(
        None,
        cmdline_buf,
        None,
        None,
        True,
        CREATE_NO_WINDOW,
        None,
        str(cwd),
        ctypes.byref(si),
        ctypes.byref(pi),
    )
    if not created:
        err = ctypes.get_last_error()
        _kernel32.CloseHandle(log_handle)
        raise OSError(f"CreateProcessW failed (error {err}) for command: {cmdline}")

    try:
        timeout_ms = int(timeout_s * 1000) if timeout_s > 0 else INFINITE
        wait_res = _kernel32.WaitForSingleObject(pi.hProcess, timeout_ms)
        t1 = time.perf_counter()
        if wait_res != WAIT_OBJECT_0:
            # Force-kill hung child and wait briefly so handles release cleanly.
            _kernel32.TerminateProcess(pi.hProcess, 124)
            _kernel32.WaitForSingleObject(pi.hProcess, 5000)
            raise TimeoutError(f"Process timed out after {timeout_s}s: {cmdline}")

        exit_code = wintypes.DWORD(0)
        _kernel32.GetExitCodeProcess(pi.hProcess, ctypes.byref(exit_code))

        # Query OS-recorded peak memory counters before CloseHandle destroys the kernel EPROCESS stats.
        pmc = PROCESS_MEMORY_COUNTERS_EX()
        pmc.cb = ctypes.sizeof(PROCESS_MEMORY_COUNTERS_EX)
        if not _psapi.GetProcessMemoryInfo(
            pi.hProcess, ctypes.byref(pmc), pmc.cb
        ):
            raise OSError(
                f"GetProcessMemoryInfo failed (error {ctypes.get_last_error()})"
            )

        # Query exact kernel-mode and user-mode CPU times consumed over the child's lifetime.
        ft_create, ft_exit, ft_kernel, ft_user = (
            FILETIME(),
            FILETIME(),
            FILETIME(),
            FILETIME(),
        )
        kernel_ms = 0.0
        user_ms = 0.0
        if _kernel32.GetProcessTimes(
            pi.hProcess,
            ctypes.byref(ft_create),
            ctypes.byref(ft_exit),
            ctypes.byref(ft_kernel),
            ctypes.byref(ft_user),
        ):
            kernel_ms = _filetime_to_ms(ft_kernel)
            user_ms = _filetime_to_ms(ft_user)
    finally:
        # Always close thread, process, and redirected log handles to avoid leaks across rounds.
        _kernel32.CloseHandle(pi.hThread)
        _kernel32.CloseHandle(pi.hProcess)
        _kernel32.CloseHandle(log_handle)

    wall_ms = (t1 - t0) * 1000.0
    log_tail = ""
    if log_path.is_file():
        text = log_path.read_text(encoding="utf-8", errors="replace").strip()
        if text:
            log_tail = " | ".join(text.splitlines()[-4:])[:300]

    return (
        int(exit_code.value),
        wall_ms,
        user_ms,
        kernel_ms,
        int(pmc.PeakWorkingSetSize),
        int(pmc.PeakPagefileUsage),
        int(pmc.PageFaultCount),
        log_tail,
    )


def _percentile(values: Sequence[float], pct: float) -> float:
    if not values:
        return 0.0
    ordered = sorted(values)
    if len(ordered) == 1:
        return ordered[0]
    rank = (pct / 100.0) * (len(ordered) - 1)
    lo = int(math.floor(rank))
    hi = int(math.ceil(rank))
    if lo == hi:
        return ordered[lo]
    return ordered[lo] + (ordered[hi] - ordered[lo]) * (rank - lo)


def summarize_metric(values: Sequence[float]) -> Dict[str, float]:
    if not values:
        return {
            "n": 0,
            "median": 0.0,
            "mean": 0.0,
            "stdev": 0.0,
            "p95": 0.0,
            "min": 0.0,
            "max": 0.0,
        }
    return {
        "n": len(values),
        "median": round(statistics.median(values), 4),
        "mean": round(statistics.mean(values), 4),
        "stdev": round(statistics.stdev(values), 4) if len(values) > 1 else 0.0,
        "p95": round(_percentile(values, 95.0), 4),
        "min": round(min(values), 4),
        "max": round(max(values), 4),
    }


def summarize_tool_samples(samples: Sequence[RunSample]) -> Dict[str, Any]:
    ok = [s for s in samples if s.exit_code == 0]
    return {
        "attempts": len(samples),
        "successes": len(ok),
        "failures": len(samples) - len(ok),
        "wall_ms": summarize_metric([s.wall_ms for s in ok]),
        "cpu_ms": summarize_metric([s.cpu_ms for s in ok]),
        "user_ms": summarize_metric([s.user_ms for s in ok]),
        "kernel_ms": summarize_metric([s.kernel_ms for s in ok]),
        "peak_ws_mib": summarize_metric([s.peak_ws_mib for s in ok]),
        "peak_commit_mib": summarize_metric([s.peak_commit_mib for s in ok]),
        "page_faults": summarize_metric([float(s.page_faults) for s in ok]),
    }


def compute_parity(standalone_dir: Path, upstream_dir: Path) -> Dict[str, Any]:
    """Compare all 5 semantic layers emitted by the standalone C++20 and upstream Rust dumpers."""
    st = drift_mod.load_snapshot(standalone_dir)
    up = drift_mod.load_snapshot(upstream_dir)
    layers = [
        ("module_rva_offsets", up.offsets, st.offsets),
        ("buttons", up.buttons, st.buttons),
        ("interfaces", up.interfaces, st.interfaces),
        ("schema_fields", up.schema_fields, st.schema_fields),
        ("schema_enums", up.schema_enums, st.schema_enums),
    ]
    rows: List[Dict[str, Any]] = []
    tot_up = tot_st = tot_common = tot_match = tot_mismatch = 0
    for name, up_map, st_map in layers:
        stats, diffs = drift_mod.diff_mapping(name, up_map, st_map)
        up_keys = set(up_map.keys())
        st_keys = set(st_map.keys())
        agree = (stats.unchanged / stats.common * 100.0) if stats.common else 100.0
        recall = (stats.unchanged / len(up_map) * 100.0) if up_map else 100.0
        rows.append(
            {
                "layer": name,
                "upstream_count": len(up_map),
                "standalone_count": len(st_map),
                "common": stats.common,
                "exact_matches": stats.unchanged,
                "value_mismatches": stats.changed,
                "missing_in_standalone": len(up_keys - st_keys),
                "extra_in_standalone": len(st_keys - up_keys),
                "common_agreement_pct": round(agree, 4),
                "upstream_exact_recall_pct": round(recall, 4),
                "sample_mismatches": diffs[:10],
            }
        )
        tot_up += len(up_map)
        tot_st += len(st_map)
        tot_common += stats.common
        tot_match += stats.unchanged
        tot_mismatch += stats.changed

    overall_agree = (tot_match / tot_common * 100.0) if tot_common else 100.0
    overall_recall = (tot_match / tot_up * 100.0) if tot_up else 100.0
    return {
        "standalone_build": st.build_number,
        "upstream_build": up.build_number,
        "overall": {
            "upstream_total": tot_up,
            "standalone_total": tot_st,
            "common_total": tot_common,
            "exact_matches": tot_match,
            "value_mismatches": tot_mismatch,
            "common_agreement_pct": round(overall_agree, 4),
            "upstream_exact_recall_pct": round(overall_recall, 4),
        },
        "layers": rows,
    }


def render_benchmark_markdown(summary: Dict[str, Any]) -> str:
    st_meta = summary["binaries"]["standalone"]
    up_meta = summary["binaries"]["upstream"]
    st = summary["performance"]["standalone"]
    up = summary["performance"]["upstream"]
    parity = summary.get("parity")

    lines = [
        "# Head-to-Head Benchmark: Standalone C++20 vs. Upstream Rust `a2x/cs2-dumper`\n",
        "## 1. Benchmark Setup & Binary Metadata\n",
        f"- **Target process**: `{summary['config']['process_name']}`",
        f"- **Output types (both tools)**: `{summary['config']['file_types']}` (`--no-log-file` enabled on both)",
        f"- **Warm-up / Measured rounds**: {summary['config']['warmup']} warm-up (discarded), "
        f"{summary['config']['runs']} balanced alternating rounds (`AB` / `BA`)",
        f"- **Standalone binary**: `{st_meta['path']}` ({st_meta['size_mib']:.2f} MiB, SHA-256 `{st_meta['sha256'][:16]}...`)",
        f"- **Upstream binary**: `{up_meta['path']}` ({up_meta['size_mib']:.2f} MiB, SHA-256 `{up_meta['sha256'][:16]}...`)\n",
        "## 2. Performance & Resource Footprint Comparison\n",
        "| Metric | Upstream `a2x/cs2-dumper` (Rust) | Standalone `cs2-dumper-cpp` (C++20) | Ratio (Standalone / Upstream) |",
        "|---|---:|---:|---:|",
    ]

    def _ratio(a: float, b: float) -> str:
        if b <= 0:
            return "N/A"
        return f"{a / b:.2f}x"

    lines.extend(
        [
            f"| Successful Runs | {up['successes']}/{up['attempts']} | {st['successes']}/{st['attempts']} | - |",
            f"| Wall Time Median (ms) | {up['wall_ms']['median']:.2f} | {st['wall_ms']['median']:.2f} | {_ratio(st['wall_ms']['median'], up['wall_ms']['median'])} |",
            f"| Wall Time Mean ± SD (ms) | {up['wall_ms']['mean']:.2f} ± {up['wall_ms']['stdev']:.2f} | {st['wall_ms']['mean']:.2f} ± {st['wall_ms']['stdev']:.2f} | {_ratio(st['wall_ms']['mean'], up['wall_ms']['mean'])} |",
            f"| Wall Time P95 (ms) | {up['wall_ms']['p95']:.2f} | {st['wall_ms']['p95']:.2f} | {_ratio(st['wall_ms']['p95'], up['wall_ms']['p95'])} |",
            f"| CPU Time Median (ms) | {up['cpu_ms']['median']:.2f} | {st['cpu_ms']['median']:.2f} | {_ratio(st['cpu_ms']['median'], up['cpu_ms']['median'])} |",
            f"| Peak Working Set Median (MiB) | {up['peak_ws_mib']['median']:.2f} | {st['peak_ws_mib']['median']:.2f} | {_ratio(st['peak_ws_mib']['median'], up['peak_ws_mib']['median'])} |",
            f"| Peak Private/Commit Median (MiB) | {up['peak_commit_mib']['median']:.2f} | {st['peak_commit_mib']['median']:.2f} | {_ratio(st['peak_commit_mib']['median'], up['peak_commit_mib']['median'])} |",
            f"| Static Binary Size (MiB) | {up_meta['size_mib']:.2f} | {st_meta['size_mib']:.2f} | {_ratio(st_meta['size_mib'], up_meta['size_mib'])} |",
        ]
    )

    if parity:
        ov = parity["overall"]
        lines.extend(
            [
                "\n## 3. Symbol-Level Output Parity (Same Session)\n",
                f"- **Overall Common Agreement**: **{ov['common_agreement_pct']:.2f}%** "
                f"({ov['exact_matches']}/{ov['common_total']} exact matches, {ov['value_mismatches']} mismatches)",
                f"- **Overall Exact Recall vs. Upstream**: **{ov['upstream_exact_recall_pct']:.2f}%** "
                f"({ov['exact_matches']}/{ov['upstream_total']})\n",
                "| Layer | Upstream | Standalone | Common | Exact Match | Mismatch | Missing | Extra | Agreement (%) | Recall (%) |",
                "|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|",
            ]
        )
        for r in parity["layers"]:
            lines.append(
                f"| `{r['layer']}` | {r['upstream_count']} | {r['standalone_count']} "
                f"| {r['common']} | {r['exact_matches']} | {r['value_mismatches']} "
                f"| {r['missing_in_standalone']} | {r['extra_in_standalone']} "
                f"| {r['common_agreement_pct']:.2f}% | {r['upstream_exact_recall_pct']:.2f}% |"
            )

    return "\n".join(lines) + "\n"


def render_benchmark_latex(summary: Dict[str, Any]) -> str:
    st_meta = summary["binaries"]["standalone"]
    up_meta = summary["binaries"]["upstream"]
    st = summary["performance"]["standalone"]
    up = summary["performance"]["upstream"]
    parity = summary.get("parity")

    parity_row = ""
    if parity:
        ov = parity["overall"]
        parity_row = (
            f"    Common Symbol Agreement & Baseline (100\\%) & "
            f"{ov['common_agreement_pct']:.2f}\\% ({ov['exact_matches']}/{ov['common_total']}) \\\\\n"
            f"    Upstream Exact Recall & Baseline (100\\%) & "
            f"{ov['upstream_exact_recall_pct']:.2f}\\% ({ov['exact_matches']}/{ov['upstream_total']}) \\\\\n"
        )

    return (
        "\\begin{table}[t]\n"
        "  \\centering\n"
        f"  \\caption{{Head-to-head comparison over $N={summary['config']['runs']}$ interleaved runs "
        f"(both restricted to \\texttt{{{summary['config']['file_types']}}}).}}\n"
        "  \\label{tab:dumper-benchmark}\n"
        "  \\begin{tabular}{lrr}\n"
        "    \\toprule\n"
        "    Metric & Upstream Rust (\\texttt{a2x}) & Standalone C++20 \\\\\n"
        "    \\midrule\n"
        f"{parity_row}"
        f"    Wall-Clock Time, Median (ms) & {up['wall_ms']['median']:.2f} & {st['wall_ms']['median']:.2f} \\\\\n"
        f"    Wall-Clock Time, Mean $\\pm$ SD (ms) & {up['wall_ms']['mean']:.2f} $\\pm$ {up['wall_ms']['stdev']:.2f} "
        f"& {st['wall_ms']['mean']:.2f} $\\pm$ {st['wall_ms']['stdev']:.2f} \\\\\n"
        f"    Wall-Clock Time, P95 (ms) & {up['wall_ms']['p95']:.2f} & {st['wall_ms']['p95']:.2f} \\\\\n"
        f"    CPU Time, Median (ms) & {up['cpu_ms']['median']:.2f} & {st['cpu_ms']['median']:.2f} \\\\\n"
        f"    Peak Working Set, Median (MiB) & {up['peak_ws_mib']['median']:.2f} & {st['peak_ws_mib']['median']:.2f} \\\\\n"
        f"    Peak Private/Commit, Median (MiB) & {up['peak_commit_mib']['median']:.2f} & {st['peak_commit_mib']['median']:.2f} \\\\\n"
        f"    Release Binary Size (MiB) & {up_meta['size_mib']:.2f} & {st_meta['size_mib']:.2f} \\\\\n"
        "    Third-Party Runtime Dependencies & 12 direct crates & 0 (Win32 API only) \\\\\n"
        "    Pattern / Layout Update Rebuild & Required (Rust source) & Not required (\\texttt{.cfg}) \\\\\n"
        "    \\bottomrule\n"
        "  \\end{tabular}\n"
        "\\end{table}\n"
    )


def _execute_benchmark(
    standalone_cmd_builder,
    upstream_cmd_builder,
    standalone_bin: Path,
    upstream_bin: Path,
    process_name: str,
    file_types: str,
    warmup: int,
    runs: int,
    out_dir: Path,
    skip_parity: bool,
    timeout_s: float,
) -> Dict[str, Any]:
    """Run warm-up + AB/BA interleaved timed rounds, capture final outputs for parity, and export reports."""
    out_dir.mkdir(parents=True, exist_ok=True)
    work_dir = out_dir / "_work"
    if work_dir.exists():
        shutil.rmtree(work_dir)
    work_dir.mkdir(parents=True, exist_ok=True)

    # Warm-up (discarded)
    for w in range(1, warmup + 1):
        for tool_name, builder, bin_path in [
            ("standalone", standalone_cmd_builder, standalone_bin),
            ("upstream", upstream_cmd_builder, upstream_bin),
        ]:
            run_out = work_dir / f"warmup_{w}_{tool_name}"
            run_out.mkdir(parents=True, exist_ok=True)
            log_file = work_dir / f"warmup_{w}_{tool_name}.log"
            cmd = builder(run_out)
            ec, wall_ms, *_ = run_measured_process(
                cmd, cwd=bin_path.parent, log_path=log_file, timeout_s=timeout_s
            )
            print(f"[warmup {w}/{warmup}] {tool_name:10s} exit={ec} wall={wall_ms:.1f} ms")
            if ec != 0:
                tail = log_file.read_text(encoding="utf-8", errors="replace").strip()
                raise RuntimeError(
                    f"Warm-up failed for {tool_name} (exit={ec}). Log:\n{tail}"
                )
            shutil.rmtree(run_out, ignore_errors=True)

    samples: List[RunSample] = []
    last_out: Dict[str, Optional[Path]] = {"standalone": None, "upstream": None}

    for r in range(1, runs + 1):
        # Balanced alternation: odd rounds AB, even rounds BA
        pair = (
            [
                ("standalone", standalone_cmd_builder, standalone_bin),
                ("upstream", upstream_cmd_builder, upstream_bin),
            ]
            if (r % 2 == 1)
            else [
                ("upstream", upstream_cmd_builder, upstream_bin),
                ("standalone", standalone_cmd_builder, standalone_bin),
            ]
        )

        for order_idx, (tool_name, builder, bin_path) in enumerate(pair, start=1):
            run_out = work_dir / f"run_{r:03d}_{tool_name}"
            if run_out.exists():
                shutil.rmtree(run_out)
            run_out.mkdir(parents=True, exist_ok=True)
            log_file = work_dir / f"run_{r:03d}_{tool_name}.log"
            cmd = builder(run_out)

            ec, wall_ms, user_ms, kernel_ms, peak_ws, peak_commit, faults, tail = (
                run_measured_process(
                    cmd, cwd=bin_path.parent, log_path=log_file, timeout_s=timeout_s
                )
            )
            sample = RunSample(
                round_index=r,
                order_in_round=order_idx,
                tool=tool_name,
                exit_code=ec,
                wall_ms=round(wall_ms, 4),
                cpu_ms=round(user_ms + kernel_ms, 4),
                user_ms=round(user_ms, 4),
                kernel_ms=round(kernel_ms, 4),
                peak_ws_bytes=peak_ws,
                peak_commit_bytes=peak_commit,
                peak_ws_mib=round(peak_ws / (1024.0 * 1024.0), 4),
                peak_commit_mib=round(peak_commit / (1024.0 * 1024.0), 4),
                page_faults=faults,
                log_tail=tail,
            )
            samples.append(sample)
            print(
                f"[round {r:02d}/{runs:02d} #{order_idx}] {tool_name:10s} "
                f"exit={ec} wall={sample.wall_ms:7.2f} ms "
                f"cpu={sample.cpu_ms:6.2f} ms "
                f"peakWS={sample.peak_ws_mib:6.2f} MiB "
                f"peakCommit={sample.peak_commit_mib:6.2f} MiB"
            )

            # Keep only the final successful output folder for parity check
            if ec == 0:
                if last_out[tool_name] is not None and last_out[tool_name].exists():
                    shutil.rmtree(last_out[tool_name], ignore_errors=True)
                last_out[tool_name] = run_out
            else:
                shutil.rmtree(run_out, ignore_errors=True)

    # Copy final captured dumps into stable subdirectories
    captured_st = out_dir / "captured_standalone"
    captured_up = out_dir / "captured_upstream"
    for dst, src in [(captured_st, last_out["standalone"]), (captured_up, last_out["upstream"])]:
        if dst.exists():
            shutil.rmtree(dst)
        if src is not None and src.exists():
            shutil.copytree(src, dst)

    shutil.rmtree(work_dir, ignore_errors=True)

    parity: Optional[Dict[str, Any]] = None
    if not skip_parity and captured_st.is_dir() and captured_up.is_dir():
        parity = compute_parity(captured_st, captured_up)

    st_samples = [s for s in samples if s.tool == "standalone"]
    up_samples = [s for s in samples if s.tool == "upstream"]

    summary: Dict[str, Any] = {
        "config": {
            "process_name": process_name,
            "file_types": file_types,
            "warmup": warmup,
            "runs": runs,
            "alternation": "balanced_AB_BA",
        },
        "binaries": {
            "standalone": {
                "path": str(standalone_bin.resolve()),
                "size_bytes": standalone_bin.stat().st_size,
                "size_mib": round(standalone_bin.stat().st_size / (1024.0 * 1024.0), 4),
                "sha256": _sha256_file(standalone_bin),
            },
            "upstream": {
                "path": str(upstream_bin.resolve()),
                "size_bytes": upstream_bin.stat().st_size,
                "size_mib": round(upstream_bin.stat().st_size / (1024.0 * 1024.0), 4),
                "sha256": _sha256_file(upstream_bin),
            },
        },
        "performance": {
            "standalone": summarize_tool_samples(st_samples),
            "upstream": summarize_tool_samples(up_samples),
        },
        "parity": parity,
    }

    # Write raw CSV
    raw_csv = out_dir / "benchmark_raw.csv"
    with raw_csv.open("w", encoding="utf-8", newline="") as fh:
        fieldnames = [
            "round_index",
            "order_in_round",
            "tool",
            "exit_code",
            "wall_ms",
            "cpu_ms",
            "user_ms",
            "kernel_ms",
            "peak_ws_bytes",
            "peak_commit_bytes",
            "peak_ws_mib",
            "peak_commit_mib",
            "page_faults",
            "log_tail",
        ]
        writer = csv.DictWriter(fh, fieldnames=fieldnames)
        writer.writeheader()
        for s in samples:
            writer.writerow(asdict(s))

    (out_dir / "benchmark_summary.json").write_text(
        json.dumps(summary, indent=2), encoding="utf-8"
    )
    (out_dir / "benchmark_report.md").write_text(
        render_benchmark_markdown(summary), encoding="utf-8"
    )
    (out_dir / "benchmark_table.tex").write_text(
        render_benchmark_latex(summary), encoding="utf-8"
    )

    print(f"[+] Benchmark complete -> {out_dir}")
    return summary


def cmd_run(args: argparse.Namespace) -> int:
    standalone_bin = Path(args.standalone).resolve()
    upstream_bin = Path(args.upstream).resolve()
    if not standalone_bin.is_file():
        raise SystemExit(f"Error: standalone executable not found: {standalone_bin}")
    if not upstream_bin.is_file():
        raise SystemExit(f"Error: upstream executable not found: {upstream_bin}")

    st_extra = shlex.split(args.standalone_extra_args) if args.standalone_extra_args else []
    up_extra = shlex.split(args.upstream_extra_args) if args.upstream_extra_args else []

    def build_st(out_path: Path) -> List[str]:
        return [
            str(standalone_bin),
            "-p",
            args.process_name,
            "-f",
            args.file_types,
            "-o",
            str(out_path),
            "-n",
            *st_extra,
        ]

    def build_up(out_path: Path) -> List[str]:
        return [
            str(upstream_bin),
            "-p",
            args.process_name,
            "-f",
            args.file_types,
            "-o",
            str(out_path),
            "-n",
            *up_extra,
        ]

    _execute_benchmark(
        standalone_cmd_builder=build_st,
        upstream_cmd_builder=build_up,
        standalone_bin=standalone_bin,
        upstream_bin=upstream_bin,
        process_name=args.process_name,
        file_types=args.file_types,
        warmup=args.warmup,
        runs=args.runs,
        out_dir=Path(args.out_dir).resolve(),
        skip_parity=args.skip_parity,
        timeout_s=args.timeout,
    )
    return 0


def cmd_self_test(_: argparse.Namespace) -> int:
    """Verify Win32 memory/timing capture and parity checks using two mock Python child runs."""
    if sys.platform != "win32":
        print("[SKIP] Win32 GetProcessMemoryInfo self-test only runs on Windows.")
        return 0

    with tempfile.TemporaryDirectory(prefix="cs2_bench_selftest_") as tmp:
        root = Path(tmp)
        mock_script = root / "mock_dumper.py"
        # Touch one byte per 4 KiB page so Windows commits real physical pages into the working set;
        # without touching each page, OS lazy allocation keeps PeakWorkingSetSize artificially flat.
        mock_script.write_text(
            """
import argparse, json, pathlib, time
p = argparse.ArgumentParser()
p.add_argument("-o", required=True)
p.add_argument("--mb", type=int, default=4)
p.add_argument("--sleep-ms", type=int, default=15)
args = p.parse_args()
buf = bytearray(args.mb * 1024 * 1024)
for i in range(0, len(buf), 4096):
    buf[i] = 1
time.sleep(args.sleep_ms / 1000.0)
out = pathlib.Path(args.o)
out.mkdir(parents=True, exist_ok=True)
(out / "info.json").write_text(json.dumps({"timestamp": "2026-12-18T00:00:00Z", "build_number": 14201}), encoding="utf-8")
(out / "offsets.json").write_text(json.dumps({"client.dll": {"dwEntityList": 0x1000, "dwViewMatrix": 0x2000}}), encoding="utf-8")
(out / "buttons.json").write_text(json.dumps({"client.dll": {"attack": 0x10}}), encoding="utf-8")
(out / "interfaces.json").write_text(json.dumps({"client.dll": {"Source2Client002": 0x3000}}), encoding="utf-8")
(out / "client_dll.json").write_text(json.dumps({"client.dll": {"classes": {"C_BaseEntity": {"parent": None, "fields": {"m_iHealth": 0x344}, "metadata": []}}, "enums": {}}}), encoding="utf-8")
""",
            encoding="utf-8",
        )

        py_exe = Path(sys.executable)
        out_dir = root / "out"
        summary = _execute_benchmark(
            standalone_cmd_builder=lambda d: [
                str(py_exe),
                str(mock_script),
                "-o",
                str(d),
                "--mb",
                "4",
                "--sleep-ms",
                "10",
            ],
            upstream_cmd_builder=lambda d: [
                str(py_exe),
                str(mock_script),
                "-o",
                str(d),
                "--mb",
                "8",
                "--sleep-ms",
                "20",
            ],
            standalone_bin=py_exe,
            upstream_bin=py_exe,
            process_name="mock_cs2.exe",
            file_types="hpp,json",
            warmup=1,
            runs=4,
            out_dir=out_dir,
            skip_parity=False,
            timeout_s=30.0,
        )

        st_perf = summary["performance"]["standalone"]
        up_perf = summary["performance"]["upstream"]
        assert st_perf["successes"] == 4 and up_perf["successes"] == 4
        assert st_perf["peak_ws_mib"]["median"] > 0.0
        assert up_perf["peak_ws_mib"]["median"] > st_perf["peak_ws_mib"]["median"]
        assert summary["parity"]["overall"]["common_agreement_pct"] == 100.0
        for name in (
            "benchmark_raw.csv",
            "benchmark_summary.json",
            "benchmark_report.md",
            "benchmark_table.tex",
        ):
            assert (out_dir / name).is_file(), f"Missing output: {name}"

    print("[PASS] benchmark_dumpers.py self-test passed (Win32 peak memory + parity verified).")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Interleaved Win32 benchmark & parity comparison for CS2 dumpers."
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_run = sub.add_parser(
        "run",
        help="Run interleaved timing, Win32 peak-memory, and symbol-parity benchmark.",
    )
    p_run.add_argument(
        "--standalone",
        required=True,
        help="Path to cs2-dumper-cpp-standalone Release executable.",
    )
    p_run.add_argument(
        "--upstream",
        required=True,
        help="Path to upstream a2x/cs2-dumper Release executable.",
    )
    p_run.add_argument(
        "--process-name",
        default="cs2.exe",
        help="Target game process name [default: cs2.exe].",
    )
    p_run.add_argument(
        "--file-types",
        default="hpp,json",
        help="Comma-separated output types enforced identically on both tools [default: hpp,json].",
    )
    p_run.add_argument(
        "--warmup",
        type=int,
        default=2,
        help="Number of discarded warm-up rounds [default: 2].",
    )
    p_run.add_argument(
        "--runs",
        type=int,
        default=20,
        help="Number of measured interleaved rounds [default: 20].",
    )
    p_run.add_argument(
        "--out-dir",
        default="results/benchmark",
        help="Output directory for CSV, JSON, Markdown, and LaTeX tables.",
    )
    p_run.add_argument(
        "--standalone-extra-args",
        default="",
        help="Optional extra CLI flags for standalone (e.g. '-s custom.cfg').",
    )
    p_run.add_argument(
        "--upstream-extra-args",
        default="",
        help="Optional extra CLI flags for upstream.",
    )
    p_run.add_argument(
        "--timeout",
        type=float,
        default=120.0,
        help="Per-run timeout in seconds [default: 120].",
    )
    p_run.add_argument(
        "--skip-parity",
        action="store_true",
        help="Skip symbol-parity comparison after benchmark.",
    )
    p_run.set_defaults(func=cmd_run)

    p_test = sub.add_parser("self-test", help="Run built-in Windows verification test.")
    p_test.set_defaults(func=cmd_self_test)

    return parser


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    sys.exit(main())
