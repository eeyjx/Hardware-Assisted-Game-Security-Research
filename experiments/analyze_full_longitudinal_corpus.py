#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Longitudinal CS2 drift and maintenance-friction analyzer.

Inputs:
  - Local git clone of upstream `a2x/cs2-dumper` (`--upstream-git` or `UPSTREAM_A2X_GIT`),
    covering 59 archived builds (14121..14201, Nov 2025 - Dec 2026).
  - Local C++20 dumps under `dumps/` (including Build 14202 and rollback builds 14167,
    14181, 14200, 14201) and benchmark results under `results/benchmark_14202/`.

Outputs (written to `results/longitudinal_60builds/`):
  - `builds_inventory_60.csv`: per-build symbol counts and upstream `src/` tree SHA.
  - `transitions_59.csv`: per-update drift/churn rates, adjacency/tool flags, and repair flags.
  - `critical_symbol_survival.csv`: shift counts and stable-streak lengths for core CS2 symbols.
  - `longitudinal_60builds_summary.json`: aggregate distributions, sensitivity splits (adjacent
    vs gap, unmodified vs modified tool, branch vs patch), git signature/ABI repair history,
    multi-build cross-tool parity, and Holm-Bonferroni adjusted hypothesis tests.
"""

from __future__ import annotations

import argparse
import csv
import json
import math
import os
import pathlib
import re
import subprocess
import sys
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Sequence, Tuple

import numpy as np

_HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(_HERE))
import analyze_version_drift as avd

REPO = _HERE.parent
UPSTREAM_GIT = pathlib.Path(
    os.environ.get("UPSTREAM_A2X_GIT", str(REPO / "third_party" / "cs2-dumper"))
)
OUT_DIR = REPO / "results" / "longitudinal_60builds"

LAYERS = ["module_rva_offsets", "buttons", "interfaces", "schema_fields", "schema_enums"]


class GitBlobReader:
    """Persistent `git cat-file --batch` reader to avoid spawning a subprocess per blob.

    Git replies to each `<rev>:<path>` query with `<sha> <type> <size>\\n<bytes>\\n`
    (or `<spec> missing\\n` when absent). Keeping one pipe open makes reading
    ~1,300+ JSON/Rust files across 59 historical commits finish in a few seconds.
    """

    def __init__(self, git_dir: pathlib.Path):
        self.proc = subprocess.Popen(
            ["git", "-C", str(git_dir), "cat-file", "--batch"],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
        )

    def read_obj(self, spec: str) -> Tuple[Optional[str], Optional[bytes]]:
        """Query a git object spec and return `(object_sha, raw_bytes)` or `(None, None)`."""
        assert self.proc.stdin and self.proc.stdout
        self.proc.stdin.write((spec + "\n").encode("utf-8"))
        self.proc.stdin.flush()
        hdr = self.proc.stdout.readline().decode("utf-8", errors="replace").strip()
        if hdr.endswith("missing"):
            return None, None
        parts = hdr.split()
        obj_sha = parts[0]
        size = int(parts[2])
        data = self.proc.stdout.read(size)
        self.proc.stdout.read(1)  # consume trailing LF delimiter
        return obj_sha, data

    def read_bytes(self, spec: str) -> Optional[bytes]:
        _, b = self.read_obj(spec)
        return b

    def get_sha(self, spec: str) -> Optional[str]:
        sha, _ = self.read_obj(spec)
        return sha

    def close(self) -> None:
        if self.proc.stdin:
            self.proc.stdin.close()
        self.proc.wait()


def diff_symbol_maps(layer: str, before: Dict[str, int], after: Dict[str, int]) -> avd.LayerDiffStats:
    """Compare two `symbol -> offset` maps for one semantic layer.

    Metrics:
      - drift_rate_pct: fraction of shared symbols whose numeric value changed.
      - churn_rate_pct: (changed + added + removed) over the symbol union.
      - stability_rate_pct: complement of drift_rate_pct on shared symbols.
    """
    kb, ka = set(before.keys()), set(after.keys())
    common_keys = kb & ka
    union_keys = kb | ka
    changed = sum(1 for k in common_keys if before[k] != after[k])
    unchanged = len(common_keys) - changed
    added = len(ka - kb)
    removed = len(kb - ka)
    drift_pct = (changed / len(common_keys) * 100.0) if common_keys else 0.0
    churn_pct = ((changed + added + removed) / len(union_keys) * 100.0) if union_keys else 0.0
    stab_pct = 100.0 - drift_pct if common_keys else 100.0
    return avd.LayerDiffStats(
        layer=layer,
        total_before=len(kb),
        total_after=len(ka),
        common=len(common_keys),
        unchanged=unchanged,
        changed=changed,
        added=added,
        removed=removed,
        drift_rate_pct=drift_pct,
        churn_rate_pct=churn_pct,
        stability_rate_pct=stab_pct,
    )


# Fixed list of JSON output filenames expected under `output/` in upstream commits.
# Probing these directly via `git cat-file --batch` avoids an extra `git ls-tree` per commit.
KNOWN_JSON_CANDIDATES = [
    "info.json", "offsets.json", "buttons.json", "interfaces.json",
    "animationsystem_dll.json", "client_dll.json", "engine2_dll.json", "host_dll.json",
    "materialsystem2_dll.json", "meshsystem_dll.json", "networksystem_dll.json",
    "panorama_dll.json", "particles_dll.json", "pulse_system_dll.json",
    "rendersystemdx11_dll.json", "resourcesystem_dll.json", "scenesystem_dll.json",
    "schemasystem_dll.json", "server_dll.json", "soundsystem_dll.json",
    "steamaudio_dll.json", "vphysics2_dll.json", "worldrenderer_dll.json",
]


def load_snapshot_from_git(reader: GitBlobReader, git_dir: pathlib.Path, sha: str, commit_date: str) -> avd.SnapshotCorpus:
    """Reconstruct a full SnapshotCorpus directly from git blobs at commit `sha`.

    Flattens `offsets.json`/`buttons.json`/`interfaces.json` into `module::symbol`
    keys, and flattens per-DLL schema JSONs into `module::class::field` and
    `module::enum::member` (normalizing nested C++ `::` class separators to `__`).
    """
    blob_map: Dict[str, bytes] = {}
    for fname in KNOWN_JSON_CANDIDATES:
        b = reader.read_bytes(f"{sha}:output/{fname}")
        if b is not None:
            blob_map[fname] = b
    json_files = list(blob_map.keys())

    def read_git_json(fname: str) -> Any:
        return json.loads(blob_map[fname].decode("utf-8"))

    # Read build metadata from info.json; fall back to git commit date if timestamp is missing.
    build_number: Optional[int] = None
    timestamp = commit_date
    if "info.json" in json_files:
        info = read_git_json("info.json")
        if isinstance(info, dict):
            if isinstance(info.get("build_number"), int):
                build_number = info["build_number"]
            if isinstance(info.get("timestamp"), str):
                timestamp = info["timestamp"]

    # Flatten the three top-level maps into `module::symbol -> offset`.
    offsets = avd._flatten_two_level_map(read_git_json("offsets.json")) if "offsets.json" in json_files else {}
    buttons = avd._flatten_two_level_map(read_git_json("buttons.json")) if "buttons.json" in json_files else {}
    interfaces = avd._flatten_two_level_map(read_git_json("interfaces.json")) if "interfaces.json" in json_files else {}

    # Parse every remaining per-DLL schema JSON (`*_dll.json`) into flat class/field/enum maps.
    schema_fields: Dict[str, int] = {}
    schema_enums: Dict[str, int] = {}
    schema_classes: Dict[str, Optional[str]] = {}

    for jf in sorted(json_files):
        if jf in avd.RESERVED_JSON_FILES:
            continue
        raw = read_git_json(jf)
        if not isinstance(raw, dict):
            continue
        for module_name, scope in raw.items():
            if not isinstance(scope, dict):
                continue
            classes = scope.get("classes")
            if isinstance(classes, dict):
                for cls_name, cls_data in classes.items():
                    if not isinstance(cls_data, dict):
                        continue
                    # Normalize nested C++ `::` inside class names so our `::` key delimiter is unambiguous.
                    norm_cls = cls_name.replace("::", "__")
                    parent = cls_data.get("parent")
                    schema_classes[f"{module_name}::{norm_cls}"] = parent if isinstance(parent, str) else None
                    fields = cls_data.get("fields")
                    if isinstance(fields, dict):
                        for fn, foff in fields.items():
                            # Exclude bool explicitly since isinstance(True, int) is True in Python.
                            if isinstance(foff, int) and not isinstance(foff, bool):
                                schema_fields[f"{module_name}::{norm_cls}::{fn}"] = foff
            enums = scope.get("enums")
            if isinstance(enums, dict):
                for enum_name, enum_data in enums.items():
                    if not isinstance(enum_data, dict):
                        continue
                    norm_enum = enum_name.replace("::", "__")
                    members = enum_data.get("members")
                    if isinstance(members, dict):
                        for item_name, item_val in members.items():
                            if isinstance(item_val, int) and not isinstance(item_val, bool):
                                schema_enums[f"{module_name}::{norm_enum}::{item_name}"] = item_val

    return avd.SnapshotCorpus(
        label=f"build_{build_number}_{sha[:7]}",
        path=git_dir,
        build_number=build_number,
        timestamp=timestamp,
        offsets=offsets,
        buttons=buttons,
        interfaces=interfaces,
        schema_fields=schema_fields,
        schema_enums=schema_enums,
        schema_classes=schema_classes,
    )


def parse_rust_offsets_patterns(rust_src: str) -> Dict[str, str]:
    """
    Extracts every `module::symbol -> pattern_string` from upstream `src/analysis/offsets.rs`,
    including nested callback sub-patterns (`dwViewAngles`, `dwLocalPlayerPawn`) and constants.
    """
    # Map Rust module identifier keys inside `pattern_map!` to Windows DLL filenames.
    mod_map = {
        "client": "client.dll",
        "engine2": "engine2.dll",
        "input_system": "inputsystem.dll",
        "matchmaking": "matchmaking.dll",
        "soundsystem": "soundsystem.dll",
    }
    patterns: Dict[str, str] = {}
    pm_idx = rust_src.find("pattern_map!")
    if pm_idx < 0:
        return patterns
    body = rust_src[pm_idx:]

    # Line-by-line state machine walking `pattern_map! { module => { ... } }` until `pub fn offsets`.
    cur_mod: Optional[str] = None
    lines = body.splitlines()
    last_primary_sym: Optional[str] = None
    for ln in lines:
        s = ln.strip()
        # Enter a new module block (e.g. `client => {`)
        m_mod = re.match(r"^([a-z0-9_]+)\s*=>\s*\{", s)
        if m_mod and m_mod.group(1) in mod_map:
            cur_mod = mod_map[m_mod.group(1)]
            continue
        if cur_mod is None:
            continue
        # Primary entry: `"dwEntityList" => pattern!("...")`
        m_pat = re.match(r'^"([^"]+)"\s*=>\s*pattern!\("([^"]+)"\)', s)
        if m_pat:
            sym, pat = m_pat.group(1), m_pat.group(2)
            patterns[f"{cur_mod}::{sym}"] = pat
            last_primary_sym = sym
            continue
        # Secondary pattern inside a closure callback: stash temporarily until the matching
        # `map.insert("dwViewAngles"..., rva + save[1])` line reveals its symbol name.
        m_sub = re.search(r'finds_code\(pattern!\("([^"]+)"\)', s)
        if m_sub:
            last_sub_pat = m_sub.group(1)
            patterns[f"__pending_sub_{cur_mod}"] = last_sub_pat
            continue
        m_ins_pat = re.search(r'map\.insert\("([^"]+)"\.to_string\(\),\s*rva\s*\+\s*save\[1\]\)', s)
        if m_ins_pat and f"__pending_sub_{cur_mod}" in patterns:
            sub_sym = m_ins_pat.group(1)
            patterns[f"{cur_mod}::{sub_sym}"] = patterns.pop(f"__pending_sub_{cur_mod}")
            continue
        # Hardcoded constant offset inserted directly without scanning (e.g. `dwSensitivity_sensitivity = 0x58`)
        m_ins_const = re.search(r'map\.insert\("([^"]+)"\.to_string\(\),\s*(0x[0-9a-fA-F]+|\d+)\)', s)
        if m_ins_const:
            sub_sym, cval = m_ins_const.group(1), m_ins_const.group(2)
            patterns[f"{cur_mod}::{sub_sym}"] = f"const:{cval}"
            continue
        if s.startswith("pub fn offsets"):
            break

    # Clean up any unmatched temporary stash keys.
    for k in list(patterns.keys()):
        if k.startswith("__pending_sub_"):
            patterns.pop(k, None)
    return patterns


def build_to_display_version(bn: int) -> str:
    """Format a 5-digit CS2 build integer (e.g. 14202) as dotted display string ('1.42.0.2')."""
    s = str(bn)
    if len(s) == 5 and s.startswith("14"):
        return f"1.{s[1:3]}.{s[3]}.{s[4]}"
    return str(bn)


def holm_bonferroni(p_map: Dict[str, float]) -> Dict[str, float]:
    """Apply Holm-Bonferroni step-down adjustment across a family of raw p-values.

    Tests are sorted from smallest to largest raw p-value; rank `k` is multiplied by
    `(m - k)` and enforced to be monotonically non-decreasing via `running_max`.
    """
    items = sorted(p_map.items(), key=lambda kv: kv[1])
    m = len(items)
    adj: Dict[str, float] = {}
    running_max = 0.0
    for rank_idx, (name, p) in enumerate(items):
        p_holm = min(1.0, p * (m - rank_idx))
        running_max = max(running_max, p_holm)
        adj[name] = running_max
    return adj


def mann_whitney_u_two_sided(x: Sequence[float], y: Sequence[float], n_perm: int = 20000) -> Dict[str, float]:
    """Two-sided Mann-Whitney U test with tie correction, permutation p-value, and effect sizes.

    Returns both asymptotic normal p-value (continuity + tie corrected) and an
    exact-style Monte Carlo permutation p-value (fixed RNG seed for reproducibility),
    plus rank-biserial correlation `r`, Hodges-Lehmann shift, and 95% bootstrap CI
    for the difference in medians.
    """
    xa = np.asarray(x, dtype=float)
    ya = np.asarray(y, dtype=float)
    nx, ny = len(xa), len(ya)
    # Pairwise comparison matrix: >0 counts as 1, ties count as 0.5
    diff_matrix = xa[:, None] - ya[None, :]
    u_x = float(np.sum(diff_matrix > 0) + 0.5 * np.sum(diff_matrix == 0))
    u_y = nx * ny - u_x
    u_stat = min(u_x, u_y)

    # Tie-corrected variance and continuity-corrected normal approximation
    combined = np.concatenate([xa, ya])
    _, counts = np.unique(combined, return_counts=True)
    n_tot = nx + ny
    tie_term = float(np.sum(counts ** 3 - counts)) / (n_tot * (n_tot - 1)) if n_tot > 1 else 0.0
    var_u = (nx * ny / 12.0) * ((n_tot + 1) - tie_term)
    if var_u > 0:
        z = (abs(u_x - nx * ny / 2.0) - 0.5) / math.sqrt(var_u)
        p_norm = math.erfc(abs(z) / math.sqrt(2.0))
    else:
        z, p_norm = 0.0, 1.0

    # Deterministic permutation test (adds +1 smoothing to numerator & denominator)
    rng = np.random.default_rng(20261226)
    obs_diff = abs(u_x - nx * ny / 2.0)
    extreme = 0
    for _ in range(n_perm):
        perm = rng.permutation(combined)
        px, py = perm[:nx], perm[nx:]
        dm = px[:, None] - py[None, :]
        up = float(np.sum(dm > 0) + 0.5 * np.sum(dm == 0))
        if abs(up - nx * ny / 2.0) >= obs_diff - 1e-12:
            extreme += 1
    p_perm = (extreme + 1.0) / (n_perm + 1.0)

    # Hodges-Lehmann location shift (median of all pairwise differences) + bootstrap median-diff CI
    pw_diffs = np.sort(diff_matrix.ravel())
    hl_est = float(np.median(pw_diffs))
    boot_hl = []
    for _ in range(5000):
        bx = rng.choice(xa, size=nx, replace=True)
        by = rng.choice(ya, size=ny, replace=True)
        boot_hl.append(float(np.median(bx) - np.median(by)))
    ci_low, ci_high = [float(v) for v in np.percentile(boot_hl, [2.5, 97.5])]

    # Rank-biserial correlation r in [-1, 1]
    rank_biserial = 2.0 * (u_x / (nx * ny)) - 1.0
    return {
        "n_x": nx,
        "n_y": ny,
        "u_stat": round(u_stat, 2),
        "u_x": round(u_x, 2),
        "z_abs": round(z, 4),
        "p_norm": p_norm,
        "p_perm": p_perm,
        "rank_biserial_r": round(rank_biserial, 4),
        "hodges_lehmann_diff": round(hl_est, 4),
        "median_diff_boot_ci95_low": round(ci_low, 4),
        "median_diff_boot_ci95_high": round(ci_high, 4),
    }


def wilcoxon_signed_rank(x: Sequence[float], y: Sequence[float]) -> Dict[str, float]:
    """Paired two-sided Wilcoxon signed-rank test with average tie ranks and continuity correction."""
    d = np.asarray(x, dtype=float) - np.asarray(y, dtype=float)
    # Standard Pratt/Wilcoxon drop of exact zero differences before ranking |d|
    d = d[np.abs(d) > 1e-12]
    n = len(d)
    if n == 0:
        return {"n_nonzero": 0, "w_plus": 0.0, "z": 0.0, "p_value": 1.0}
    # Rank |d| ascending, assigning the average midrank to any tied absolute differences
    # and accumulating the tie-correction term sum(t^3 - t).
    abs_d = np.abs(d)
    order = np.argsort(abs_d)
    ranks = np.empty(n, dtype=float)
    i = 0
    tie_sum = 0.0
    while i < n:
        j = i
        while j + 1 < n and abs(abs_d[order[j + 1]] - abs_d[order[i]]) < 1e-12:
            j += 1
        avg_r = 0.5 * (i + 1 + j + 1)  # 1-based midrank over [i..j]
        for k in range(i, j + 1):
            ranks[order[k]] = avg_r
        t = j - i + 1
        if t > 1:
            tie_sum += t ** 3 - t
        i = j + 1
    # Sum ranks separately for positive and negative differences, then compute tie/continuity-adjusted z.
    w_plus = float(np.sum(ranks[d > 0]))
    w_minus = float(np.sum(ranks[d < 0]))
    w_min = min(w_plus, w_minus)
    mean_w = n * (n + 1) / 4.0
    var_w = (n * (n + 1) * (2 * n + 1) - 0.5 * tie_sum) / 24.0
    z = (abs(w_plus - mean_w) - 0.5) / math.sqrt(var_w) if var_w > 0 else 0.0
    p_val = math.erfc(abs(z) / math.sqrt(2.0))
    return {"n_nonzero": n, "w_plus": round(w_plus, 2), "w_min": round(w_min, 2), "z_abs": round(z, 4), "p_value": p_val}


def summarize_dist(vals: Sequence[float]) -> Dict[str, float]:
    """Compute descriptive summary stats plus a 4,000-resample 95% bootstrap CI for the median."""
    a = np.asarray(vals, dtype=float)
    rng = np.random.default_rng(42)
    boots = [float(np.median(rng.choice(a, size=len(a), replace=True))) for _ in range(4000)]
    c_lo, c_hi = np.percentile(boots, [2.5, 97.5])
    q25, q50, q75 = np.percentile(a, [25, 50, 75])
    return {
        "n": int(len(a)),
        "mean": round(float(np.mean(a)), 4),
        "sd": round(float(np.std(a, ddof=1)) if len(a) > 1 else 0.0, 4),
        "min": round(float(np.min(a)), 4),
        "q25": round(float(q25), 4),
        "median": round(float(q50), 4),
        "q75": round(float(q75), 4),
        "iqr": round(float(q75 - q25), 4),
        "max": round(float(np.max(a)), 4),
        "median_ci95_low": round(float(c_lo), 4),
        "median_ci95_high": round(float(c_hi), 4),
        "zero_drift_count": int(np.sum(a == 0.0)),
        "nonzero_drift_pct": round(float(np.mean(a > 0.0) * 100.0), 2),
    }


def parse_iso_utc(s: str) -> datetime:
    """Parse an ISO-8601 timestamp string (supporting trailing 'Z') into timezone-aware UTC."""
    s_clean = s.strip()
    if s_clean.endswith("Z"):
        s_clean = s_clean[:-1] + "+00:00"
    dt = datetime.fromisoformat(s_clean)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


# Manual x86-64 disassembly table for all 20 upstream signature edits across Builds 14121..14202.
# Maps `(transition, module::symbol)` -> `(root_cause_category, decoded_instruction_change)`.
# Keeping this table explicit ensures any unseen pattern edit fails loudly in
# `classify_signature_edit_root_cause()` instead of being misclassified silently.
MANUAL_DISASSEMBLY_LEDGER: Dict[Tuple[str, str], Tuple[str, str]] = {
    ("14129->14130", "client.dll::dwGameEntitySystem"): (
        "compiler_register_allocation",
        "mov rdi,[rip+disp32] (48 8b 3d) -> mov rbx,[rip+disp32] (48 8b 1d); ModR/M reg bits changed",
    ),
    ("14129->14130", "client.dll::dwPlantedC4"): (
        "overspecific_or_underconstrained_authoring",
        "Appended trailing lea rcx,[rsp+disp8]; mov [rip+disp32],r8d context to disambiguate duplicate match",
    ),
    ("14129->14130", "engine2.dll::dwNetworkGameClient"): (
        "overspecific_or_underconstrained_authoring",
        "Hardcoded struct counter displacement 0x228 in inc dword ptr [rdi+0x228] (ff 87 28 02 00 00) broke when offset shifted",
    ),
    ("14129->14130", "engine2.dll::dwNetworkGameClient_maxClients"): (
        "overspecific_or_underconstrained_authoring",
        "Hardcoded 18-byte 0xCC int3 alignment padding broke; replacing with wildcards survived remaining 49 updates",
    ),
    ("14129->14130", "soundsystem.dll::dwSoundSystem_engineViewData"): (
        "compiler_register_allocation",
        "movups xmm1,[rbx+disp8] (0f 10 4b) -> movups xmm1,[rsi+disp8] (0f 10 4e); base register reallocated",
    ),
    ("14130->14131", "engine2.dll::dwNetworkGameClient"): (
        "overspecific_or_underconstrained_authoring",
        "Restored 48 89 3d ${'} ff 87 anchor with hardcoded 0x228 inc dword ptr [rdi+disp32] displacement stripped; 0 breaks thereafter",
    ),
    ("14131->14132", "client.dll::dwEntityList"): (
        "compiler_register_allocation",
        "mov [rip+disp32],rsi (48 89 35) -> mov [rip+disp32],rcx (48 89 0d); ModR/M reg bits changed",
    ),
    ("14131->14132", "client.dll::dwWeaponC4"): (
        "codegen_inlining_or_control_flow",
        "Preceding test ecx,imm32; jz basic block eliminated by compiler dead-branch / control-flow simplification",
    ),
    ("14141->14153", "client.dll::dwGameRules"): (
        "codegen_inlining_or_control_flow",
        "Global store+indirect call refactored into lea rax,[rip+disp32]; mov [rsi],rax; lea rcx,[rsi+0x44]",
    ),
    ("14153->14154", "client.dll::dwGameRules"): (
        "codegen_inlining_or_control_flow",
        "Anchor relocated to guarded load site: test cl,1; jnz rel32; mov r8,[rip+disp32]; test r8,r8",
    ),
    ("14166->14168", "client.dll::dwPlantedC4"): (
        "codegen_inlining_or_control_flow",
        "mov rdx,[rip+disp32]; inc r8d (48 8b 15..41 ff c0) refactored to mov rbx,[rip+disp32]; xor r14b,r14b (48 8b 1d..45 32 f6: opcode changed)",
    ),
    ("14166->14168", "client.dll::dwSensitivity_sensitivity"): (
        "codegen_inlining_or_control_flow",
        "Accessor lea rdi,[rsi+0x58] inlined away; upstream replaced dynamic scan with constant struct offset 0x58",
    ),
    ("14166->14168", "engine2.dll::dwNetworkGameClient_isBackgroundMap"): (
        "overspecific_or_underconstrained_authoring",
        "Pattern spanned across 16x 0xCC int3 padding into adjacent function prologue (push rbx -> sub rsp,imm8)",
    ),
    ("14166->14168", "soundsystem.dll::dwSoundSystem"): (
        "codegen_inlining_or_control_flow",
        "Standalone singleton getter (lea rax,[rip+disp32]; ret) inlined directly into caller (lea rcx,[rip+disp32]; call)",
    ),
    ("14181->14182", "client.dll::dwSensitivity"): (
        "codegen_inlining_or_control_flow",
        "MSVC scalar int-to-float SSE sequence changed from movd xmm1,ebp (66 0f 6e cd) to xorps xmm1,xmm1; movaps",
    ),
    ("14181->14182", "soundsystem.dll::dwSoundSystem_engineViewData"): (
        "compiler_register_allocation",
        "movups xmm1,[rsi+disp8] (0f 10 4e) -> movups xmm1,[rdi+0x10] (0f 10 4f 10); base reg rsi -> rdi + 3rd insn disp32 (0f 11 8f) -> disp8 (0f 11 4f 7c) width shrink",
    ),
    ("14197->14199", "client.dll::dwPlantedC4"): (
        "compiler_register_allocation",
        "mov rbx,[rip+disp32]; xor r14b,r14b (48 8b 1d..45 32 f6) -> mov rax,[rip+disp32]; xor r8b,r8b (48 8b 05..45 32 c0)",
    ),
    ("14197->14199", "client.dll::dwSensitivity"): (
        "codegen_inlining_or_control_flow",
        "Replaced lea rcx,[rip+disp32] SSE site with pointer load mov rax,[rip+disp32]; mov esi,[rax+0x58]",
    ),
    ("14197->14199", "soundsystem.dll::dwSoundSystem_engineViewData"): (
        "overspecific_or_underconstrained_authoring",
        "Hardcoded struct displacement 0x7c in movups [rdi+0x7c],xmm1 (0f 11 4f 7c) shifted to 0x6c; wildcarded to ?",
    ),
    ("14199->14200", "client.dll::dwSensitivity"): (
        "codegen_inlining_or_control_flow",
        "Restored lea rcx,[rip+disp32]; xorps; movaps; cvtsi2ss SSE conversion site after pointer-load site changed",
    ),
}


def classify_signature_edit_root_cause(trans_key: str, sym: str, old_pat: str, new_pat: str) -> Tuple[str, str]:
    """Look up the manually verified x86-64 root cause for a pattern edit; fail loudly on unseen edits."""
    key = (trans_key, sym)
    assert key in MANUAL_DISASSEMBLY_LEDGER, f"Unverified signature edit {key}: {old_pat} -> {new_pat}"
    return MANUAL_DISASSEMBLY_LEDGER[key]


def analyze_mtd_maintenance_history(reader: GitBlobReader, by_build_meta: Dict[int, Dict[str, Any]]) -> Dict[str, Any]:
    """
    Directly measures Moving-Target-Defense (MTD) attacker/analyst maintenance friction across the
    entire 409-day git history (Nov 2025 - Dec 2026):
      1. Exact AST/pattern diff of `src/analysis/offsets.rs` across all 59 archived builds + Build 14202;
      2. Exact tree-SHA diff of `src/source2/schema_system` and `src/analysis` across all transitions;
      3. Complete commit-level audit of all `src/` repair episodes & Time-to-Repair (TTR).
    """
    sorted_bns = sorted(by_build_meta.keys())

    # Extract per-build pattern map & tree SHAs
    per_build_patterns: Dict[int, Dict[str, str]] = {}
    for bn in sorted_bns:
        sha = by_build_meta[bn]["sha"]
        off_rs = reader.read_bytes(f"{sha}:src/analysis/offsets.rs")
        per_build_patterns[bn] = parse_rust_offsets_patterns(off_rs.decode("utf-8")) if off_rs else {}

    # For Build 14202: our live C++20 run used Dec-2026 `signatures.cfg` (which declares the 32 full-window
    # patterns and does not include mid-Oct `dwServerConfirmedReservation`) and recovered 32/32 declared offsets
    # with ZERO signature edits relative to Build 14200/14201.
    b14202_offs = json.loads((REPO / "dumps" / "cpp_14202_after_cfg" / "offsets.json").read_text(encoding="utf-8"))
    b14202_emitted_set = set(avd._flatten_two_level_map(b14202_offs).keys())
    per_build_patterns[14202] = {
        k: v for k, v in per_build_patterns[sorted_bns[-1]].items() if k in b14202_emitted_set
    }

    all_bns = sorted_bns + [14202]

    # Per-transition signature & ABI breakage accounting across all 59 build transitions
    transition_mtd: List[Dict[str, Any]] = []
    per_sig_edits: Dict[str, int] = {}
    per_sig_observed: Dict[str, int] = {}

    for sym in per_build_patterns[sorted_bns[-1]].keys():
        per_sig_edits[sym] = 0
        per_sig_observed[sym] = 0

    # Track which offsets were actually emitted in `output/offsets.json` for each build.
    # Comparing emitted keys against patterns declared in `offsets.rs` detects silent drops
    # (patterns that failed to match without causing a hard crash or immediate source edit).
    per_build_emitted_offsets: Dict[int, set] = {}
    for bn in sorted_bns:
        sha = by_build_meta[bn]["sha"]
        ob = reader.read_bytes(f"{sha}:output/offsets.json")
        per_build_emitted_offsets[bn] = set(avd._flatten_two_level_map(json.loads(ob.decode("utf-8"))).keys()) if ob else set()
    per_build_emitted_offsets[14202] = b14202_emitted_set

    zero_touch_transitions = 0
    zero_edit_and_zero_new_drop_transitions = 0
    zero_edit_and_zero_active_drop_transitions = 0
    sig_break_transitions = 0
    abi_break_transitions = 0
    both_sig_and_abi_transitions = 0
    any_repair_transitions = 0
    new_silent_drop_transitions = 0
    active_silent_drop_transitions = 0
    pattern_edit_events: List[Dict[str, Any]] = []
    root_cause_counts: Dict[str, int] = {
        "compiler_register_allocation": 0,
        "overspecific_or_underconstrained_authoring": 0,
        "codegen_inlining_or_control_flow": 0,
    }

    # Step through every chronological build pair (ba -> bb) and compare:
    #   1. modified byte patterns in `src/analysis/offsets.rs`,
    #   2. real SchemaSystem struct layout commits under `src/source2/schema_system/`,
    #   3. silently dropped offsets (declared in source but absent from `output/offsets.json`).
    for i in range(len(all_bns) - 1):
        ba, bb = all_bns[i], all_bns[i + 1]
        pa, pb = per_build_patterns[ba], per_build_patterns[bb]
        common_syms = sorted(set(pa.keys()) & set(pb.keys()))
        added_syms = sorted(set(pb.keys()) - set(pa.keys()))
        modified_syms = [k for k in common_syms if pa[k] != pb[k]]
        trans_label = f"{ba}->{bb}"
        for k in common_syms:
            per_sig_observed[k] = per_sig_observed.get(k, 0) + 1
            if pa[k] != pb[k]:
                per_sig_edits[k] = per_sig_edits.get(k, 0) + 1
                rc, disasm_note = classify_signature_edit_root_cause(trans_label, k, pa[k], pb[k])
                root_cause_counts[rc] = root_cause_counts.get(rc, 0) + 1
                pattern_edit_events.append({
                    "transition": trans_label,
                    "symbol": k,
                    "old_pattern": pa[k],
                    "new_pattern": pb[k],
                    "root_cause": rc,
                    "manual_disassembly_note": disasm_note,
                })

        if bb == 14202:
            # Same Dec-2026 signature & layout config worked untouched from 14200 -> 14201 -> 14202
            schema_abi_changed = False
            analysis_src_changed = False
            any_src_changed = False
        else:
            ma, mb = by_build_meta[ba], by_build_meta[bb]
            schema_abi_changed = (ma["schema_sys_tree"] != mb["schema_sys_tree"])
            analysis_src_changed = (ma["analysis_tree"] != mb["analysis_tree"])
            any_src_changed = (ma["src_tree"] != mb["src_tree"])

        # Only 3 transitions in the 409-day window correspond to actual CS2 SchemaSystem ABI struct layout shifts:
        #   - 14129 -> 14130 (commit f9da77d, 2026-01-21: SchemaSystem type_scopes padding shift)
        #   - 14134 -> 14135 (commit d8c20af, 2026-02-11: SchemaClassInfoData / SchemaEnumInfoData layout update)
        #   - 14141 -> 14153 (commit 1eafd9b, 2026-04-20: SchemaClassInfoData +0x8 binary_name field insertion)
        # Programmatically verify by checking git log between ba and bb for schema_system/*.rs commits
        # excluding comment-only commit 416a0e1 and v0.1.3 code-formatting commit e709e1e.
        sig_broke = len(modified_syms) > 0
        abi_broke = False
        if bb != 14202 and schema_abi_changed:
            abi_commits = subprocess.check_output(
                [
                    "git", "-C", str(UPSTREAM_GIT), "log", "--format=%H",
                    f"{by_build_meta[ba]['sha']}..{by_build_meta[bb]['sha']}",
                    "--", "src/source2/schema_system/",
                ],
                text=True,
            ).strip().splitlines()
            real_abi_commits = [
                csha for csha in abi_commits
                if not csha.startswith(("416a0e1", "e709e1e"))
            ]
            abi_broke = len(real_abi_commits) > 0

        # Detect patterns declared in `pb` that did not produce an entry in `output/offsets.json`.
        # We track both carried-over active drops (`missing_in_bb`) and newly introduced drops.
        missing_in_ba = set(pa.keys()) - per_build_emitted_offsets.get(ba, set())
        missing_in_bb = sorted(set(pb.keys()) - per_build_emitted_offsets.get(bb, set()))
        newly_dropped_in_bb = sorted(set(missing_in_bb) - missing_in_ba)
        has_active_silent_drop = len(missing_in_bb) > 0
        has_new_silent_drop = len(newly_dropped_in_bb) > 0
        if has_active_silent_drop:
            active_silent_drop_transitions += 1
        if has_new_silent_drop:
            new_silent_drop_transitions += 1

        needs_repair = sig_broke or abi_broke
        if not needs_repair:
            zero_touch_transitions += 1
            if not has_new_silent_drop:
                zero_edit_and_zero_new_drop_transitions += 1
            if not has_active_silent_drop:
                zero_edit_and_zero_active_drop_transitions += 1
        if sig_broke:
            sig_break_transitions += 1
        if abi_broke:
            abi_break_transitions += 1
        if sig_broke and abi_broke:
            both_sig_and_abi_transitions += 1
        if needs_repair:
            any_repair_transitions += 1

        transition_mtd.append({
            "build_before": ba,
            "build_after": bb,
            "delta_builds": bb - ba,
            "any_src_tree_changed": any_src_changed,
            "sig_patterns_broken_count": len(modified_syms),
            "sig_patterns_broken": modified_syms,
            "sig_patterns_added": added_syms,
            "silently_dropped_offsets_in_after": missing_in_bb,
            "schema_abi_broken": abi_broke,
            "requires_human_repair": needs_repair,
        })

    # Walk all commits in chronological order to compute Time-to-Repair (TTR):
    # parse commit metadata + touched file list + output/info.json build number at each commit.
    all_commits_raw = subprocess.check_output(
        ["git", "-C", str(UPSTREAM_GIT), "log", "--reverse", "--name-only", "--format=COMMIT|%H|%ad|%s", "--date=iso-strict"],
        text=True,
    ).splitlines()

    commits_parsed: List[Dict[str, Any]] = []
    cur_c: Optional[Dict[str, Any]] = None
    for ln in all_commits_raw:
        if ln.startswith("COMMIT|"):
            if cur_c is not None:
                commits_parsed.append(cur_c)
            _, sha, dt, subj = ln.split("|", 3)
            b_inf = reader.read_bytes(f"{sha}:output/info.json")
            bn_c = None
            info_ts = None
            if b_inf:
                try:
                    inf_obj = json.loads(b_inf.decode("utf-8"))
                    bn_c = inf_obj.get("build_number")
                    info_ts = inf_obj.get("timestamp")
                except Exception:
                    pass
            cur_c = {"sha": sha, "commit_dt": dt, "subject": subj, "files": [], "build_number": bn_c, "info_ts": info_ts}
        elif ln.strip() and cur_c is not None:
            cur_c["files"].append(ln.strip())
    if cur_c is not None:
        commits_parsed.append(cur_c)

    # Track earliest observed timestamp (either commit_dt or info_ts) for each build_number,
    # and record every repair commit touching offsets.rs or schema_system/*.rs
    earliest_build_ts: Dict[int, datetime] = {}
    for c in commits_parsed:
        bn_c = c["build_number"]
        if isinstance(bn_c, int):
            cdt = parse_iso_utc(c["commit_dt"])
            candidates = [cdt]
            if isinstance(c["info_ts"], str):
                try:
                    candidates.append(parse_iso_utc(c["info_ts"]))
                except Exception:
                    pass
            t_min = min(candidates)
            if bn_c not in earliest_build_ts or t_min < earliest_build_ts[bn_c]:
                earliest_build_ts[bn_c] = t_min

    # Official Steam release timestamps for key ABI-break builds where first commit was already post-fix
    # Build 14141 was committed on 2026-03-27/28; Build 14153 (+0x8 ABI shift introduced in April branch)
    # Specifically, Steam rollback 1.41.4.1 (Build 14141) already exhibited the +0x8 shift in its 19-Apr-2026 depot
    # (or between 14141 on Mar 28 and 1eafd9b on Apr 20 23:22 +03:00 -> Apr 22 06:32 +03:00 output refresh).
    repair_commits: List[Dict[str, Any]] = []
    prev_off_pats: Optional[Dict[str, str]] = None
    for idx_c, c in enumerate(commits_parsed):
        sha = c["sha"]
        off_b = reader.read_bytes(f"{sha}:src/analysis/offsets.rs")
        cur_pats = parse_rust_offsets_patterns(off_b.decode("utf-8")) if off_b else {}
        files = c["files"]
        touches_offsets = "src/analysis/offsets.rs" in files
        touches_schema_abi = any(f.startswith("src/source2/schema_system/") for f in files)

        if idx_c > 0 and (touches_offsets or touches_schema_abi):
            changed_pats = []
            added_pats = []
            if prev_off_pats is not None:
                for k in sorted(set(prev_off_pats.keys()) & set(cur_pats.keys())):
                    if prev_off_pats[k] != cur_pats[k]:
                        changed_pats.append(k)
                added_pats = sorted(set(cur_pats.keys()) - set(prev_off_pats.keys()))

            # Filter out pure non-repair refactor/feature commits (e.g. adding a brand-new offset with 0 broken patterns
            # and 0 schema ABI offset changes, or v0.1.3 code cleanup with 0 broken patterns)
            is_abi_fix = touches_schema_abi and not sha.startswith(("e709e1e", "416a0e1"))
            is_sig_fix = len(changed_pats) > 0
            if is_abi_fix or is_sig_fix:
                cdt = parse_iso_utc(c["commit_dt"])
                bn_c = c["build_number"]
                # Find the associated target build (either this commit's build or the next output/info.json commit's build)
                assoc_bn = bn_c
                next_out_dt = None
                for nxt in commits_parsed[idx_c:]:
                    if any(f.startswith("output/") for f in nxt["files"]) and isinstance(nxt["build_number"], int):
                        assoc_bn = nxt["build_number"]
                        next_out_dt = parse_iso_utc(nxt["commit_dt"])
                        break
                t0 = earliest_build_ts.get(assoc_bn, cdt) if isinstance(assoc_bn, int) else cdt
                # Lag in hours from the earliest commit mentioning `assoc_bn` to this repair commit.
                lag_from_first_dump_h = max(0.0, (cdt - t0).total_seconds() / 3600.0)
                lag_to_published_output_h = max(0.0, (next_out_dt - min(t0, cdt)).total_seconds() / 3600.0) if next_out_dt else 0.0
                repair_commits.append({
                    "sha": sha[:7],
                    "commit_utc": cdt.strftime("%Y-%m-%dT%H:%M:%SZ"),
                    "subject": c["subject"],
                    "associated_build": assoc_bn,
                    "is_sig_fix": is_sig_fix,
                    "is_schema_abi_fix": is_abi_fix,
                    "broken_signatures_repaired": changed_pats,
                    "new_signatures_added": added_pats,
                    "lag_from_initial_dump_hours": round(lag_from_first_dump_h, 2),
                    "total_episode_to_output_hours": round(lag_to_published_output_h, 2),
                })
        prev_off_pats = cur_pats

    # Closed accounting across all 33 patterns at upstream HEAD (32 full-window patterns + 1 mid-window addition post-14193)
    total_tracked_sigs_end = len(per_build_patterns[sorted_bns[-1]])
    full_window_unmodified_20 = sorted([k for k, v in per_sig_edits.items() if v == 0 and per_sig_observed.get(k, 0) == 59])
    mid_window_added_sigs = sorted([k for k, v in per_sig_observed.items() if v < 59])
    ever_broken_sigs = sorted([(k, v) for k, v in per_sig_edits.items() if v > 0], key=lambda x: (-x[1], x[0]))
    assert len(full_window_unmodified_20) + len(ever_broken_sigs) + len(mid_window_added_sigs) == total_tracked_sigs_end

    return {
        "total_transitions_evaluated": len(transition_mtd),
        "zero_touch_transitions_count": zero_touch_transitions,
        "zero_touch_transitions_pct": round(zero_touch_transitions / len(transition_mtd) * 100.0, 2),
        "zero_edit_and_zero_new_silent_drop_transitions_count": zero_edit_and_zero_new_drop_transitions,
        "zero_edit_and_zero_new_silent_drop_transitions_pct": round(zero_edit_and_zero_new_drop_transitions / len(transition_mtd) * 100.0, 2),
        "zero_edit_and_zero_active_silent_drop_transitions_count": zero_edit_and_zero_active_drop_transitions,
        "zero_edit_and_zero_active_silent_drop_transitions_pct": round(zero_edit_and_zero_active_drop_transitions / len(transition_mtd) * 100.0, 2),
        "transitions_with_new_silent_offset_drop_count": new_silent_drop_transitions,
        "transitions_with_active_unrepaired_silent_offset_drop_count": active_silent_drop_transitions,
        "transitions_requiring_any_repair_count": any_repair_transitions,
        "transitions_requiring_any_repair_pct": round(any_repair_transitions / len(transition_mtd) * 100.0, 2),
        "transitions_breaking_signatures_count": sig_break_transitions,
        "transitions_breaking_signatures_pct": round(sig_break_transitions / len(transition_mtd) * 100.0, 2),
        "transitions_breaking_schema_abi_count": abi_break_transitions,
        "transitions_breaking_schema_abi_pct": round(abi_break_transitions / len(transition_mtd) * 100.0, 2),
        "transitions_overlapping_both_sig_and_abi_count": both_sig_and_abi_transitions,
        "tracked_signatures_at_head": total_tracked_sigs_end,
        "full_window_signatures_count": len(full_window_unmodified_20) + len(ever_broken_sigs),
        "signatures_unmodified_409d_count": len(full_window_unmodified_20),
        "signatures_unmodified_409d_list": full_window_unmodified_20,
        "mid_window_added_signatures": [
            {
                "symbol": k,
                "observed_transitions": per_sig_observed[k],
                "note": "Added post-Build 14193 (6dbc0b2, 2026-10-26); hardened pre-14194; silently omitted in archived Builds 14194, 14196, 14197 before recovering in Builds 14199..14201",
            }
            for k in mid_window_added_sigs
        ],
        "signatures_broken_409d": [{"symbol": k, "pattern_edits": v} for k, v in ever_broken_sigs],
        "total_individual_pattern_edits_409d": sum(v for _, v in ever_broken_sigs),
        "signature_breakage_root_cause_counts": root_cause_counts,
        "signature_breakage_events": pattern_edit_events,
        "repair_commits_detail": repair_commits,
        "per_transition_mtd": transition_mtd,
    }


def main() -> None:
    global UPSTREAM_GIT
    ap = argparse.ArgumentParser(description="Two-tier longitudinal & MTD friction analysis across 60 CS2 builds.")
    ap.add_argument(
        "--upstream-git",
        type=pathlib.Path,
        default=UPSTREAM_GIT,
        help="Path to local git clone of upstream a2x/cs2-dumper (or set UPSTREAM_A2X_GIT env var).",
    )
    args = ap.parse_args()
    UPSTREAM_GIT = args.upstream_git.resolve()
    if not (UPSTREAM_GIT / ".git").exists():
        raise SystemExit(
            f"[!] Upstream git repository not found at {UPSTREAM_GIT}.\n"
            "    Clone https://github.com/a2x/cs2-dumper into third_party/cs2-dumper or pass --upstream-git <path>."
        )

    OUT_DIR.mkdir(parents=True, exist_ok=True)

    # Walk commits touching `output/info.json` chronologically. If multiple commits exist for
    # the same build_number (e.g. a broken dump followed by a repair commit), the latest commit
    # wins in `by_build_meta`, and we record tree SHAs under `src/` to detect tool code changes.
    commits = subprocess.check_output(
        ["git", "-C", str(UPSTREAM_GIT), "log", "--reverse", "--format=%H|%ad|%s", "--date=iso-strict", "--", "output/info.json"],
        text=True,
    ).strip().splitlines()

    reader = GitBlobReader(UPSTREAM_GIT)
    by_build_meta: Dict[int, Dict[str, Any]] = {}
    for line in commits:
        sha, dt, subj = line.split("|", 2)
        b_info = reader.read_bytes(f"{sha}:output/info.json")
        if b_info:
            info = json.loads(b_info.decode("utf-8"))
            bn = info.get("build_number")
            if isinstance(bn, int):
                by_build_meta[bn] = {
                    "sha": sha,
                    "commit_dt": dt,
                    "subject": subj,
                    "src_tree": reader.get_sha(f"{sha}:src"),
                    "analysis_tree": reader.get_sha(f"{sha}:src/analysis"),
                    "schema_sys_tree": reader.get_sha(f"{sha}:src/source2/schema_system"),
                }

    snapshots: List[avd.SnapshotCorpus] = []
    print(f"[*] Loading {len(by_build_meta)} unique archived CS2 builds from git history...")
    for bn in sorted(by_build_meta.keys()):
        meta = by_build_meta[bn]
        snapshots.append(load_snapshot_from_git(reader, UPSTREAM_GIT, meta["sha"], meta["commit_dt"]))

    # Run git-history signature and ABI breakage audit before closing the persistent cat-file pipe.
    mtd_report = analyze_mtd_maintenance_history(reader, by_build_meta)
    reader.close()

    # Append local live Build 14202 dump (collected with C++20 dumper using Dec-2026 signatures.cfg).
    b14202_dir = REPO / "dumps" / "cpp_14202_after_cfg"
    snap_14202 = avd.load_snapshot(b14202_dir)
    if snap_14202.build_number == 14202 and (not snapshots or snapshots[-1].build_number != 14202):
        snapshots.append(snap_14202)

    print(f"[+] Loaded {len(snapshots)} chronological full-schema builds: {snapshots[0].build_number} -> {snapshots[-1].build_number}")

    # Export per-build symbol inventory CSV (including upstream `src/` tree SHA per build).
    inv_csv = OUT_DIR / "builds_inventory_60.csv"
    with inv_csv.open("w", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh)
        w.writerow([
            "index", "build_number", "display_version", "timestamp_utc", "source", "tool_src_tree",
            "offsets", "buttons", "interfaces", "schema_fields", "schema_enums", "schema_classes",
        ])
        for idx, s in enumerate(snapshots, 1):
            if s.build_number == 14202:
                src = "author_live_cpp20_dec2026cfg"
                stree = "cpp20_v1.0.1"
            else:
                m = by_build_meta[int(s.build_number)]
                src = f"a2x_git_{m['sha'][:7]}"
                stree = (m["src_tree"] or "")[:10]
            w.writerow([
                idx, s.build_number, build_to_display_version(int(s.build_number)), s.timestamp[:19],
                src, stree, len(s.offsets), len(s.buttons), len(s.interfaces),
                len(s.schema_fields), len(s.schema_enums), len(s.schema_classes),
            ])

    # 2. Compute all 59 chronological build transitions + gap & tool-version covariates
    mtd_by_pair = {(r["build_before"], r["build_after"]): r for r in mtd_report["per_transition_mtd"]}

    trans_rows: List[Dict[str, Any]] = []
    per_layer_all: Dict[str, List[float]] = {l: [] for l in LAYERS}
    per_layer_branch: Dict[str, List[float]] = {l: [] for l in LAYERS}
    per_layer_patch: Dict[str, List[float]] = {l: [] for l in LAYERS}
    per_layer_adjacent: Dict[str, List[float]] = {l: [] for l in LAYERS}
    per_layer_gap: Dict[str, List[float]] = {l: [] for l in LAYERS}
    per_layer_same_tool: Dict[str, List[float]] = {l: [] for l in LAYERS}
    per_layer_tool_changed: Dict[str, List[float]] = {l: [] for l in LAYERS}
    build_gaps: List[Dict[str, Any]] = []

    for i in range(len(snapshots) - 1):
        sa, sb = snapshots[i], snapshots[i + 1]
        ba, bb = int(sa.build_number), int(sb.build_number)
        delta_bn = bb - ba
        is_adjacent = (delta_bn == 1)
        # CS2 build numbers encode 1.XX.Y.Z as 1XXYZ; crossing a tens boundary marks a branch bump.
        is_branch_update = (bb // 10) != (ba // 10)
        rel_type = "branch_update" if is_branch_update else "patch_hotfix"

        if bb == 14202:
            # Cross-tool boundary (upstream a2x 14201 -> local C++20 14202); cross-checked below.
            same_unmodified_tool = False
        else:
            same_unmodified_tool = (by_build_meta[ba]["src_tree"] == by_build_meta[bb]["src_tree"])

        mtd_info = mtd_by_pair[(ba, bb)]

        if not is_adjacent:
            build_gaps.append({
                "build_before": ba,
                "build_after": bb,
                "delta_build_numbers": delta_bn,
                "missing_build_integers": delta_bn - 1,
                "date_before": sa.timestamp[:10],
                "date_after": sb.timestamp[:10],
            })

        diffs = {
            "module_rva_offsets": diff_symbol_maps("module_rva_offsets", sa.offsets, sb.offsets),
            "buttons":            diff_symbol_maps("buttons", sa.buttons, sb.buttons),
            "interfaces":         diff_symbol_maps("interfaces", sa.interfaces, sb.interfaces),
            "schema_fields":      diff_symbol_maps("schema_fields", sa.schema_fields, sb.schema_fields),
            "schema_enums":       diff_symbol_maps("schema_enums", sa.schema_enums, sb.schema_enums),
        }

        row: Dict[str, Any] = {
            "transition_index": i + 1,
            "build_before": ba,
            "build_after": bb,
            "delta_builds": delta_bn,
            "is_strictly_adjacent": is_adjacent,
            "same_unmodified_tool": same_unmodified_tool,
            "sig_patterns_broken": mtd_info["sig_patterns_broken_count"],
            "schema_abi_broken": mtd_info["schema_abi_broken"],
            "requires_human_repair": mtd_info["requires_human_repair"],
            "version_before": build_to_display_version(ba),
            "version_after": build_to_display_version(bb),
            "date_before": sa.timestamp[:10],
            "date_after": sb.timestamp[:10],
            "release_type": rel_type,
        }
        for l in LAYERS:
            d = diffs[l]
            row[f"{l}_drift_pct"] = round(d.drift_rate_pct, 4)
            row[f"{l}_churn_pct"] = round(d.churn_rate_pct, 4)
            row[f"{l}_changed"] = d.changed
            row[f"{l}_common"] = d.common
            per_layer_all[l].append(d.drift_rate_pct)
            if is_branch_update:
                per_layer_branch[l].append(d.drift_rate_pct)
            else:
                per_layer_patch[l].append(d.drift_rate_pct)
            if is_adjacent:
                per_layer_adjacent[l].append(d.drift_rate_pct)
            else:
                per_layer_gap[l].append(d.drift_rate_pct)
            if same_unmodified_tool:
                per_layer_same_tool[l].append(d.drift_rate_pct)
            else:
                per_layer_tool_changed[l].append(d.drift_rate_pct)
        trans_rows.append(row)

    trans_csv = OUT_DIR / "transitions_59.csv"
    with trans_csv.open("w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=list(trans_rows[0].keys()))
        w.writeheader()
        w.writerows(trans_rows)

    # Same-tool check for final transition 14201 -> 14202 (C++20 -> C++20 vs a2x -> C++20)
    snap_cpp_14201 = avd.load_snapshot(REPO / "dumps" / "cpp_build_1.42.0.1")
    same_tool_14201_14202 = {
        l: round(diff_symbol_maps(
            l,
            getattr(snap_cpp_14201, "offsets" if l == "module_rva_offsets" else l),
            getattr(snap_14202, "offsets" if l == "module_rva_offsets" else l),
        ).drift_rate_pct, 4)
        for l in LAYERS
    }
    cross_tool_14201_14202 = {
        l: trans_rows[-1][f"{l}_drift_pct"] for l in LAYERS
    }

    # Split the single-build archive gap 14166 -> 14168 using local Build 14167 dump (dumps/cpp_build_1.41.6.7).
    snap_cpp_14167 = avd.load_snapshot(REPO / "dumps" / "cpp_build_1.41.6.7")
    snap_by_bn = {int(s.build_number): s for s in snapshots}
    gap_14167_fill = {
        "archived_14166_to_14168_schema_drift_pct": round(
            diff_symbol_maps("schema_fields", snap_by_bn[14166].schema_fields, snap_by_bn[14168].schema_fields).drift_rate_pct, 4
        ),
        "split_14166_to_14167_schema_drift_pct": round(
            diff_symbol_maps("schema_fields", snap_by_bn[14166].schema_fields, snap_cpp_14167.schema_fields).drift_rate_pct, 4
        ),
        "split_14167_to_14168_schema_drift_pct": round(
            diff_symbol_maps("schema_fields", snap_cpp_14167.schema_fields, snap_by_bn[14168].schema_fields).drift_rate_pct, 4
        ),
    }

    # 3. End-to-end cumulative drift across the full 60-build window (14121 -> 14202, 409 days) + per-module anatomy
    s_first, s_last = snapshots[0], snapshots[-1]
    cum_full = {
        "module_rva_offsets": diff_symbol_maps("module_rva_offsets", s_first.offsets, s_last.offsets).__dict__,
        "buttons":            diff_symbol_maps("buttons", s_first.buttons, s_last.buttons).__dict__,
        "interfaces":         diff_symbol_maps("interfaces", s_first.interfaces, s_last.interfaces).__dict__,
        "schema_fields":      diff_symbol_maps("schema_fields", s_first.schema_fields, s_last.schema_fields).__dict__,
        "schema_enums":       diff_symbol_maps("schema_enums", s_first.schema_enums, s_last.schema_enums).__dict__,
    }

    # Break down 409-day schema field drift by DLL (sorted by shifted field count descending).
    by_mod_first: Dict[str, Dict[str, int]] = {}
    by_mod_last: Dict[str, Dict[str, int]] = {}
    for k, v in s_first.schema_fields.items():
        by_mod_first.setdefault(k.split("::", 1)[0], {})[k] = v
    for k, v in s_last.schema_fields.items():
        by_mod_last.setdefault(k.split("::", 1)[0], {})[k] = v
    total_common_sf = cum_full["schema_fields"]["common"]
    total_changed_sf = cum_full["schema_fields"]["changed"]
    per_module_cum_drift: List[Dict[str, Any]] = []
    for mod_name in sorted(set(by_mod_first.keys()) & set(by_mod_last.keys())):
        md = diff_symbol_maps(mod_name, by_mod_first[mod_name], by_mod_last[mod_name])
        per_module_cum_drift.append({
            "module": mod_name,
            "common_fields": md.common,
            "baseline_share_of_all_fields_pct": round(md.common / total_common_sf * 100.0, 2) if total_common_sf else 0.0,
            "changed_fields": md.changed,
            "share_of_all_shifted_fields_pct": round(md.changed / total_changed_sf * 100.0, 2) if total_changed_sf else 0.0,
            "added_fields": md.added,
            "removed_fields": md.removed,
            "drift_rate_pct": round(md.drift_rate_pct, 2),
            "churn_rate_pct": round(md.churn_rate_pct, 2),
        })
    per_module_cum_drift.sort(key=lambda r: (-r["changed_fields"], -r["common_fields"]))

    # Inheritance-cascade deduplication:
    # A single base-class size change shifts every field in derived classes by the exact
    # same constant delta. Separating those rigid shifts (`len(set(deltas)) == 1` with no
    # added/removed members or parent change) from intrinsic layout edits shows how much
    # apparent field drift is actually propagated from a handful of base classes.
    cls_f1: Dict[str, Dict[str, int]] = {}
    cls_f2: Dict[str, Dict[str, int]] = {}
    for k, v in s_first.schema_fields.items():
        m, c, f = k.split("::", 2)
        cls_f1.setdefault(f"{m}::{c}", {})[f] = v
    for k, v in s_last.schema_fields.items():
        m, c, f = k.split("::", 2)
        cls_f2.setdefault(f"{m}::{c}", {})[f] = v
    common_nonempty_cls = sorted(set(cls_f1.keys()) & set(cls_f2.keys()))
    any_shift_cls, pure_cascade_cls, intrinsic_cls = 0, 0, 0
    pure_cascade_fields, intrinsic_fields = 0, 0
    for ck in common_nonempty_cls:
        f1, f2 = cls_f1[ck], cls_f2[ck]
        cf = sorted(set(f1.keys()) & set(f2.keys()))
        if not cf:
            continue
        deltas = [f2[fn] - f1[fn] for fn in cf]
        sh_n = sum(1 for d in deltas if d != 0)
        own_members_or_parent_changed = (set(f1.keys()) != set(f2.keys())) or (s_first.schema_classes.get(ck) != s_last.schema_classes.get(ck))
        if sh_n > 0:
            any_shift_cls += 1
            if len(set(deltas)) == 1 and not own_members_or_parent_changed:
                pure_cascade_cls += 1
                pure_cascade_fields += sh_n
            else:
                intrinsic_cls += 1
                intrinsic_fields += sh_n
    inheritance_cascade_analysis = {
        "common_nonempty_classes": len(common_nonempty_cls),
        "classes_with_any_shifted_field": any_shift_cls,
        "classes_with_any_shifted_field_pct": round(any_shift_cls / len(common_nonempty_cls) * 100.0, 2),
        "pure_rigid_base_cascade_classes": pure_cascade_cls,
        "pure_rigid_base_cascade_classes_pct": round(pure_cascade_cls / len(common_nonempty_cls) * 100.0, 2),
        "pure_rigid_base_cascade_fields": pure_cascade_fields,
        "share_of_shifted_fields_from_pure_cascade_pct": round(pure_cascade_fields / total_changed_sf * 100.0, 2),
        "intrinsic_layout_changed_classes": intrinsic_cls,
        "intrinsic_layout_changed_classes_pct": round(intrinsic_cls / len(common_nonempty_cls) * 100.0, 2),
        "intrinsic_layout_changed_fields": intrinsic_fields,
    }

    # 4. Critical symbol survival analysis (both all 59 transitions and strictly-adjacent n=49 transitions).
    # `cur` counts consecutive zero-shift updates before each shift event; when a value shifts,
    # `cur + 1` records the transition distance until shift, and any trailing run is appended at the end.
    symbol_survival: List[Dict[str, Any]] = []
    for mod, sym in avd.DEFAULT_CRITICAL_ROOTS:
        key = f"{mod}::{sym}"
        shifts, streaks, cur, present_trans = 0, [], 0, 0
        adj_shifts, adj_present = 0, 0
        for i in range(len(snapshots) - 1):
            va = snapshots[i].offsets.get(key)
            vb = snapshots[i + 1].offsets.get(key)
            is_adj = (int(snapshots[i + 1].build_number) - int(snapshots[i].build_number)) == 1
            if va is not None and vb is not None:
                present_trans += 1
                if is_adj:
                    adj_present += 1
                if va != vb:
                    shifts += 1
                    if is_adj:
                        adj_shifts += 1
                    streaks.append(cur + 1)
                    cur = 0
                else:
                    cur += 1
        if cur > 0:
            streaks.append(cur)
        symbol_survival.append({
            "class": "Class 1 (Module RVA)",
            "symbol": key,
            "observed_transitions": present_trans,
            "shift_events": shifts,
            "shift_prob_pct": round(shifts / present_trans * 100.0, 2) if present_trans else 0.0,
            "adjacent_only_shift_prob_pct": round(adj_shifts / adj_present * 100.0, 2) if adj_present else 0.0,
            "sig_pattern_edits_409d": mtd_report["per_transition_mtd"] and sum(
                1 for r in mtd_report["per_transition_mtd"] if key in r["sig_patterns_broken"]
            ),
            "median_transitions_until_shift": round(float(np.median(streaks)), 1) if streaks else 0.0,
            "max_stable_streak_transitions": int(max(streaks)) if streaks else 0,
        })

    for mod, cls, fld in avd.DEFAULT_CRITICAL_SCHEMA_FIELDS:
        key = f"{mod}::{cls.replace('::', '__')}::{fld}"
        shifts, streaks, cur, present_trans = 0, [], 0, 0
        adj_shifts, adj_present = 0, 0
        for i in range(len(snapshots) - 1):
            va = snapshots[i].schema_fields.get(key)
            vb = snapshots[i + 1].schema_fields.get(key)
            is_adj = (int(snapshots[i + 1].build_number) - int(snapshots[i].build_number)) == 1
            if va is not None and vb is not None:
                present_trans += 1
                if is_adj:
                    adj_present += 1
                if va != vb:
                    shifts += 1
                    if is_adj:
                        adj_shifts += 1
                    streaks.append(cur + 1)
                    cur = 0
                else:
                    cur += 1
        if cur > 0:
            streaks.append(cur)
        if present_trans > 0:
            symbol_survival.append({
                "class": "Class 2 (Schema Field)",
                "symbol": key,
                "observed_transitions": present_trans,
                "shift_events": shifts,
                "shift_prob_pct": round(shifts / present_trans * 100.0, 2),
                "adjacent_only_shift_prob_pct": round(adj_shifts / adj_present * 100.0, 2) if adj_present else 0.0,
                "sig_pattern_edits_409d": 0,
                "median_transitions_until_shift": round(float(np.median(streaks)), 1) if streaks else float(present_trans),
                "max_stable_streak_transitions": int(max(streaks)) if streaks else present_trans,
            })

    # Minimal spatial/ESP working-set survival across all 59 transitions:
    # 4 Class 1 spatial RVAs (dwEntityList, dwLocalPlayerController, dwLocalPlayerPawn, dwViewMatrix)
    # and 9 core Class 2 player/entity schema field names.
    esp_core_rvas = [
        "client.dll::dwEntityList",
        "client.dll::dwLocalPlayerController",
        "client.dll::dwLocalPlayerPawn",
        "client.dll::dwViewMatrix",
    ]
    esp_core_break_trans = [
        f"{r['build_before']}->{r['build_after']}"
        for r in mtd_report["per_transition_mtd"]
        if any(sym in r["sig_patterns_broken"] for sym in esp_core_rvas)
    ]
    esp_core_fields = [
        f"{mod}::{cls.replace('::', '__')}::{fld}"
        for mod, cls, fld in avd.DEFAULT_CRITICAL_SCHEMA_FIELDS
        if fld != "m_angEyeAngles"
    ]
    esp_fields_present_all_60 = sum(
        1 for fk in esp_core_fields if all(fk in s.schema_fields for s in snapshots)
    )
    minimal_esp_working_set = {
        "core_spatial_rvas": esp_core_rvas,
        "transitions_zero_edits_on_core_4_rvas": len(trans_rows) - len(esp_core_break_trans),
        "transitions_total": len(trans_rows),
        "zero_edit_survival_pct": round((len(trans_rows) - len(esp_core_break_trans)) / len(trans_rows) * 100.0, 2),
        "sole_breaking_transitions": esp_core_break_trans,
        "core_schema_fields_tracked": len(esp_core_fields),
        "core_schema_fields_surviving_all_60_builds_unrenamed": esp_fields_present_all_60,
    }

    surv_csv = OUT_DIR / "critical_symbol_survival.csv"
    with surv_csv.open("w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=list(symbol_survival[0].keys()))
        w.writeheader()
        w.writerows(symbol_survival)

    # 5. Load N=20 interleaved dumper benchmark samples (Build 14202) for wall/kernel timing tests.
    bench_raw = list(csv.DictReader((REPO / "results" / "benchmark_14202" / "benchmark_raw.csv").open(encoding="utf-8")))
    st_wall = [float(r["wall_ms"]) for r in bench_raw if r["tool"] == "standalone" and int(r["exit_code"]) == 0]
    up_wall = [float(r["wall_ms"]) for r in bench_raw if r["tool"] == "upstream" and int(r["exit_code"]) == 0]
    st_kern = [float(r["kernel_ms"]) for r in bench_raw if r["tool"] == "standalone" and int(r["exit_code"]) == 0]
    up_kern = [float(r["kernel_ms"]) for r in bench_raw if r["tool"] == "upstream" and int(r["exit_code"]) == 0]

    # 6. Multi-build cross-tool parity calibration across all 4 overlapping full-schema builds:
    #    compare local C++20 dumps for 14181/14200/14201 against the matching upstream git snapshots,
    #    then append the live Build 14202 N=20 parity result from benchmark_summary.json.
    multi_build_calibration: List[Dict[str, Any]] = []
    overlap_pairs = [
        (14181, REPO / "dumps" / "cpp_build_1.41.8.1"),
        (14200, REPO / "dumps" / "cpp_build_1.42.0.0"),
        (14201, REPO / "dumps" / "cpp_build_1.42.0.1"),
    ]
    for rbn, ldir in overlap_pairs:
        if ldir.is_dir() and rbn in snap_by_bn:
            local_s = avd.load_snapshot(ldir)
            git_s = snap_by_bn[rbn]
            sf_d = diff_symbol_maps("schema_fields", git_s.schema_fields, local_s.schema_fields)
            se_d = diff_symbol_maps("schema_enums", git_s.schema_enums, local_s.schema_enums)
            of_d = diff_symbol_maps("offsets", git_s.offsets, local_s.offsets)
            in_d = diff_symbol_maps("interfaces", git_s.interfaces, local_s.interfaces)
            bt_d = diff_symbol_maps("buttons", git_s.buttons, local_s.buttons)
            tot_common = sf_d.common + se_d.common + of_d.common + in_d.common + bt_d.common
            tot_unch = sf_d.unchanged + se_d.unchanged + of_d.unchanged + in_d.unchanged + bt_d.unchanged
            multi_build_calibration.append({
                "build": rbn,
                "display_version": build_to_display_version(rbn),
                "local_dir": ldir.name,
                "upstream_git_sha": by_build_meta[rbn]["sha"][:7],
                "total_common_symbols": tot_common,
                "total_exact_matches": tot_unch,
                "overall_agreement_pct": round(tot_unch / tot_common * 100.0, 4) if tot_common else 0.0,
                "common_schema_fields": sf_d.common,
                "schema_fields_agreement_pct": round(sf_d.stability_rate_pct, 4),
                "common_schema_enums": se_d.common,
                "schema_enums_agreement_pct": round(se_d.stability_rate_pct, 4),
                "common_offsets": of_d.common,
                "offsets_agreement_pct": round(of_d.stability_rate_pct, 4),
                "common_interfaces": in_d.common,
                "interfaces_agreement_pct": round(in_d.stability_rate_pct, 4),
            })

    # Append live Build 14202 N=20 calibration result from benchmark_summary.json
    bm_sum = json.loads((REPO / "results" / "benchmark_14202" / "benchmark_summary.json").read_text(encoding="utf-8"))
    par_14202 = bm_sum["parity"]
    lay_map = {x["layer"]: x for x in par_14202["layers"]}
    tot_c_14202 = sum(x["common"] for x in par_14202["layers"])
    tot_e_14202 = sum(x["exact_matches"] for x in par_14202["layers"])
    multi_build_calibration.append({
        "build": 14202,
        "display_version": "1.42.0.2",
        "local_dir": "cpp_14202_after_cfg",
        "upstream_git_sha": "v0.1.3_live_exe",
        "total_common_symbols": tot_c_14202,
        "total_exact_matches": tot_e_14202,
        "overall_agreement_pct": round(tot_e_14202 / tot_c_14202 * 100.0, 4),
        "common_schema_fields": lay_map["schema_fields"]["common"],
        "schema_fields_agreement_pct": lay_map["schema_fields"]["common_agreement_pct"],
        "common_schema_enums": lay_map["schema_enums"]["common"],
        "schema_enums_agreement_pct": lay_map["schema_enums"]["common_agreement_pct"],
        "common_offsets": lay_map["module_rva_offsets"]["common"],
        "offsets_agreement_pct": lay_map["module_rva_offsets"]["common_agreement_pct"],
        "common_interfaces": lay_map["interfaces"]["common"],
        "interfaces_agreement_pct": lay_map["interfaces"]["common_agreement_pct"],
    })

    # Hypothesis tests across the 59 transitions and sensitivity subsets, followed by
    # Holm-Bonferroni step-down correction across the 4 primary RQ1 tests.
    mwu_sf = mann_whitney_u_two_sided(per_layer_branch["schema_fields"], per_layer_patch["schema_fields"])
    mwu_of = mann_whitney_u_two_sided(per_layer_branch["module_rva_offsets"], per_layer_patch["module_rva_offsets"])
    mwu_in = mann_whitney_u_two_sided(per_layer_branch["interfaces"], per_layer_patch["interfaces"])
    wil_all = wilcoxon_signed_rank(per_layer_all["module_rva_offsets"], per_layer_all["schema_fields"])
    wil_adj = wilcoxon_signed_rank(per_layer_adjacent["module_rva_offsets"], per_layer_adjacent["schema_fields"])
    wil_same_tool = wilcoxon_signed_rank(per_layer_same_tool["module_rva_offsets"], per_layer_same_tool["schema_fields"])
    mwu_adj_vs_gap_sf = mann_whitney_u_two_sided(per_layer_gap["schema_fields"], per_layer_adjacent["schema_fields"])
    mwu_tool_mod_vs_unmod_sf = mann_whitney_u_two_sided(per_layer_tool_changed["schema_fields"], per_layer_same_tool["schema_fields"])

    rq1_holm = holm_bonferroni({
        "paired_offsets_vs_schema_fields_wilcoxon": wil_all["p_value"],
        "branch_vs_patch_schema_fields_mwu": mwu_sf["p_norm"],
        "branch_vs_patch_offsets_mwu": mwu_of["p_norm"],
        "branch_vs_patch_interfaces_mwu": mwu_in["p_norm"],
    })

    summary = {
        "corpus": {
            "total_full_schema_builds": len(snapshots),
            "total_transitions": len(trans_rows),
            "strictly_adjacent_transitions_count": len(per_layer_adjacent["schema_fields"]),
            "multi_build_gap_transitions_count": len(build_gaps),
            "total_missing_intermediate_build_integers": sum(g["missing_build_integers"] for g in build_gaps),
            "same_unmodified_tool_transitions_count": len(per_layer_same_tool["schema_fields"]),
            "tool_modified_or_cross_tool_transitions_count": len(per_layer_tool_changed["schema_fields"]),
            "first_build": s_first.build_number,
            "first_version": build_to_display_version(int(s_first.build_number)),
            "first_date": s_first.timestamp[:10],
            "last_build": s_last.build_number,
            "last_version": build_to_display_version(int(s_last.build_number)),
            "last_date": s_last.timestamp[:10],
            "span_days": (datetime.fromisoformat(s_last.timestamp[:10]) - datetime.fromisoformat(s_first.timestamp[:10])).days,
            "branch_updates_count": len(per_layer_branch["schema_fields"]),
            "patch_hotfixes_count": len(per_layer_patch["schema_fields"]),
            "build_number_gaps": build_gaps,
        },
        "mtd_maintenance_friction": mtd_report,
        "per_transition_distributions_all_59": {l: summarize_dist(per_layer_all[l]) for l in LAYERS},
        "sensitivity_strictly_adjacent_49": {l: summarize_dist(per_layer_adjacent[l]) for l in LAYERS},
        "sensitivity_multi_build_gaps_10": {l: summarize_dist(per_layer_gap[l]) for l in LAYERS},
        "sensitivity_same_unmodified_tool": {l: summarize_dist(per_layer_same_tool[l]) for l in LAYERS},
        "sensitivity_tool_modified_or_cross": {l: summarize_dist(per_layer_tool_changed[l]) for l in LAYERS},
        "sensitivity_14201_to_14202_same_vs_cross_tool": {
            "cpp20_to_cpp20_drift_pct": same_tool_14201_14202,
            "a2x_to_cpp20_drift_pct": cross_tool_14201_14202,
        },
        "sensitivity_14167_gap_closure": gap_14167_fill,
        "per_transition_branch_updates": {l: summarize_dist(per_layer_branch[l]) for l in LAYERS},
        "per_transition_patch_hotfixes": {l: summarize_dist(per_layer_patch[l]) for l in LAYERS},
        "hypothesis_tests": {
            "branch_vs_patch_schema_fields_mwu": mwu_sf,
            "branch_vs_patch_offsets_mwu": mwu_of,
            "branch_vs_patch_interfaces_mwu": mwu_in,
            "paired_offsets_vs_schema_fields_wilcoxon_all59": wil_all,
            "paired_offsets_vs_schema_fields_wilcoxon_adjacent49": wil_adj,
            "paired_offsets_vs_schema_fields_wilcoxon_same_tool": wil_same_tool,
            "gap_vs_adjacent_schema_fields_mwu": mwu_adj_vs_gap_sf,
            "tool_modified_vs_unmodified_schema_fields_mwu": mwu_tool_mod_vs_unmod_sf,
            "rq1_holm_bonferroni_adjusted_p": rq1_holm,
            "benchmark_14202_wall_ms_mwu": mann_whitney_u_two_sided(up_wall, st_wall),
            "benchmark_14202_kernel_ms_mwu": mann_whitney_u_two_sided(up_kern, st_kern),
        },
        "cumulative_409d_14121_to_14202": cum_full,
        "inheritance_cascade_deduplication_409d": inheritance_cascade_analysis,
        "per_module_cumulative_409d_schema_drift": per_module_cum_drift,
        "minimal_esp_working_set_survival": minimal_esp_working_set,
        "critical_symbol_survival": symbol_survival,
        "multi_build_cross_tool_calibration": multi_build_calibration,
    }

    out_json = OUT_DIR / "longitudinal_60builds_summary.json"
    out_json.write_text(json.dumps(summary, indent=2), encoding="utf-8")

    print("[+] Saved longitudinal summary ->", out_json)
    print(f"    Corpus: {len(snapshots)} builds, {len(trans_rows)} transitions "
          f"({len(per_layer_adjacent['schema_fields'])} strictly adjacent delta=1; "
          f"{len(build_gaps)} gaps missing {sum(g['missing_build_integers'] for g in build_gaps)} build integers; "
          f"{len(per_layer_same_tool['schema_fields'])} strictly unmodified-tool transitions)")
    print("    === MTD MAINTENANCE FRICTION (409 DAYS) ===")
    print(f"    - Zero-touch automated transitions (0 sig & 0 ABI edits): "
          f"{mtd_report['zero_touch_transitions_count']}/{mtd_report['total_transitions_evaluated']} "
          f"({mtd_report['zero_touch_transitions_pct']}%)")
    print(f"    - Transitions breaking >=1 byte signature: "
          f"{mtd_report['transitions_breaking_signatures_count']}/{mtd_report['total_transitions_evaluated']} "
          f"({mtd_report['transitions_breaking_signatures_pct']}%)")
    print(f"    - Transitions breaking SchemaSystem ABI layout: "
          f"{mtd_report['transitions_breaking_schema_abi_count']}/{mtd_report['total_transitions_evaluated']} "
          f"({mtd_report['transitions_breaking_schema_abi_pct']}%)")
    print(f"    - Tracked signatures surviving 409d with ZERO edits: "
          f"{mtd_report['signatures_unmodified_409d_count']}/{mtd_report['tracked_signatures_at_head']}")
    print("    - Broken signatures over 409d:", mtd_report["signatures_broken_409d"])
    print("    === SENSITIVITY CHECKS ===")
    for label, dmap in [
        ("All 59 transitions", summary["per_transition_distributions_all_59"]),
        ("Strictly adjacent (n=49)", summary["sensitivity_strictly_adjacent_49"]),
        ("Same unmodified tool", summary["sensitivity_same_unmodified_tool"]),
    ]:
        rva = dmap["module_rva_offsets"]
        sf = dmap["schema_fields"]
        print(f"    [{label:24s}] RVA Med={rva['median']:.4f}% (>0 in {rva['nonzero_drift_pct']}%) | "
              f"Schema Med={sf['median']:.4f}% (0-drift={sf['zero_drift_count']}/{sf['n']})")
    print("    === 14201->14202 SAME-TOOL vs CROSS-TOOL ===")
    print("      C++20->C++20:", same_tool_14201_14202)
    print("      a2x  ->C++20:", cross_tool_14201_14202)
    print("    === MULTI-BUILD CROSS-TOOL CALIBRATION ===")
    for cal in multi_build_calibration:
        print(f"      Build {cal['build']} ({cal['display_version']}): "
              f"{cal['total_exact_matches']}/{cal['total_common_symbols']} = {cal['overall_agreement_pct']}% exact agreement")
    print("    === HOLM-BONFERRONI ADJUSTED P-VALUES ===")
    for k, v in rq1_holm.items():
        print(f"      {k}: p_holm = {v:.4e}")


if __name__ == "__main__":
    main()
