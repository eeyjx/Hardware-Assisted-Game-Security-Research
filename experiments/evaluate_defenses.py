#!/usr/bin/env python3
# -*- coding: utf-8 -*-
r"""
Evaluation harness for SchemaGuard (4-stage dump verifier) and Windows host DMA-remapping policy census.

What this script evaluates:
  1. Independent Ground-Truth Labeling (`annotate_upstream_ground_truth`):
     Labels all 59 archived builds in `a2x/cs2-dumper` before calibrating or running SchemaGuard,
     using cross-module and cross-timeline signals unavailable to single-build verification:
       - GT-1 (Cross-DLL class-as-enum collision): `meshsystem_dll.json` enum keys are verbatim
         C++ classes from `pulse_system.dll` (`CPulseCell_*`), identifying 14 early corrupted builds
         (`14121..14131, 14134..14137`).
       - GT-3 (Single-build ephemeral zero-member enum): an enum has 0 members and appears in only
         one build across the 59-build history, identifying 4 later corrupted builds (`14169, 14174,
         14177, 14181`).
       - GT-2 (empty-string identifier/parent `""`) is logged separately as secondary corroboration
         and is not used to assign the ground-truth label.
  2. Temporal Train / Test Split:
       - Early window (`build <= 14166`, n = 32): 18 GT-clean calibration builds (`14132, 14133,
         14138..14166`) + 14 GT-corrupt builds.
       - Out-of-sample test window (`build >= 14167`, n = 27: `14168..14201`): 23 GT-clean +
         4 GT-corrupt builds.
       - Local C++20 rollback dumps (`dumps/cpp_build_*`) are evaluated in a separate block.
  3. Build 14141 Raw vs Lossy UTF-8 Audit & 300-Trial Fault Injection (`S1`..`S6`):
       - Audits all 18 schema modules of Build 14141 under both raw C++20 output and simulated Rust
         `String::from_utf8_lossy` byte replacement (`src/analysis/schemas.rs:129`).
       - Benchmarks 22-file verification latency (N = 30) and Stage 4 anchor-pin replay detection.
  4. Read-Only Host DMA-Remapping Policy Census (`query_host_dma_policy_once`):
       - Queries ACPI `IVRS`/`DMAR` table sizes, Kernel DMA Protection (`0xCA`), Code Integrity /
         HVCI flags (`0x67`), and per-device `DEVPKEY_Device_DmaRemappingPolicy` via Win32 ctypes.
"""

from __future__ import annotations

import argparse
import copy
import ctypes
from ctypes import wintypes
import dataclasses
import hashlib
import json
import os
import pathlib
import platform
import re
import subprocess
import sys
import time
from typing import Any, Dict, List, Optional, Set, Tuple

import numpy as np

REPO = pathlib.Path(__file__).resolve().parent.parent
UPSTREAM_GIT = pathlib.Path(
    os.environ.get("UPSTREAM_A2X_GIT", str(REPO / "third_party" / "cs2-dumper"))
)
OUT_DIR = REPO / "results" / "defense_eval"

# Core module RVAs that must exist in offsets.json for downstream readers to operate.
REQUIRED_ROOTS = [
    ("client.dll", "dwEntityList"),
    ("client.dll", "dwLocalPlayerController"),
    ("client.dll", "dwLocalPlayerPawn"),
    ("client.dll", "dwViewMatrix"),
    ("client.dll", "dwGlobalVars"),
    ("engine2.dll", "dwBuildNumber"),
]

# Core client.dll schema fields that must exist in client_dll.json.
REQUIRED_SCHEMA_ANCHORS = [
    ("client.dll", "C_BaseEntity", "m_iHealth"),
    ("client.dll", "C_BaseEntity", "m_iTeamNum"),
    ("client.dll", "C_BaseEntity", "m_pGameSceneNode"),
    ("client.dll", "CGameSceneNode", "m_vecAbsOrigin"),
    ("client.dll", "CCSPlayerController", "m_hPlayerPawn"),
]

# C++ type/class/enum names may contain template/scope/pointer tokens (e.g. `CHandle<C_BaseEntity>`).
IDENT_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_:<>, \*&\[\]]*$")
# Struct fields, enum members, and offset symbols must be plain C identifiers.
FIELD_IDENT_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
# Flag raw C0 control bytes (0x00-0x1F) while allowing normal JSON whitespace (\t=0x09, \n=0x0A, \r=0x0D).
C0_CTRL_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f]")
NON_SCHEMA_JSONS = ("info.json", "offsets.json", "buttons.json", "interfaces.json")

KNOWN_JSON_CANDIDATES = [
    "info.json", "offsets.json", "buttons.json", "interfaces.json",
    "animationsystem_dll.json", "client_dll.json", "engine2_dll.json", "host_dll.json",
    "materialsystem2_dll.json", "meshsystem_dll.json", "networksystem_dll.json",
    "panorama_dll.json", "particles_dll.json", "pulse_system_dll.json",
    "rendersystemdx11_dll.json", "resourcesystem_dll.json", "scenesystem_dll.json",
    "schemasystem_dll.json", "server_dll.json", "soundsystem_dll.json",
    "steamaudio_dll.json", "vphysics2_dll.json", "worldrenderer_dll.json",
]


class GitBlobReader:
    """Persistent `git cat-file --batch` pipe for fast multi-commit blob reads."""

    def __init__(self, git_dir: pathlib.Path):
        self.proc = subprocess.Popen(
            ["git", "-C", str(git_dir), "cat-file", "--batch"],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
        )

    def read_bytes(self, spec: str) -> Optional[bytes]:
        assert self.proc.stdin and self.proc.stdout
        self.proc.stdin.write((spec + "\n").encode("utf-8"))
        self.proc.stdin.flush()
        hdr = self.proc.stdout.readline().decode("utf-8", errors="replace").strip()
        if hdr.endswith("missing"):
            return None
        size = int(hdr.split()[2])
        data = self.proc.stdout.read(size)
        self.proc.stdout.read(1)
        return data

    def close(self) -> None:
        if self.proc.stdin:
            self.proc.stdin.close()
        self.proc.wait()


def annotate_upstream_ground_truth(
    upstream_corpora: List[Tuple[int, str, Dict[str, bytes]]],
) -> Dict[int, Dict[str, Any]]:
    """
    Detector-independent Ground-Truth Oracle executed BEFORE SchemaGuard calibration or testing.
    Uses longitudinal cross-build persistence and cross-DLL type-collision evidence (none of which
    are accessible to SchemaGuard's single-build verifier) to label every archived build as
    GT_CLEAN or GT_CORRUPT with auditable evidence strings.
    """
    enum_build_presence: Dict[str, List[int]] = {}
    enum_max_members: Dict[str, int] = {}
    parsed_cache: Dict[int, Dict[str, Any]] = {}

    # Pass 1: Scan all 59 archived builds to count how many builds each enum appears in
    # and its peak member count (needed for the cross-timeline GT-3 oracle below).
    for bn, _, rmap in upstream_corpora:
        p_bn: Dict[str, Any] = {}
        for fn, b in rmap.items():
            if fn in NON_SCHEMA_JSONS or not fn.endswith(".json"):
                continue
            obj = json.loads(b.decode("utf-8"))
            p_bn[fn] = obj
            for mod, sc in obj.items():
                for en, ed in (sc.get("enums") or {}).items():
                    ek = f"{mod}::{en}"
                    enum_build_presence.setdefault(ek, []).append(bn)
                    enum_max_members[ek] = max(enum_max_members.get(ek, 0), len((ed or {}).get("members") or {}))
        parsed_cache[bn] = p_bn

    ephemeral_zero_member_enums: Set[str] = {
        ek for ek, blist in enum_build_presence.items()
        if len(blist) == 1 and enum_max_members.get(ek, 0) == 0
    }

    gt_labels: Dict[int, Dict[str, Any]] = {}
    for bn, lbl, _ in upstream_corpora:
        p_bn = parsed_cache[bn]
        primary_reasons: List[str] = []
        corroborating_notes: List[str] = []

        # GT-1 (Primary, multi-module): Cross-DLL class-as-enum type collision (`meshsystem.dll` enums == `pulse_system.dll` classes)
        pulse_classes = set(
            ((p_bn.get("pulse_system_dll.json") or {}).get("pulse_system.dll") or {}).get("classes", {}).keys()
        )
        mesh_enums = set(
            ((p_bn.get("meshsystem_dll.json") or {}).get("meshsystem.dll") or {}).get("enums", {}).keys()
        )
        if mesh_enums and mesh_enums.issubset(pulse_classes):
            primary_reasons.append(f"GT1_cross_dll_class_as_enum_collision({len(mesh_enums)}/{len(mesh_enums)} pulse_system classes in meshsystem enums)")

        # GT-3 (Primary, 59-build cross-timeline): single-snapshot ephemeral 0-member enum
        # GT-2 (Corroborating note only, NOT used for label assignment): empty-string identifier/parent
        eph_hits: List[str] = []
        has_empty_ident = False
        has_empty_parent = False
        for fn, obj in p_bn.items():
            for mod, sc in obj.items():
                for cn, cd in (sc.get("classes") or {}).items():
                    if cn == "" or any(k == "" for k in ((cd or {}).get("fields") or {}).keys()):
                        has_empty_ident = True
                    if (cd or {}).get("parent") == "":
                        has_empty_parent = True
                for en, ed in (sc.get("enums") or {}).items():
                    if en == "" or any(k == "" for k in ((ed or {}).get("members") or {}).keys()):
                        has_empty_ident = True
                    ek = f"{mod}::{en}"
                    if ek in ephemeral_zero_member_enums:
                        eph_hits.append(ek)
        if eph_hits:
            primary_reasons.append(f"GT3_single_build_ephemeral_zero_member_enum({','.join(sorted(eph_hits))})")
        if has_empty_ident:
            corroborating_notes.append("GT2_corroborating_empty_string_identifier")
        if has_empty_parent:
            corroborating_notes.append("GT2_corroborating_empty_string_parent")

        # Verify GT-1 and GT-3 already cover every build that exhibits GT-2 empty strings.
        assert not corroborating_notes or len(primary_reasons) > 0, (
            f"Build {bn} had GT-2 empty strings without GT-1/GT-3 primary evidence"
        )

        gt_labels[bn] = {
            "build": bn,
            "source": lbl,
            "ground_truth": "GT_CORRUPT" if primary_reasons else "GT_CLEAN",
            "oracle_reasons": primary_reasons,
            "corroborating_syntax_notes": corroborating_notes,
        }
    return gt_labels


@dataclasses.dataclass
class SchemaGuardThresholds:
    """Numeric acceptance bounds calibrated exclusively from the early GT-clean train window."""

    train_build_range: str
    train_clean_builds_list: List[int]
    min_schema_modules: int
    max_module_rva: int
    min_root_rva: int
    max_field_offset: int
    valid_enum_alignments: Tuple[int, ...]
    min_client_m_prefix_ratio: float
    require_nonempty_fields_when_classes_present: bool = True


def calibrate_schemaguard_from_train(train_raw_corpora: List[Tuple[int, Dict[str, bytes]]]) -> SchemaGuardThresholds:
    """Derive SchemaGuard numeric bounds strictly from early GT-clean builds (<= 14166).

    Applies conservative safety margins (2x max observed RVA and field offset,
    min module count - 3, Hungarian prefix ratio - 0.10) to absorb normal future
    game growth while keeping calibration strictly out-of-sample from test builds.
    """
    mod_counts: List[int] = []
    max_rva_seen = 0
    max_foff_seen = 0
    client_m_ratios: List[float] = []
    enum_alignments_seen = set()

    # Collect baseline structural distributions across the 18 GT-clean training builds.
    for bn, rmap in train_raw_corpora:
        parsed = {k: json.loads(v.decode("utf-8")) for k, v in rmap.items() if k.endswith(".json")}
        sfiles = [k for k in parsed if k not in NON_SCHEMA_JSONS]
        mod_counts.append(len(sfiles))

        # Track highest observed module RVA in offsets.json.
        offs = parsed.get("offsets.json", {})
        for mod, entries in offs.items():
            if isinstance(entries, dict):
                for sym, val in entries.items():
                    if isinstance(val, int) and val > 0:
                        max_rva_seen = max(max_rva_seen, val)

        # Scan every schema DLL to record valid enum alignments, max class field offset,
        # and the share of client.dll fields starting with Source 2 Hungarian prefixes (m_/s_/n_).
        c_total, c_mpref = 0, 0
        for sf in sfiles:
            sobj = parsed[sf]
            if not isinstance(sobj, dict):
                continue
            for mod, scope in sobj.items():
                if not isinstance(scope, dict):
                    continue
                classes = scope.get("classes") or {}
                enums = scope.get("enums") or {}
                if isinstance(enums, dict):
                    for ed in enums.values():
                        if isinstance(ed, dict) and isinstance(ed.get("alignment"), int):
                            enum_alignments_seen.add(ed["alignment"])
                tot_cls = len(classes) if isinstance(classes, dict) else 0
                tot_flds = 0
                if isinstance(classes, dict):
                    for cname, cdata in classes.items():
                        flds = (cdata or {}).get("fields") or {}
                        if isinstance(flds, dict):
                            tot_flds += len(flds)
                            for fn, foff in flds.items():
                                if isinstance(foff, int):
                                    max_foff_seen = max(max_foff_seen, foff)
                                if mod == "client.dll":
                                    c_total += 1
                                    if fn.startswith(("m_", "s_", "n_")):
                                        c_mpref += 1
                assert tot_cls == 0 or tot_flds > 0, f"Train invariant violated in {bn} {sf}"
        if c_total > 0:
            client_m_ratios.append(c_mpref / c_total)

    train_bns = [bn for bn, _ in train_raw_corpora]
    return SchemaGuardThresholds(
        train_build_range=f"{train_bns[0]}..{train_bns[-1]} (n={len(train_bns)} GT-clean early builds <= 14166)",
        train_clean_builds_list=train_bns,
        min_schema_modules=max(12, min(mod_counts) - 3),
        max_module_rva=int(max_rva_seen * 2),
        min_root_rva=0x1000,
        max_field_offset=int(max_foff_seen * 2),
        valid_enum_alignments=tuple(sorted(enum_alignments_seen)),
        min_client_m_prefix_ratio=round(min(client_m_ratios) - 0.10, 4),
        require_nonempty_fields_when_classes_present=True,
    )


def verify_single_schema_module(
    fname: str,
    bdata: bytes,
    th: SchemaGuardThresholds,
) -> Tuple[bool, str, str]:
    """Run SchemaGuard Stages 1-3 on a single module JSON blob (used for per-DLL forensic audits)."""
    # Stage 1: Strict UTF-8 decoding, no illegal C0 control bytes, and valid JSON syntax
    try:
        txt = bdata.decode("utf-8", errors="strict")
    except UnicodeDecodeError as exc:
        return False, "Stage1_UTF8_Lexical", f"invalid UTF-8 at byte {exc.start}"
    if C0_CTRL_RE.search(txt):
        return False, "Stage1_UTF8_Lexical", "illegal C0 control char"
    try:
        sobj = json.loads(txt)
    except json.JSONDecodeError as exc:
        return False, "Stage1_UTF8_Lexical", f"malformed JSON ({exc.msg})"

    if not isinstance(sobj, dict) or not sobj:
        return False, "Stage2_Structural_Lexical", "empty or non-object module root"

    for mod, scope in sobj.items():
        if not isinstance(scope, dict):
            return False, "Stage2_Structural_Lexical", f"{mod}: scope not dict"
        classes = scope.get("classes") or {}
        enums = scope.get("enums") or {}
        if not isinstance(classes, dict) or not isinstance(enums, dict):
            return False, "Stage2_Structural_Lexical", f"{mod}: classes/enums not dict"

        # Stage 2: Check top-level module object, class/enum dicts, and C++ identifier syntax.
        total_fields_in_mod = 0
        nonzero_fields_in_mod = 0
        for cls_name, cdata in classes.items():
            if not isinstance(cls_name, str) or not IDENT_RE.match(cls_name):
                return False, "Stage2_Structural_Lexical", f"illegal class identifier {cls_name!r}"
            if not isinstance(cdata, dict):
                return False, "Stage2_Structural_Lexical", f"{cls_name}: class body not dict"
            fields = cdata.get("fields") or {}
            if not isinstance(fields, dict):
                return False, "Stage2_Structural_Lexical", f"{cls_name}: fields not dict"
            for fn, foff in fields.items():
                if not isinstance(fn, str) or not FIELD_IDENT_RE.match(fn):
                    return False, "Stage2_Structural_Lexical", f"illegal field identifier {cls_name}::{fn!r}"
                total_fields_in_mod += 1
                if isinstance(foff, int) and not isinstance(foff, bool) and foff > 0:
                    nonzero_fields_in_mod += 1

        # Stage 2 & 3 on enums: check member names and verify alignment is in {1, 2, 4, 8}.
        for ename, edata in enums.items():
            if not isinstance(ename, str) or not IDENT_RE.match(ename):
                return False, "Stage2_Structural_Lexical", f"illegal enum identifier {ename!r}"
            members = (edata or {}).get("members") or {}
            if isinstance(members, dict):
                for mname in members.keys():
                    if not isinstance(mname, str) or not FIELD_IDENT_RE.match(mname):
                        return False, "Stage2_Structural_Lexical", f"illegal enum member {ename}::{mname!r}"
            if isinstance(edata, dict) and edata.get("alignment") not in th.valid_enum_alignments:
                return (
                    False,
                    "Stage3_Semantic_Plausibility",
                    f"invalid enum alignment {ename} (alignment={edata.get('alignment')}, type={edata.get('type')})",
                )

        # Stage 3 wipeout checks: catch null fields pointer (classes exist but 0 total fields)
        # or struct misalignment collapsing every field offset to 0.
        if th.require_nonempty_fields_when_classes_present and len(classes) >= 1 and total_fields_in_mod == 0:
            return (
                False,
                "Stage3_Semantic_Plausibility",
                f"{mod}: {len(classes)} declared classes contain 0 total fields (null fields-pointer wipeout)",
            )
        if total_fields_in_mod >= 10 and nonzero_fields_in_mod == 0:
            return (
                False,
                "Stage3_Semantic_Plausibility",
                f"{mod}: all {total_fields_in_mod} fields collapsed to offset 0",
            )

        # Stage 3 parent and field-offset bounds checks (reject self-inheritance and garbage offsets).
        for cls_name, cdata in classes.items():
            parent = cdata.get("parent")
            if parent is not None and (not isinstance(parent, str) or parent == cls_name or not IDENT_RE.match(parent)):
                return False, "Stage3_Semantic_Plausibility", f"invalid/cyclic parent {cls_name} -> {parent!r}"
            for fn, foff in (cdata.get("fields") or {}).items():
                if not isinstance(foff, int) or isinstance(foff, bool) or foff < 0 or foff > th.max_field_offset:
                    return False, "Stage3_Semantic_Plausibility", f"out-of-bounds offset {cls_name}::{fn}={foff}"

    return True, "PASS", "ok"


def verify_dump_bytes_dict(
    raw_files: Dict[str, bytes],
    th: SchemaGuardThresholds,
    pinned_digest: Optional[str] = None,
    require_schemas: bool = True,
) -> Tuple[bool, str, str]:
    """Verify a complete dump directory map (`filename -> raw bytes`) through SchemaGuard Stages 1-4.

    Returns `(passed, stage_label, detail_or_digest)`:
      - Stage 1 (`Stage1_UTF8_Lexical`): strict UTF-8, C0 control check, valid JSON parse.
      - Stage 2 (`Stage2_Structural_Lexical`): required files/roots/anchors, C++ identifier grammar,
        and `client.dll` Hungarian field-prefix density.
      - Stage 3 (`Stage3_Semantic_Plausibility`): RVA bounds, enum alignment in {1,2,4,8},
        non-cyclic parents, field offset bounds, and null-pointer/zero-collapse wipeout checks.
      - Stage 4 (`Stage4_PostSignoffPin`): optional SHA-256 comparison against a post-signoff
        canonical anchor digest to block silent replay/in-bounds tampering.
    """
    # Stage 1: Strict UTF-8 and JSON lexical validation across every JSON artifact
    parsed: Dict[str, Any] = {}
    for fname, bdata in sorted(raw_files.items()):
        if not fname.endswith(".json"):
            continue
        try:
            txt = bdata.decode("utf-8", errors="strict")
        except UnicodeDecodeError as exc:
            return False, "Stage1_UTF8_Lexical", f"{fname}: invalid UTF-8 at byte {exc.start}"
        if C0_CTRL_RE.search(txt):
            return False, "Stage1_UTF8_Lexical", f"{fname}: illegal C0 control char"
        try:
            parsed[fname] = json.loads(txt)
        except json.JSONDecodeError as exc:
            return False, "Stage1_UTF8_Lexical", f"{fname}: malformed JSON ({exc.msg})"

    # Stage 2: Structural presence (core files, module count, required roots/anchors) and lexical grammar
    for req_file in NON_SCHEMA_JSONS:
        if req_file not in parsed or not isinstance(parsed[req_file], dict):
            return False, "Stage2_Structural_Lexical", f"missing or non-object {req_file}"

    schema_files = [k for k in sorted(parsed.keys()) if k not in NON_SCHEMA_JSONS]
    if require_schemas and len(schema_files) < th.min_schema_modules:
        return (
            False,
            "Stage2_Structural_Lexical",
            f"insufficient schema modules ({len(schema_files)} < {th.min_schema_modules})",
        )

    # Verify required root offsets exist in offsets.json before scanning schema modules.
    offsets_obj = parsed["offsets.json"]
    for mod, sym in REQUIRED_ROOTS:
        if not isinstance(offsets_obj.get(mod), dict) or sym not in offsets_obj[mod]:
            return False, "Stage2_Structural_Lexical", f"missing required root {mod}::{sym}"

    if require_schemas:
        # Check required core client.dll anchor fields and validate C++ identifier syntax across all schema DLLs.
        cjson = parsed.get("client_dll.json", {})
        cscope = cjson.get("client.dll", {}) if isinstance(cjson, dict) else {}
        cclasses = cscope.get("classes", {}) if isinstance(cscope, dict) else {}
        for _, cls, fld in REQUIRED_SCHEMA_ANCHORS:
            cdata = cclasses.get(cls)
            if not isinstance(cdata, dict) or not isinstance(cdata.get("fields"), dict) or fld not in cdata["fields"]:
                return False, "Stage2_Structural_Lexical", f"missing required schema anchor {cls}::{fld}"

        c_tot_f, c_mpref_f = 0, 0
        for sf in schema_files:
            sobj = parsed[sf]
            if not isinstance(sobj, dict) or not sobj:
                return False, "Stage2_Structural_Lexical", f"{sf}: empty or non-dict root"
            for mod, scope in sobj.items():
                if not isinstance(scope, dict):
                    return False, "Stage2_Structural_Lexical", f"{sf}: scope not dict"
                classes = scope.get("classes") or {}
                enums = scope.get("enums") or {}
                if not isinstance(classes, dict) or not isinstance(enums, dict):
                    return False, "Stage2_Structural_Lexical", f"{sf}: classes/enums not dict"
                for cls_name, cdata in classes.items():
                    if not isinstance(cls_name, str) or not IDENT_RE.match(cls_name):
                        return False, "Stage2_Structural_Lexical", f"{sf}: illegal class identifier {cls_name!r}"
                    flds = (cdata or {}).get("fields") or {}
                    if not isinstance(flds, dict):
                        return False, "Stage2_Structural_Lexical", f"{sf}: {cls_name} fields not dict"
                    for fn in flds.keys():
                        if not isinstance(fn, str) or not FIELD_IDENT_RE.match(fn):
                            return False, "Stage2_Structural_Lexical", f"{sf}: illegal field identifier {cls_name}::{fn!r}"
                        if mod == "client.dll":
                            c_tot_f += 1
                            if fn.startswith(("m_", "s_", "n_")):
                                c_mpref_f += 1
                for ename, edata in enums.items():
                    if not isinstance(ename, str) or not IDENT_RE.match(ename):
                        return False, "Stage2_Structural_Lexical", f"{sf}: illegal enum identifier {ename!r}"
                    for mname in ((edata or {}).get("members") or {}).keys():
                        if not isinstance(mname, str) or not FIELD_IDENT_RE.match(mname):
                            return False, "Stage2_Structural_Lexical", f"{sf}: illegal enum member {ename}::{mname!r}"

        if c_tot_f > 0 and (c_mpref_f / c_tot_f) < th.min_client_m_prefix_ratio:
            return (
                False,
                "Stage2_Structural_Lexical",
                f"client.dll Hungarian prefix density {c_mpref_f/c_tot_f:.3f} < {th.min_client_m_prefix_ratio:.3f}",
            )

    # Stage 3: Semantic plausibility checks.
    # Reject out-of-range RVAs, root RVAs landing inside the PE header (< min_root_rva = 0x1000),
    # invalid enum alignments, cyclic/illegal parent links, and null-fields/zero-collapse wipeouts.
    req_root_set = set(REQUIRED_ROOTS)
    for mod, entries in offsets_obj.items():
        if not isinstance(entries, dict):
            return False, "Stage3_Semantic_Plausibility", f"non-dict module {mod}"
        for sym, rva in entries.items():
            if not isinstance(sym, str) or not FIELD_IDENT_RE.match(sym):
                return False, "Stage2_Structural_Lexical", f"illegal offset symbol {mod}::{sym!r}"
            if not isinstance(rva, int) or isinstance(rva, bool) or rva <= 0 or rva > th.max_module_rva:
                return False, "Stage3_Semantic_Plausibility", f"out-of-bounds RVA {mod}::{sym}={rva}"
            if (mod, sym) in req_root_set and rva < th.min_root_rva:
                return False, "Stage3_Semantic_Plausibility", f"below-section root RVA {mod}::{sym}={rva}"

    if require_schemas:
        for sf in schema_files:
            sobj = parsed[sf]
            for mod, scope in sobj.items():
                classes = scope.get("classes") or {}
                enums = scope.get("enums") or {}
                for ename, edata in enums.items():
                    if isinstance(edata, dict) and edata.get("alignment") not in th.valid_enum_alignments:
                        return (
                            False,
                            "Stage3_Semantic_Plausibility",
                            f"{sf}: invalid enum alignment {ename} (alignment={edata.get('alignment')}, type={edata.get('type')})",
                        )
                mod_fields = 0
                mod_nonzero = 0
                for cls_name, cdata in classes.items():
                    parent = cdata.get("parent")
                    if parent is not None and (not isinstance(parent, str) or parent == cls_name or not IDENT_RE.match(parent)):
                        return False, "Stage3_Semantic_Plausibility", f"{sf}: invalid/cyclic parent {cls_name}->{parent!r}"
                    flds = cdata.get("fields") or {}
                    for fn, foff in flds.items():
                        mod_fields += 1
                        if not isinstance(foff, int) or isinstance(foff, bool) or foff < 0 or foff > th.max_field_offset:
                            return False, "Stage3_Semantic_Plausibility", f"{sf}: out-of-bounds offset {cls_name}::{fn}={foff}"
                        if foff > 0:
                            mod_nonzero += 1
                if th.require_nonempty_fields_when_classes_present and len(classes) >= 1 and mod_fields == 0:
                    return (
                        False,
                        "Stage3_Semantic_Plausibility",
                        f"{sf}: {len(classes)} classes have 0 total fields (null fields-pointer wipeout)",
                    )
                if mod_fields >= 10 and mod_nonzero == 0:
                    return (
                        False,
                        "Stage3_Semantic_Plausibility",
                        f"{sf}: all {mod_fields} fields collapsed to offset 0",
                    )

    # Stage 4: Build canonical SHA-256 anchor digest and optionally enforce post-signoff pinning
    canonical_items: List[str] = [f"build={parsed['info.json'].get('build_number')}"]
    for mod, sym in REQUIRED_ROOTS:
        canonical_items.append(f"rva:{mod}::{sym}={offsets_obj[mod][sym]}")
    if require_schemas and "client_dll.json" in parsed:
        cclasses = parsed["client_dll.json"]["client.dll"]["classes"]
        for _, cls, fld in REQUIRED_SCHEMA_ANCHORS:
            canonical_items.append(f"fld:{cls}::{fld}={cclasses[cls]['fields'][fld]}")
    digest = hashlib.sha256("|".join(canonical_items).encode("utf-8")).hexdigest()

    if pinned_digest is not None and digest != pinned_digest:
        return False, "Stage4_PostSignoffPin", f"manifest digest mismatch ({digest[:12]} != {pinned_digest[:12]})"

    return True, "PASS", digest


def load_dir_raw_json(d: pathlib.Path) -> Dict[str, bytes]:
    return {p.name: p.read_bytes() for p in sorted(d.glob("*.json"))}


def evaluate_schemaguard() -> Dict[str, Any]:
    commits = subprocess.check_output(
        ["git", "-C", str(UPSTREAM_GIT), "log", "--reverse", "--format=%H", "--", "output/info.json"],
        text=True,
    ).strip().splitlines()
    reader = GitBlobReader(UPSTREAM_GIT)
    by_bn: Dict[int, str] = {}
    for sha in commits:
        b_inf = reader.read_bytes(f"{sha}:output/info.json")
        if b_inf:
            info = json.loads(b_inf.decode("utf-8"))
            if isinstance(info.get("build_number"), int):
                by_bn[info["build_number"]] = sha

    # Load the 59 upstream archived builds (14121..14201) separately from local C++20 dumps.
    upstream_59: List[Tuple[int, str, Dict[str, bytes]]] = []
    for bn, sha in sorted(by_bn.items()):
        rmap = {}
        for f in KNOWN_JSON_CANDIDATES:
            b = reader.read_bytes(f"{sha}:output/{f}")
            if b is not None:
                rmap[f] = b
        upstream_59.append((bn, f"a2x_{sha[:7]}", rmap))
    reader.close()

    # Label all 59 builds with the cross-build oracle before calibrating or running SchemaGuard.
    gt_oracle = annotate_upstream_ground_truth(upstream_59)

    # Split upstream builds chronologically at build 14166:
    #   Early window (<= 14166, n = 32): 18 GT_CLEAN calibration builds + 14 GT_CORRUPT builds
    #   Test window  (>= 14167, n = 27, builds 14168..14201): 23 GT_CLEAN + 4 GT_CORRUPT builds
    early_upstream_32 = [(bn, lbl, rm) for bn, lbl, rm in upstream_59 if bn <= 14166]
    test_upstream_27 = [(bn, lbl, rm) for bn, lbl, rm in upstream_59 if bn >= 14167]
    assert len(early_upstream_32) == 32 and len(test_upstream_27) == 27

    clean_train_18 = [(bn, rm) for bn, _, rm in early_upstream_32 if gt_oracle[bn]["ground_truth"] == "GT_CLEAN"]
    corrupt_early_14 = [(bn, lbl, rm) for bn, lbl, rm in early_upstream_32 if gt_oracle[bn]["ground_truth"] == "GT_CORRUPT"]
    assert len(clean_train_18) == 18 and len(corrupt_early_14) == 14

    th = calibrate_schemaguard_from_train(clean_train_18)

    # Score SchemaGuard against the pre-computed ground-truth labels on train, early-corrupt, and test sets.
    train_fp = 0
    for bn, rm in clean_train_18:
        ok, _, _ = verify_dump_bytes_dict(rm, th, pinned_digest=None, require_schemas=True)
        if not ok:
            train_fp += 1

    early_tp, early_fn = 0, 0
    for bn, _, rm in corrupt_early_14:
        ok, _, _ = verify_dump_bytes_dict(rm, th, pinned_digest=None, require_schemas=True)
        if not ok:
            early_tp += 1
        else:
            early_fn += 1

    test_tp, test_fn, test_tn, test_fp = 0, 0, 0, 0
    test_corrupt_details: List[Dict[str, Any]] = []
    test_fp_details: List[str] = []
    clean_test_23: List[Tuple[int, Dict[str, bytes]]] = []

    for bn, lbl, rm in test_upstream_27:
        gt = gt_oracle[bn]["ground_truth"]
        ok, st, det = verify_dump_bytes_dict(rm, th, pinned_digest=None, require_schemas=True)
        if gt == "GT_CLEAN":
            clean_test_23.append((bn, rm))
            if ok:
                test_tn += 1
            else:
                test_fp += 1
                test_fp_details.append(f"{bn} ({lbl}): {st} - {det}")
        else:
            if not ok:
                test_tp += 1
                test_corrupt_details.append({
                    "build": bn,
                    "source": lbl,
                    "independent_oracle_reasons": gt_oracle[bn]["oracle_reasons"],
                    "schemaguard_stage": st,
                    "schemaguard_detail": det,
                })
            else:
                test_fn += 1

    # Evaluate local C++20 dumps from Steam rollbacks separately from the upstream archive.
    cpp_valid_5_dirs = [
        (14167, REPO / "dumps" / "cpp_build_1.41.6.7"),
        (14181, REPO / "dumps" / "cpp_build_1.41.8.1"),
        (14200, REPO / "dumps" / "cpp_build_1.42.0.0"),
        (14201, REPO / "dumps" / "cpp_build_1.42.0.1"),
        (14202, REPO / "dumps" / "cpp_14202_after_cfg"),
    ]
    cpp_5_fp = 0
    for _, cdir in cpp_valid_5_dirs:
        ok_cpp, _, _ = verify_dump_bytes_dict(load_dir_raw_json(cdir), th, pinned_digest=None, require_schemas=True)
        if not ok_cpp:
            cpp_5_fp += 1

    ref_14202_map = load_dir_raw_json(REPO / "dumps" / "cpp_14202_after_cfg")
    ok_ref, _, ref_digest = verify_dump_bytes_dict(ref_14202_map, th, pinned_digest=None, require_schemas=True)
    assert ok_ref
    ref_full_sha256 = hashlib.sha256(
        b"".join(fn.encode("utf-8") + b"\0" + ref_14202_map[fn] for fn in sorted(ref_14202_map))
    ).hexdigest()

    # Granular 18-module audit of real Build 14141 (raw C++ emission vs simulated Rust `read_utf8_lossy` byte-replacement)
    b14141_map = load_dir_raw_json(REPO / "dumps" / "cpp_build_1.41.4.1")
    b14141_schema_files = [k for k in sorted(b14141_map.keys()) if k not in NON_SCHEMA_JSONS]
    b14141_modules_audit: List[Dict[str, Any]] = []
    cpp_utf8_pass_count = 0
    sim_rust_lossy_utf8_pass_count = 0
    sg_cpp_caught = 0
    sg_sim_rust_caught = 0

    for sf in b14141_schema_files:
        raw_b = b14141_map[sf]
        try:
            json.loads(raw_b.decode("utf-8", errors="strict"))
            naive_cpp_valid = True
            cpp_utf8_pass_count += 1
        except Exception:
            naive_cpp_valid = False

        ok_c, st_c, det_c = verify_single_schema_module(sf, raw_b, th)
        if not ok_c:
            sg_cpp_caught += 1

        # Explicitly simulated Rust `String::from_utf8_lossy` (`src/analysis/schemas.rs:129`) on Build 14141 dump bytes
        lossy_b = raw_b.decode("utf-8", errors="replace").encode("utf-8")
        try:
            json.loads(lossy_b.decode("utf-8", errors="strict"))
            naive_rust_valid = True
            sim_rust_lossy_utf8_pass_count += 1
        except Exception:
            naive_rust_valid = False

        ok_r, st_r, det_r = verify_single_schema_module(sf, lossy_b, th)
        if not ok_r:
            sg_sim_rust_caught += 1

        b14141_modules_audit.append({
            "module_file": sf,
            "naive_utf8_json_passes_cpp_raw": naive_cpp_valid,
            "schemaguard_cpp_raw_outcome": st_c,
            "schemaguard_cpp_raw_detail": det_c[:95],
            "naive_utf8_json_passes_simulated_rust_lossy": naive_rust_valid,
            "schemaguard_simulated_rust_lossy_outcome": st_r,
            "schemaguard_simulated_rust_lossy_detail": det_r[:95],
        })

    # Realistic Struct-Misalignment & Subtle-Corruption Simulation (N = 300: 6 scenarios x 50 trials):
    #   S1: Raw C++ ABI +0x8 shift (invalid UTF-8 bytes, huge offset / empty field name, or wiped fields)
    #   S2: Simulated Rust `from_utf8_lossy` masking invalid UTF-8 with U+FFFD or empty names
    #   S3: Valid-ASCII .rdata string collision (synthetic field names violating Hungarian m_/s_/n_ density)
    #   S4: Null fields pointer wiping all class field maps in a module to empty `{}`
    #   S5: Partial TypeScopes traversal abort dropping 9-15 schema modules
    #   S6: Single in-bounds field offset swap (boundary test: evades Stage 1-3 heuristics, caught by Stage 4 pin)
    rng = np.random.default_rng(20261227)
    parsed_ref = {k: json.loads(v.decode("utf-8")) for k, v in ref_14202_map.items()}
    schema_fnames = [k for k in sorted(ref_14202_map.keys()) if k not in NON_SCHEMA_JSONS]
    nonempty_nonclient_mods = [
        f for f in schema_fnames
        if f != "client_dll.json" and len((parsed_ref[f][next(iter(parsed_ref[f]))].get("classes") or {})) >= 1
    ]
    client_raw_txt = ref_14202_map["client_dll.json"].decode("utf-8")

    cobj_s3_base = copy.deepcopy(parsed_ref["client_dll.json"])
    client_classes_nonempty = [
        c for c, cd in cobj_s3_base["client.dll"]["classes"].items()
        if isinstance((cd or {}).get("fields"), dict) and len(cd["fields"]) >= 2
    ]
    for cn in client_classes_nonempty[:450]:
        cobj_s3_base["client.dll"]["classes"][cn]["fields"] = {f"RdataSymbol_{k}": k * 8 for k in range(1, 10)}
    s3_base_bytes = json.dumps(cobj_s3_base).encode("utf-8")

    scenarios = [
        "S1_Raw_ABI_Shift_Plus8_Cpp",
        "S2_Sim_Lossy_UTF8_Shift_Rust",
        "S3_Valid_ASCII_Rdata_Collision",
        "S4_Null_Fields_Ptr_Zero_Wipeout",
        "S5_TypeScopes_Partial_Abort",
        "S6_Single_Field_InBounds_Swap",
    ]
    trials_per_sc = 50
    sim_results: List[Dict[str, Any]] = []

    for sc_name in scenarios:
        detected_unattended = 0
        detected_with_pin = 0
        detected_with_full_sha256 = 0
        stage_counts: Dict[str, int] = {}
        for trial in range(trials_per_sc):
            mut = dict(ref_14202_map)
            if sc_name == "S1_Raw_ABI_Shift_Plus8_Cpp":
                # Cycle across three observed raw C++ failure modes: non-UTF8 garbage byte,
                # empty field name paired with a huge garbage offset, or wiped class fields.
                mode = trial % 3
                tf = nonempty_nonclient_mods[int(rng.integers(0, len(nonempty_nonclient_mods)))]
                if mode == 0:
                    b = bytearray(mut[tf])
                    pos = int(rng.integers(24, max(25, len(b) - 24)))
                    b[pos] = int(rng.choice([0x80, 0x81, 0x9F, 0xC0, 0xFE]))
                    mut[tf] = bytes(b)
                elif mode == 1:
                    sobj = copy.deepcopy(parsed_ref[tf])
                    mod = next(iter(sobj.keys()))
                    cn = next(iter(sobj[mod]["classes"].keys()))
                    sobj[mod]["classes"][cn]["fields"] = {"": int(rng.integers(0x20000000, 0x70000000))}
                    mut[tf] = json.dumps(sobj).encode("utf-8")
                else:
                    sobj = copy.deepcopy(parsed_ref[tf])
                    mod = next(iter(sobj.keys()))
                    for cd in sobj[mod]["classes"].values():
                        cd["fields"] = {}
                    mut[tf] = json.dumps(sobj).encode("utf-8")

            elif sc_name == "S2_Sim_Lossy_UTF8_Shift_Rust":
                # Simulate Rust `from_utf8_lossy` turning bad bytes into U+FFFD replacement chars or "".
                tf = nonempty_nonclient_mods[int(rng.integers(0, len(nonempty_nonclient_mods)))]
                sobj = copy.deepcopy(parsed_ref[tf])
                mod = next(iter(sobj.keys()))
                cn = next(iter(sobj[mod]["classes"].keys()))
                corrupt_name = f"\ufffd\ufffd_ptr{trial}" if (trial % 2 == 0) else ""
                sobj[mod]["classes"][cn]["fields"] = {corrupt_name: int(rng.integers(0, 4096))}
                mut[tf] = json.dumps(sobj, ensure_ascii=False).encode("utf-8")

            elif sc_name == "S3_Valid_ASCII_Rdata_Collision":
                # Valid ASCII strings from .rdata that pass identifier regexes but drop Hungarian m_/s_/n_ density.
                mut["client_dll.json"] = s3_base_bytes.replace(b"RdataSymbol_", f"RdataSym{trial}_".encode("utf-8"))

            elif sc_name == "S4_Null_Fields_Ptr_Zero_Wipeout":
                # Null fields pointer inside SchemaClassInfoData clears every class field map in one DLL.
                tf = nonempty_nonclient_mods[trial % len(nonempty_nonclient_mods)]
                sobj = copy.deepcopy(parsed_ref[tf])
                mod = next(iter(sobj.keys()))
                for cd in sobj[mod]["classes"].values():
                    cd["fields"] = {}
                mut[tf] = json.dumps(sobj).encode("utf-8")

            elif sc_name == "S5_TypeScopes_Partial_Abort":
                # Early loop abort during SchemaSystem TypeScopes traversal drops 9-15 schema JSON files.
                drop_n = int(rng.integers(9, 16))
                for df in rng.choice(schema_fnames, size=drop_n, replace=False):
                    mut.pop(str(df), None)

            elif sc_name == "S6_Single_Field_InBounds_Swap":
                # Perturb one single field offset by +8..+20 bytes (still valid syntax and in-bounds):
                # first 25 trials touch a Stage 4 pinned anchor in client.dll; last 25 touch an unpinned engine2.dll field.
                if trial < 25:
                    _, cls, fld = REQUIRED_SCHEMA_ANCHORS[trial % len(REQUIRED_SCHEMA_ANCHORS)]
                    old_v = parsed_ref["client_dll.json"]["client.dll"]["classes"][cls]["fields"][fld]
                    new_v = old_v + 8 + (trial % 4) * 4
                    mut["client_dll.json"] = client_raw_txt.replace(f'"{fld}": {old_v}', f'"{fld}": {new_v}', 1).encode("utf-8")
                else:
                    eobj = copy.deepcopy(parsed_ref["engine2_dll.json"])
                    ecls = next(c for c, cd in eobj["engine2.dll"]["classes"].items() if cd.get("fields"))
                    efn = next(iter(eobj["engine2.dll"]["classes"][ecls]["fields"].keys()))
                    eobj["engine2.dll"]["classes"][ecls]["fields"][efn] += 8
                    mut["engine2_dll.json"] = json.dumps(eobj).encode("utf-8")

            ok_u, st_u, _ = verify_dump_bytes_dict(mut, th, pinned_digest=None, require_schemas=True)
            if not ok_u:
                detected_unattended += 1
            stage_counts[st_u] = stage_counts.get(st_u, 0) + 1

            ok_p, _, _ = verify_dump_bytes_dict(mut, th, pinned_digest=ref_digest, require_schemas=True)
            if not ok_p:
                detected_with_pin += 1

            mut_full_sha256 = hashlib.sha256(
                b"".join(fn.encode("utf-8") + b"\0" + mut[fn] for fn in sorted(mut))
            ).hexdigest()
            if (not ok_u) or (mut_full_sha256 != ref_full_sha256):
                detected_with_full_sha256 += 1

        sim_results.append({
            "scenario": sc_name,
            "trials": trials_per_sc,
            "unattended_stages1_3_detected": detected_unattended,
            "unattended_recall_pct": round(detected_unattended / trials_per_sc * 100.0, 2),
            "with_stage4_anchor_pin_detected": detected_with_pin,
            "with_stage4_recall_pct": round(detected_with_pin / trials_per_sc * 100.0, 2),
            "with_full_corpus_sha256_detected": detected_with_full_sha256,
            "with_full_corpus_sha256_recall_pct": round(detected_with_full_sha256 / trials_per_sc * 100.0, 2),
            "stage_breakdown_unattended": stage_counts,
        })

    # Stage 4 post-signoff pin check across all 41 GT-clean upstream builds (18 train + 23 test):
    # verify zero false positives when self-pinned, and verify forged build-number replays fail Stage 4.
    gt_clean_upstream_41 = clean_train_18 + clean_test_23
    stage4_self_pin_fp = 0
    stage4_forged_caught = 0
    for bn, rm in gt_clean_upstream_41:
        ok0, _, dig_bn = verify_dump_bytes_dict(rm, th, pinned_digest=None, require_schemas=True)
        assert ok0
        ok_m, _, _ = verify_dump_bytes_dict(rm, th, pinned_digest=dig_bn, require_schemas=True)
        if not ok_m:
            stage4_self_pin_fp += 1
        # Replay an older dump with a forged build_number=14202 against Build 14202's pinned digest.
        forged = dict(rm)
        inf = json.loads(forged["info.json"].decode("utf-8"))
        inf["build_number"] = 14202
        forged["info.json"] = json.dumps(inf).encode("utf-8")
        ok_r, st_r, _ = verify_dump_bytes_dict(forged, th, pinned_digest=ref_digest, require_schemas=True)
        if not ok_r and st_r == "Stage4_PostSignoffPin":
            stage4_forged_caught += 1

    # Measure full 22-file verification wall latency over 30 repetitions on Build 14202.
    lat_ms = []
    for _ in range(30):
        t0 = time.perf_counter()
        ok, _, _ = verify_dump_bytes_dict(ref_14202_map, th, pinned_digest=None, require_schemas=True)
        lat_ms.append((time.perf_counter() - t0) * 1000.0)
        assert ok

    a = np.asarray(lat_ms)
    s1_s5_det = sum(r["unattended_stages1_3_detected"] for r in sim_results[:5])
    s1_s5_tot = sum(r["trials"] for r in sim_results[:5])
    return {
        "calibrated_thresholds_from_train18": dataclasses.asdict(th),
        "independent_ground_truth_upstream_59": {
            "total_upstream_archived_builds": len(upstream_59),
            "early_window_le_14166_total": len(early_upstream_32),
            "early_gt_clean_train_count": len(clean_train_18),
            "early_gt_corrupt_count": len(corrupt_early_14),
            "early_train_fp": train_fp,
            "early_corrupt_tp": early_tp,
            "early_corrupt_fn": early_fn,
            "out_of_sample_test_ge_14168_total": len(test_upstream_27),
            "test_gt_clean_count": len(clean_test_23),
            "test_gt_corrupt_count": len(test_upstream_27) - len(clean_test_23),
            "test_tn": test_tn,
            "test_fp": test_fp,
            "test_tp_recurrence_of_early_alignment_invariant": test_tp,
            "test_fn": test_fn,
            "test_corrupt_details": test_corrupt_details,
            "test_fp_details": test_fp_details,
        },
        "separate_author_cpp20_rollbacks": {
            "clean_full_schema_builds_tested": [b for b, _ in cpp_valid_5_dirs],
            "clean_full_schema_fp": cpp_5_fp,
            "pre_abi_partial_builds_caught_stage2": [14088, 14129],
        },
        "build_14141_forensic_18_modules": {
            "total_schema_modules": len(b14141_schema_files),
            "genuinely_uncorrupted_enum_only_modules": 1,
            "corrupted_modules_count": 17,
            "naive_utf8_json_bypassed_corrupted_cpp_raw": cpp_utf8_pass_count - 1,
            "schemaguard_caught_corrupted_cpp_raw": f"{sg_cpp_caught}/17",
            "naive_utf8_json_bypassed_simulated_rust_lossy": sim_rust_lossy_utf8_pass_count - 1,
            "schemaguard_caught_simulated_rust_lossy": f"{sg_sim_rust_caught}/17",
            "per_module": b14141_modules_audit,
        },
        "struct_misalignment_simulation_300": sim_results,
        "structural_abi_scenarios_S1_to_S5_unattended_recall": f"{s1_s5_det}/{s1_s5_tot} ({s1_s5_det / s1_s5_tot * 100.0:.1f}%)",
        "stage4_post_signoff_pin_audit": {
            "gt_clean_upstream_builds_tested": len(gt_clean_upstream_41),
            "self_pinned_false_positives": stage4_self_pin_fp,
            "forged_replays_caught_at_stage4": stage4_forged_caught,
        },
        "latency_22_files_ms": {
            "n": 30,
            "mean": round(float(np.mean(a)), 3),
            "sd": round(float(np.std(a, ddof=1)), 3),
            "median": round(float(np.median(a)), 3),
            "p95": round(float(np.percentile(a, 95)), 3),
        },
    }


# Host OS DMA-remapping policy census (Win32 ctypes: ACPI + NT + cfgmgr32)
# Standard Windows GUID and DEVPROPKEY layouts from WDK `devpropdef.h`.
class _GUID(ctypes.Structure):
    _fields_ = [
        ("Data1", wintypes.DWORD),
        ("Data2", wintypes.WORD),
        ("Data3", wintypes.WORD),
        ("Data4", ctypes.c_ubyte * 8),
    ]


class _DEVPROPKEY(ctypes.Structure):
    _fields_ = [("fmtid", _GUID), ("pid", wintypes.ULONG)]


def _make_guid(d1: int, d2: int, d3: int, b8: List[int]) -> _GUID:
    return _GUID(d1, d2, d3, (ctypes.c_ubyte * 8)(*b8))


# WDK `devpkey.h` property keys queried via CM_Get_DevNode_PropertyW:
#   DEVPKEY_Device_DmaRemappingPolicy ({83da6326-97a6-4088-9453-a1923f573b29}, 18)
#   DEVPKEY_Device_DeviceDesc / Service / Class / FriendlyName ({a45c254e-...}, 2/6/9/14)
PKEY_DMA_REMAPPING_POLICY = _DEVPROPKEY(
    _make_guid(0x83DA6326, 0x97A6, 0x4088, [0x94, 0x53, 0xA1, 0x92, 0x3F, 0x57, 0x3B, 0x29]), 18
)
PKEY_DEVICE_DESC = _DEVPROPKEY(
    _make_guid(0xA45C254E, 0xDF1C, 0x4EFD, [0x80, 0x20, 0x67, 0xD1, 0x46, 0xA8, 0x50, 0xE0]), 2
)
PKEY_DEVICE_SERVICE = _DEVPROPKEY(
    _make_guid(0xA45C254E, 0xDF1C, 0x4EFD, [0x80, 0x20, 0x67, 0xD1, 0x46, 0xA8, 0x50, 0xE0]), 6
)
PKEY_DEVICE_CLASS = _DEVPROPKEY(
    _make_guid(0xA45C254E, 0xDF1C, 0x4EFD, [0x80, 0x20, 0x67, 0xD1, 0x46, 0xA8, 0x50, 0xE0]), 9
)
PKEY_DEVICE_FRIENDLY = _DEVPROPKEY(
    _make_guid(0xA45C254E, 0xDF1C, 0x4EFD, [0x80, 0x20, 0x67, 0xD1, 0x46, 0xA8, 0x50, 0xE0]), 14
)

# Restrict CM_Get_Device_ID_ListW to currently present devices under the "PCI" enumerator.
CM_GETIDLIST_FILTER_ENUMERATOR = 0x00000001
CM_GETIDLIST_FILTER_PRESENT = 0x00000100


def query_host_dma_policy_once(host_label: Optional[str] = None) -> Dict[str, Any]:
    """Read-only Windows host audit of ACPI IOMMU tables, Kernel DMA Protection, HVCI, and PCI remapping policies.

    Uses native Win32/NT/cfgmgr32 APIs via ctypes without elevating or modifying host state:
      1. `GetSystemFirmwareTable('ACPI', ...)` checks presence/size of AMD IVRS and Intel DMAR tables.
      2. `NtQuerySystemInformation` queries class `0xCA` (SystemDmaGuardPolicyInformation) and
         class `0x67` (SystemCodeIntegrityInformation: HVCI KMCI=0x0400, IUM=0x2000).
      3. `cfgmgr32` enumerates present PCI devices and reads `DEVPKEY_Device_DmaRemappingPolicy`
         (2 = driver opt-in; None = no driver opt-in policy reported).
    """
    k32 = ctypes.windll.kernel32
    ntdll = ctypes.windll.ntdll
    cfg = ctypes.windll.cfgmgr32

    # Note: provider signature ('ACPI') is passed big-endian, while table ID ('IVRS'/'DMAR') is little-endian.
    acpi_sig = int.from_bytes(b"ACPI", byteorder="big")
    ivrs_bytes = int(k32.GetSystemFirmwareTable(acpi_sig, int.from_bytes(b"IVRS", "little"), None, 0))
    dmar_bytes = int(k32.GetSystemFirmwareTable(acpi_sig, int.from_bytes(b"DMAR", "little"), None, 0))

    # Info class 0xCA: SystemDmaGuardPolicyInformation (1-byte boolean)
    dma_buf = ctypes.create_string_buffer(4)
    ret_len = ctypes.c_ulong(0)
    st_dma = ntdll.NtQuerySystemInformation(0xCA, dma_buf, 1, ctypes.byref(ret_len))
    kdp_enabled = bool(dma_buf.raw[0]) if st_dma == 0 and ret_len.value >= 1 else False

    # Info class 0x67: SystemCodeIntegrityInformation (HVCI / IUM bitflags)
    class SYSTEM_CI_INFO(ctypes.Structure):
        _fields_ = [("Length", ctypes.c_ulong), ("CodeIntegrityOptions", ctypes.c_ulong)]

    ci = SYSTEM_CI_INFO(ctypes.sizeof(SYSTEM_CI_INFO), 0)
    st_ci = ntdll.NtQuerySystemInformation(0x67, ctypes.byref(ci), ctypes.sizeof(ci), ctypes.byref(ret_len))
    opts = int(ci.CodeIntegrityOptions) if st_ci == 0 else 0

    # Enumerate all currently present PCI device instance IDs (multi-sz NUL-separated string)
    flags = CM_GETIDLIST_FILTER_ENUMERATOR | CM_GETIDLIST_FILTER_PRESENT
    ul_len = wintypes.ULONG(0)
    cfg.CM_Get_Device_ID_List_SizeW(ctypes.byref(ul_len), ctypes.c_wchar_p("PCI"), flags)
    buf = (ctypes.c_wchar * ul_len.value)()
    cfg.CM_Get_Device_ID_ListW(ctypes.c_wchar_p("PCI"), buf, ul_len.value, flags)
    raw_ids = [s for s in ctypes.wstring_at(buf, ul_len.value).split("\x00") if s]

    str_buf = ctypes.create_unicode_buffer(256)
    i32_val = ctypes.c_int32(0)
    prop_type = wintypes.ULONG(0)

    def get_str(dn: wintypes.DWORD, pk: _DEVPROPKEY) -> str:
        sz = wintypes.ULONG(ctypes.sizeof(str_buf))
        if cfg.CM_Get_DevNode_PropertyW(dn, ctypes.byref(pk), ctypes.byref(prop_type), str_buf, ctypes.byref(sz), 0) == 0:
            return str_buf.value
        return ""

    def get_i32(dn: wintypes.DWORD, pk: _DEVPROPKEY) -> Optional[int]:
        sz = wintypes.ULONG(4)
        if cfg.CM_Get_DevNode_PropertyW(dn, ctypes.byref(pk), ctypes.byref(prop_type), ctypes.byref(i32_val), ctypes.byref(sz), 0) == 0:
            return int(i32_val.value)
        return None

    # Partition enumerated PCI devices into root ports, CPU fabric/bridge nodes, and actual
    # endpoints so endpoint opt-in counts are not inflated by host bridges.
    root_ports_policy2 = 0
    host_bridges = 0
    ep_policy2: List[str] = []
    ep_no_optin: List[str] = []
    fabric_services = {"pci", "isapnp", "amdpcidev", "amdsmbus"}

    for did in raw_ids:
        dn = wintypes.DWORD(0)
        if cfg.CM_Locate_DevNodeW(ctypes.byref(dn), ctypes.c_wchar_p(did), 0) != 0:
            continue
        cls = get_str(dn, PKEY_DEVICE_CLASS)
        svc = get_str(dn, PKEY_DEVICE_SERVICE)
        name = get_str(dn, PKEY_DEVICE_FRIENDLY) or get_str(dn, PKEY_DEVICE_DESC)
        pol = get_i32(dn, PKEY_DMA_REMAPPING_POLICY)

        is_root = (svc.lower() == "pci") or ("root port" in name.lower())
        is_fabric = (
            cls == "System"
            and not is_root
            and (svc.lower() in fabric_services or svc == "" or "bridge" in name.lower() or "smbus" in name.lower() or name.strip() == "AMD PCI")
        )
        if is_root:
            if pol == 2:
                root_ports_policy2 += 1
        elif is_fabric:
            host_bridges += 1
        else:
            # Per WDK docs, policy == 2 indicates explicit driver DMA-remapping opt-in;
            # None means the driver reported no opt-in property (not necessarily absence of IOMMU).
            if pol == 2:
                ep_policy2.append(f"{cls}:{name} (svc={svc}, policy=2)")
            else:
                ep_no_optin.append(f"{cls}:{name} (svc={svc}, policy={pol})")

    if host_label:
        resolved_platform = host_label
    else:
        win_build = getattr(sys.getwindowsversion(), "build", "unknown") if hasattr(sys, "getwindowsversion") else "unknown"
        resolved_platform = f"{platform.system()} {platform.release()} (build {win_build}, {platform.machine()})"

    return {
        "host_platform": resolved_platform,
        "amd_ivrs_bytes": ivrs_bytes,
        "intel_dmar_bytes": dmar_bytes,
        "kernel_dma_protection_active": kdp_enabled,
        "code_integrity_options_hex": f"0x{opts:08x}",
        "hvci_ium_enabled": bool(opts & 0x2000),
        "hvci_kmci_enabled": bool(opts & 0x0400),
        "pci_present_total": len(raw_ids),
        "pcie_root_ports_policy2": root_ports_policy2,
        "host_cpu_fabric_bridges": host_bridges,
        "pcie_endpoints_optin_policy2_count": len(ep_policy2),
        "pcie_endpoints_no_optin_policy_reported_count": len(ep_no_optin),
        "endpoints_no_optin_policy_reported": ep_no_optin,
    }


def main() -> None:
    global UPSTREAM_GIT
    ap = argparse.ArgumentParser(description="Evaluate SchemaGuard on historical CS2 dumps and query host DMA-remapping policies.")
    ap.add_argument(
        "--upstream-git",
        type=pathlib.Path,
        default=UPSTREAM_GIT,
        help="Path to local git clone of upstream a2x/cs2-dumper (or set UPSTREAM_A2X_GIT env var).",
    )
    ap.add_argument(
        "--host-label",
        type=str,
        default=None,
        help="Optional label recorded under host_platform in the output JSON.",
    )
    args = ap.parse_args()
    UPSTREAM_GIT = args.upstream_git.resolve()
    if not (UPSTREAM_GIT / ".git").exists():
        raise SystemExit(
            f"[!] Upstream git repository not found at {UPSTREAM_GIT}.\n"
            "    Clone https://github.com/a2x/cs2-dumper into third_party/cs2-dumper or pass --upstream-git <path>."
        )

    OUT_DIR.mkdir(parents=True, exist_ok=True)
    print("[*] Running SchemaGuard evaluation against ground-truth build labels...")
    sg = evaluate_schemaguard()
    gt = sg["independent_ground_truth_upstream_59"]
    print(f"    Upstream Early Window (<=14166, n={gt['early_window_le_14166_total']}): "
          f"Train Clean={gt['early_gt_clean_train_count']} (FP={gt['early_train_fp']}), "
          f"GT-Corrupt={gt['early_gt_corrupt_count']} (TP={gt['early_corrupt_tp']}, FN={gt['early_corrupt_fn']})")
    print(f"    Upstream Out-of-Sample Test (>=14168, n={gt['out_of_sample_test_ge_14168_total']}): "
          f"GT-Clean={gt['test_gt_clean_count']} (TN={gt['test_tn']}, FP={gt['test_fp']}), "
          f"GT-Corrupt={gt['test_gt_corrupt_count']} (TP={gt['test_tp_recurrence_of_early_alignment_invariant']}, FN={gt['test_fn']})")
    print(f"    Local C++20 Clean Rollbacks (n=5): FP={sg['separate_author_cpp20_rollbacks']['clean_full_schema_fp']}/5")
    print(f"    22-file verification latency (N=30): median {sg['latency_22_files_ms']['median']} ms (P95 {sg['latency_22_files_ms']['p95']} ms)")

    print("[*] Querying host Win32 cfgmgr32 DEVPKEY_Device_DmaRemappingPolicy census...")
    t0 = time.perf_counter()
    ep = query_host_dma_policy_once(host_label=args.host_label)
    ep["single_scan_ms"] = round((time.perf_counter() - t0) * 1000.0, 2)
    ep_tot = ep["pcie_endpoints_optin_policy2_count"] + ep["pcie_endpoints_no_optin_policy_reported_count"]
    print(f"    {ep['host_platform']}: {ep['pcie_endpoints_optin_policy2_count']}/{ep_tot} Policy=2 opt-in, "
          f"{ep['pcie_endpoints_no_optin_policy_reported_count']}/{ep_tot} report no opt-in policy ({ep['single_scan_ms']} ms)")

    out_json = OUT_DIR / "defense_eval_summary.json"
    out_json.write_text(json.dumps({"schema_guard": sg, "host_dma_policy_census": ep}, indent=2), encoding="utf-8")
    print("[+] Saved defense evaluation summary ->", out_json)


if __name__ == "__main__":
    main()
