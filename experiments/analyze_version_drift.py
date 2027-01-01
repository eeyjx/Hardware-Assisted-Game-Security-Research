#!/usr/bin/env python3
"""
Cross-build drift and upstream-parity analyzer for CS2 semantic reconstruction outputs.

Compatible with JSON corpora produced by:
  - cs2-dumper-cpp-standalone (C++20)
  - upstream a2x/cs2-dumper (Rust)

Standard library only (Python 3.9+).

Examples:
  # 1. Longitudinal drift analysis across multiple build-labelled dump folders
  python experiments/analyze_version_drift.py drift dumps/2026-08-11 dumps/2026-08-13 dumps/2026-08-20 --out-dir results/drift

  # 2. Direct parity comparison between standalone C++20 dumper and upstream Rust dumper
  python experiments/analyze_version_drift.py compare-upstream --standalone dumps/cpp_14176 --upstream dumps/a2x_14176 --out-dir results/parity

  # 3. Built-in CI self-test
  python experiments/analyze_version_drift.py self-test
"""

from __future__ import annotations

import argparse
import csv
import json
import sys
import tempfile
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

# Top-level non-schema JSON files emitted by both dumpers.
# Any other *.json file in a dump directory is treated as a per-DLL Source 2 schema file
# (e.g. client_dll.json, engine2_dll.json).
RESERVED_JSON_FILES = {
    "info.json",
    "offsets.json",
    "buttons.json",
    "interfaces.json",
}

# Core module-RVA entry points required by external read-only consumers (entity list,
# local player pointers, view matrix, global vars, bomb state, build number).
DEFAULT_CRITICAL_ROOTS = [
    ("client.dll", "dwEntityList"),
    ("client.dll", "dwLocalPlayerController"),
    ("client.dll", "dwLocalPlayerPawn"),
    ("client.dll", "dwViewMatrix"),
    ("client.dll", "dwGlobalVars"),
    ("client.dll", "dwPlantedC4"),
    ("client.dll", "dwWeaponC4"),
    ("engine2.dll", "dwBuildNumber"),
    ("engine2.dll", "dwNetworkGameClient"),
]

# Core Source 2 schema fields dereferenced once the root pointers above are resolved.
DEFAULT_CRITICAL_SCHEMA_FIELDS = [
    ("client.dll", "C_BaseEntity", "m_pGameSceneNode"),
    ("client.dll", "C_BaseEntity", "m_iHealth"),
    ("client.dll", "C_BaseEntity", "m_iTeamNum"),
    ("client.dll", "C_BasePlayerPawn", "m_vOldOrigin"),
    ("client.dll", "CGameSceneNode", "m_vecAbsOrigin"),
    ("client.dll", "C_BaseModelEntity", "m_vecViewOffset"),
    ("client.dll", "C_CSPlayerPawnBase", "m_angEyeAngles"),
    ("client.dll", "CCSPlayerController", "m_hPlayerPawn"),
    ("client.dll", "CCSPlayerController", "m_bPawnIsAlive"),
    ("client.dll", "CBasePlayerController", "m_iszPlayerName"),
]


@dataclass
class SnapshotCorpus:
    """In-memory normalized view of all symbol maps from a single CS2 dump directory."""
    label: str
    path: Path
    build_number: Optional[int]
    timestamp: str
    offsets: Dict[str, int]           # "module::symbol" -> module RVA
    buttons: Dict[str, int]           # "module::button" -> module RVA
    interfaces: Dict[str, int]        # "module::interface" -> module RVA
    schema_fields: Dict[str, int]     # "module::class::field" -> byte offset within class
    schema_enums: Dict[str, int]      # "module::enum::member" -> integer enumerator value
    schema_classes: Dict[str, Optional[str]]  # "module::class" -> parent class name or None


@dataclass
class LayerDiffStats:
    """Summary metrics for comparing one semantic layer between two builds or tools."""
    layer: str
    total_before: int
    total_after: int
    common: int
    unchanged: int
    changed: int
    added: int
    removed: int
    drift_rate_pct: float       # changed / common * 100 (value shift among surviving keys)
    churn_rate_pct: float       # (changed + added + removed) / union * 100 (total turnover)
    stability_rate_pct: float   # unchanged / common * 100


def _load_json(path: Path) -> Any:
    """Read and parse a UTF-8 JSON file."""
    with path.open("r", encoding="utf-8") as fh:
        return json.load(fh)


def _flatten_two_level_map(data: Any) -> Dict[str, int]:
    """Flatten `{module: {symbol: int_offset}}` JSON objects into `module::symbol -> offset`.

    Rejects booleans explicitly because `bool` is a subclass of `int` in Python.
    """
    out: Dict[str, int] = {}
    if not isinstance(data, dict):
        return out
    for module_name, entries in data.items():
        if not isinstance(entries, dict):
            continue
        for key, value in entries.items():
            if isinstance(value, int) and not isinstance(value, bool):
                out[f"{module_name}::{key}"] = value
    return out


def load_snapshot(snapshot_dir: Path) -> SnapshotCorpus:
    """Load a full CS2 dumper output directory (offsets, buttons, interfaces, and per-DLL schemas)."""
    if not snapshot_dir.is_dir():
        raise FileNotFoundError(f"Snapshot directory not found: {snapshot_dir}")

    # 1. Read build number and ISO timestamp from info.json if available.
    build_number: Optional[int] = None
    timestamp = ""
    info_path = snapshot_dir / "info.json"
    if info_path.is_file():
        info = _load_json(info_path)
        if isinstance(info, dict):
            bn = info.get("build_number")
            if isinstance(bn, int):
                build_number = bn
            ts = info.get("timestamp")
            if isinstance(ts, str):
                timestamp = ts

    # 2. Load the three flat two-level maps (module -> symbol -> integer offset).
    offsets = (
        _flatten_two_level_map(_load_json(snapshot_dir / "offsets.json"))
        if (snapshot_dir / "offsets.json").is_file()
        else {}
    )
    buttons = (
        _flatten_two_level_map(_load_json(snapshot_dir / "buttons.json"))
        if (snapshot_dir / "buttons.json").is_file()
        else {}
    )
    interfaces = (
        _flatten_two_level_map(_load_json(snapshot_dir / "interfaces.json"))
        if (snapshot_dir / "interfaces.json").is_file()
        else {}
    )

    # 3. Walk all remaining per-DLL schema JSONs (e.g. client_dll.json, server_dll.json).
    # Each file maps `{dll_name: {"classes": {...}, "enums": {...}}}`.
    schema_fields: Dict[str, int] = {}
    schema_enums: Dict[str, int] = {}
    schema_classes: Dict[str, Optional[str]] = {}

    for json_file in sorted(snapshot_dir.glob("*.json")):
        if json_file.name in RESERVED_JSON_FILES:
            continue
        raw = _load_json(json_file)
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
                    # Replace nested C++ "::" inside class names with "__" so our own "::"
                    # key separator stays unambiguous across both C++ and Rust outputs.
                    norm_cls = cls_name.replace("::", "__")
                    parent = cls_data.get("parent")
                    schema_classes[f"{module_name}::{norm_cls}"] = (
                        parent if isinstance(parent, str) else None
                    )
                    fields = cls_data.get("fields")
                    if isinstance(fields, dict):
                        for field_name, field_offset in fields.items():
                            if isinstance(field_offset, int) and not isinstance(
                                field_offset, bool
                            ):
                                schema_fields[
                                    f"{module_name}::{norm_cls}::{field_name}"
                                ] = field_offset
            enums = scope.get("enums")
            if isinstance(enums, dict):
                for enum_name, enum_data in enums.items():
                    if not isinstance(enum_data, dict):
                        continue
                    norm_enum = enum_name.replace("::", "__")
                    members = enum_data.get("members")
                    if isinstance(members, dict):
                        for member_name, member_val in members.items():
                            if isinstance(member_val, int) and not isinstance(
                                member_val, bool
                            ):
                                schema_enums[
                                    f"{module_name}::{norm_enum}::{member_name}"
                                ] = member_val

    # Fall back to the directory name when info.json does not contain a build number.
    label = (
        f"build_{build_number}" if build_number is not None else snapshot_dir.name
    )
    if timestamp:
        label = f"{label} ({timestamp[:10]})"

    return SnapshotCorpus(
        label=label,
        path=snapshot_dir,
        build_number=build_number,
        timestamp=timestamp,
        offsets=offsets,
        buttons=buttons,
        interfaces=interfaces,
        schema_fields=schema_fields,
        schema_enums=schema_enums,
        schema_classes=schema_classes,
    )


def diff_mapping(
    layer: str, before: Dict[str, int], after: Dict[str, int]
) -> Tuple[LayerDiffStats, List[Dict[str, Any]]]:
    """Diff two flattened `symbol -> int` maps and return summary rates plus per-symbol delta records."""
    keys_before = set(before.keys())
    keys_after = set(after.keys())
    common_keys = sorted(keys_before & keys_after)
    added_keys = sorted(keys_after - keys_before)
    removed_keys = sorted(keys_before - keys_after)
    union_count = len(keys_before | keys_after)

    # Compare every symbol present in both snapshots and record signed hex deltas for shifts.
    changed_entries: List[Dict[str, Any]] = []
    unchanged = 0
    for k in common_keys:
        if before[k] == after[k]:
            unchanged += 1
        else:
            delta = after[k] - before[k]
            changed_entries.append(
                {
                    "symbol": k,
                    "before": before[k],
                    "after": after[k],
                    "delta": delta,
                    "delta_hex": f"{'+' if delta >= 0 else '-'}0x{abs(delta):X}",
                }
            )

    changed = len(changed_entries)
    common = len(common_keys)
    added = len(added_keys)
    removed = len(removed_keys)

    # Guard against empty maps (e.g. a layer missing from both snapshots).
    drift_pct = (changed / common * 100.0) if common > 0 else 0.0
    stability_pct = (unchanged / common * 100.0) if common > 0 else 0.0
    churn_pct = (
        ((changed + added + removed) / union_count * 100.0)
        if union_count > 0
        else 0.0
    )

    stats = LayerDiffStats(
        layer=layer,
        total_before=len(before),
        total_after=len(after),
        common=common,
        unchanged=unchanged,
        changed=changed,
        added=added,
        removed=removed,
        drift_rate_pct=round(drift_pct, 4),
        churn_rate_pct=round(churn_pct, 4),
        stability_rate_pct=round(stability_pct, 4),
    )
    return stats, changed_entries


def analyze_pair(
    a: SnapshotCorpus, b: SnapshotCorpus
) -> Dict[str, Any]:
    """Compute 5-layer drift statistics and track status of critical consumer roots/fields between two builds."""
    layers = [
        ("module_rva_offsets", a.offsets, b.offsets),
        ("buttons", a.buttons, b.buttons),
        ("interfaces", a.interfaces, b.interfaces),
        ("schema_fields", a.schema_fields, b.schema_fields),
        ("schema_enums", a.schema_enums, b.schema_enums),
    ]
    layer_stats: List[Dict[str, Any]] = []
    changed_details: Dict[str, List[Dict[str, Any]]] = {}

    for name, m_a, m_b in layers:
        stats, changes = diff_mapping(name, m_a, m_b)
        layer_stats.append(asdict(stats))
        changed_details[name] = changes

    critical_roots_status = []
    for mod, sym in DEFAULT_CRITICAL_ROOTS:
        key = f"{mod}::{sym}"
        va, vb = a.offsets.get(key), b.offsets.get(key)
        status = _classify_critical(va, vb)
        critical_roots_status.append(
            {
                "symbol": key,
                "before": va,
                "after": vb,
                "status": status,
                "delta_hex": (
                    f"{'+' if (vb - va) >= 0 else '-'}0x{abs(vb - va):X}"
                    if va is not None and vb is not None
                    else "N/A"
                ),
            }
        )

    critical_fields_status = []
    for mod, cls, fld in DEFAULT_CRITICAL_SCHEMA_FIELDS:
        key = f"{mod}::{cls}::{fld}"
        va, vb = a.schema_fields.get(key), b.schema_fields.get(key)
        status = _classify_critical(va, vb)
        critical_fields_status.append(
            {
                "symbol": key,
                "before": va,
                "after": vb,
                "status": status,
                "delta_hex": (
                    f"{'+' if (vb - va) >= 0 else '-'}0x{abs(vb - va):X}"
                    if va is not None and vb is not None
                    else "N/A"
                ),
            }
        )

    return {
        "from": a.label,
        "to": b.label,
        "from_build": a.build_number,
        "to_build": b.build_number,
        "layers": layer_stats,
        "changed_details": changed_details,
        "critical_roots": critical_roots_status,
        "critical_schema_fields": critical_fields_status,
    }


def _classify_critical(va: Optional[int], vb: Optional[int]) -> str:
    """Classify a single tracked symbol across two builds as absent, added, removed, unchanged, or moved."""
    if va is None and vb is None:
        return "absent"
    if va is None:
        return "added"
    if vb is None:
        return "removed"
    return "unchanged" if va == vb else "moved"


def render_drift_markdown(
    snapshots: Sequence[SnapshotCorpus],
    consecutive: Sequence[Dict[str, Any]],
    cumulative: Dict[str, Any],
) -> str:
    lines: List[str] = []
    lines.append("# Cross-Build CS2 Semantic Drift Report\n")
    lines.append("## 1. Inspected Snapshots\n")
    lines.append("| # | Label | Build | Timestamp | Offsets | Buttons | Interfaces | Schema Fields | Schema Enums |")
    lines.append("|---:|---|---:|---|---:|---:|---:|---:|---:|")
    for idx, s in enumerate(snapshots, start=1):
        lines.append(
            f"| {idx} | {s.label} | {s.build_number or 'N/A'} | {s.timestamp or 'N/A'} "
            f"| {len(s.offsets)} | {len(s.buttons)} | {len(s.interfaces)} "
            f"| {len(s.schema_fields)} | {len(s.schema_enums)} |"
        )

    lines.append("\n## 2. Consecutive Build Drift by Semantic Layer\n")
    lines.append("| Transition | Layer | Common | Unchanged | Changed | Added | Removed | Drift (%) | Stability (%) |")
    lines.append("|---|---|---:|---:|---:|---:|---:|---:|---:|")
    for pair in consecutive:
        trans = f"{pair['from']} -> {pair['to']}"
        for st in pair["layers"]:
            lines.append(
                f"| {trans} | `{st['layer']}` | {st['common']} | {st['unchanged']} "
                f"| {st['changed']} | {st['added']} | {st['removed']} "
                f"| {st['drift_rate_pct']:.2f}% | {st['stability_rate_pct']:.2f}% |"
            )

    lines.append(
        f"\n## 3. Cumulative Window Drift ({cumulative['from']} -> {cumulative['to']})\n"
    )
    lines.append("| Layer | Before | After | Common | Changed | Added | Removed | Drift (%) | Churn (%) |")
    lines.append("|---|---:|---:|---:|---:|---:|---:|---:|---:|")
    for st in cumulative["layers"]:
        lines.append(
            f"| `{st['layer']}` | {st['total_before']} | {st['total_after']} "
            f"| {st['common']} | {st['changed']} | {st['added']} | {st['removed']} "
            f"| {st['drift_rate_pct']:.2f}% | {st['churn_rate_pct']:.2f}% |"
        )

    lines.append("\n## 4. Critical Consumer Symbols (Cumulative Window)\n")
    lines.append("| Category | Symbol | Status | Delta |")
    lines.append("|---|---|---|---|")
    for item in cumulative["critical_roots"]:
        lines.append(
            f"| Module RVA | `{item['symbol']}` | {item['status']} | `{item['delta_hex']}` |"
        )
    for item in cumulative["critical_schema_fields"]:
        lines.append(
            f"| Schema Field | `{item['symbol']}` | {item['status']} | `{item['delta_hex']}` |"
        )

    return "\n".join(lines) + "\n"


def render_drift_latex(cumulative: Dict[str, Any]) -> str:
    layer_labels = {
        "module_rva_offsets": "Module RVAs (\\texttt{offsets.json})",
        "buttons": "Input Buttons (\\texttt{buttons.json})",
        "interfaces": "Registered Interfaces (\\texttt{interfaces.json})",
        "schema_fields": "Schema Class Fields (\\texttt{*\\_dll.json})",
        "schema_enums": "Schema Enum Members (\\texttt{*\\_dll.json})",
    }
    rows = []
    for st in cumulative["layers"]:
        label = layer_labels.get(st["layer"], st["layer"].replace("_", "\\_"))
        rows.append(
            f"    {label} & {st['common']} & {st['unchanged']} & {st['changed']} "
            f"& {st['added']} & {st['removed']} & {st['drift_rate_pct']:.2f}\\% \\\\"
        )

    body = "\n".join(rows)
    return (
        "\\begin{table}[t]\n"
        "  \\centering\n"
        f"  \\caption{{Cumulative cross-build semantic drift ({cumulative['from']} to {cumulative['to']}).}}\n"
        "  \\label{tab:cross-build-drift}\n"
        "  \\begin{tabular}{lrrrrrr}\n"
        "    \\toprule\n"
        "    Semantic Layer & Common & Unchanged & Changed & Added & Removed & Drift (\\%) \\\\\n"
        "    \\midrule\n"
        f"{body}\n"
        "    \\bottomrule\n"
        "  \\end{tabular}\n"
        "\\end{table}\n"
    )


def cmd_drift(args: argparse.Namespace) -> int:
    """CLI handler for `drift`: sort snapshots chronologically and write MD/LaTeX/JSON/CSV reports."""
    snapshots = [load_snapshot(Path(p)) for p in args.snapshots]
    if len(snapshots) < 2:
        raise SystemExit("Error: 'drift' requires at least 2 snapshot directories.")

    # Order snapshots by build_number first, then timestamp, then folder name for deterministic diffs.
    snapshots.sort(
        key=lambda s: (
            s.build_number if s.build_number is not None else -1,
            s.timestamp,
            s.path.name,
        )
    )

    # Compute both adjacent transitions (i -> i+1) and the full-window cumulative diff (0 -> -1).
    consecutive = [
        analyze_pair(snapshots[i], snapshots[i + 1])
        for i in range(len(snapshots) - 1)
    ]
    cumulative = analyze_pair(snapshots[0], snapshots[-1])

    out_dir = Path(args.out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)

    md_text = render_drift_markdown(snapshots, consecutive, cumulative)
    tex_text = render_drift_latex(cumulative)

    (out_dir / "drift_report.md").write_text(md_text, encoding="utf-8")
    (out_dir / "drift_table.tex").write_text(tex_text, encoding="utf-8")
    (out_dir / "drift_summary.json").write_text(
        json.dumps(
            {
                "snapshots": [
                    {
                        "label": s.label,
                        "build_number": s.build_number,
                        "timestamp": s.timestamp,
                        "path": str(s.path),
                    }
                    for s in snapshots
                ],
                "consecutive": consecutive,
                "cumulative": cumulative,
            },
            indent=2,
        ),
        encoding="utf-8",
    )

    csv_path = out_dir / "drift_summary.csv"
    with csv_path.open("w", encoding="utf-8", newline="") as fh:
        writer = csv.writer(fh)
        writer.writerow(
            [
                "scope",
                "from",
                "to",
                "layer",
                "total_before",
                "total_after",
                "common",
                "unchanged",
                "changed",
                "added",
                "removed",
                "drift_rate_pct",
                "churn_rate_pct",
                "stability_rate_pct",
            ]
        )
        for pair in consecutive:
            for st in pair["layers"]:
                writer.writerow(
                    [
                        "consecutive",
                        pair["from"],
                        pair["to"],
                        st["layer"],
                        st["total_before"],
                        st["total_after"],
                        st["common"],
                        st["unchanged"],
                        st["changed"],
                        st["added"],
                        st["removed"],
                        st["drift_rate_pct"],
                        st["churn_rate_pct"],
                        st["stability_rate_pct"],
                    ]
                )
        for st in cumulative["layers"]:
            writer.writerow(
                [
                    "cumulative",
                    cumulative["from"],
                    cumulative["to"],
                    st["layer"],
                    st["total_before"],
                    st["total_after"],
                    st["common"],
                    st["unchanged"],
                    st["changed"],
                    st["added"],
                    st["removed"],
                    st["drift_rate_pct"],
                    st["churn_rate_pct"],
                    st["stability_rate_pct"],
                ]
            )

    print(f"[+] Drift analysis complete ({len(snapshots)} snapshots) -> {out_dir}")
    return 0


def cmd_compare_upstream(args: argparse.Namespace) -> int:
    """CLI handler for `compare-upstream`: check symbol-level parity against upstream a2x output."""
    standalone = load_snapshot(Path(args.standalone))
    upstream = load_snapshot(Path(args.upstream))

    # Treat upstream as the reference ("before") and standalone as the candidate ("after").
    layers = [
        ("module_rva_offsets", upstream.offsets, standalone.offsets),
        ("buttons", upstream.buttons, standalone.buttons),
        ("interfaces", upstream.interfaces, standalone.interfaces),
        ("schema_fields", upstream.schema_fields, standalone.schema_fields),
        ("schema_enums", upstream.schema_enums, standalone.schema_enums),
    ]

    summary_rows: List[Dict[str, Any]] = []
    mismatches_by_layer: Dict[str, List[Dict[str, Any]]] = {}
    missing_by_layer: Dict[str, List[str]] = {}
    extra_by_layer: Dict[str, List[str]] = {}

    for layer_name, up_map, st_map in layers:
        stats, diffs = diff_mapping(layer_name, up_map, st_map)
        up_keys = set(up_map.keys())
        st_keys = set(st_map.keys())
        # common_agreement_pct checks exact equality on shared keys;
        # upstream_exact_recall_pct also penalizes keys present in upstream but missing in standalone.
        agreement_pct = (
            (stats.unchanged / stats.common * 100.0) if stats.common > 0 else 100.0
        )
        recall_pct = (
            (stats.unchanged / len(up_map) * 100.0) if len(up_map) > 0 else 100.0
        )
        summary_rows.append(
            {
                "layer": layer_name,
                "upstream_count": len(up_map),
                "standalone_count": len(st_map),
                "common": stats.common,
                "exact_matches": stats.unchanged,
                "value_mismatches": stats.changed,
                "missing_in_standalone": len(up_keys - st_keys),
                "extra_in_standalone": len(st_keys - up_keys),
                "common_agreement_pct": round(agreement_pct, 4),
                "upstream_exact_recall_pct": round(recall_pct, 4),
            }
        )
        mismatches_by_layer[layer_name] = diffs
        missing_by_layer[layer_name] = sorted(up_keys - st_keys)
        extra_by_layer[layer_name] = sorted(st_keys - up_keys)

    out_dir = Path(args.out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)

    md_lines = [
        "# Standalone C++20 vs Upstream Rust Dumper Parity Report\n",
        f"- **Standalone corpus**: `{standalone.path}` (`{standalone.label}`)",
        f"- **Upstream corpus**: `{upstream.path}` (`{upstream.label}`)\n",
        "| Layer | Upstream | Standalone | Common | Exact Match | Mismatch | Missing | Extra | Agreement (%) | Exact Recall (%) |",
        "|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|",
    ]
    for r in summary_rows:
        md_lines.append(
            f"| `{r['layer']}` | {r['upstream_count']} | {r['standalone_count']} "
            f"| {r['common']} | {r['exact_matches']} | {r['value_mismatches']} "
            f"| {r['missing_in_standalone']} | {r['extra_in_standalone']} "
            f"| {r['common_agreement_pct']:.2f}% | {r['upstream_exact_recall_pct']:.2f}% |"
        )
    (out_dir / "parity_report.md").write_text(
        "\n".join(md_lines) + "\n", encoding="utf-8"
    )
    (out_dir / "parity_summary.json").write_text(
        json.dumps(
            {
                "standalone": standalone.label,
                "upstream": upstream.label,
                "summary": summary_rows,
                "mismatches": mismatches_by_layer,
                "missing_in_standalone": missing_by_layer,
                "extra_in_standalone": extra_by_layer,
            },
            indent=2,
        ),
        encoding="utf-8",
    )

    tex_rows = []
    for r in summary_rows:
        escaped_layer = r["layer"].replace("_", "\\_")
        tex_rows.append(
            f"    \\texttt{{{escaped_layer}}} & {r['upstream_count']} & {r['standalone_count']} "
            f"& {r['exact_matches']} & {r['value_mismatches']} & {r['common_agreement_pct']:.2f}\\% \\\\"
        )
    tex = (
        "\\begin{table}[t]\n"
        "  \\centering\n"
        "  \\caption{Symbol-level parity between \\texttt{cs2-dumper-cpp-standalone} and upstream \\texttt{a2x/cs2-dumper}.}\n"
        "  \\label{tab:upstream-parity}\n"
        "  \\begin{tabular}{lrrrrr}\n"
        "    \\toprule\n"
        "    Layer & Upstream & Standalone & Exact Match & Mismatch & Agreement (\\%) \\\\\n"
        "    \\midrule\n"
        + "\n".join(tex_rows)
        + "\n    \\bottomrule\n"
        "  \\end{tabular}\n"
        "\\end{table}\n"
    )
    (out_dir / "parity_table.tex").write_text(tex, encoding="utf-8")

    print(f"[+] Upstream parity comparison complete -> {out_dir}")
    return 0


def cmd_self_test(_: argparse.Namespace) -> int:
    """Create two synthetic dump directories in a temp dir and verify drift + parity assertions."""
    with tempfile.TemporaryDirectory(prefix="cs2_drift_selftest_") as tmp:
        root = Path(tmp)
        b1 = root / "build_14175"
        b2 = root / "build_14176"
        up = root / "upstream_14176"
        for d in (b1, b2, up):
            d.mkdir(parents=True, exist_ok=True)

        # Build 14175
        (b1 / "info.json").write_text(
            json.dumps({"timestamp": "2026-08-11T02:15:46Z", "build_number": 14175}),
            encoding="utf-8",
        )
        (b1 / "offsets.json").write_text(
            json.dumps(
                {
                    "client.dll": {"dwEntityList": 0x2554050, "dwViewMatrix": 0x23AE550},
                    "engine2.dll": {"dwBuildNumber": 0x60F594},
                }
            ),
            encoding="utf-8",
        )
        (b1 / "buttons.json").write_text(
            json.dumps({"client.dll": {"attack": 0x10}}), encoding="utf-8"
        )
        (b1 / "interfaces.json").write_text(
            json.dumps({"client.dll": {"Source2Client002": 0x1234}}), encoding="utf-8"
        )
        (b1 / "client_dll.json").write_text(
            json.dumps(
                {
                    "client.dll": {
                        "classes": {
                            "C_BaseEntity": {
                                "parent": None,
                                "fields": {"m_iHealth": 0x344, "m_iTeamNum": 0x3E3},
                                "metadata": [],
                            }
                        },
                        "enums": {
                            "ETest": {"alignment": 4, "members": {"Zero": 0, "One": 1}}
                        },
                    }
                }
            ),
            encoding="utf-8",
        )

        # Build 14176 (module RVAs drift; schema members stay equal)
        (b2 / "info.json").write_text(
            json.dumps({"timestamp": "2026-08-13T18:00:00Z", "build_number": 14176}),
            encoding="utf-8",
        )
        (b2 / "offsets.json").write_text(
            json.dumps(
                {
                    "client.dll": {"dwEntityList": 0x2554060, "dwViewMatrix": 0x23AE530},
                    "engine2.dll": {"dwBuildNumber": 0x60F594},
                }
            ),
            encoding="utf-8",
        )
        (b2 / "buttons.json").write_text(
            json.dumps({"client.dll": {"attack": 0x18}}), encoding="utf-8"
        )
        (b2 / "interfaces.json").write_text(
            json.dumps({"client.dll": {"Source2Client002": 0x1234}}), encoding="utf-8"
        )
        (b2 / "client_dll.json").write_text(
            (b1 / "client_dll.json").read_text(encoding="utf-8"), encoding="utf-8"
        )

        # Upstream 14176 (identical to b2)
        for name in ("info.json", "offsets.json", "buttons.json", "interfaces.json", "client_dll.json"):
            (up / name).write_text((b2 / name).read_text(encoding="utf-8"), encoding="utf-8")

        drift_out = root / "out_drift"
        cmd_drift(argparse.Namespace(snapshots=[str(b2), str(b1)], out_dir=str(drift_out)))
        drift_json = _load_json(drift_out / "drift_summary.json")
        layers = {x["layer"]: x for x in drift_json["cumulative"]["layers"]}
        assert layers["module_rva_offsets"]["changed"] == 2
        assert layers["module_rva_offsets"]["unchanged"] == 1
        assert layers["schema_fields"]["changed"] == 0
        assert layers["schema_fields"]["stability_rate_pct"] == 100.0
        assert (drift_out / "drift_table.tex").is_file()
        assert (drift_out / "drift_summary.csv").is_file()

        parity_out = root / "out_parity"
        cmd_compare_upstream(
            argparse.Namespace(
                standalone=str(b2), upstream=str(up), out_dir=str(parity_out)
            )
        )
        parity_json = _load_json(parity_out / "parity_summary.json")
        for row in parity_json["summary"]:
            assert row["common_agreement_pct"] == 100.0
            assert row["value_mismatches"] == 0

    print("[PASS] analyze_version_drift.py self-test passed.")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Quantitative cross-build drift and upstream-parity analysis for CS2 dumps."
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_drift = sub.add_parser(
        "drift",
        help="Analyze drift across 2+ build-labelled CS2 dump directories.",
    )
    p_drift.add_argument(
        "snapshots",
        nargs="+",
        help="Paths to dump output directories containing JSON files.",
    )
    p_drift.add_argument(
        "--out-dir",
        default="drift_results",
        help="Directory to write Markdown, CSV, JSON, and LaTeX outputs.",
    )
    p_drift.set_defaults(func=cmd_drift)

    p_up = sub.add_parser(
        "compare-upstream",
        help="Compare standalone C++20 dumper output against upstream a2x/cs2-dumper output.",
    )
    p_up.add_argument("--standalone", required=True, help="Standalone C++20 dump directory.")
    p_up.add_argument("--upstream", required=True, help="Upstream a2x/cs2-dumper dump directory.")
    p_up.add_argument(
        "--out-dir",
        default="parity_results",
        help="Directory to write parity Markdown, JSON, and LaTeX outputs.",
    )
    p_up.set_defaults(func=cmd_compare_upstream)

    p_test = sub.add_parser("self-test", help="Run built-in verification test.")
    p_test.set_defaults(func=cmd_self_test)

    return parser


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    sys.exit(main())
