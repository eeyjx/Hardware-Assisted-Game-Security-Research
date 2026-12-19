# Empirical Maintenance-Effort Comparison: Upstream `a2x/cs2-dumper` vs. `cs2-dumper-cpp-standalone`

## 1. Architectural & Dependency Baseline

Audited against upstream `a2x/cs2-dumper` (`Cargo.toml` v0.1.3, inspected at commit `1ad41d1`, December 2026) and `cs2-dumper-cpp-standalone` (`CMakeLists.txt` v1.0.1):

| Dimension | Upstream `a2x/cs2-dumper` (Rust) | Standalone `cs2-dumper-cpp-standalone` (C++20) |
| :--- | :--- | :--- |
| Memory acquisition layer | `memflow` + `memflow-native` (external git dependency) | Native Win32 `Toolhelp` + `ReadProcessMemory` (read-only) |
| PE & pattern analysis | `pelite` external crate | Internal in-memory PE parser & rel32/imm pattern scanner |
| Direct third-party dependencies | **12 crates** (`anyhow`, `clap`, `chrono`, `heck`, `log`, `memflow`, `memflow-native`, `pelite`, `phf`, `serde`, `serde_json`, `simplelog`) | **0** (C++20 standard library + Win32 API only) |
| Instruction signature storage | Hardcoded in `src/analysis/offsets.rs` & `src/analysis/schemas.rs` | External `signatures.cfg` (hot-loaded, multi-candidate precedence) |
| Source 2 ABI layout storage | Hardcoded structs in `src/source2/schema_system/*.rs` | External `layout.cfg` (key-value overrides, hot-loaded) |
| SchemaSystem discovery | Pattern scan in `schemasystem.dll` | `CreateInterface("SchemaSystem_001")` primary, pattern fallback |
| Default generated formats | 5 (`cs`, `hpp`, `json`, `rs`, `zig`) | 2 (`hpp`, `json`) — restrict both to `-f hpp,json` when benchmarking |

---

## 2. Historical Game-Update Maintenance Audit (Jan–Nov 2026)

We audited all source-code commits in `a2x/cs2-dumper` between **January 2026 and November 2026** that repaired signature drift, added/refined offset patterns, or updated Source 2 schema struct layouts in response to CS2 updates (excluding pure output-refresh commits and unrelated feature/toolchain commits such as `56ca942` Zig backend and `518b1fb` Rust feature flag cleanup):

| Commit | Date | Update Category | Upstream Files Modified | Upstream Diff (`+`/`-`) | Upstream Rebuild? | Equivalent Action in `cs2-dumper-cpp-standalone` | Standalone Rebuild? |
| :--- | :--- | :--- | :--- | :---: | :---: | :--- | :---: |
| `249cd0b` | 2026-01-21 | Pattern drift (5 offsets + schema sig) | `offsets.rs`, `schemas.rs` (2) | `+6 / -6` | **Yes** | Edit 6 lines in `signatures.cfg` | **No** |
| `f9da77d` | 2026-01-21 | Schema layout padding + schema sig | `schemas.rs`, `schema_system.rs`, `schema_system_type_scope.rs` (3) | `+7 / -7` | **Yes** | Edit 3 keys in `layout.cfg` + 1 line in `signatures.cfg` | **No** |
| `06af096` | 2026-01-22 | Pattern drift (`dwNetworkGameClient`) | `offsets.rs` (1) | `+1 / -1` | **Yes** | Edit 1 line in `signatures.cfg` | **No** |
| `1eafd9b` | 2026-04-20 | Struct layout shift (`SchemaClassInfoData` `+0x8`) | `schema_class_info_data.rs` (1) | `+17 / -16` | **Yes** | Edit 6 keys in `layout.cfg` (`class.module_name`..`class.metadata`) | **No** |
| `03d756a` | 2026-04-20 | Pattern drift (`dwGameRules`) | `offsets.rs` (1) | `+1 / -1` | **Yes** | Edit 1 line in `signatures.cfg` | **No** |
| `8db544c` | 2026-04-21 | Pattern drift (`dwGameRules`) | `offsets.rs` (1) | `+1 / -1` | **Yes** | Edit 1 line in `signatures.cfg` | **No** |
| `6dbc0b2` | 2026-10-26 | New pattern root (`dwServerConfirmedReservation`) | `offsets.rs` (1) | `+1 / -0` | **Yes** | Append 1 line in `signatures.cfg` | **No** |
| `ff017bc` | 2026-10-26 | Pattern hardening (`dwServerConfirmedReservation`) | `offsets.rs` (1) | `+1 / -1` | **Yes** | Edit 1 line in `signatures.cfg` | **No** |
| `82ddf8b` | 2026-10-30 | Pattern refinement (`dwServerConfirmedReservation`) | `offsets.rs` (1) | `+1 / -1` | **Yes** | Edit 1 line in `signatures.cfg` | **No** |
| `e4c95bd` | 2026-11-18 | Pattern drift (`dwSensitivity`, `dwPlantedC4`, `dwSoundSystem_engineViewData`) | `offsets.rs` (1) | `+3 / -3` | **Yes** | Edit 3 lines in `signatures.cfg` | **No** |
| `ae7d62a` | 2026-11-20 | Pattern drift (`dwSensitivity`) | `offsets.rs` (1) | `+1 / -1` | **Yes** | Edit 1 line in `signatures.cfg` | **No** |
| **Total (11 commits)** | **Jan–Nov 2026** | **9 pattern, 1 layout, 1 mixed** | **14 file edits** | **`+40 / -38` (78 lines)** | **11/11 (100%)** | **26 config lines (0 C++ edits)** | **0/11 (0%)** |

### Claim Boundary (Honest Limitation for the Paper)
- All 11 audited CS2 game-update maintenance events during Jan–Nov 2026 fell into **pattern drift** or **Source 2 structure-offset displacement**, which are externalized into `signatures.cfg` and `layout.cfg` in `cs2-dumper-cpp-standalone` and therefore require **zero C++ source edits and zero recompilation**.
- **Residual boundary**: Structural redesigns outside data-driven layout tables—such as removing `CreateInterface`, changing `CUtlTSHash` container hashing/traversal algorithms, or altering manual consumer container strides (`game_layout.hpp`)—still require source-code revision and recompilation in both tools.

---

## 3. Ready-to-Paste LaTeX Summary Table

```latex
\begin{table}[t]
  \centering
  \caption{Retrospective maintenance audit across 11 CS2 game-update repair commits in upstream \texttt{a2x/cs2-dumper} (Jan--Nov 2026).}
  \label{tab:maintenance-audit}
  \begin{tabular}{lrr}
    \toprule
    Maintenance Metric (Jan--Nov 2026, $N=11$ update commits) & Upstream Rust (\texttt{a2x}) & Standalone C++20 \\
    \midrule
    Source-Code Commits Requiring Edits & 11 / 11 (100\%) & 0 / 11 (0\%) \\
    Commits Requiring Binary Rebuild & 11 / 11 (100\%) & 0 / 11 (0\%) \\
    Config-Only Hot-Updates (\texttt{.cfg}) & 0 / 11 (0\%) & 11 / 11 (100\%) \\
    Total Source File Modifications & 14 files (\texttt{+40/-38} LOC) & 0 C++ files (26 \texttt{.cfg} lines) \\
    ABI / Container Redesign Boundary & Source edit + rebuild & Source edit + rebuild \\
    \bottomrule
  \end{tabular}
\end{table}
```

---

## 4. Note for December 2026 Live Testing (`build >= 14201`)

Because `projects/cs2-dumper-cpp-standalone/config/signatures.cfg` currently contains the August 2026 candidates, notice that commits `e4c95bd` and `ae7d62a` updated three patterns (`dwPlantedC4`, `dwSensitivity`, `dwSoundSystem_engineViewData`) in November 2026:

```text
client.dll|dwPlantedC4|rva|none|488b05${'} 4532c0 4885c0 74? 443880
client.dll|dwSensitivity|rva|none|488d0d${[8]'} 0f57c9 0f28f0 f30f2ad7 f30f2acd f30f5ed1
soundsystem.dll|dwSoundSystem_engineViewData|imm|none|0f1007 0f1147u1 0f104f10 0f114f? 0f104720 0f1187[4]
```

This actually gives you a **live empirical validation case study** for the paper:
1. Run the compiled `cs2-dumper.exe` with the August `signatures.cfg` on current CS2 to observe which roots fail visibly (fail-soft behavior);
2. Prepend the 3 updated lines into `signatures.cfg` **without recompiling `cs2-dumper.exe`**;
3. Re-run `cs2-dumper.exe` and `benchmark_dumpers.py` to demonstrate live config-only recovery and 100% symbol parity!
