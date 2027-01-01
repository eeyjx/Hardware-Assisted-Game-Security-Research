# Runtime Verification Report — 2026-08-12

## Conclusion

An end-to-end verification pass completed on the local 32-bit Pwn Adventure 3 educational client: build identification, 32-bit statically linked runtime artifacts, DLL injection, signature gating, Tick hook, local complete `Player` capture, position reads, reversible teleport, reversible fly, in-thread sprint invocation, and clean unload all passed.

The post-verification state is clean: teleport returned to the original coordinates, movement fields were restored, the `CanJump` patch was removed, sprint override was disabled, the PID-specific shared memory mapping is unavailable, the research DLL was unloaded, and the sprint constant remains `3`.

This report only verifies the local client behaviors listed below. Offensive features, farming/automation, anti-cheat products, anti-cheat bypasses, noclip, or server-side privileges were not implemented or verified.

## 1. Target Identity

```text
Game process:
  PID: 12160
  Image: PwnAdventure3-Win32-Shipping.exe
  Window: PwnAdventure3 (32-bit, PCD3D_SM5)

Launcher process:
  PID: 8684
```

Testing explicitly targeted PID 12160 rather than the launcher. In this session:

```text
GameLogic.dll base: 0x69B10000
GameLogic.dll size: 671744 bytes
```

Target file hashes:

```text
GameLogic.dll
SHA-256  8CAEB44F70A4D5F88C957756F6387B7E1C55C8E72F97E09A5B726E9C784D9570

GameLogic.pdb
SHA-256  41B78B15F205382180745FBCA0FFE2FCEB89E0D12A16D1283F5B240E29F96FEF
```

The DLL CodeView/RSDS GUID and age match this PDB. The `GameLogic.dll.bndb` database inspected in Binary Ninja uses the same symbol set.

Note: PID, module base address, module handle, and `Player` pointer are per-run values affected by restarts and ASLR; file hashes, RVAs, and verified object layouts constitute the persistent evidence for this build.

## 2. Build Artifacts

Verified binaries:

```text
<LOCAL_WORKSPACE>\build\pwnie_external.exe
<LOCAL_WORKSPACE>\build\pwnie_research.dll
```

SHA-256 hashes of the verified binaries:

```text
pwnie_external.exe
D8044FD67F7CDA8E79EFBD7FF62F37D453BA1197D37B71F24D22E7D5637DC9D6

pwnie_research.dll
FE96B54606359DC2EF4BBCF0B6A7B4CA06492EEC8A5B59CE35D3D90A7111A51B
```

Compiler metadata may change artifact hashes on rebuild; these hashes identify the exact binaries exercised during this verification run.

`file` output:

```text
pwnie_external.exe: PE32 executable for MS Windows 4.00 (console), Intel i386, 17 sections
pwnie_research.dll: PE32 executable for MS Windows 4.00 (DLL), Intel i386, 17 sections
```

Research DLL imports:

```text
KERNEL32.dll
msvcrt.dll
USER32.dll
```

No imports from `libgcc_s_dw2-1.dll`, `libstdc++-6.dll`, or `libwinpthread-1.dll` are present, confirming that the MinGW runtime libraries are statically linked as configured. This eliminates the earlier failure mode where the target process could not resolve MinGW runtime DLLs and `LoadLibraryW` returned `NULL`.

Verification commands:

```bash
cd <LOCAL_WORKSPACE>
file build/pwnie_external.exe build/pwnie_research.dll
objdump -p build/pwnie_research.dll | grep 'DLL Name'
```

## 3. Build-Bound Static Evidence

| Target | RVA | Pre-Injection Signature Gate |
|---|---:|---|
| `Actor::GetPosition` | `0x000016F0` | `55 8B EC 8B 49 0C` |
| `Actor::SetPosition` | `0x00001C80` | `55 8B EC 8B 55 08` |
| `Player::GetSprintMultiplier` | `0x00013940` | `D9 05 <base+0x78B34> C3` |
| sprint constant | `0x00078B34` | Original `3.0f / 0x40400000` |
| `Player::IsLocalPlayer` | `0x0004FEF0` | `33 C0 39 81 48 01` |
| `Player::Tick` | `0x00050730` | `55 8B EC 83 E4 C0` |
| `Player::CanJump` | `0x00051680` | `8B 49 9C 85 C9` |

Object layout:

```text
complete Player* + 0x70 = IPlayer*
complete Player* + 0x30 = health
complete Player* + 0x190 = walking speed
complete Player* + 0x194 = jump speed
complete Player* + 0x198 = jump hold time
```

With `GameLogic.dll` loaded at `0x69B10000` in this session, runtime VAs mapped to:

| Target | Session VA |
|---|---:|
| `Actor::GetPosition` | `0x69B116F0` |
| `Actor::SetPosition` | `0x69B11C80` |
| `GetSprintMultiplier` | `0x69B23940` |
| sprint constant | `0x69B88B34` |
| `IsLocalPlayer` | `0x69B5FEF0` |
| `Player::Tick` | `0x69B60730` |
| `Player::CanJump` | `0x69B61680` |

These VAs document this run only; the implementation always computes runtime addresses as `module_base + RVA`.

## 4. Injection and Initialization

The pre-injection state was clean: `pwnie_research.dll` was not loaded in the target process, the PID-specific shared mapping did not exist, and the external console read `3` from the sprint address `0x69B88B34`.

Command:

```text
inject <LOCAL_WORKSPACE>\build\pwnie_research.dll
```

Output:

```text
Injected module handle: 0x68050000
Research DLL initialized. Signature checks passed; Tick and sprint hooks are ready.
```

Initialization checks:

```text
Hook ready: 1
Initialization error: 0
Signatures verified: 1
Tick hook ready: 1
Sprint hook ready: 1
```

Conclusion: all target-build signature gates passed, both MinHook detours were created and enabled, and shared-state protocol v4 became readable.

## 5. Local Player Capture and Telemetry

The Tick hook automatically filtered for the local player without needing a sprint trigger:

```text
Complete local Player*: 0x472C3E30
IPlayer* (derived):      0x472C3EA0
Health address:          0x472C3E60
Health:                  100
```

Baseline position:

```text
X = -53753.8203
Y = -56582.9297
Z = 1110.97229
```

Baseline movement fields:

```text
walking speed  = 200
jump speed     = 420
jump hold time = 0.2
```

Conclusion: complete-object adjustment is accurate, and health, coordinates, and movement fields publish continuously on the local Tick; all floating-point values are finite and match baseline expectations.

## 6. Reversible Teleport Verification

### 6.1 Upward Offset

Command:

```text
teleport-up 100
```

Confirmation:

```text
Teleport request 2 completed on the game thread.
Result = (-53753.8203, -56582.9297, 1210.95898)
teleport_request_id   = 2
teleport_completed_id = 2
teleport_succeeded    = 1
```

The target Z was baseline + 100. The published Z (`1210.95898`) differs slightly due to subsequent normal game Tick/physics updates, while X and Y remained unchanged. The request ID doubles as a seqlock: odd ID `1` indicates producer write-in-progress, and even ID `2` marks a published request. The completion ID is written only after invoking `Actor::SetPosition`, publishing the post-call coordinates, and confirming read-back within ±2 units.

### 6.2 Rollback

Command:

```text
teleport -53753.8203 -56582.9297 1110.97229
```

Confirmation:

```text
Teleport request 4 completed on the game thread.
Immediate Tick result = (-53753.8203, -56582.9297, 1110.85913)
Settled result        = (-53753.8203, -56582.9297, 1110.97595)
teleport_request_id   = 4
teleport_completed_id = 4
teleport_succeeded    = 1
```

Conclusion: both the complete `Player` `this` pointer and the `Vector3*` argument to `Actor::SetPosition` are valid, and transactional mailbox confirmation succeeded. Normal gravity/collision ticks resume after rollback; the settled Z differs from baseline by ~`0.00366`, well within the ±2 unit confirmation tolerance.

## 7. Reversible Fly Verification

### 7.1 Before Enabling

```text
movement = 200 / 420 / 0.2
CanJump patch active = 0
Movement snapshot valid = 0
Fly error = 0
```

### 7.2 Enable

Commands:

```text
fly on
fly status
```

Output:

```text
Fly enabled = 1
movement = 800 / 999 / 99999
CanJump patch active = 1
Movement snapshot valid = 1
Fly update count = 3
Fly error = 0
```

Patch bytes:

```text
before: 8B 49 9C 85 C9
active: B0 01 C3 90 90
```

Conclusion: the original-value snapshot was captured, all three movement fields took effect on the local Tick, and the `CanJump` patch passed write and read-back verification.

### 7.3 Disable and Restore

Commands:

```text
fly off
fly status
```

Output:

```text
Fly enabled = 0
movement = 200 / 420 / 0.2
CanJump patch active = 0
Movement snapshot valid = 0
Fly restore count = 1
Fly error = 0
```

Conclusion: the original movement fields and original 5 bytes were restored and the snapshot cleared. Fly verification covers only the local `CanJump` and movement-parameter paths, not noclip or server acceptance.

## 8. Sprint Verification

Queued call on the Tick thread:

```text
call-internal-sprint
```

Output:

```text
Original Player::GetSprintMultiplier() returned 3
```

This verifies the complete `Player + 0x70 -> IPlayer*` adjustment and the original `__thiscall` invocation path.

Earlier protected-write regression check also passed:

```text
Before: 3  / 0x40400000
Write:  10 / 0x41200000, read-back verified
After:  3  / 0x40400000, restored and read-back verified
```

Direct writes to `.rdata` previously failed with Windows Error 998 (`ERROR_NOACCESS`). The current path temporarily changes page protection, performs the write and read-back check, and restores protection. The final session left the constant at `3`.

## 9. Clean Unload Verification

Command sequence:

```text
hook-sprint off
fly off
shutdown-dll
```

The unload path disables both overrides, waits for/forces fly restoration, disables hooks, waits for active hook call counters to reach zero, removes hooks, uninitializes MinHook, and exits the DLL worker thread.

Post-unload evidence:

```text
status -> Injected DLL state: not available
Target module list -> pwnie_research.dll not present
read-sprint -> 3 / 0x40400000
```

Conclusion: the shared mapping closed, the research module unloaded, no runtime patches remained, and original data values were preserved.

After final lifecycle hardening and rebuild, a smoke test re-verified the binaries: a no-op teleport to the baseline coordinates confirmed request 2; `fly on` applied configured values and the patch; `fly off` restored baseline values and original bytes; clean unload removed the shared state and left sprint at `3`. This smoke test corresponds to the final DLL hash recorded above.

## 10. Failure Criteria

Any of the following conditions constitutes a verification failure and should halt further modification:

- Target DLL/PDB SHA-256 mismatch;
- Output binaries are not PE32 i386;
- Dynamic MinGW runtime DLL imports are present;
- `init_error != 0` or any ready/signature flag is unset;
- Player, health, coordinate, or movement telemetry is invalid or non-finite;
- A teleport request ID does not receive a matching completion ID;
- `CanJump` patch or snapshot flag remains `1` after `fly off`, or baseline fields fail to restore;
- `fly_error != 0`;
- Shared mapping or research DLL persists after shutdown;
- Sprint constant differs from `3`.

If signature errors 20–25 occur, re-run build identification and static analysis rather than disabling signature checks. If fly restore error 6 occurs, stop the experiment and close the game process to discard all in-memory modifications.

## 11. Recovery Points

Source recovery directories:

```text
<LOCAL_WORKSPACE>\backup_before_codex_20260806
<LOCAL_WORKSPACE>\backup_before_tick_runtime_20260812
```

The original `GameLogic.dll` and PDB were not modified. Runtime changes apply only to the active target process and vanish upon unload or process exit.
