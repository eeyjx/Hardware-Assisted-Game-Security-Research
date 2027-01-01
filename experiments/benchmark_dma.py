#!/usr/bin/env python3
"""
Read-only FPGA PCIe DMA hardware evaluation & IOMMU A/B verification harness.

Designed for controlled, offline defensive anti-cheat research using the
official open-source MemProcFS / LeechCore Python bindings (https://github.com/ufrisk/MemProcFS).
Strictly READ-ONLY: issues zero memory writes, zero PCIe config-space spoofing,
and zero input injection.

Subcommands:
  1. iommu-probe  : 5-stage diagnostic funnel verifying whether FPGA transport
                    attaches and whether IOMMU / VT-d blocks physical/virtual reads.
  2. compare-ab   : Compare an IOMMU-OFF probe JSON against an IOMMU-ON probe JSON
                    and emit Markdown + LaTeX tables.
  3. bench        : N-round (default N=30) hardware transport repeatability benchmark:
                    sequential physical throughput (4 KiB..4 MiB), single vs.
                    scatter-gather latency, physical vs. V2P virtual latency, and
                    resident/paged-out page observability.
  4. snapshot-rpm : Capture a read-only local Win32 ReadProcessMemory semantic snapshot
                    on the target host (for cross-transport consistency validation).
  5. snapshot-dma : Capture the matching read-only PCIe DMA / physical-image snapshot.
  6. compare-rpm  : Verify byte/pointer/semantic agreement between RPM and DMA/V2P snapshots.
  7. v2p-audit    : Execute explicit raw-physical x86-64 4-level page-table walks
                    (CR3 -> PML4 -> PDPT -> PD -> PT -> PA) and full-module page-residency
                    census on a real physical memory image (.raw) or live pmem/fpga device.
  8. self-test    : Deterministic offline self-test using a mock backend (no FPGA needed).

Python 3.9+ compatible (no f-string backslashes; stdlib-only for self-test & compare-*).
For live FPGA subcommands (iommu-probe, bench, snapshot-dma), install:
  pip install memprocfs
"""

from __future__ import annotations

import argparse
import csv
import ctypes
import ctypes.wintypes as wintypes
import hashlib
import json
import math
import os
import platform
import statistics
import struct
import sys
import tempfile
import time
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

# Statistical helpers (stdlib only)
def utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def percentile(values: Sequence[float], pct: float) -> float:
    """Compute linear-interpolated percentile (0..100) without requiring numpy."""
    if not values:
        return 0.0
    ordered = sorted(values)
    if len(ordered) == 1:
        return float(ordered[0])
    rank = (pct / 100.0) * (len(ordered) - 1)
    lo = int(math.floor(rank))
    hi = int(math.ceil(rank))
    if lo == hi:
        return float(ordered[lo])
    frac = rank - lo
    return float(ordered[lo] + (ordered[hi] - ordered[lo]) * frac)


def summarize_samples(values: Sequence[float]) -> Dict[str, float]:
    if not values:
        return {
            "n": 0,
            "mean": 0.0,
            "sd": 0.0,
            "min": 0.0,
            "p50": 0.0,
            "p95": 0.0,
            "p99": 0.0,
            "max": 0.0,
        }
    vals = [float(v) for v in values]
    return {
        "n": len(vals),
        "mean": statistics.mean(vals),
        "sd": statistics.stdev(vals) if len(vals) >= 2 else 0.0,
        "min": min(vals),
        "p50": percentile(vals, 50.0),
        "p95": percentile(vals, 95.0),
        "p99": percentile(vals, 99.0),
        "max": max(vals),
    }


def is_all_zero_or_ff(buf: bytes) -> bool:
    """Return True if a buffer is empty, all-0x00, or all-0xFF (typical IOMMU-blocked / unmapped DMA read)."""
    if not buf:
        return True
    first = buf[0]
    if first not in (0x00, 0xFF):
        return False
    return all(b == first for b in buf)


def load_offsets_json(offsets_path: Optional[Path]) -> Dict[str, Dict[str, int]]:
    if not offsets_path:
        return {}
    raw = json.loads(offsets_path.read_text(encoding="utf-8"))
    out: Dict[str, Dict[str, int]] = {}
    if isinstance(raw, dict):
        for mod, mapping in raw.items():
            if isinstance(mapping, dict):
                out[mod] = {
                    k: int(v) for k, v in mapping.items() if isinstance(v, int) and not isinstance(v, bool)
                }
    return out

# Backend abstraction (Live MemProcFS/LeechCore vs. Mock for self-test)
class DmaBackend:
    """Minimal strictly read-only interface for FPGA DMA benchmarking."""

    def open(self, device: str, extra_args: Sequence[str] = ()) -> Dict[str, Any]:
        raise NotImplementedError

    def close(self) -> None:
        raise NotImplementedError

    def phys_memmap(self) -> List[Tuple[int, int]]:
        """Returns list of (start_pa, size_bytes) valid physical RAM ranges."""
        raise NotImplementedError

    def read_phys(self, pa: int, size: int, nocache: bool = True) -> bytes:
        raise NotImplementedError

    def find_process(self, name: str) -> Optional[Dict[str, Any]]:
        """Returns dict(pid, name, dtb, state) or None."""
        raise NotImplementedError

    def find_module(self, pid: int, module_name: str) -> Optional[Dict[str, Any]]:
        """Returns dict(name, base, size) or None."""
        raise NotImplementedError

    def read_virt(self, pid: int, va: int, size: int, nocache: bool = True) -> bytes:
        raise NotImplementedError

    def scatter_read_virt(
        self, pid: int, requests: Sequence[Tuple[int, int]], nocache: bool = True
    ) -> List[bytes]:
        raise NotImplementedError


class MemProcFsBackend(DmaBackend):
    """Live strictly read-only backend backed by official MemProcFS / LeechCore."""

    def __init__(self) -> None:
        self._mpf: Any = None
        self._vmm: Any = None
        self._lc: Any = None

    def open(self, device: str, extra_args: Sequence[str] = ()) -> Dict[str, Any]:
        try:
            import memprocfs  # type: ignore
        except ImportError as exc:
            raise RuntimeError(
                "Python package 'memprocfs' is not installed. Run: pip install memprocfs"
            ) from exc

        self._mpf = memprocfs
        info: Dict[str, Any] = {
            "backend": "memprocfs",
            "device_arg": device,
            "fpga_transport_attached": False,
            "vmm_initialized": False,
            "fpga_id": None,
            "fpga_version": None,
            "os_version": None,
            "error": None,
        }

        # Stage A: Try full Vmm initialization first.
        args = ["-device", device] + list(extra_args)
        try:
            self._vmm = memprocfs.Vmm(args)
            info["vmm_initialized"] = True
            info["fpga_transport_attached"] = True
            info["fpga_id"] = self._try_get_config("OPT_DEVICE_FPGA_ID")
            maj = self._try_get_config("OPT_DEVICE_FPGA_VERSION_MAJOR")
            min_v = self._try_get_config("OPT_DEVICE_FPGA_VERSION_MINOR")
            if maj is not None and min_v is not None:
                info["fpga_version"] = f"{maj}.{min_v}"
            os_maj = self._try_get_config("OPT_CORE_VERSION_MAJOR")
            os_min = self._try_get_config("OPT_CORE_VERSION_MINOR")
            os_bld = self._try_get_config("OPT_CORE_VERSION_BUILD")
            if os_maj is not None:
                info["os_version"] = f"{os_maj}.{os_min}.{os_bld}"
            return info
        except Exception as vmm_exc:
            info["error"] = f"Vmm init failed: {vmm_exc}"

        # Stage B: If Vmm failed (expected when IOMMU / VT-d blocks DRAM reads),
        # probe raw LeechCore transport directly to distinguish "IOMMU blocked DRAM"
        # from "USB/FPGA cable disconnected".
        try:
            import leechcorepyc  # type: ignore

            self._lc = leechcorepyc.LeechCore(device)
            info["fpga_transport_attached"] = True
            try:
                fid = self._lc.get_option(leechcorepyc.LC_OPT_FPGA_FPGA_ID)
                fmaj = self._lc.get_option(leechcorepyc.LC_OPT_FPGA_VERSION_MAJOR)
                fmin = self._lc.get_option(leechcorepyc.LC_OPT_FPGA_VERSION_MINOR)
                info["fpga_id"] = fid
                info["fpga_version"] = f"{fmaj}.{fmin}"
            except Exception:
                pass
        except Exception as lc_exc:
            info["error"] = f"{info['error']}; LeechCore raw probe failed: {lc_exc}"
        return info

    def _try_get_config(self, opt_name: str) -> Optional[int]:
        if not self._vmm or not self._mpf:
            return None
        opt = getattr(self._mpf, opt_name, None)
        if opt is None:
            return None
        try:
            return int(self._vmm.get_config(opt))
        except Exception:
            return None

    def close(self) -> None:
        if self._vmm is not None:
            try:
                self._vmm.close()
            except Exception:
                pass
            self._vmm = None
        if self._lc is not None:
            try:
                self._lc.close()
            except Exception:
                pass
            self._lc = None

    def phys_memmap(self) -> List[Tuple[int, int]]:
        if self._vmm is None:
            return []
        try:
            entries = self._vmm.maps.memmap()
        except Exception:
            return []
        ranges: List[Tuple[int, int]] = []
        for e in entries:
            if isinstance(e, dict):
                pa = int(e.get("pa", e.get("base", 0)))
                cb = int(e.get("cb", e.get("size", 0)))
            else:
                pa = int(getattr(e, "pa", getattr(e, "base", 0)))
                cb = int(getattr(e, "cb", getattr(e, "size", 0)))
            if cb > 0:
                ranges.append((pa, cb))
        return ranges

    def read_phys(self, pa: int, size: int, nocache: bool = True) -> bytes:
        """Read `size` bytes from physical address `pa`.

        When `nocache=True`, passes FLAG_NOCACHE | FLAG_NOCACHEPUT so MemProcFS
        issues real bus/file reads instead of serving stale cached pages.
        """
        flags = 0
        if nocache and self._mpf is not None:
            flags |= getattr(self._mpf, "FLAG_NOCACHE", 0)
            flags |= getattr(self._mpf, "FLAG_NOCACHEPUT", 0)
        if self._vmm is not None:
            try:
                return bytes(self._vmm.memory.read(pa, size, flags))
            except TypeError:
                return bytes(self._vmm.memory.read(pa, size))
            except Exception:
                return b""
        if self._lc is not None:
            try:
                return bytes(self._lc.read(pa, size))
            except Exception:
                return b""
        return b""

    def find_process(self, name: str) -> Optional[Dict[str, Any]]:
        if self._vmm is None:
            return None
        try:
            proc = self._vmm.process(name)
            return {
                "pid": int(proc.pid),
                "name": str(getattr(proc, "name", name)),
                "dtb": int(getattr(proc, "dtb", 0)),
                "state": int(getattr(proc, "state", 0)),
            }
        except Exception:
            return None

    def find_module(self, pid: int, module_name: str) -> Optional[Dict[str, Any]]:
        if self._vmm is None:
            return None
        try:
            proc = self._vmm.process(pid)
            mod = proc.module(module_name)
            return {
                "name": str(getattr(mod, "name", module_name)),
                "base": int(mod.base),
                "size": int(getattr(mod, "image_size", getattr(mod, "size", 0))),
            }
        except Exception:
            return None

    def read_virt(self, pid: int, va: int, size: int, nocache: bool = True) -> bytes:
        if self._vmm is None:
            return b""
        flags = 0
        if nocache and self._mpf is not None:
            flags |= getattr(self._mpf, "FLAG_NOCACHE", 0)
            flags |= getattr(self._mpf, "FLAG_NOCACHEPUT", 0)
        try:
            proc = self._vmm.process(pid)
            try:
                return bytes(proc.memory.read(va, size, flags))
            except TypeError:
                return bytes(proc.memory.read(va, size))
        except Exception:
            return b""

    def scatter_read_virt(
        self, pid: int, requests: Sequence[Tuple[int, int]], nocache: bool = True
    ) -> List[bytes]:
        """Batch multiple `(va, size)` reads into one MemProcFS scatter-gather transaction.

        Preparing all reads first and executing once amortizes USB3/PCIe TLP round-trip
        overhead across the entire batch.
        """
        if self._vmm is None:
            return [b"" for _ in requests]
        flags = 0
        if nocache and self._mpf is not None:
            flags |= getattr(self._mpf, "FLAG_NOCACHE", 0)
            flags |= getattr(self._mpf, "FLAG_NOCACHEPUT", 0)
        proc = self._vmm.process(pid)
        scatter = None
        try:
            try:
                scatter = proc.memory.scatter_initialize(flags)
            except TypeError:
                scatter = proc.memory.scatter_initialize()
            for va, size in requests:
                scatter.prepare(va, size)
            scatter.execute()
            out: List[bytes] = []
            for va, size in requests:
                try:
                    data = scatter.read(va, size)
                    out.append(bytes(data) if data else b"")
                except Exception:
                    out.append(b"")
            return out
        finally:
            if scatter is not None:
                try:
                    scatter.close()
                except Exception:
                    pass


class MockDmaBackend(DmaBackend):
    """Deterministic mock backend for CI self-test (simulates IOMMU OFF vs ON + real 4-level x86-64 PTs)."""

    def __init__(self, iommu_enabled: bool = False) -> None:
        self.iommu_enabled = iommu_enabled
        self._opened = False
        self._client_base = 0x7FF610000000
        self._engine_base = 0x7FF620000000
        self._cr3 = 0x00100000
        # Minimal valid PE header (MZ + e_lfanew=0x80 + PE\0\0)
        pe = bytearray(4096)
        pe[0:2] = b"MZ"
        struct.pack_into("<I", pe, 0x3C, 0x80)
        pe[0x80:0x84] = b"PE\x00\x00"
        for i in range(0x100, 4096):
            pe[i] = (i * 37 + 13) & 0xFF
        self._pe_page = bytes(pe)

        # Build an in-memory 4-level x86-64 paging hierarchy in mock physical RAM.
        self._phys_pages: Dict[int, bytearray] = {}
        self._build_mock_page_tables()

    def _ensure_page(self, pa: int) -> bytearray:
        aligned = pa & ~0xFFF
        if aligned not in self._phys_pages:
            self._phys_pages[aligned] = bytearray(4096)
        return self._phys_pages[aligned]

    def _map_mock_4k(self, va: int, pa: int, flags: int = 0x07) -> None:
        """Populate mock 4-level x86-64 page tables (PML4 -> PDPT -> PD -> PT) for one 4 KiB page.

        Default `flags = 0x07` sets Present (bit 0) | Read/Write (bit 1) | User (bit 2).
        """
        pml4_i = (va >> 39) & 0x1FF
        pdpt_i = (va >> 30) & 0x1FF
        pd_i = (va >> 21) & 0x1FF
        pt_i = (va >> 12) & 0x1FF

        pml4_pa = self._cr3
        pdpt_pa = 0x00110000
        pd_pa = 0x00120000 + (pdpt_i & 0xF) * 0x1000
        pt_pa = 0x00200000 + ((pd_i & 0x3F) * 0x1000)

        struct.pack_into("<Q", self._ensure_page(pml4_pa), pml4_i * 8, pdpt_pa | 0x07)
        struct.pack_into("<Q", self._ensure_page(pdpt_pa), pdpt_i * 8, pd_pa | 0x07)
        struct.pack_into("<Q", self._ensure_page(pd_pa), pd_i * 8, pt_pa | 0x07)
        struct.pack_into("<Q", self._ensure_page(pt_pa), pt_i * 8, (pa & ~0xFFF) | flags)

    def _build_mock_page_tables(self) -> None:
        """Populate mock physical pages and page tables for client.dll and engine2.dll.

        Leaves every 4th page of client.dll unmapped (24 resident, 8 non-resident) to test
        the residency census, and marks data pages NX (bit 63 = 1 -> 0x8000000000000007).
        """
        # Map client.dll base + 24 pages (leaving 8 pages non-resident to test census)
        for p in range(32):
            if p % 4 == 3:
                continue
            va = self._client_base + p * 4096
            pa = 0x01000000 + p * 4096
            self._map_mock_4k(va, pa, flags=0x05 if p == 0 else 0x07)
            if p == 0:
                self._phys_pages[pa] = bytearray(self._pe_page)
        # Map client.dll critical roots
        el_va = self._client_base + 0x24A80C8
        el_pa = 0x02000000
        self._map_mock_4k(el_va, el_pa, flags=0x8000000000000007)
        struct.pack_into("<Q", self._ensure_page(el_pa), el_va & 0xFFF, 0x0000023456780000)

        lc_va = self._client_base + 0x22ED0E8
        lc_pa = 0x02001000
        self._map_mock_4k(lc_va, lc_pa, flags=0x8000000000000007)
        struct.pack_into("<Q", self._ensure_page(lc_pa), lc_va & 0xFFF, 0x0000023456791000)

        # Map engine2.dll base + dwBuildNumber
        eng_pa = 0x03000000
        self._map_mock_4k(self._engine_base, eng_pa, flags=0x05)
        self._phys_pages[eng_pa] = bytearray(self._pe_page)
        bn_va = self._engine_base + 0x5F4120
        bn_pa = 0x03005000
        self._map_mock_4k(bn_va, bn_pa, flags=0x8000000000000007)
        struct.pack_into("<I", self._ensure_page(bn_pa), bn_va & 0xFFF, 14202)

    def open(self, device: str, extra_args: Sequence[str] = ()) -> Dict[str, Any]:
        self._opened = True
        if self.iommu_enabled:
            return {
                "backend": "mock",
                "device_arg": device,
                "fpga_transport_attached": True,
                "vmm_initialized": False,
                "fpga_id": 15,
                "fpga_version": "4.14",
                "os_version": None,
                "error": "Vmm init failed: unable to locate Windows kernel DTB (IOMMU DMAR blocked)",
            }
        return {
            "backend": "mock",
            "device_arg": device,
            "fpga_transport_attached": True,
            "vmm_initialized": True,
            "fpga_id": 15,
            "fpga_version": "4.14",
            "os_version": "10.0.19045",
            "error": None,
        }

    def close(self) -> None:
        self._opened = False

    def phys_memmap(self) -> List[Tuple[int, int]]:
        if self.iommu_enabled:
            return []
        return [(0x00100000, 128 * 1024 * 1024), (0x100000000, 16 * 1024 * 1024 * 1024)]

    def read_phys(self, pa: int, size: int, nocache: bool = True) -> bytes:
        if self.iommu_enabled:
            return b"\xff" * size
        aligned = pa & ~0xFFF
        off = pa & 0xFFF
        if aligned in self._phys_pages and off + size <= 4096:
            return bytes(self._phys_pages[aligned][off : off + size])
        # Fast deterministic non-zero pattern for unmapped mock phys ranges
        block = (b"\x5a\xa5\x13\x37" * ((size // 4) + 1))[:size]
        return block

    def find_process(self, name: str) -> Optional[Dict[str, Any]]:
        if self.iommu_enabled:
            return None
        if name.lower() in ("cs2.exe", "notepad.exe", "explorer.exe"):
            return {"pid": 14202, "name": name, "dtb": self._cr3, "state": 0}
        return None

    def find_module(self, pid: int, module_name: str) -> Optional[Dict[str, Any]]:
        if self.iommu_enabled or pid != 14202:
            return None
        low = module_name.lower()
        if low == "client.dll":
            return {"name": "client.dll", "base": self._client_base, "size": 32 * 4096}
        if low == "engine2.dll":
            return {"name": "engine2.dll", "base": self._engine_base, "size": 16 * 4096}
        return {"name": module_name, "base": 0x7FF630000000, "size": 0x0100000}

    def read_virt(self, pid: int, va: int, size: int, nocache: bool = True) -> bytes:
        if self.iommu_enabled or pid != 14202:
            return b""
        if va == self._client_base or va == self._engine_base:
            return self._pe_page[:size]
        if va == self._engine_base + 0x5F4120:
            return struct.pack("<I", 14202)[:size]
        if va == self._client_base + 0x24A80C8:
            return struct.pack("<Q", 0x0000023456780000)[:size]
        if va == self._client_base + 0x22ED0E8:
            return struct.pack("<Q", 0x0000023456791000)[:size]
        # Simulate ~3% paged-out pages on high page indices for realism
        if ((va >> 12) & 0x1F) == 0x1F:
            return b""
        return (b"\x42\x19\x77\x01" * ((size // 4) + 1))[:size]

    def scatter_read_virt(
        self, pid: int, requests: Sequence[Tuple[int, int]], nocache: bool = True
    ) -> List[bytes]:
        return [self.read_virt(pid, va, sz, nocache=nocache) for va, sz in requests]

# Experiment 1: Same-Host IOMMU / VT-d A/B Probe
def is_valid_pe_header(buf: bytes) -> bool:
    """Verify DOS 'MZ' magic and, if within buffer bounds, the 'PE\\0\\0' NT signature at e_lfanew."""
    if len(buf) < 0x40 or buf[0:2] != b"MZ":
        return False
    e_lfanew = struct.unpack_from("<I", buf, 0x3C)[0]
    if e_lfanew + 4 <= len(buf):
        return buf[e_lfanew : e_lfanew + 4] == b"PE\x00\x00"
    return True


def run_iommu_probe(
    backend: DmaBackend,
    device: str,
    condition: str,
    host_label: str,
    process_name: str,
    module_name: str,
    phys_probes: int,
    offsets_map: Dict[str, Dict[str, int]],
    host_posture_path: Optional[Path] = None,
) -> Dict[str, Any]:
    """Run the 5-stage IOMMU A/B diagnostic funnel on the given backend.

    Stages evaluated in order:
      1. FPGA/USB transport attaches (`open_info.fpga_transport_attached`).
      2. Raw physical 4 KiB reads return non-trivial (not all-0x00 / all-0xFF) data.
      3. MemProcFS resolves Windows kernel DTB and physical memory map.
      4. Target process & module resolve via V2P and yield a valid PE header.
      5. Optional CS2 semantic roots (`dwBuildNumber`, `dwEntityList`, `dwLocalPlayerController`)
         fall inside plausible build/user-space pointer ranges.
    """
    t0 = time.perf_counter()
    open_info = backend.open(device)
    init_ms = (time.perf_counter() - t0) * 1000.0

    result: Dict[str, Any] = {
        "schema_version": 1,
        "timestamp_utc": utc_now_iso(),
        "condition": condition,
        "host_label": host_label,
        "target_process": process_name,
        "target_module": module_name,
        "init_wall_ms": round(init_ms, 3),
        "open_info": open_info,
        "stages": {
            "stage1_fpga_attached": bool(open_info.get("fpga_transport_attached")),
            "stage2_phys_read_non_trivial": False,
            "stage3_kernel_vmm_ready": bool(open_info.get("vmm_initialized")),
            "stage4_process_v2p_pe_valid": False,
            "stage5_semantic_roots_plausible": None,
        },
        "phys_probe": {},
        "process_probe": {},
        "semantic_probe": {},
        "host_posture": None,
    }

    if host_posture_path and host_posture_path.is_file():
        try:
            result["host_posture"] = json.loads(host_posture_path.read_text(encoding="utf-8-sig"))
        except Exception as exc:
            result["host_posture"] = {"error": f"Failed to load posture file: {exc}"}

    try:
        memmap = backend.phys_memmap()
        total_phys_bytes = sum(sz for _, sz in memmap)

        # Stage 2: Sample `phys_probes` 4 KiB pages across physical RAM.
        # Under IOMMU/VT-d blocking, PCIe memory reads typically return all-0xFF or all-0x00
        # or short reads (< 4096 B), so non-trivial page count separates blocked vs readable DRAM.
        probe_addrs: List[int] = []
        if memmap:
            for base, sz in memmap:
                if sz >= 0x100000:
                    step = max(0x1000, (sz // max(phys_probes, 1)) & ~0xFFF)
                    for k in range(phys_probes):
                        pa = base + k * min(step, 0x100000)
                        if pa + 0x1000 <= base + sz:
                            probe_addrs.append(pa)
                        if len(probe_addrs) >= phys_probes:
                            break
                if len(probe_addrs) >= phys_probes:
                    break
        if not probe_addrs:
            probe_addrs = [0x100000 + i * 0x10000 for i in range(phys_probes)]

        non_trivial = 0
        all_zero_ff = 0
        failed = 0
        probe_lat_ms: List[float] = []
        for pa in probe_addrs:
            tp0 = time.perf_counter()
            data = backend.read_phys(pa, 4096, nocache=True)
            probe_lat_ms.append((time.perf_counter() - tp0) * 1000.0)
            if len(data) < 4096:
                failed += 1
            elif is_all_zero_or_ff(data):
                all_zero_ff += 1
            else:
                non_trivial += 1

        result["phys_probe"] = {
            "memmap_regions": len(memmap),
            "memmap_total_gib": round(total_phys_bytes / (1024.0 ** 3), 3),
            "pages_probed": len(probe_addrs),
            "pages_non_trivial": non_trivial,
            "pages_all_zero_or_ff": all_zero_ff,
            "pages_read_failed": failed,
            "valid_read_rate_pct": round((non_trivial / max(len(probe_addrs), 1)) * 100.0, 2),
            "latency_ms": summarize_samples(probe_lat_ms),
        }
        result["stages"]["stage2_phys_read_non_trivial"] = non_trivial > 0

        # Stage 4: Process + Module + V2P PE header verification
        proc = backend.find_process(process_name)
        if proc:
            mod = backend.find_module(proc["pid"], module_name)
            pe_valid = False
            pe_sha256 = None
            pe_lat_ms = None
            if mod and mod["base"] > 0:
                tv0 = time.perf_counter()
                pe_buf = backend.read_virt(proc["pid"], mod["base"], 4096, nocache=True)
                pe_lat_ms = round((time.perf_counter() - tv0) * 1000.0, 4)
                pe_valid = is_valid_pe_header(pe_buf)
                if pe_buf:
                    pe_sha256 = hashlib.sha256(pe_buf[:64]).hexdigest()
            result["process_probe"] = {
                "found": True,
                "pid": proc["pid"],
                "dtb_hex": hex(proc["dtb"]),
                "module_found": mod is not None,
                "module_base_hex": hex(mod["base"]) if mod else None,
                "module_size": mod["size"] if mod else None,
                "pe_header_valid": pe_valid,
                "pe_first64_sha256": pe_sha256,
                "pe_read_ms": pe_lat_ms,
            }
            result["stages"]["stage4_process_v2p_pe_valid"] = pe_valid

            # Stage 5 (optional): Verify known CS2 semantic offsets fall in sane value ranges
            # (build number in [13000..20000], canonical x64 user-space pointers in [0x10000..0x7FFFFFFFFFFF]).
            if offsets_map and pe_valid:
                sem: Dict[str, Any] = {}
                checks_passed = 0
                checks_total = 0
                engine_off = offsets_map.get("engine2.dll", {})
                if "dwBuildNumber" in engine_off:
                    checks_total += 1
                    eng_mod = backend.find_module(proc["pid"], "engine2.dll")
                    if eng_mod:
                        raw_b = backend.read_virt(
                            proc["pid"], eng_mod["base"] + engine_off["dwBuildNumber"], 4, nocache=True
                        )
                        if len(raw_b) == 4:
                            bld = struct.unpack("<I", raw_b)[0]
                            sem["dwBuildNumber"] = bld
                            if 13000 <= bld <= 20000:
                                checks_passed += 1
                client_off = offsets_map.get("client.dll", {})
                for root_name in ("dwEntityList", "dwLocalPlayerController"):
                    if root_name in client_off and mod:
                        checks_total += 1
                        raw_p = backend.read_virt(
                            proc["pid"], mod["base"] + client_off[root_name], 8, nocache=True
                        )
                        if len(raw_p) == 8:
                            ptr = struct.unpack("<Q", raw_p)[0]
                            sem[root_name] = hex(ptr)
                            if 0x10000 <= ptr <= 0x00007FFFFFFFFFFF:
                                checks_passed += 1
                result["semantic_probe"] = {
                    "checks_passed": checks_passed,
                    "checks_total": checks_total,
                    "values": sem,
                }
                result["stages"]["stage5_semantic_roots_plausible"] = (
                    checks_total > 0 and checks_passed == checks_total
                )
        else:
            result["process_probe"] = {"found": False}
    finally:
        backend.close()

    return result


def render_ab_report(off_data: Dict[str, Any], on_data: Dict[str, Any], out_dir: Path) -> None:
    out_dir.mkdir(parents=True, exist_ok=True)

    def fmt_bool(v: Any) -> str:
        if v is None:
            return "N/A"
        return "PASS" if v else "BLOCKED / FAIL"

    s_off = off_data["stages"]
    s_on = on_data["stages"]
    p_off = off_data.get("phys_probe", {})
    p_on = on_data.get("phys_probe", {})
    pr_off = off_data.get("process_probe", {})
    pr_on = on_data.get("process_probe", {})

    rows = [
        ("Host Label", off_data.get("host_label", "-"), on_data.get("host_label", "-")),
        ("FPGA USB/FT601 Transport Attached", fmt_bool(s_off["stage1_fpga_attached"]), fmt_bool(s_on["stage1_fpga_attached"])),
        ("FPGA Firmware Version", str(off_data["open_info"].get("fpga_version")), str(on_data["open_info"].get("fpga_version"))),
        (
            "Valid Non-Zero/Non-FF 4 KiB Phys Reads",
            f"{p_off.get('pages_non_trivial', 0)}/{p_off.get('pages_probed', 0)} ({p_off.get('valid_read_rate_pct', 0.0):.1f}%)",
            f"{p_on.get('pages_non_trivial', 0)}/{p_on.get('pages_probed', 0)} ({p_on.get('valid_read_rate_pct', 0.0):.1f}%)",
        ),
        ("Windows Kernel / DTB / MemMap Resolved", fmt_bool(s_off["stage3_kernel_vmm_ready"]), fmt_bool(s_on["stage3_kernel_vmm_ready"])),
        (
            f"Target Process ({off_data.get('target_process')}) + V2P PE Valid",
            fmt_bool(s_off["stage4_process_v2p_pe_valid"]),
            fmt_bool(s_on["stage4_process_v2p_pe_valid"]),
        ),
        ("Target CR3 (DTB)", str(pr_off.get("dtb_hex", "N/A")), str(pr_on.get("dtb_hex", "N/A"))),
        ("Semantic Roots Plausible", fmt_bool(s_off["stage5_semantic_roots_plausible"]), fmt_bool(s_on["stage5_semantic_roots_plausible"])),
    ]

    md_lines = [
        "# Same-Host IOMMU / VT-d A/B Hardware Verification Report",
        "",
        f"- Generated UTC: `{utc_now_iso()}`",
        f"- Condition A (`IOMMU OFF`): `{off_data.get('condition')}` at `{off_data.get('timestamp_utc')}`",
        f"- Condition B (`IOMMU ON`): `{on_data.get('condition')}` at `{on_data.get('timestamp_utc')}`",
        "",
        "| Verification Stage / Metric | Condition A: IOMMU / VT-d OFF | Condition B: IOMMU / VT-d ON |",
        "| :--- | :---: | :---: |",
    ]
    for metric, va, vb in rows:
        md_lines.append(f"| {metric} | {va} | {vb} |")
    md_lines.append("")
    (out_dir / "iommu_ab_report.md").write_text("\n".join(md_lines), encoding="utf-8")

    tex_rows = []
    for metric, va, vb in rows:
        m_esc = metric.replace("_", "\\_").replace("%", "\\%")
        a_esc = va.replace("_", "\\_").replace("%", "\\%")
        b_esc = vb.replace("_", "\\_").replace("%", "\\%")
        tex_rows.append(f"    {m_esc} & {a_esc} & {b_esc} \\\\")

    tex = (
        "\\begin{table}[t]\n"
        "  \\centering\n"
        "  \\caption{Same-host controlled IOMMU / VT-d A/B verification of PCIe DMA acquisition.}\n"
        "  \\label{tab:iommu-ab}\n"
        "  \\begin{tabular}{lcc}\n"
        "    \\toprule\n"
        "    Verification Stage / Metric & IOMMU / VT-d OFF & IOMMU / VT-d ON \\\\\n"
        "    \\midrule\n"
        + "\n".join(tex_rows)
        + "\n    \\bottomrule\n"
        "  \\end{tabular}\n"
        "\\end{table}\n"
    )
    (out_dir / "iommu_ab_table.tex").write_text(tex, encoding="utf-8")

# Experiment 2: Hardware Transport Repeatability & Micro-Benchmark (N >= 30)
def run_dma_benchmark(
    backend: DmaBackend,
    device: str,
    host_label: str,
    process_name: str,
    module_name: str,
    runs: int,
    scatter_count: int,
    page_sample_count: int,
    out_dir: Path,
) -> Dict[str, Any]:
    out_dir.mkdir(parents=True, exist_ok=True)
    open_info = backend.open(device)
    if not open_info.get("vmm_initialized"):
        backend.close()
        raise RuntimeError(
            f"MemProcFS Vmm did not initialize ({open_info.get('error')}). "
            "Use 'iommu-probe' if IOMMU/VT-d is currently enabled."
        )

    raw_rows: List[Dict[str, Any]] = []
    block_sizes = [4096, 65536, 1024 * 1024, 4 * 1024 * 1024]
    throughput_results: Dict[str, Any] = {}

    try:
        memmap = backend.phys_memmap()
        # Pick largest contiguous RAM region >= 8 MiB for sequential physical reads
        bench_pa = 0x100000
        for pa, sz in sorted(memmap, key=lambda item: item[1], reverse=True):
            if sz >= 8 * 1024 * 1024:
                bench_pa = pa + 0x100000
                break

        # B1: Sequential physical read throughput across 4 KiB .. 4 MiB block sizes.
        # Each round shifts the base physical address by 4 KiB modulo 256 KiB to reduce
        # hardware/host cache reuse between back-to-back iterations.
        for sz in block_sizes:
            label = f"{sz // 1024}KiB" if sz < 1024 * 1024 else f"{sz // (1024 * 1024)}MiB"
            lat_ms_list: List[float] = []
            mib_s_list: List[float] = []
            failures = 0
            # 2 warmups
            for _ in range(2):
                backend.read_phys(bench_pa, sz, nocache=True)
            for r in range(1, runs + 1):
                pa_r = bench_pa + ((r * 4096) & 0x3FFFF)
                t0 = time.perf_counter()
                buf = backend.read_phys(pa_r, sz, nocache=True)
                dt_s = max(time.perf_counter() - t0, 1e-9)
                dt_ms = dt_s * 1000.0
                ok = len(buf) == sz
                if not ok:
                    failures += 1
                mib_s = (len(buf) / (1024.0 * 1024.0)) / dt_s
                lat_ms_list.append(dt_ms)
                mib_s_list.append(mib_s)
                raw_rows.append(
                    {
                        "experiment": f"phys_seq_{label}",
                        "round": r,
                        "bytes": sz,
                        "latency_ms": round(dt_ms, 5),
                        "mib_per_s": round(mib_s, 4),
                        "ok": int(ok),
                    }
                )
            throughput_results[label] = {
                "block_bytes": sz,
                "runs": runs,
                "failures": failures,
                "error_rate_pct": round((failures / max(runs, 1)) * 100.0, 4),
                "latency_ms": summarize_samples(lat_ms_list),
                "mib_per_s": summarize_samples(mib_s_list),
            }

        # B2 & B3: Process virtual reads (single vs. scatter-gather + phys vs. virt 4 KiB)
        proc = backend.find_process(process_name)
        if not proc:
            raise RuntimeError(
                f"Target process '{process_name}' not found via DMA. "
                "Start the offline target process or pass --process explorer.exe."
            )
        mod = backend.find_module(proc["pid"], module_name)
        if not mod:
            raise RuntimeError(
                f"Module '{module_name}' not found in process '{process_name}' (PID {proc['pid']})."
            )

        pid = proc["pid"]
        base = mod["base"]
        mod_size = max(mod["size"], 256 * 4096)

        # Space K 64-byte reads across distinct 4 KiB pages within the first 1 MiB of the module
        # so single reads pay one V2P + bus round-trip per page while scatter-gather batches them.
        scatter_reqs: List[Tuple[int, int]] = [
            (base + (i * 4096) % min(mod_size - 64, 1024 * 1024), 64)
            for i in range(scatter_count)
        ]

        single_batch_ms: List[float] = []
        scatter_batch_ms: List[float] = []
        single_failures = 0
        scatter_failures = 0

        for _ in range(2):
            backend.scatter_read_virt(pid, scatter_reqs, nocache=True)

        for r in range(1, runs + 1):
            # Interleaved AB/BA order to eliminate thermal/cache drift bias
            order = ("single", "scatter") if (r % 2 == 1) else ("scatter", "single")
            for mode in order:
                if mode == "single":
                    t0 = time.perf_counter()
                    fail_r = 0
                    for va, sz in scatter_reqs:
                        b = backend.read_virt(pid, va, sz, nocache=True)
                        if len(b) != sz:
                            fail_r += 1
                    dt_ms = (time.perf_counter() - t0) * 1000.0
                    single_batch_ms.append(dt_ms)
                    single_failures += fail_r
                    raw_rows.append(
                        {
                            "experiment": f"virt_single_x{scatter_count}",
                            "round": r,
                            "bytes": scatter_count * 64,
                            "latency_ms": round(dt_ms, 5),
                            "mib_per_s": round(((scatter_count * 64) / (1024.0 * 1024.0)) / max(dt_ms / 1000.0, 1e-9), 4),
                            "ok": int(fail_r == 0),
                        }
                    )
                else:
                    t0 = time.perf_counter()
                    res = backend.scatter_read_virt(pid, scatter_reqs, nocache=True)
                    dt_ms = (time.perf_counter() - t0) * 1000.0
                    fail_r = sum(1 for b in res if len(b) != 64)
                    scatter_batch_ms.append(dt_ms)
                    scatter_failures += fail_r
                    raw_rows.append(
                        {
                            "experiment": f"virt_scatter_x{scatter_count}",
                            "round": r,
                            "bytes": scatter_count * 64,
                            "latency_ms": round(dt_ms, 5),
                            "mib_per_s": round(((scatter_count * 64) / (1024.0 * 1024.0)) / max(dt_ms / 1000.0, 1e-9), 4),
                            "ok": int(fail_r == 0),
                        }
                    )

        # B3: Single 4 KiB virtual read (V2P page walk) vs physical 4 KiB read
        virt_4k_ms: List[float] = []
        virt_4k_fail = 0
        for r in range(1, runs + 1):
            t0 = time.perf_counter()
            b = backend.read_virt(pid, base, 4096, nocache=True)
            dt_ms = (time.perf_counter() - t0) * 1000.0
            ok = len(b) == 4096 and is_valid_pe_header(b)
            if not ok:
                virt_4k_fail += 1
            virt_4k_ms.append(dt_ms)
            raw_rows.append(
                {
                    "experiment": "virt_v2p_4KiB",
                    "round": r,
                    "bytes": 4096,
                    "latency_ms": round(dt_ms, 5),
                    "mib_per_s": round((4096 / (1024.0 * 1024.0)) / max(dt_ms / 1000.0, 1e-9), 4),
                    "ok": int(ok),
                }
            )

        # B4: Strided page-residency probe across the target module image.
        # Spreads `page_sample_count` 4 KiB reads evenly across `mod_size` to estimate what
        # fraction of module pages are resident vs paged out / unmapped.
        stride = max(4096, (mod_size // max(page_sample_count, 1)) & ~0xFFF)
        sample_reqs = [(base + i * stride, 4096) for i in range(page_sample_count) if i * stride + 4096 <= mod_size]
        sampled = backend.scatter_read_virt(pid, sample_reqs, nocache=True)
        resident_ok = sum(1 for b in sampled if len(b) == 4096)
        paged_or_failed = len(sampled) - resident_ok

        s_single = summarize_samples(single_batch_ms)
        s_scatter = summarize_samples(scatter_batch_ms)
        speedup = (s_single["p50"] / s_scatter["p50"]) if s_scatter["p50"] > 0 else 0.0

        summary: Dict[str, Any] = {
            "schema_version": 1,
            "timestamp_utc": utc_now_iso(),
            "host_label": host_label,
            "open_info": open_info,
            "target_process": proc,
            "target_module": mod,
            "runs_per_metric": runs,
            "physical_throughput": throughput_results,
            "v2p_single_4kib": {
                "runs": runs,
                "failures": virt_4k_fail,
                "latency_ms": summarize_samples(virt_4k_ms),
            },
            "scatter_vs_single": {
                "requests_per_batch": scatter_count,
                "bytes_per_request": 64,
                "single_ms": s_single,
                "single_item_failures": single_failures,
                "scatter_ms": s_scatter,
                "scatter_item_failures": scatter_failures,
                "median_speedup_x": round(speedup, 2),
            },
            "page_observability": {
                "pages_sampled": len(sampled),
                "pages_resident_readable": resident_ok,
                "pages_paged_out_or_failed": paged_or_failed,
                "resident_rate_pct": round((resident_ok / max(len(sampled), 1)) * 100.0, 2),
            },
        }
    finally:
        backend.close()

    # Export CSV, JSON, Markdown, LaTeX
    with (out_dir / "dma_bench_raw.csv").open("w", newline="", encoding="utf-8") as fh:
        writer = csv.DictWriter(fh, fieldnames=["experiment", "round", "bytes", "latency_ms", "mib_per_s", "ok"])
        writer.writeheader()
        writer.writerows(raw_rows)

    (out_dir / "dma_bench_summary.json").write_text(json.dumps(summary, indent=2), encoding="utf-8")

    md = [
        "# Hardware PCIe DMA Repeatability & Micro-Benchmark Report",
        "",
        f"- Host: `{host_label}` | FPGA fw: `{open_info.get('fpga_version')}` | OS: `{open_info.get('os_version')}`",
        f"- Target: `{proc['name']}` (PID `{proc['pid']}`, CR3 `{hex(proc['dtb'])}`), module `{mod['name']}` @ `{hex(mod['base'])}`",
        f"- Rounds per metric: `N = {runs}` (strictly read-only, `FLAG_NOCACHE`)",
        "",
        "## 1. Sequential Physical Memory Read Throughput",
        "",
        "| Block Size | Median (MiB/s) | Mean +/- SD (MiB/s) | Latency P50 (ms) | Latency P99 (ms) | Errors |",
        "| :--- | :---: | :---: | :---: | :---: | :---: |",
    ]
    tex_rows = []
    for label, stats in throughput_results.items():
        m = stats["mib_per_s"]
        l = stats["latency_ms"]
        md.append(
            f"| {label} | {m['p50']:.2f} | {m['mean']:.2f} +/- {m['sd']:.2f} | {l['p50']:.3f} | {l['p99']:.3f} | {stats['failures']}/{stats['runs']} |"
        )
        tex_rows.append(
            f"    Phys seq ({label}) & {m['p50']:.2f} & {m['mean']:.2f} $\\pm$ {m['sd']:.2f} & {l['p50']:.3f} & {l['p99']:.3f} & {stats['failures']}/{stats['runs']} \\\\"
        )

    v4 = summary["v2p_single_4kib"]["latency_ms"]
    sv = summary["scatter_vs_single"]
    po = summary["page_observability"]
    md.extend(
        [
            "",
            "## 2. Virtual (V2P) Latency & Scatter-Gather Batching",
            "",
            f"- **4 KiB V2P Virtual Read**: P50 = `{v4['p50']:.3f} ms`, Mean = `{v4['mean']:.3f} +/- {v4['sd']:.3f} ms`, P99 = `{v4['p99']:.3f} ms`",
            f"- **{scatter_count} x 64 B Individual Reads**: P50 = `{sv['single_ms']['p50']:.3f} ms`, P99 = `{sv['single_ms']['p99']:.3f} ms`",
            f"- **{scatter_count} x 64 B Scatter-Gather Batch**: P50 = `{sv['scatter_ms']['p50']:.3f} ms`, P99 = `{sv['scatter_ms']['p99']:.3f} ms` (**`{sv['median_speedup_x']:.2f}x`** speedup)",
            f"- **Resident Page Observability ({po['pages_sampled']} sampled pages)**: `{po['pages_resident_readable']}/{po['pages_sampled']}` readable (`{po['resident_rate_pct']:.2f}%`; `{po['pages_paged_out_or_failed']}` paged-out/unreadable)",
            "",
        ]
    )
    (out_dir / "dma_bench_report.md").write_text("\n".join(md), encoding="utf-8")

    tex = (
        "\\begin{table}[t]\n"
        "  \\centering\n"
        f"  \\caption{{Hardware PCIe DMA transport repeatability across $N={runs}$ uncached read-only runs.}}\n"
        "  \\label{tab:dma-repeatability}\n"
        "  \\begin{tabular}{lccccc}\n"
        "    \\toprule\n"
        "    Workload & Median (MiB/s) & Mean $\\pm$ SD (MiB/s) & P50 (ms) & P99 (ms) & Errors \\\\\n"
        "    \\midrule\n"
        + "\n".join(tex_rows)
        + "\n    \\bottomrule\n"
        "  \\end{tabular}\n"
        "\\end{table}\n"
    )
    (out_dir / "dma_bench_table.tex").write_text(tex, encoding="utf-8")
    return summary

# Experiment 3: Cross-Transport Semantic Consistency (Win32 RPM vs PCIe DMA)
def capture_win32_rpm_snapshot(
    process_name: str, offsets_map: Dict[str, Dict[str, int]]
) -> Dict[str, Any]:
    """Strictly read-only Win32 ReadProcessMemory snapshot (target host).

    Uses Toolhelp32 snapshots (`TH32CS_SNAPPROCESS` / `TH32CS_SNAPMODULE`) to resolve
    PID and module base addresses, then opens the target process with `PROCESS_VM_READ`
    and `PROCESS_QUERY_INFORMATION` only (no write rights).
    """
    if os.name != "nt":
        raise RuntimeError("snapshot-rpm requires Windows.")

    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    TH32CS_SNAPPROCESS = 0x00000002
    TH32CS_SNAPMODULE = 0x00000008
    TH32CS_SNAPMODULE32 = 0x00000010
    PROCESS_QUERY_INFORMATION = 0x0400
    PROCESS_VM_READ = 0x0010
    INVALID_HANDLE_VALUE = ctypes.c_void_p(-1).value

    class PROCESSENTRY32W(ctypes.Structure):
        _fields_ = [
            ("dwSize", wintypes.DWORD),
            ("cntUsage", wintypes.DWORD),
            ("th32ProcessID", wintypes.DWORD),
            ("th32DefaultHeapID", ctypes.POINTER(ctypes.c_ulong)),
            ("th32ModuleID", wintypes.DWORD),
            ("cntThreads", wintypes.DWORD),
            ("th32ParentProcessID", wintypes.DWORD),
            ("pcPriClassBase", wintypes.LONG),
            ("dwFlags", wintypes.DWORD),
            ("szExeFile", wintypes.WCHAR * 260),
        ]

    class MODULEENTRY32W(ctypes.Structure):
        _fields_ = [
            ("dwSize", wintypes.DWORD),
            ("th32ModuleID", wintypes.DWORD),
            ("th32ProcessID", wintypes.DWORD),
            ("GlblcntUsage", wintypes.DWORD),
            ("ProccntUsage", wintypes.DWORD),
            ("modBaseAddr", ctypes.c_void_p),
            ("modBaseSize", wintypes.DWORD),
            ("hModule", wintypes.HMODULE),
            ("szModule", wintypes.WCHAR * 256),
            ("szExePath", wintypes.WCHAR * 260),
        ]

    kernel32.CreateToolhelp32Snapshot.restype = wintypes.HANDLE
    kernel32.OpenProcess.restype = wintypes.HANDLE
    kernel32.ReadProcessMemory.argtypes = [
        wintypes.HANDLE,
        ctypes.c_void_p,
        ctypes.c_void_p,
        ctypes.c_size_t,
        ctypes.POINTER(ctypes.c_size_t),
    ]
    kernel32.ReadProcessMemory.restype = wintypes.BOOL

    # 1. Enumerate processes via Toolhelp32 snapshot to find the target PID.
    # Win32 requires setting `dwSize` before calling Process32FirstW / Module32FirstW.
    snap = kernel32.CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0)
    if snap == INVALID_HANDLE_VALUE:
        raise RuntimeError("CreateToolhelp32Snapshot(PROCESS) failed")
    pid = None
    try:
        pe = PROCESSENTRY32W()
        pe.dwSize = ctypes.sizeof(PROCESSENTRY32W)
        if kernel32.Process32FirstW(snap, ctypes.byref(pe)):
            while True:
                if pe.szExeFile.lower() == process_name.lower():
                    pid = int(pe.th32ProcessID)
                    break
                if not kernel32.Process32NextW(snap, ctypes.byref(pe)):
                    break
    finally:
        kernel32.CloseHandle(snap)

    if pid is None:
        raise RuntimeError(f"Process '{process_name}' not found via Win32 Toolhelp.")

    # 2. Find modules
    mods: Dict[str, Dict[str, int]] = {}
    msnap = kernel32.CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, pid)
    if msnap == INVALID_HANDLE_VALUE:
        raise RuntimeError(f"CreateToolhelp32Snapshot(MODULE, {pid}) failed")
    try:
        me = MODULEENTRY32W()
        me.dwSize = ctypes.sizeof(MODULEENTRY32W)
        if kernel32.Module32FirstW(msnap, ctypes.byref(me)):
            while True:
                mname = me.szModule.lower()
                if mname in ("client.dll", "engine2.dll", "kernel32.dll"):
                    mods[mname] = {"base": int(me.modBaseAddr or 0), "size": int(me.modBaseSize)}
                if not kernel32.Module32NextW(msnap, ctypes.byref(me)):
                    break
    finally:
        kernel32.CloseHandle(msnap)

    # Open process strictly read-only (no PROCESS_VM_WRITE / PROCESS_VM_OPERATION rights).
    hproc = kernel32.OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, False, pid)
    if not hproc:
        raise RuntimeError(f"OpenProcess(READ_ONLY, PID={pid}) failed")

    # Wrapper around ReadProcessMemory returning the exact slice of bytes actually read.
    def rpm(addr: int, size: int) -> bytes:
        buf = (ctypes.c_ubyte * size)()
        read_n = ctypes.c_size_t(0)
        ok = kernel32.ReadProcessMemory(hproc, ctypes.c_void_p(addr), buf, size, ctypes.byref(read_n))
        return bytes(buf[: read_n.value]) if ok else b""

    try:
        return _build_semantic_snapshot("win32_rpm", process_name, pid, mods, rpm, offsets_map)
    finally:
        kernel32.CloseHandle(hproc)


def capture_dma_semantic_snapshot(
    backend: DmaBackend,
    device: str,
    process_name: str,
    offsets_map: Dict[str, Dict[str, int]],
) -> Dict[str, Any]:
    open_info = backend.open(device)
    if not open_info.get("vmm_initialized"):
        backend.close()
        raise RuntimeError(f"DMA Vmm init failed: {open_info.get('error')}")
    try:
        proc = backend.find_process(process_name)
        if not proc:
            raise RuntimeError(f"Process '{process_name}' not found via DMA.")
        pid = proc["pid"]
        mods: Dict[str, Dict[str, int]] = {}
        for mname in ("client.dll", "engine2.dll", "kernel32.dll"):
            m = backend.find_module(pid, mname)
            if m:
                mods[mname] = {"base": m["base"], "size": m["size"]}
        return _build_semantic_snapshot(
            "pcie_dma",
            process_name,
            pid,
            mods,
            lambda addr, size: backend.read_virt(pid, addr, size, nocache=True),
            offsets_map,
        )
    finally:
        backend.close()


def _build_semantic_snapshot(
    transport: str,
    process_name: str,
    pid: int,
    mods: Dict[str, Dict[str, int]],
    reader: Any,
    offsets_map: Dict[str, Dict[str, int]],
) -> Dict[str, Any]:
    """Read module 4 KiB PE headers (SHA-256) and core CS2 semantic roots via the given reader callback."""
    mod_hashes: Dict[str, Any] = {}
    for mname, minfo in sorted(mods.items()):
        hdr = reader(minfo["base"], 4096)
        mod_hashes[mname] = {
            "base_hex": hex(minfo["base"]),
            "size": minfo["size"],
            "pe_valid": is_valid_pe_header(hdr),
            "header_4k_sha256": hashlib.sha256(hdr).hexdigest() if len(hdr) == 4096 else None,
        }

    roots: Dict[str, Any] = {}
    if "engine2.dll" in mods and "dwBuildNumber" in offsets_map.get("engine2.dll", {}):
        raw = reader(mods["engine2.dll"]["base"] + offsets_map["engine2.dll"]["dwBuildNumber"], 4)
        if len(raw) == 4:
            roots["dwBuildNumber"] = struct.unpack("<I", raw)[0]
    if "client.dll" in mods:
        c_off = offsets_map.get("client.dll", {})
        for name in ("dwEntityList", "dwLocalPlayerController"):
            if name in c_off:
                raw = reader(mods["client.dll"]["base"] + c_off[name], 8)
                if len(raw) == 8:
                    roots[name] = hex(struct.unpack("<Q", raw)[0])

    return {
        "schema_version": 1,
        "timestamp_utc": utc_now_iso(),
        "transport": transport,
        "process_name": process_name,
        "pid": pid,
        "modules": mod_hashes,
        "semantic_roots": roots,
    }


def compare_rpm_vs_dma(rpm_snap: Dict[str, Any], dma_snap: Dict[str, Any], out_dir: Path) -> Dict[str, Any]:
    """Check byte-level parity (PID, module bases, PE header hashes, semantic roots) between RPM and physical V2P/DMA."""
    out_dir.mkdir(parents=True, exist_ok=True)
    checks: List[Dict[str, Any]] = []

    def add_check(name: str, v_rpm: Any, v_dma: Any) -> None:
        checks.append({"field": name, "win32_rpm": v_rpm, "pcie_dma": v_dma, "match": v_rpm == v_dma})

    add_check("pid", rpm_snap.get("pid"), dma_snap.get("pid"))
    common_mods = sorted(set(rpm_snap.get("modules", {})) & set(dma_snap.get("modules", {})))
    for m in common_mods:
        rm = rpm_snap["modules"][m]
        dm = dma_snap["modules"][m]
        add_check(f"{m}.base_hex", rm.get("base_hex"), dm.get("base_hex"))
        add_check(f"{m}.header_4k_sha256", rm.get("header_4k_sha256"), dm.get("header_4k_sha256"))
    common_roots = sorted(set(rpm_snap.get("semantic_roots", {})) & set(dma_snap.get("semantic_roots", {})))
    for r in common_roots:
        add_check(f"root.{r}", rpm_snap["semantic_roots"][r], dma_snap["semantic_roots"][r])

    matched = sum(1 for c in checks if c["match"])
    report = {
        "timestamp_utc": utc_now_iso(),
        "total_checks": len(checks),
        "matched_checks": matched,
        "agreement_pct": round((matched / max(len(checks), 1)) * 100.0, 2),
        "checks": checks,
    }
    (out_dir / "rpm_vs_dma_consistency.json").write_text(json.dumps(report, indent=2), encoding="utf-8")

    md = [
        "# Cross-Transport Semantic Consistency (Win32 RPM vs. PCIe DMA)",
        "",
        f"- Agreement: **{matched}/{len(checks)} ({report['agreement_pct']:.2f}%)**",
        "",
        "| Field | Win32 RPM | PCIe DMA | Match |",
        "| :--- | :--- | :--- | :---: |",
    ]
    for c in checks:
        md.append(f"| `{c['field']}` | `{c['win32_rpm']}` | `{c['pcie_dma']}` | {'YES' if c['match'] else 'NO'} |")
    (out_dir / "rpm_vs_dma_consistency.md").write_text("\n".join(md) + "\n", encoding="utf-8")
    return report

# Experiment 4: Raw Physical x86-64 4-Level V2P Audit & Page-Residency Census
# Extracts the 4 KiB-aligned physical frame address (bits 51:12) from a 64-bit x86-64 page-table entry
PTE_ADDR_MASK = 0x000FFFFFFFFFF000


def walk_x86_64_v2p(
    backend: DmaBackend,
    cr3: int,
    va: int,
    pt_cache: Optional[Dict[int, bytes]] = None,
) -> Dict[str, Any]:
    """
    Perform a 4-level x86-64 page-table walk using only raw physical memory
    reads starting from CR3 (DTB). Supports 1 GiB, 2 MiB, and 4 KiB pages.

    Bit layout checked at each level:
      - Bit 0 (0x01): Present (P). If 0, page is paged-out / unmapped and walk stops.
      - Bit 1 (0x02): Read/Write (R/W).
      - Bit 2 (0x04): User/Supervisor (U/S).
      - Bit 7 (0x80): Page Size (PS). If 1 in PDPTE -> 1 GiB page; if 1 in PDE -> 2 MiB page.
      - Bit 63      : No-Execute (NX / XD).

    Physical frame masks by page size:
      - 1 GiB (PDPTE, PS=1): base bits 51:30 (`0x000FFFFFC0000000`) | VA offset bits 29:0 (`0x3FFFFFFF`)
      - 2 MiB (PDE,   PS=1): base bits 51:21 (`0x000FFFFFFFE00000`) | VA offset bits 20:0 (`0x1FFFFF`)
      - 4 KiB (PTE)        : base bits 51:12 (`PTE_ADDR_MASK`)      | VA offset bits 11:0 (`0xFFF`)
    """
    def read_pt_entry(table_pa: int, index: int) -> Optional[int]:
        """Read the 8-byte entry at `index` (0..511) inside a 4 KiB physical page table."""
        aligned = table_pa & PTE_ADDR_MASK
        if pt_cache is not None:
            # Caching whole 4 KiB tables speeds up full-module residency sweeps by ~500x
            page = pt_cache.get(aligned)
            if page is None:
                page = backend.read_phys(aligned, 4096, nocache=False)
                pt_cache[aligned] = page
            if len(page) < (index + 1) * 8:
                return None
            return int(struct.unpack_from("<Q", page, index * 8)[0])
        raw = backend.read_phys(aligned + index * 8, 8, nocache=True)
        if len(raw) != 8:
            return None
        return int(struct.unpack("<Q", raw)[0])

    # Slice canonical 48-bit virtual address into four 9-bit table indices + 12-bit byte offset
    pml4_i = (va >> 39) & 0x1FF
    pdpt_i = (va >> 30) & 0x1FF
    pd_i = (va >> 21) & 0x1FF
    pt_i = (va >> 12) & 0x1FF
    page_off = va & 0xFFF

    trace: Dict[str, Any] = {
        "va_hex": hex(va),
        "cr3_hex": hex(cr3 & PTE_ADDR_MASK),
        "indices": [pml4_i, pdpt_i, pd_i, pt_i],
        "pml4e_hex": None,
        "pdpte_hex": None,
        "pde_hex": None,
        "pte_hex": None,
        "present": False,
        "page_size": None,
        "phys_addr": None,
        "phys_addr_hex": None,
        "rw": None,
        "us": None,
        "nx": None,
        "fail_level": None,
    }

    # Level 4: PML4E (indexed from CR3 / Directory Table Base)
    pml4e = read_pt_entry(cr3, pml4_i)
    if pml4e is None or (pml4e & 1) == 0:
        trace["pml4e_hex"] = hex(pml4e) if pml4e is not None else None
        trace["fail_level"] = "PML4E"
        return trace
    trace["pml4e_hex"] = hex(pml4e)

    # Level 3: PDPTE (terminates early if PS bit 7 is set -> 1 GiB huge page)
    pdpte = read_pt_entry(pml4e, pdpt_i)
    if pdpte is None or (pdpte & 1) == 0:
        trace["pdpte_hex"] = hex(pdpte) if pdpte is not None else None
        trace["fail_level"] = "PDPTE"
        return trace
    trace["pdpte_hex"] = hex(pdpte)
    if (pdpte & 0x80) != 0:
        pa = (pdpte & 0x000FFFFFC0000000) | (va & 0x3FFFFFFF)
        trace.update(
            {
                "present": True,
                "page_size": "1GiB",
                "phys_addr": pa,
                "phys_addr_hex": hex(pa),
                "rw": bool(pdpte & 2),
                "us": bool(pdpte & 4),
                "nx": bool(pdpte & (1 << 63)),
            }
        )
        return trace

    # Level 2: PDE (terminates early if PS bit 7 is set -> 2 MiB large page)
    pde = read_pt_entry(pdpte, pd_i)
    if pde is None or (pde & 1) == 0:
        trace["pde_hex"] = hex(pde) if pde is not None else None
        trace["fail_level"] = "PDE"
        return trace
    trace["pde_hex"] = hex(pde)
    if (pde & 0x80) != 0:
        pa = (pde & 0x000FFFFFFFE00000) | (va & 0x1FFFFF)
        trace.update(
            {
                "present": True,
                "page_size": "2MiB",
                "phys_addr": pa,
                "phys_addr_hex": hex(pa),
                "rw": bool(pde & 2),
                "us": bool(pde & 4),
                "nx": bool(pde & (1 << 63)),
            }
        )
        return trace

    # Level 1: PTE (maps final 4 KiB physical page frame)
    pte = read_pt_entry(pde, pt_i)
    if pte is None or (pte & 1) == 0:
        trace["pte_hex"] = hex(pte) if pte is not None else None
        trace["fail_level"] = "PTE"
        return trace
    trace["pte_hex"] = hex(pte)
    pa = (pte & PTE_ADDR_MASK) | page_off
    trace.update(
        {
            "present": True,
            "page_size": "4KiB",
            "phys_addr": pa,
            "phys_addr_hex": hex(pa),
            "rw": bool(pte & 2),
            "us": bool(pte & 4),
            "nx": bool(pte & (1 << 63)),
        }
    )
    return trace


def run_v2p_audit(
    backend: DmaBackend,
    device: str,
    host_label: str,
    process_name: str,
    module_names: Sequence[str],
    offsets_map: Dict[str, Dict[str, int]],
    out_dir: Path,
    rpm_json_path: Optional[Path] = None,
) -> Dict[str, Any]:
    """Run raw-physical 4-level V2P traces, full-module residency census, and optional RPM cross-check.

    1. Walks CR3 -> PML4E -> PDPTE -> PDE -> PTE uncached for each module PE header and
       configured CS2 offset, comparing raw physical reads against MemProcFS VMM virtual reads.
    2. Sweeps every 4 KiB page across each target module (with 4 KiB page-table caching) to
       count resident (`Present=1`) vs non-resident (`Present=0`) pages and breakdown fail levels.
    3. If `--rpm-json` is provided, checks exact byte/root agreement with the Win32 RPM snapshot.
    """
    out_dir.mkdir(parents=True, exist_ok=True)
    open_info = backend.open(device)
    if not open_info.get("vmm_initialized"):
        backend.close()
        raise RuntimeError(f"MemProcFS Vmm init failed for '{device}': {open_info.get('error')}")

    try:
        memmap = backend.phys_memmap()
        total_phys_gib = round(sum(sz for _, sz in memmap) / (1024.0 ** 3), 3)
        proc = backend.find_process(process_name)
        if not proc:
            raise RuntimeError(f"Process '{process_name}' not found in physical memory source '{device}'.")
        pid = proc["pid"]
        cr3 = proc["dtb"]

        mods: Dict[str, Dict[str, Any]] = {}
        for mname in module_names:
            m = backend.find_module(pid, mname)
            if m:
                mods[mname.lower()] = m

        # 1. Explicit raw-physical 4-level page-table walks for critical symbols
        targets: List[Tuple[str, int, int, str]] = []
        for mname, minfo in mods.items():
            targets.append((f"{mname}::PE_Header", minfo["base"], 4, "ascii"))
        if "engine2.dll" in mods and "dwBuildNumber" in offsets_map.get("engine2.dll", {}):
            targets.append(
                (
                    "engine2.dll::dwBuildNumber",
                    mods["engine2.dll"]["base"] + offsets_map["engine2.dll"]["dwBuildNumber"],
                    4,
                    "u32",
                )
            )
        if "client.dll" in mods:
            c_off = offsets_map.get("client.dll", {})
            for sym in (
                "dwEntityList",
                "dwLocalPlayerController",
                "dwLocalPlayerPawn",
                "dwGlobalVars",
                "dwViewMatrix",
                "dwPlantedC4",
                "dwWeaponC4",
            ):
                if sym in c_off:
                    targets.append((f"client.dll::{sym}", mods["client.dll"]["base"] + c_off[sym], 8, "u64"))

        walk_traces: List[Dict[str, Any]] = []
        for label, va, rsize, fmt in targets:
            t0 = time.perf_counter()
            tr = walk_x86_64_v2p(backend, cr3, va, pt_cache=None)
            walk_ms = (time.perf_counter() - t0) * 1000.0
            tr["symbol"] = label
            tr["walk_ms"] = round(walk_ms, 4)
            tr["raw_phys_val"] = None
            tr["vmm_virt_val"] = None
            tr["manual_vs_vmm_match"] = False
            if tr["present"] and tr["phys_addr"] is not None:
                b_phys = backend.read_phys(tr["phys_addr"], rsize, nocache=True)
                b_vmm = backend.read_virt(pid, va, rsize, nocache=True)
                if len(b_phys) == rsize and len(b_vmm) == rsize:
                    tr["manual_vs_vmm_match"] = b_phys == b_vmm
                    if fmt == "u32":
                        tr["raw_phys_val"] = str(struct.unpack("<I", b_phys)[0])
                        tr["vmm_virt_val"] = str(struct.unpack("<I", b_vmm)[0])
                    elif fmt == "u64":
                        tr["raw_phys_val"] = hex(struct.unpack("<Q", b_phys)[0])
                        tr["vmm_virt_val"] = hex(struct.unpack("<Q", b_vmm)[0])
                    else:
                        tr["raw_phys_val"] = b_phys.hex()
                        tr["vmm_virt_val"] = b_vmm.hex()
            walk_traces.append(tr)

        # 2. Full-module page-residency census using cached physical page-table reads.
        # Pages with Present=0 are demand-paged or trimmed by Windows and therefore invisible
        # to a passive physical-memory reader that cannot trigger OS page faults.
        pt_cache: Dict[int, bytes] = {}
        residency_census: List[Dict[str, Any]] = []
        for mname, minfo in mods.items():
            base = minfo["base"] & ~0xFFF
            size = int(minfo["size"])
            total_pages = max(1, (size + 4095) // 4096)
            res_4k = 0
            res_2m = 0
            res_1g = 0
            non_res = 0
            fail_breakdown = {"PML4E": 0, "PDPTE": 0, "PDE": 0, "PTE": 0}
            t_c0 = time.perf_counter()
            for idx in range(total_pages):
                va = base + idx * 4096
                tr = walk_x86_64_v2p(backend, cr3, va, pt_cache=pt_cache)
                if tr["present"]:
                    if tr["page_size"] == "4KiB":
                        res_4k += 1
                    elif tr["page_size"] == "2MiB":
                        res_2m += 1
                    else:
                        res_1g += 1
                else:
                    non_res += 1
                    fl = tr["fail_level"]
                    if fl in fail_breakdown:
                        fail_breakdown[fl] += 1
            elapsed_s = time.perf_counter() - t_c0
            resident_total = res_4k + res_2m + res_1g
            residency_census.append(
                {
                    "module": mname,
                    "base_hex": hex(base),
                    "image_size_mib": round(size / (1024.0 * 1024.0), 2),
                    "total_4k_pages": total_pages,
                    "resident_pages": resident_total,
                    "resident_4k_pages": res_4k,
                    "resident_2m_equiv_pages": res_2m,
                    "non_resident_pages": non_res,
                    "resident_pct": round((resident_total / total_pages) * 100.0, 2),
                    "non_resident_pct": round((non_res / total_pages) * 100.0, 2),
                    "non_resident_fail_levels": fail_breakdown,
                    "census_wall_s": round(elapsed_s, 3),
                }
            )

        # 3. Optional cross-transport consistency vs Win32 RPM snapshot
        v2p_snap = _build_semantic_snapshot(
            f"physical_v2p({Path(device).name if os.path.sep in device or '/' in device else device})",
            process_name,
            pid,
            {k: {"base": v["base"], "size": v["size"]} for k, v in mods.items()},
            lambda addr, sz: backend.read_virt(pid, addr, sz, nocache=True),
            offsets_map,
        )
        rpm_cmp = None
        if rpm_json_path and rpm_json_path.is_file():
            rpm_snap = json.loads(rpm_json_path.read_text(encoding="utf-8"))
            rpm_cmp = compare_rpm_vs_dma(rpm_snap, v2p_snap, out_dir)
    finally:
        backend.close()

    manual_ok = sum(1 for t in walk_traces if t["manual_vs_vmm_match"])
    summary: Dict[str, Any] = {
        "schema_version": 1,
        "timestamp_utc": utc_now_iso(),
        "host_label": host_label,
        "device_source": device,
        "open_info": open_info,
        "memmap_regions": len(memmap),
        "memmap_total_gib": total_phys_gib,
        "target_process": proc,
        "critical_walks_total": len(walk_traces),
        "critical_walks_resident": sum(1 for t in walk_traces if t["present"]),
        "critical_walks_manual_vs_vmm_matched": manual_ok,
        "walk_traces": walk_traces,
        "module_residency_census": residency_census,
        "rpm_cross_check": rpm_cmp,
    }

    (out_dir / "v2p_audit_summary.json").write_text(json.dumps(summary, indent=2), encoding="utf-8")
    (out_dir / "snap_physical_v2p.json").write_text(json.dumps(v2p_snap, indent=2), encoding="utf-8")

    with (out_dir / "v2p_walk_traces.csv").open("w", newline="", encoding="utf-8") as fh:
        cols = [
            "symbol",
            "va_hex",
            "cr3_hex",
            "pml4e_hex",
            "pdpte_hex",
            "pde_hex",
            "pte_hex",
            "page_size",
            "phys_addr_hex",
            "raw_phys_val",
            "manual_vs_vmm_match",
            "walk_ms",
        ]
        writer = csv.DictWriter(fh, fieldnames=cols)
        writer.writeheader()
        for t in walk_traces:
            writer.writerow({k: t.get(k) for k in cols})

    md = [
        "# Physical-Memory x86-64 Four-Level V2P Audit & Page-Residency Report",
        "",
        f"- Host: `{host_label}` | Physical Source: `{device}` | OS: `{open_info.get('os_version')}` | Mapped RAM: `{total_phys_gib} GiB`",
        f"- Target Process: `{proc['name']}` (PID `{proc['pid']}`, Physical CR3/DTB `{hex(proc['dtb'])}`)",
        f"- Critical Symbol Raw-Physical V2P Walks Matched vs. MemProcFS: **{manual_ok}/{len(walk_traces)}**",
        "",
        "## 1. Explicit x86-64 Four-Level Page-Table Walk Traces (Raw Physical Reads)",
        "",
        "| Symbol | Virtual Address | Page Size | Translated Physical Address | Value (Raw Phys) | Match VMM |",
        "| :--- | :--- | :---: | :--- | :--- | :---: |",
    ]
    for t in walk_traces:
        md.append(
            f"| `{t['symbol']}` | `{t['va_hex']}` | `{t['page_size'] or t['fail_level']}` | `{t['phys_addr_hex'] or 'UNMAPPED'}` | `{t['raw_phys_val']}` | {'YES' if t['manual_vs_vmm_match'] else 'NO'} |"
        )

    md.extend(
        [
            "",
            "## 2. Full-Module Physical Page-Residency Census (Passive-Reader Observability)",
            "",
            "| Module | Image Size (MiB) | Total 4 KiB Pages | Resident (`Present=1`) | Non-Resident (`Present=0`) | Resident % |",
            "| :--- | :---: | :---: | :---: | :---: | :---: |",
        ]
    )
    tex_res_rows = []
    for c in residency_census:
        md.append(
            f"| `{c['module']}` | {c['image_size_mib']:.2f} | {c['total_4k_pages']} | {c['resident_pages']} | {c['non_resident_pages']} | **{c['resident_pct']:.2f}%** |"
        )
        m_esc = c["module"].replace("_", "\\_")
        tex_res_rows.append(
            f"    \\texttt{{{m_esc}}} & {c['image_size_mib']:.2f} & {c['total_4k_pages']} & {c['resident_pages']} & {c['non_resident_pages']} & {c['resident_pct']:.2f}\\% \\\\"
        )

    if rpm_cmp:
        md.extend(
            [
                "",
                "## 3. Cross-Transport Semantic Consistency (Win32 RPM vs. Physical V2P)",
                "",
                f"- Exact Agreement: **{rpm_cmp['matched_checks']}/{rpm_cmp['total_checks']} ({rpm_cmp['agreement_pct']:.2f}%)**",
            ]
        )

    (out_dir / "v2p_audit_report.md").write_text("\n".join(md) + "\n", encoding="utf-8")

    tex = (
        "\\begin{table}[t]\n"
        "  \\centering\n"
        "  \\caption{Physical-memory x86-64 page-residency census across CS2 modules (passive-reader observability).}\n"
        "  \\label{tab:v2p-residency}\n"
        "  \\begin{tabular}{lccccc}\n"
        "    \\toprule\n"
        "    Module & Size (MiB) & Total 4 KiB Pages & Resident (\\texttt{P=1}) & Non-Resident (\\texttt{P=0}) & Resident \\% \\\\\n"
        "    \\midrule\n"
        + "\n".join(tex_res_rows)
        + "\n    \\bottomrule\n"
        "  \\end{tabular}\n"
        "\\end{table}\n"
    )
    (out_dir / "v2p_audit_tables.tex").write_text(tex, encoding="utf-8")
    return summary

# Built-in CI Self-Test (no hardware or external pip packages required)
def run_self_test() -> int:
    with tempfile.TemporaryDirectory(prefix="cs2_dma_selftest_") as td:
        root = Path(td)
        offsets = {
            "engine2.dll": {"dwBuildNumber": 0x5F4120},
            "client.dll": {"dwEntityList": 0x24A80C8, "dwLocalPlayerController": 0x22ED0E8},
        }
        off_res = run_iommu_probe(
            MockDmaBackend(iommu_enabled=False),
            device="fpga",
            condition="iommu_off",
            host_label="mock-intel-i7-7700",
            process_name="cs2.exe",
            module_name="client.dll",
            phys_probes=8,
            offsets_map=offsets,
        )
        on_res = run_iommu_probe(
            MockDmaBackend(iommu_enabled=True),
            device="fpga",
            condition="iommu_on",
            host_label="mock-intel-i7-7700",
            process_name="cs2.exe",
            module_name="client.dll",
            phys_probes=8,
            offsets_map=offsets,
        )
        assert off_res["stages"]["stage1_fpga_attached"] is True
        assert off_res["stages"]["stage2_phys_read_non_trivial"] is True
        assert off_res["stages"]["stage3_kernel_vmm_ready"] is True
        assert off_res["stages"]["stage4_process_v2p_pe_valid"] is True
        assert off_res["stages"]["stage5_semantic_roots_plausible"] is True

        assert on_res["stages"]["stage1_fpga_attached"] is True
        assert on_res["stages"]["stage2_phys_read_non_trivial"] is False
        assert on_res["stages"]["stage3_kernel_vmm_ready"] is False
        assert on_res["stages"]["stage4_process_v2p_pe_valid"] is False

        render_ab_report(off_res, on_res, root / "ab")
        assert (root / "ab" / "iommu_ab_report.md").is_file()
        assert (root / "ab" / "iommu_ab_table.tex").is_file()

        bench_res = run_dma_benchmark(
            MockDmaBackend(iommu_enabled=False),
            device="fpga",
            host_label="mock-intel-i7-7700",
            process_name="cs2.exe",
            module_name="client.dll",
            runs=10,
            scatter_count=32,
            page_sample_count=64,
            out_dir=root / "bench",
        )
        assert bench_res["runs_per_metric"] == 10
        assert (root / "bench" / "dma_bench_raw.csv").is_file()
        assert (root / "bench" / "dma_bench_table.tex").is_file()

        dma_snap = capture_dma_semantic_snapshot(
            MockDmaBackend(iommu_enabled=False), "fpga", "cs2.exe", offsets
        )
        rpm_snap = dict(dma_snap, transport="win32_rpm")
        cmp_res = compare_rpm_vs_dma(rpm_snap, dma_snap, root / "cmp")
        assert cmp_res["agreement_pct"] == 100.0
        assert cmp_res["total_checks"] >= 6

        rpm_file = root / "snap_rpm.json"
        rpm_file.write_text(json.dumps(rpm_snap), encoding="utf-8")
        v2p_res = run_v2p_audit(
            MockDmaBackend(iommu_enabled=False),
            device="mock_phys.raw",
            host_label="mock-win10-19045",
            process_name="cs2.exe",
            module_names=["client.dll", "engine2.dll"],
            offsets_map=offsets,
            out_dir=root / "v2p",
            rpm_json_path=rpm_file,
        )
        assert v2p_res["critical_walks_total"] == 5
        assert v2p_res["critical_walks_manual_vs_vmm_matched"] == 5
        assert v2p_res["module_residency_census"][0]["resident_pages"] == 24
        assert v2p_res["module_residency_census"][0]["non_resident_pages"] == 8
        assert v2p_res["rpm_cross_check"]["agreement_pct"] == 100.0
        assert (root / "v2p" / "v2p_walk_traces.csv").is_file()
        assert (root / "v2p" / "v2p_audit_tables.tex").is_file()

    print("[PASS] benchmark_dma.py self-test passed (IOMMU A/B + repeatability + RPM/DMA + 4-level x86-64 V2P audit).")
    return 0

# CLI entrypoint
def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(description="Read-only FPGA PCIe DMA evaluation & IOMMU A/B harness.")
    sub = p.add_subparsers(dest="cmd", required=True)

    sp_probe = sub.add_parser("iommu-probe", help="Run 5-stage IOMMU A/B probe on live FPGA.")
    sp_probe.add_argument("--device", default="fpga", help="MemProcFS device string (default: fpga)")
    sp_probe.add_argument("--condition", required=True, choices=["iommu_off", "iommu_on"])
    sp_probe.add_argument("--host-label", required=True, help="e.g. intel-i7-7700 or amd-4800h")
    sp_probe.add_argument("--process", default="cs2.exe", help="Target offline process (default: cs2.exe)")
    sp_probe.add_argument("--module", default="client.dll", help="Target module (default: client.dll)")
    sp_probe.add_argument("--phys-probes", type=int, default=16, help="Number of 4 KiB physical probe pages")
    sp_probe.add_argument("--offsets-json", type=Path, default=None, help="Optional offsets.json from standalone dumper")
    sp_probe.add_argument("--host-posture", type=Path, default=None, help="Optional JSON from capture_host_posture.ps1")
    sp_probe.add_argument("--out", type=Path, required=True, help="Output JSON path")

    sp_ab = sub.add_parser("compare-ab", help="Generate Markdown + LaTeX IOMMU A/B comparison table.")
    sp_ab.add_argument("--off-json", type=Path, required=True)
    sp_ab.add_argument("--on-json", type=Path, required=True)
    sp_ab.add_argument("--out-dir", type=Path, required=True)

    sp_bench = sub.add_parser("bench", help="Run N-round DMA throughput/latency/scatter repeatability benchmark.")
    sp_bench.add_argument("--device", default="fpga")
    sp_bench.add_argument("--host-label", required=True)
    sp_bench.add_argument("--process", default="cs2.exe")
    sp_bench.add_argument("--module", default="client.dll")
    sp_bench.add_argument("--runs", type=int, default=30, help="Rounds per metric (recommended >= 30)")
    sp_bench.add_argument("--scatter-count", type=int, default=64, help="Non-contiguous 64B reads per batch")
    sp_bench.add_argument("--page-samples", type=int, default=256, help="Module pages sampled for residency rate")
    sp_bench.add_argument("--out-dir", type=Path, required=True)

    sp_rpm = sub.add_parser("snapshot-rpm", help="Capture read-only Win32 RPM snapshot on target host.")
    sp_rpm.add_argument("--process", default="cs2.exe")
    sp_rpm.add_argument("--offsets-json", type=Path, default=None)
    sp_rpm.add_argument("--out", type=Path, required=True)

    sp_dma = sub.add_parser("snapshot-dma", help="Capture read-only PCIe DMA snapshot on secondary host.")
    sp_dma.add_argument("--device", default="fpga")
    sp_dma.add_argument("--process", default="cs2.exe")
    sp_dma.add_argument("--offsets-json", type=Path, default=None)
    sp_dma.add_argument("--out", type=Path, required=True)

    sp_cmp = sub.add_parser("compare-rpm", help="Compare RPM vs DMA snapshots for semantic consistency.")
    sp_cmp.add_argument("--rpm-json", type=Path, required=True)
    sp_cmp.add_argument("--dma-json", type=Path, required=True)
    sp_cmp.add_argument("--out-dir", type=Path, required=True)

    sp_v2p = sub.add_parser("v2p-audit", help="Run raw-physical x86-64 4-level V2P walk & module residency census.")
    sp_v2p.add_argument("--device", required=True, help="Physical memory dump (.raw), 'pmem', or 'fpga'")
    sp_v2p.add_argument("--host-label", required=True, help="Host label, e.g. win10-19045-64gb")
    sp_v2p.add_argument("--process", default="cs2.exe")
    sp_v2p.add_argument("--modules", default="client.dll,engine2.dll", help="Comma-separated modules to audit")
    sp_v2p.add_argument("--offsets-json", type=Path, default=None)
    sp_v2p.add_argument("--rpm-json", type=Path, default=None, help="Optional Win32 RPM snapshot JSON for cross-check")
    sp_v2p.add_argument("--out-dir", type=Path, required=True)

    sub.add_parser("self-test", help="Run offline deterministic self-test without FPGA hardware.")
    return p


def main(argv: Optional[Sequence[str]] = None) -> int:
    args = build_parser().parse_args(argv)
    if args.cmd == "self-test":
        return run_self_test()

    if args.cmd == "iommu-probe":
        offsets = load_offsets_json(args.offsets_json)
        res = run_iommu_probe(
            MemProcFsBackend(),
            device=args.device,
            condition=args.condition,
            host_label=args.host_label,
            process_name=args.process,
            module_name=args.module,
            phys_probes=args.phys_probes,
            offsets_map=offsets,
            host_posture_path=args.host_posture,
        )
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(json.dumps(res, indent=2), encoding="utf-8")
        print(f"[+] IOMMU probe ({args.condition}) saved -> {args.out}")
        print(json.dumps(res["stages"], indent=2))
        return 0

    if args.cmd == "compare-ab":
        off_d = json.loads(args.off_json.read_text(encoding="utf-8"))
        on_d = json.loads(args.on_json.read_text(encoding="utf-8"))
        render_ab_report(off_d, on_d, args.out_dir.resolve())
        print(f"[+] IOMMU A/B report saved -> {args.out_dir.resolve()}")
        return 0

    if args.cmd == "bench":
        run_dma_benchmark(
            MemProcFsBackend(),
            device=args.device,
            host_label=args.host_label,
            process_name=args.process,
            module_name=args.module,
            runs=args.runs,
            scatter_count=args.scatter_count,
            page_sample_count=args.page_samples,
            out_dir=args.out_dir.resolve(),
        )
        print(f"[+] DMA repeatability benchmark saved -> {args.out_dir.resolve()}")
        return 0

    if args.cmd == "snapshot-rpm":
        offsets = load_offsets_json(args.offsets_json)
        snap = capture_win32_rpm_snapshot(args.process, offsets)
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(json.dumps(snap, indent=2), encoding="utf-8")
        print(f"[+] Win32 RPM snapshot saved -> {args.out}")
        return 0

    if args.cmd == "snapshot-dma":
        offsets = load_offsets_json(args.offsets_json)
        snap = capture_dma_semantic_snapshot(MemProcFsBackend(), args.device, args.process, offsets)
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(json.dumps(snap, indent=2), encoding="utf-8")
        print(f"[+] PCIe DMA snapshot saved -> {args.out}")
        return 0

    if args.cmd == "compare-rpm":
        rpm_s = json.loads(args.rpm_json.read_text(encoding="utf-8"))
        dma_s = json.loads(args.dma_json.read_text(encoding="utf-8"))
        rep = compare_rpm_vs_dma(rpm_s, dma_s, args.out_dir.resolve())
        print(f"[+] RPM vs DMA agreement: {rep['matched_checks']}/{rep['total_checks']} ({rep['agreement_pct']:.2f}%)")
        return 0

    if args.cmd == "v2p-audit":
        offsets = load_offsets_json(args.offsets_json)
        mods = [m.strip() for m in args.modules.split(",") if m.strip()]
        res = run_v2p_audit(
            MemProcFsBackend(),
            device=args.device,
            host_label=args.host_label,
            process_name=args.process,
            module_names=mods,
            offsets_map=offsets,
            out_dir=args.out_dir.resolve(),
            rpm_json_path=args.rpm_json,
        )
        print(
            f"[+] V2P audit complete -> {args.out_dir.resolve()} "
            f"(walks matched: {res['critical_walks_manual_vs_vmm_matched']}/{res['critical_walks_total']})"
        )
        return 0

    return 1


if __name__ == "__main__":
    raise SystemExit(main())
