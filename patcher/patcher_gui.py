"""
Discord Phoenix (Rust/GPUI) — Modern Desktop GUI Patcher
- Modern Discord-styled UI (opens in a clean native app window via Edge/Chrome --app mode)
- 100% dynamic PE + byte-signature scanner (zero hardcoded offsets/RVAs)
- Unlimited Accounts (> 5 accounts: UI + persistent accounts.json save)
- Account Reorder (⋮⋮ drag & drop + 60 FPS overlay, compiled from src/ on the fly)
"""
from __future__ import annotations

import http.server
import json
import os
import re
import shutil
import socketserver
import struct
import subprocess
import sys
import threading
import time
import webbrowser
from dataclasses import dataclass
from pathlib import Path
from typing import Callable


# ---------------------------------------------------------------------------
# Dynamic PE & Signature Scanner (zero hardcoded offsets)
# ---------------------------------------------------------------------------

@dataclass
class ScanResult:
    off_check_can_add: int
    check_can_add_already: bool
    off_at_limit_jump: int
    at_limit_already: bool
    off_split_off_jump: int
    split_off_already: bool
    off_version_import: int
    version_import_already: bool
    off_dep_load_flags: int
    dep_load_flags_already: bool
    rva_render: int
    rva_px: int
    rva_px_card_ret: int
    rva_div_style: int
    rva_modal_drop: int


class PEImage:
    def __init__(self, data: bytes):
        self.data = data
        if data[:2] != b"MZ":
            raise ValueError("Not a valid PE file (missing MZ header).")
        pe = struct.unpack_from("<I", data, 0x3C)[0]
        if data[pe:pe + 4] != b"PE\0\0":
            raise ValueError("Not a valid PE file (missing PE signature).")
        self.pe = pe
        self.nsec = struct.unpack_from("<H", data, pe + 6)[0]
        self.opthdr_sz = struct.unpack_from("<H", data, pe + 20)[0]
        magic = struct.unpack_from("<H", data, pe + 24)[0]
        if magic != 0x20B:
            raise ValueError("Only 64-bit (PE32+) Windows executables are supported.")
        self.imgbase = struct.unpack_from("<Q", data, pe + 24 + 24)[0]
        self.imp_rva = struct.unpack_from("<I", data, pe + 24 + 112 + 8)[0]
        self.lc_rva = struct.unpack_from("<I", data, pe + 24 + 112 + 10 * 8)[0]

        self.sections: list[tuple[str, int, int, int, int]] = []
        sec_off = pe + 24 + self.opthdr_sz
        for i in range(self.nsec):
            s = data[sec_off + i * 40:sec_off + (i + 1) * 40]
            name = s[:8].rstrip(b"\0").decode("latin1")
            vsz, vaddr, rsz, rptr = struct.unpack_from("<IIII", s, 8)
            self.sections.append((name, vaddr, vaddr + max(vsz, rsz), rptr, rsz))

    def rva_to_off(self, rva: int) -> int | None:
        for _, vs, ve, rptr, _ in self.sections:
            if vs <= rva < ve:
                return rptr + (rva - vs)
        return None

    def va_to_off(self, va: int) -> int | None:
        return self.rva_to_off(va - self.imgbase)

    def section(self, name: str) -> tuple[int, int, int]:
        for n, vs, _, rptr, rsz in self.sections:
            if n == name:
                return (self.imgbase + vs, rptr, rsz)
        raise RuntimeError(f"PE section {name!r} not found.")


def scan_binary(exe_path: Path, log: Callable[[str], None]) -> ScanResult:
    log(f"Reading {exe_path.name} ({exe_path.stat().st_size / (1024*1024):.1f} MB)...")
    data = exe_path.read_bytes()
    pe = PEImage(data)
    text_va, text_off, text_sz = pe.section(".text")
    rdata_va, rdata_off, rdata_sz = pe.section(".rdata")
    text = data[text_off:text_off + text_sz]
    rdata = data[rdata_off:rdata_off + rdata_sz]

    # 1. Unlimited Accounts: check_can_add
    m_can = list(re.finditer(rb"\x48\x83\xfa\x05\x72.\xc6\x41\x18\x01", text, re.DOTALL))
    if len(m_can) != 1:
        raise RuntimeError(f"Could not uniquely locate check_can_add (found {len(m_can)} matches).")
    cmp_idx = m_can[0].start()
    prologue_idx = None
    already_can = False
    for back in range(16, 48):
        pos = cmp_idx - back
        if pos < 0:
            break
        if text[pos:pos + 5] == b"\x55\x56\x48\x83\xec":
            prologue_idx = pos
            already_can = False
            break
        if text[pos:pos + 3] == b"\xb0\x01\xc3" and text[pos + 3:pos + 5] == b"\x83\xec":
            prologue_idx = pos
            already_can = True
            break
    if prologue_idx is None:
        raise RuntimeError("Found check_can_add body, but could not locate its prologue.")
    off_check_can_add = text_off + prologue_idx
    log(f"[OK] check_can_add          @ {hex(off_check_can_add)} ({'already patched' if already_can else 'ready'})")

    # 2. Unlimited Accounts: at_limit flag clear
    m_lim = list(re.finditer(rb"\x48\x83[\x78-\x7f]\x58\x04(\x77\x07|\x90\x90)\xc6[\x80-\x87]\x90\x00\x00\x00\x00", text))
    if len(m_lim) != 1:
        raise RuntimeError(f"Could not uniquely locate at_limit check (found {len(m_lim)} matches).")
    off_at_limit_jump = text_off + m_lim[0].start() + 5
    at_limit_already = m_lim[0].group(1) == b"\x90\x90"
    log(f"[OK] at_limit branch        @ {hex(off_at_limit_jump)} ({'already patched' if at_limit_already else 'ready'})")

    # 3. Unlimited Accounts: accounts.split_off(5) persistence truncation
    m_split = list(re.finditer(rb"\x48\x8b\x5a\x10\x48\x83\xfb\x05([\x76\xeb]).\x48\x89\xd7\x48\x83\xc3\xfb", text, re.DOTALL))
    if len(m_split) != 1:
        raise RuntimeError(f"Could not uniquely locate accounts.split_off(5) (found {len(m_split)} matches).")
    off_split_off_jump = text_off + m_split[0].start() + 8
    split_off_already = m_split[0].group(1) == b"\xeb"
    log(f"[OK] accounts.split_off(5)  @ {hex(off_split_off_jump)} ({'already patched' if split_off_already else 'ready'})")

    # 4. PE Import Directory: version.dll / vers1on.dll
    imp_off = pe.rva_to_off(pe.imp_rva)
    if imp_off is None:
        raise RuntimeError("Could not resolve PE Import Directory.")
    off_version_import = None
    version_import_already = False
    cur = imp_off
    while True:
        _, _, _, name_rva, _ = struct.unpack_from("<IIIII", data, cur)
        if not name_rva:
            break
        noff = pe.rva_to_off(name_rva)
        if noff is not None:
            end = data.index(b"\0", noff)
            dll_name = data[noff:end].decode("latin1").lower()
            if dll_name == "version.dll":
                off_version_import = noff
                version_import_already = False
                break
            if dll_name == "vers1on.dll":
                off_version_import = noff
                version_import_already = True
                break
        cur += 20
    if off_version_import is None:
        raise RuntimeError("Could not find version.dll import entry in PE Import Directory.")
    log(f"[OK] PE version.dll import  @ {hex(off_version_import)} ({'already vers1on.dll' if version_import_already else 'ready'})")

    # 5. PE LoadConfig: DependentLoadFlags (+0x4E)
    lc_off = pe.rva_to_off(pe.lc_rva)
    if lc_off is None:
        raise RuntimeError("Could not resolve PE LoadConfig Directory.")
    off_dep_load_flags = lc_off + 0x4E
    dep_flags = struct.unpack_from("<H", data, off_dep_load_flags)[0]
    dep_load_flags_already = (dep_flags == 0)
    log(f"[OK] DependentLoadFlags     @ {hex(off_dep_load_flags)} (val={hex(dep_flags)})")

    # 6. Dynamic RVAs for vers1on.dll
    def find_string_xrefs_in_range(needle: bytes, start: int = 0, end: int | None = None) -> list[int]:
        targets = {rdata_va + m.start() for m in re.finditer(re.escape(needle), rdata)}
        if not targets:
            return []
        chunk = text[start:end]
        hits: list[int] = []
        for m in re.finditer(rb"[\x48\x4c]\x8d[\x05\x0d\x15\x1d\x25\x2d\x35\x3d]", chunk):
            idx = start + m.start()
            if idx + 7 <= len(text):
                disp = struct.unpack_from("<i", text, idx + 3)[0]
                va = text_va + idx
                if va + 7 + disp in targets:
                    hits.append(va)
        return hits

    max_xrefs = find_string_xrefs_in_range(b"MULTI_ACCOUNT_MAX_ACCOUNTS_ERROR")
    if len(max_xrefs) != 1:
        raise RuntimeError(f"Expected 1 xref to MULTI_ACCOUNT_MAX_ACCOUNTS_ERROR, got {len(max_xrefs)}.")
    render_xref_idx = max_xrefs[0] - text_va
    render_start = text.rfind(b"\x55\x41\x57\x41\x56\x41\x55\x41\x54\x56\x57\x53", max(0, render_xref_idx - 0x400), render_xref_idx)
    if render_start == -1:
        raise RuntimeError("Could not locate MultiAccountsList::render prologue.")
    rva_render = (text_va + render_start) - pe.imgbase

    card_xrefs = find_string_xrefs_in_range(b"account-card", render_start, min(len(text), render_start + 0x2000))
    if not card_xrefs:
        raise RuntimeError("Could not locate account-card xref inside MultiAccountsList::render.")
    card_idx = card_xrefs[0] - text_va
    m_px = re.search(rb"\xb1\x10\xe8....\x90.{0,24}\x66\x0f\x6f\xc8\xe8(....)", text[card_idx:card_idx + 0x200], re.DOTALL)
    if not m_px:
        raise RuntimeError("Could not locate account-card px(16.0) call.")
    px_call_idx = card_idx + m_px.end() - 5
    px_disp = struct.unpack_from("<i", m_px.group(1), 0)[0]
    rva_px_card_ret = (text_va + px_call_idx + 5) - pe.imgbase
    rva_px = (text_va + px_call_idx + 5 + px_disp) - pe.imgbase

    px_off_in_text = (pe.imgbase + rva_px) - text_va
    m_style = re.search(rb"\xe8(....)\x90", text[px_off_in_text:px_off_in_text + 0x40], re.DOTALL)
    if not m_style:
        raise RuntimeError("Could not locate Div::style_mut call inside Div::px.")
    style_call_idx = px_off_in_text + m_style.start()
    style_disp = struct.unpack_from("<i", m_style.group(1), 0)[0]
    rva_div_style = (text_va + style_call_idx + 5 + style_disp) - pe.imgbase

    manage_xrefs = find_string_xrefs_in_range(b"SWITCH_ACCOUNTS_MANAGE_ACCOUNTS")
    rva_modal_drop = None
    for mx in manage_xrefs:
        midx = mx - text_va
        win_start = max(0, midx - 0x100)
        for lm in re.finditer(rb"[\x48\x4c]\x8d[\x05\x0d\x15\x1d\x25\x2d\x35\x3d]", text[win_start:midx]):
            lidx = win_start + lm.start()
            disp = struct.unpack_from("<i", text, lidx + 3)[0]
            cand_va = text_va + lidx + 7 + disp
            cand_off = pe.va_to_off(cand_va)
            if cand_off is None or cand_off + 0x30 > len(data):
                continue
            fn_drop, _, al_v, _, fn_act = struct.unpack_from("<QQQQQ", data, cand_off)
            if al_v == 8 and text_va <= fn_drop < text_va + text_sz and text_va <= fn_act < text_va + text_sz:
                act_idx = fn_act - text_va
                if b"\x61\x63\x63\x6f\x75\x6e\x74\x73" in text[act_idx:act_idx + 0x120]:
                    rva_modal_drop = fn_drop - pe.imgbase
                    break
        if rva_modal_drop is not None:
            break
    if rva_modal_drop is None:
        raise RuntimeError("Could not locate ManageAccounts modal drop_in_place RVA.")

    log(f"[OK] RVAs render={hex(rva_render)} px={hex(rva_px)} ret={hex(rva_px_card_ret)}")
    log(f"[OK] RVAs div_style={hex(rva_div_style)} modal_drop={hex(rva_modal_drop)}")

    return ScanResult(
        off_check_can_add=off_check_can_add,
        check_can_add_already=already_can,
        off_at_limit_jump=off_at_limit_jump,
        at_limit_already=at_limit_already,
        off_split_off_jump=off_split_off_jump,
        split_off_already=split_off_already,
        off_version_import=off_version_import,
        version_import_already=version_import_already,
        off_dep_load_flags=off_dep_load_flags,
        dep_load_flags_already=dep_load_flags_already,
        rva_render=rva_render,
        rva_px=rva_px,
        rva_px_card_ret=rva_px_card_ret,
        rva_div_style=rva_div_style,
        rva_modal_drop=rva_modal_drop,
    )


def find_gxx() -> str | None:
    which = shutil.which("g++")
    if which:
        return which
    for cand in [
        r"C:\msys64\mingw64\bin\g++.exe",
        r"C:\msys64\ucrt64\bin\g++.exe",
        r"C:\mingw64\bin\g++.exe",
        r"C:\Program Files\mingw-w64\mingw64\bin\g++.exe",
    ]:
        if os.path.isfile(cand):
            return cand
    return None


def compile_dll(repo_root: Path, out_dll: Path, log: Callable[[str], None]) -> None:
    gxx = find_gxx()
    if not gxx:
        raise RuntimeError(
            "MinGW-w64 g++ was not found. Install MSYS2 (pacman -S mingw-w64-x86_64-gcc) or add g++.exe to PATH."
        )
    src_cpp = repo_root / "src" / "version_proxy.cpp"
    src_def = repo_root / "src" / "version.def"
    if not src_cpp.is_file() or not src_def.is_file():
        raise FileNotFoundError(f"Source files missing in {repo_root / 'src'}")

    log(f"Compiling vers1on.dll from source ({Path(gxx).name})...")
    cmd = [
        gxx, "-O2", "-std=c++20", "-shared", "-static",
        "-static-libgcc", "-static-libstdc++",
        str(src_cpp), str(src_def),
        "-o", str(out_dll),
        "-luser32", "-lgdi32", "-lshell32", "-lole32",
    ]
    creationflags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
    res = subprocess.run(cmd, capture_output=True, text=True, creationflags=creationflags)
    if res.returncode != 0:
        err = (res.stderr or res.stdout or "Unknown compiler error").strip()
        raise RuntimeError(f"g++ compilation failed (exit {res.returncode}):\n{err}")
    log(f"[OK] Compiled {out_dll.name} ({out_dll.stat().st_size / 1024:.0f} KB)")


def apply_patches(
    exe_path: Path,
    repo_root: Path,
    do_unlimited: bool,
    do_reorder: bool,
    make_backup: bool,
    log: Callable[[str], None],
) -> None:
    if not exe_path.is_file():
        raise FileNotFoundError(f"File not found: {exe_path}")

    scan = scan_binary(exe_path, log)

    if make_backup:
        bak = exe_path.with_suffix(exe_path.suffix + ".bak")
        if not bak.exists():
            log(f"Creating backup: {bak.name}...")
            shutil.copy2(exe_path, bak)
        else:
            log(f"[OK] Backup already exists: {bak.name}")

    if do_reorder:
        out_dll = exe_path.parent / "vers1on.dll"
        compile_dll(repo_root, out_dll, log)
        ini_path = exe_path.parent / "phoenix_hooks.ini"
        ini_path.write_text(
            f"rva_render={hex(scan.rva_render)}\n"
            f"rva_px={hex(scan.rva_px)}\n"
            f"rva_px_card_ret={hex(scan.rva_px_card_ret)}\n"
            f"rva_div_style={hex(scan.rva_div_style)}\n"
            f"rva_modal_drop={hex(scan.rva_modal_drop)}\n",
            encoding="utf-8",
        )
        log(f"[OK] Wrote dynamic hook config -> {ini_path.name}")

    try:
        with open(exe_path, "r+b") as f:
            if do_unlimited:
                if not scan.check_can_add_already:
                    f.seek(scan.off_check_can_add)
                    f.write(b"\xb0\x01\xc3")
                    log("[+] Patched check_can_add (UI 5-account cap bypassed)")
                if not scan.at_limit_already:
                    f.seek(scan.off_at_limit_jump)
                    f.write(b"\x90\x90")
                    log("[+] Patched at_limit branch")
                if not scan.split_off_already:
                    f.seek(scan.off_split_off_jump)
                    f.write(b"\xeb")
                    log("[+] Patched accounts.split_off(5) (accounts persist across restarts)")

            if do_reorder:
                if not scan.version_import_already:
                    f.seek(scan.off_version_import)
                    f.write(b"vers1on.dll")
                    log("[+] Redirected PE import version.dll -> vers1on.dll")
                if not scan.dep_load_flags_already:
                    f.seek(scan.off_dep_load_flags)
                    f.write(b"\x00\x00")
                    log("[+] Cleared LoadConfig.DependentLoadFlags")
    except PermissionError:
        raise RuntimeError(
            "Cannot write to DiscordDevelopment.exe — close Discord Phoenix first, then click Patch again."
        )

    log("[DONE] Discord Phoenix patched successfully! You can now launch DiscordDevelopment.exe.")


# ---------------------------------------------------------------------------
# Modern Desktop Web-UI (Edge/Chrome --app mode + local Python API)
# ---------------------------------------------------------------------------

UI_HTML = r"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width,initial-scale=1" />
<title>Discord Phoenix Patcher</title>
<style>
  :root {
    --bg: #0f1014;
    --surface: #18191e;
    --surface-2: #22242c;
    --border: rgba(255, 255, 255, 0.075);
    --text: #f2f3f5;
    --muted: #949ba4;
    --blurple: #5865f2;
    --blurple-h: #4752c4;
    --green: #23a55a;
    --red: #f23f43;
    --amber: #f0b232;
  }
  * { box-sizing: border-box; margin: 0; padding: 0; user-select: none; }
  body {
    font-family: "Segoe UI Variable", "Segoe UI", system-ui, -apple-system, sans-serif;
    background:
      radial-gradient(620px 260px at 85% -10%, rgba(88, 101, 242, 0.22), transparent 65%),
      radial-gradient(480px 240px at 10% 110%, rgba(35, 165, 90, 0.10), transparent 65%),
      var(--bg);
    color: var(--text);
    min-height: 100vh;
    padding: 22px 24px 20px;
    display: flex;
    flex-direction: column;
    gap: 14px;
    overflow: hidden;
  }
  .header {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 12px;
  }
  .brand {
    display: flex;
    align-items: center;
    gap: 12px;
  }
  .logo {
    width: 40px;
    height: 40px;
    border-radius: 12px;
    background: linear-gradient(135deg, #5865f2 0%, #7b61ff 100%);
    display: grid;
    place-items: center;
    box-shadow: 0 8px 22px rgba(88, 101, 242, 0.35);
    flex-shrink: 0;
  }
  .title { font-size: 17px; font-weight: 700; letter-spacing: -0.01em; }
  .subtitle { font-size: 12px; color: var(--muted); margin-top: 2px; }
  .badge {
    font-size: 11px;
    font-weight: 600;
    color: #c9cdfb;
    background: rgba(88, 101, 242, 0.16);
    border: 1px solid rgba(88, 101, 242, 0.35);
    padding: 4px 10px;
    border-radius: 999px;
    white-space: nowrap;
  }
  .card {
    background: rgba(24, 25, 30, 0.88);
    border: 1px solid var(--border);
    border-radius: 14px;
    padding: 14px 16px;
    backdrop-filter: blur(12px);
  }
  .label {
    font-size: 11px;
    font-weight: 700;
    letter-spacing: 0.06em;
    color: var(--muted);
    text-transform: uppercase;
    margin-bottom: 10px;
  }
  .path-row {
    display: flex;
    gap: 8px;
  }
  .path-input {
    flex: 1;
    background: #101116;
    border: 1px solid var(--border);
    border-radius: 9px;
    color: var(--text);
    font-size: 12.5px;
    padding: 9px 12px;
    outline: none;
    user-select: text;
    transition: border-color 140ms ease;
  }
  .path-input:focus { border-color: var(--blurple); }
  .path-input::placeholder { color: #5c626e; }

  .btn {
    border: none;
    border-radius: 9px;
    font-family: inherit;
    font-size: 12.5px;
    font-weight: 600;
    padding: 9px 15px;
    cursor: pointer;
    display: inline-flex;
    align-items: center;
    justify-content: center;
    gap: 7px;
    transition: transform 90ms ease, background 140ms ease, opacity 140ms ease;
  }
  .btn:active { transform: scale(0.98); }
  .btn:disabled { opacity: 0.5; cursor: not-allowed; }
  .btn-secondary {
    background: var(--surface-2);
    color: var(--text);
    border: 1px solid var(--border);
  }
  .btn-secondary:hover:not(:disabled) { background: #2c2f3a; }
  .btn-primary {
    background: linear-gradient(135deg, #5865f2 0%, #6670ff 100%);
    color: #fff;
    box-shadow: 0 6px 18px rgba(88, 101, 242, 0.32);
    padding: 10px 20px;
    font-size: 13px;
  }
  .btn-primary:hover:not(:disabled) { background: linear-gradient(135deg, #4b57e0 0%, #5865f2 100%); }

  .option {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 14px;
    padding: 9px 0;
  }
  .option + .option { border-top: 1px solid rgba(255, 255, 255, 0.055); }
  .opt-info { display: flex; flex-direction: column; gap: 2px; }
  .opt-title { font-size: 13px; font-weight: 600; color: var(--text); display: flex; align-items: center; gap: 7px; }
  .opt-desc { font-size: 11.5px; color: var(--muted); }
  .pill-tag {
    font-size: 10px;
    font-weight: 700;
    padding: 2px 6px;
    border-radius: 5px;
    background: rgba(35, 165, 90, 0.16);
    color: #4cd987;
  }

  /* Discord-style toggle switch */
  .switch { position: relative; width: 40px; height: 22px; flex-shrink: 0; }
  .switch input { opacity: 0; width: 0; height: 0; }
  .slider {
    position: absolute; inset: 0;
    background: #3a3d49;
    border-radius: 999px;
    cursor: pointer;
    transition: background 160ms ease;
  }
  .slider::before {
    content: "";
    position: absolute;
    width: 16px; height: 16px;
    left: 3px; top: 3px;
    background: #fff;
    border-radius: 50%;
    transition: transform 160ms cubic-bezier(0.2, 0.8, 0.2, 1);
    box-shadow: 0 2px 4px rgba(0, 0, 0, 0.35);
  }
  .switch input:checked + .slider { background: var(--blurple); }
  .switch input:checked + .slider::before { transform: translateX(18px); }

  .actions {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 10px;
  }
  .actions-left { display: flex; gap: 8px; }
  .status-pill {
    font-size: 11.5px;
    color: var(--muted);
    display: inline-flex;
    align-items: center;
    gap: 6px;
  }
  .dot { width: 8px; height: 8px; border-radius: 50%; background: var(--green); }
  .dot.busy { background: var(--amber); animation: pulse 1s infinite; }
  .dot.err { background: var(--red); }
  @keyframes pulse { 0%,100% { opacity: 1; } 50% { opacity: 0.35; } }

  .console {
    flex: 1;
    min-height: 120px;
    background: #0b0c0f;
    border: 1px solid var(--border);
    border-radius: 12px;
    padding: 10px 12px;
    font-family: "Cascadia Code", "Consolas", monospace;
    font-size: 11.5px;
    line-height: 1.55;
    overflow-y: auto;
    user-select: text;
  }
  .log-line { white-space: pre-wrap; word-break: break-word; }
  .log-ok { color: #4cd987; }
  .log-add { color: #8ea1ff; }
  .log-err { color: #ff6b6e; }
  .log-muted { color: #7e8591; }
</style>
</head>
<body>
  <div class="header">
    <div class="brand">
      <div class="logo">
        <svg width="22" height="22" viewBox="0 0 24 24" fill="none" stroke="#fff" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round">
          <circle cx="9" cy="6" r="1.3" fill="#fff"/><circle cx="15" cy="6" r="1.3" fill="#fff"/>
          <circle cx="9" cy="12" r="1.3" fill="#fff"/><circle cx="15" cy="12" r="1.3" fill="#fff"/>
          <circle cx="9" cy="18" r="1.3" fill="#fff"/><circle cx="15" cy="18" r="1.3" fill="#fff"/>
        </svg>
      </div>
      <div>
        <div class="title">Discord Phoenix Patcher</div>
        <div class="subtitle">Zero-hardcoded dynamic patcher &bull; Source-only build</div>
      </div>
    </div>
    <div class="badge">Rust / GPUI</div>
  </div>

  <div class="card">
    <div class="label">Discord Phoenix Executable</div>
    <div class="path-row">
      <input id="exePath" class="path-input" type="text" placeholder="Select DiscordDevelopment.exe..." />
      <button id="btnBrowse" class="btn btn-secondary" onclick="browseExe()">
        <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
          <path d="M22 19a2 2 0 0 1-2 2H4a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h5l2 3h9a2 2 0 0 1 2 2z"/>
        </svg>
        Browse
      </button>
    </div>
  </div>

  <div class="card">
    <div class="label">Patches</div>
    <div class="option">
      <div class="opt-info">
        <div class="opt-title">Unlimited Accounts <span class="pill-tag">&gt; 5 accounts</span></div>
        <div class="opt-desc">Bypasses UI 5-account limit &amp; prevents accounts.json truncation on restart</div>
      </div>
      <label class="switch"><input id="optUnlimited" type="checkbox" checked /><span class="slider"></span></label>
    </div>
    <div class="option">
      <div class="opt-info">
        <div class="opt-title">Account Reorder (⋮⋮ Drag &amp; Drop)</div>
        <div class="opt-desc">Compiles vers1on.dll from src/ &amp; resolves hook RVAs dynamically</div>
      </div>
      <label class="switch"><input id="optReorder" type="checkbox" checked /><span class="slider"></span></label>
    </div>
    <div class="option">
      <div class="opt-info">
        <div class="opt-title">Automatic Backup</div>
        <div class="opt-desc">Saves DiscordDevelopment.exe.bak before modifying the binary</div>
      </div>
      <label class="switch"><input id="optBackup" type="checkbox" checked /><span class="slider"></span></label>
    </div>
  </div>

  <div class="actions">
    <div class="actions-left">
      <button id="btnPatch" class="btn btn-primary" onclick="runPatch()">
        <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.3" stroke-linecap="round" stroke-linejoin="round">
          <polygon points="13 2 3 14 12 14 11 22 21 10 12 10 13 2"/>
        </svg>
        Patch Discord
      </button>
      <button id="btnRestore" class="btn btn-secondary" onclick="runRestore()">Restore Backup</button>
    </div>
    <div class="status-pill"><span id="statusDot" class="dot"></span><span id="statusText">Ready</span></div>
  </div>

  <div id="console" class="console">
    <div class="log-line log-muted">Ready. Click Browse to select your DiscordDevelopment.exe, then click Patch Discord.</div>
  </div>

<script>
  const con = document.getElementById('console');
  const dot = document.getElementById('statusDot');
  const st  = document.getElementById('statusText');

  function addLog(text) {
    const div = document.createElement('div');
    div.className = 'log-line ' + (
      text.startsWith('[OK]') || text.startsWith('[DONE]') ? 'log-ok' :
      text.startsWith('[+]') ? 'log-add' :
      text.startsWith('[ERROR]') ? 'log-err' : 'log-muted'
    );
    div.textContent = text;
    con.appendChild(div);
    con.scrollTop = con.scrollHeight;
  }

  function setBusy(busy, label, isErr=false) {
    document.getElementById('btnPatch').disabled = busy;
    document.getElementById('btnRestore').disabled = busy;
    document.getElementById('btnBrowse').disabled = busy;
    dot.className = 'dot' + (busy ? ' busy' : isErr ? ' err' : '');
    st.textContent = label;
  }

  async function browseExe() {
    const r = await fetch('/api/browse', { method: 'POST' });
    const j = await r.json();
    if (j.path) document.getElementById('exePath').value = j.path;
  }

  async function pollJob() {
    while (true) {
      const r = await fetch('/api/status');
      const j = await r.json();
      for (const line of j.logs) addLog(line);
      if (!j.running) {
        if (j.error) {
          addLog('[ERROR] ' + j.error);
          setBusy(false, 'Failed', true);
        } else {
          setBusy(false, 'Completed');
        }
        return;
      }
      await new Promise(res => setTimeout(res, 180));
    }
  }

  async function runPatch() {
    let p = document.getElementById('exePath').value.trim();
    if (!p) {
      await browseExe();
      p = document.getElementById('exePath').value.trim();
      if (!p) return;
    }
    con.innerHTML = '';
    setBusy(true, 'Patching...');
    const r = await fetch('/api/patch', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        path: p,
        unlimited: document.getElementById('optUnlimited').checked,
        reorder: document.getElementById('optReorder').checked,
        backup: document.getElementById('optBackup').checked
      })
    });
    const j = await r.json();
    if (!j.ok) {
      addLog('[ERROR] ' + (j.error || 'Failed to start'));
      setBusy(false, 'Failed', true);
      return;
    }
    await pollJob();
  }

  async function runRestore() {
    const p = document.getElementById('exePath').value.trim();
    if (!p) { addLog('[ERROR] Select DiscordDevelopment.exe first.'); return; }
    setBusy(true, 'Restoring...');
    const r = await fetch('/api/restore', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ path: p })
    });
    const j = await r.json();
    if (j.ok) {
      addLog('[OK] ' + j.message);
      setBusy(false, 'Restored');
    } else {
      addLog('[ERROR] ' + j.error);
      setBusy(false, 'Failed', true);
    }
  }

  window.addEventListener('beforeunload', () => navigator.sendBeacon('/api/shutdown'));
</script>
</body>
</html>
"""


def find_browser_exe() -> str | None:
    for cand in [
        r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
        r"C:\Program Files\Microsoft\Edge\Application\msedge.exe",
        r"C:\Program Files\Google\Chrome\Application\chrome.exe",
        r"C:\Program Files (x86)\Google\Chrome\Application\chrome.exe",
        os.path.expandvars(r"%LOCALAPPDATA%\Google\Chrome\Application\chrome.exe"),
    ]:
        if os.path.isfile(cand):
            return cand
    return None


def pick_exe_dialog() -> str:
    import tkinter as tk
    from tkinter import filedialog
    root = tk.Tk()
    root.withdraw()
    root.attributes("-topmost", True)
    chosen = filedialog.askopenfilename(
        title="Select DiscordDevelopment.exe",
        filetypes=[("Discord Phoenix", "DiscordDevelopment.exe"), ("Executables", "*.exe"), ("All files", "*.*")],
    )
    root.destroy()
    return chosen or ""


def run_gui() -> None:
    repo_root = Path(__file__).resolve().parent.parent
    state = {"running": False, "logs": [], "error": None}
    lock = threading.Lock()
    shutdown_evt = threading.Event()

    class Handler(http.server.BaseHTTPRequestHandler):
        def log_message(self, format, *args):
            pass

        def _send_json(self, obj, code=200):
            body = json.dumps(obj).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self):
            if self.path == "/" or self.path.startswith("/?"):
                body = UI_HTML.encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
            elif self.path == "/api/status":
                with lock:
                    logs = state["logs"][:]
                    state["logs"].clear()
                    resp = {"running": state["running"], "logs": logs, "error": state["error"]}
                self._send_json(resp)
            else:
                self.send_error(404)

        def do_POST(self):
            length = int(self.headers.get("Content-Length", "0"))
            raw = self.rfile.read(length) if length > 0 else b"{}"
            try:
                body = json.loads(raw.decode("utf-8"))
            except Exception:
                body = {}

            if self.path == "/api/browse":
                self._send_json({"path": pick_exe_dialog()})
                return

            if self.path == "/api/shutdown":
                self._send_json({"ok": True})
                shutdown_evt.set()
                return

            if self.path == "/api/restore":
                p = str(body.get("path", "")).strip().strip('"')
                exe = Path(p)
                bak = exe.with_suffix(exe.suffix + ".bak")
                if not bak.is_file():
                    self._send_json({"ok": False, "error": f"Backup not found: {bak}"})
                    return
                try:
                    shutil.copy2(bak, exe)
                    for extra in ("vers1on.dll", "phoenix_hooks.ini"):
                        ep = exe.parent / extra
                        if ep.is_file():
                            ep.unlink()
                    self._send_json({"ok": True, "message": f"Restored {exe.name} from {bak.name}."})
                except PermissionError:
                    self._send_json({"ok": False, "error": "Close Discord Phoenix before restoring."})
                except Exception as exc:
                    self._send_json({"ok": False, "error": str(exc)})
                return

            if self.path == "/api/patch":
                with lock:
                    if state["running"]:
                        self._send_json({"ok": False, "error": "A patch job is already running."})
                        return
                    state["running"] = True
                    state["logs"].clear()
                    state["error"] = None

                p = str(body.get("path", "")).strip().strip('"')
                do_unlimited = bool(body.get("unlimited", True))
                do_reorder = bool(body.get("reorder", True))
                make_backup = bool(body.get("backup", True))

                def log_fn(msg: str):
                    with lock:
                        state["logs"].append(msg)

                def worker():
                    try:
                        apply_patches(Path(p), repo_root, do_unlimited, do_reorder, make_backup, log_fn)
                    except Exception as exc:
                        with lock:
                            state["error"] = str(exc)
                    finally:
                        with lock:
                            state["running"] = False

                threading.Thread(target=worker, daemon=True).start()
                self._send_json({"ok": True})
                return

            self.send_error(404)

    class ReusableServer(socketserver.ThreadingMixIn, http.server.HTTPServer):
        daemon_threads = True
        allow_reuse_address = True

    server = ReusableServer(("127.0.0.1", 0), Handler)
    port = server.server_address[1]
    url = f"http://127.0.0.1:{port}/"

    t = threading.Thread(target=server.serve_forever, daemon=True)
    t.start()

    browser = find_browser_exe()
    if browser:
        profile_dir = Path(os.environ.get("TEMP", ".")) / "discord_phoenix_patcher_ui"
        subprocess.Popen([
            browser,
            f"--app={url}",
            "--window-size=680,610",
            f"--user-data-dir={profile_dir}",
            "--disable-extensions",
        ])
    else:
        webbrowser.open(url)

    # Stay alive until UI closes (or max 30 min)
    shutdown_evt.wait(timeout=1800)
    time.sleep(0.2)
    server.shutdown()


if __name__ == "__main__":
    if len(sys.argv) >= 3 and sys.argv[1] == "--scan-only":
        res = scan_binary(Path(sys.argv[2]), print)
        print("SCAN_OK", res)
    elif len(sys.argv) >= 3 and sys.argv[1] == "--dump-html":
        Path(sys.argv[2]).write_text(UI_HTML, encoding="utf-8")
        print("WROTE", sys.argv[2])
    else:
        run_gui()
