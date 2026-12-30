"""
Discord Phoenix (Rust/GPUI) — Ergonomic GUI Patcher
- 100% dynamic PE + byte-signature scanner (zero hardcoded offsets/RVAs)
- Unlimited Accounts (> 5 accounts: UI + persistent accounts.json save)
- Account Reorder (⋮⋮ drag & drop + 60 FPS overlay, compiled from src/ on the fly)
"""
from __future__ import annotations

import os
import re
import shutil
import struct
import subprocess
import sys
import threading
from dataclasses import dataclass
from pathlib import Path
from typing import Callable


# ---------------------------------------------------------------------------
# Dynamic PE & Signature Scanner (zero hardcoded offsets)
# ---------------------------------------------------------------------------

@dataclass
class ScanResult:
    # Unlimited accounts (> 5) file offsets
    off_check_can_add: int
    check_can_add_already: bool
    off_at_limit_jump: int
    at_limit_already: bool
    off_split_off_jump: int
    split_off_already: bool
    # PE import & LoadConfig file offsets
    off_version_import: int
    version_import_already: bool
    off_dep_load_flags: int
    dep_load_flags_already: bool
    # Dynamic RVAs for vers1on.dll (written to phoenix_hooks.ini)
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


def find_lea_xrefs(text: bytes, text_va: int, target_va: int, start: int = 0, end: int | None = None) -> list[int]:
    """Find all `lea r64, [rip+disp32]` instructions in text[start:end] referencing target_va."""
    chunk = text[start:end]
    hits: list[int] = []
    for m in re.finditer(rb"[\x48\x4c]\x8d[\x05\x0d\x15\x1d\x25\x2d\x35\x3d]", chunk):
        idx = start + m.start()
        if idx + 7 <= len(text):
            disp = struct.unpack_from("<i", text, idx + 3)[0]
            va = text_va + idx
            if va + 7 + disp == target_va:
                hits.append(va)
    return hits


def scan_binary(exe_path: Path, log: Callable[[str], None]) -> ScanResult:
    log(f"Reading {exe_path.name} ({exe_path.stat().st_size / (1024*1024):.1f} MB)...")
    data = exe_path.read_bytes()
    pe = PEImage(data)
    text_va, text_off, text_sz = pe.section(".text")
    rdata_va, rdata_off, rdata_sz = pe.section(".rdata")
    text = data[text_off:text_off + text_sz]
    rdata = data[rdata_off:rdata_off + rdata_sz]

    # --- 1. Unlimited Accounts: check_can_add ---
    m_can = list(re.finditer(rb"\x48\x83\xfa\x05\x72.\xc6\x41\x18\x01", text, re.DOTALL))
    if len(m_can) != 1:
        raise RuntimeError(f"Could not uniquely locate check_can_add (found {len(m_can)} matches).")
    cmp_idx = m_can[0].start()
    # Walk backwards up to 48 bytes to find function prologue `push rbp; push rsi; sub rsp, ...` (or already patched `b0 01 c3`)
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
        if text[pos:pos + 6] == b"\xb0\x01\xc3\x83\xec\x38" or (
            text[pos:pos + 3] == b"\xb0\x01\xc3" and text[pos + 3:pos + 5] == b"\x83\xec"
        ):
            prologue_idx = pos
            already_can = True
            break
    if prologue_idx is None:
        raise RuntimeError("Found check_can_add body, but could not locate its prologue.")
    off_check_can_add = text_off + prologue_idx
    log(f"  [OK] check_can_add          @ file {hex(off_check_can_add)} ({'already patched' if already_can else 'ready'})")

    # --- 2. Unlimited Accounts: at_limit flag clear ---
    m_lim = list(re.finditer(rb"\x48\x83[\x78-\x7f]\x58\x04(\x77\x07|\x90\x90)\xc6[\x80-\x87]\x90\x00\x00\x00\x00", text))
    if len(m_lim) != 1:
        raise RuntimeError(f"Could not uniquely locate at_limit check (found {len(m_lim)} matches).")
    off_at_limit_jump = text_off + m_lim[0].start() + 5
    at_limit_already = m_lim[0].group(1) == b"\x90\x90"
    log(f"  [OK] at_limit branch        @ file {hex(off_at_limit_jump)} ({'already patched' if at_limit_already else 'ready'})")

    # --- 3. Unlimited Accounts: accounts.split_off(5) persistence truncation ---
    m_split = list(re.finditer(rb"\x48\x8b\x5a\x10\x48\x83\xfb\x05([\x76\xeb]).\x48\x89\xd7\x48\x83\xc3\xfb", text, re.DOTALL))
    if len(m_split) != 1:
        raise RuntimeError(f"Could not uniquely locate accounts.split_off(5) (found {len(m_split)} matches).")
    off_split_off_jump = text_off + m_split[0].start() + 8
    split_off_already = m_split[0].group(1) == b"\xeb"
    log(f"  [OK] accounts.split_off(5)  @ file {hex(off_split_off_jump)} ({'already patched' if split_off_already else 'ready'})")

    # --- 4. PE Import Directory: version.dll / vers1on.dll ---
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
    log(f"  [OK] PE version.dll import  @ file {hex(off_version_import)} ({'already vers1on.dll' if version_import_already else 'ready'})")

    # --- 5. PE LoadConfig: DependentLoadFlags (+0x4E) ---
    lc_off = pe.rva_to_off(pe.lc_rva)
    if lc_off is None:
        raise RuntimeError("Could not resolve PE LoadConfig Directory.")
    off_dep_load_flags = lc_off + 0x4E
    dep_flags = struct.unpack_from("<H", data, off_dep_load_flags)[0]
    dep_load_flags_already = (dep_flags == 0)
    log(f"  [OK] DependentLoadFlags     @ file {hex(off_dep_load_flags)} (val={hex(dep_flags)})")

    # --- 6. Dynamic RVAs for vers1on.dll ---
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

    # 6a. MultiAccountsList::render via "MULTI_ACCOUNT_MAX_ACCOUNTS_ERROR"
    max_xrefs = find_string_xrefs_in_range(b"MULTI_ACCOUNT_MAX_ACCOUNTS_ERROR")
    if len(max_xrefs) != 1:
        raise RuntimeError(f"Expected 1 xref to MULTI_ACCOUNT_MAX_ACCOUNTS_ERROR, got {len(max_xrefs)}.")
    render_xref_idx = max_xrefs[0] - text_va
    render_start = text.rfind(b"\x55\x41\x57\x41\x56\x41\x55\x41\x54\x56\x57\x53", max(0, render_xref_idx - 0x400), render_xref_idx)
    if render_start == -1:
        raise RuntimeError("Could not locate MultiAccountsList::render prologue.")
    rva_render = (text_va + render_start) - pe.imgbase

    # 6b. account-card px(16.0) inside MultiAccountsList::render (next 0x2000 bytes)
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

    # 6c. Div::style_mut (first `call rel32` inside rva_px)
    px_off_in_text = (pe.imgbase + rva_px) - text_va
    m_style = re.search(rb"\xe8(....)\x90", text[px_off_in_text:px_off_in_text + 0x40], re.DOTALL)
    if not m_style:
        raise RuntimeError("Could not locate Div::style_mut call inside Div::px.")
    style_call_idx = px_off_in_text + m_style.start()
    style_disp = struct.unpack_from("<i", m_style.group(1), 0)[0]
    rva_div_style = (text_va + style_call_idx + 5 + style_disp) - pe.imgbase

    # 6d. ManageAccounts modal drop via `SWITCH_ACCOUNTS_MANAGE_ACCOUNTS` modal builder vtable
    manage_xrefs = find_string_xrefs_in_range(b"SWITCH_ACCOUNTS_MANAGE_ACCOUNTS")
    rva_modal_drop = None
    for mx in manage_xrefs:
        midx = mx - text_va
        # Modal builder has `lea r14, [rip+disp32]` pointing to a vtable whose +0x0 is drop_in_place
        # and whose +0x20 is the accounts-add handler containing `movabs rcx, 0x73746e756f636361` ("accounts")
        win_start = max(0, midx - 0x100)
        for lm in re.finditer(rb"[\x48\x4c]\x8d[\x05\x0d\x15\x1d\x25\x2d\x35\x3d]", text[win_start:midx]):
            lidx = win_start + lm.start()
            disp = struct.unpack_from("<i", text, lidx + 3)[0]
            cand_va = text_va + lidx + 7 + disp
            cand_off = pe.va_to_off(cand_va)
            if cand_off is None or cand_off + 0x30 > len(data):
                continue
            fn_drop, sz_v, al_v, fn_call, fn_act = struct.unpack_from("<QQQQQ", data, cand_off)
            if al_v == 8 and text_va <= fn_drop < text_va + text_sz and text_va <= fn_act < text_va + text_sz:
                act_idx = fn_act - text_va
                if b"\x61\x63\x63\x6f\x75\x6e\x74\x73" in text[act_idx:act_idx + 0x120]:
                    rva_modal_drop = fn_drop - pe.imgbase
                    break
        if rva_modal_drop is not None:
            break
    if rva_modal_drop is None:
        raise RuntimeError("Could not locate ManageAccounts modal drop_in_place RVA.")

    log(f"  [OK] RVA render={hex(rva_render)} px={hex(rva_px)} ret={hex(rva_px_card_ret)}")
    log(f"  [OK] RVA div_style={hex(rva_div_style)} modal_drop={hex(rva_modal_drop)}")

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
            "MinGW-w64 g++ was not found.\n"
            "Install MSYS2 / MinGW-w64 (pacman -S mingw-w64-x86_64-gcc) or add g++.exe to PATH."
        )
    src_cpp = repo_root / "src" / "version_proxy.cpp"
    src_def = repo_root / "src" / "version.def"
    if not src_cpp.is_file() or not src_def.is_file():
        raise FileNotFoundError(f"Source files missing in {repo_root / 'src'}")

    log(f"Compiling vers1on.dll from source using {gxx}...")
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
    log(f"  [OK] Compiled {out_dll.name} ({out_dll.stat().st_size / 1024:.0f} KB)")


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
            log(f"Backup already exists: {bak.name} (kept untouched)")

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
        log(f"  [OK] Wrote dynamic hook config -> {ini_path.name}")

    try:
        with open(exe_path, "r+b") as f:
            if do_unlimited:
                if not scan.check_can_add_already:
                    f.seek(scan.off_check_can_add)
                    f.write(b"\xb0\x01\xc3")
                    log("  [+] Patched check_can_add (UI 5-account check bypassed)")
                if not scan.at_limit_already:
                    f.seek(scan.off_at_limit_jump)
                    f.write(b"\x90\x90")
                    log("  [+] Patched at_limit branch")
                if not scan.split_off_already:
                    f.seek(scan.off_split_off_jump)
                    f.write(b"\xeb")
                    log("  [+] Patched accounts.split_off(5) (accounts persist across restarts!)")

            if do_reorder:
                if not scan.version_import_already:
                    f.seek(scan.off_version_import)
                    f.write(b"vers1on.dll")
                    log("  [+] Redirected PE import version.dll -> vers1on.dll")
                if not scan.dep_load_flags_already:
                    f.seek(scan.off_dep_load_flags)
                    f.write(b"\x00\x00")
                    log("  [+] Cleared LoadConfig.DependentLoadFlags")
    except PermissionError:
        raise RuntimeError(
            "Cannot write to DiscordDevelopment.exe — close Discord Phoenix first, then click Patch again."
        )

    log("Done! You can now launch DiscordDevelopment.exe.")


# ---------------------------------------------------------------------------
# Discord-themed Tkinter GUI
# ---------------------------------------------------------------------------

def run_gui() -> None:
    import tkinter as tk
    from tkinter import filedialog, messagebox

    repo_root = Path(__file__).resolve().parent.parent

    BG = "#1E1F22"
    CARD = "#2B2D31"
    INPUT = "#1E1F22"
    FG = "#F2F3F5"
    MUTED = "#B5BAC1"
    BLURPLE = "#5865F2"
    BLURPLE_HOVER = "#4752C4"
    SECONDARY = "#4E5058"

    root = tk.Tk()
    root.title("Discord Phoenix Patcher — Unlimited Accounts & Reorder")
    root.configure(bg=BG)
    root.geometry("660x520")
    root.minsize(600, 480)

    # Header
    header = tk.Frame(root, bg=BG, padx=20, pady=16)
    header.pack(fill="x")
    tk.Label(header, text="Discord Phoenix Patcher", font=("Segoe UI", 16, "bold"), bg=BG, fg=FG).pack(anchor="w")
    tk.Label(
        header,
        text="Dynamic zero-hardcoded patcher for Discord Phoenix (Rust/GPUI) — Unlimited Accounts + ⋮⋮ Drag & Drop",
        font=("Segoe UI", 9),
        bg=BG,
        fg=MUTED,
    ).pack(anchor="w", pady=(2, 0))

    # Executable picker card
    card1 = tk.Frame(root, bg=CARD, padx=16, pady=14)
    card1.pack(fill="x", padx=20, pady=(0, 12))
    tk.Label(card1, text="DISCORD PHOENIX EXECUTABLE", font=("Segoe UI", 8, "bold"), bg=CARD, fg=MUTED).pack(anchor="w")

    path_row = tk.Frame(card1, bg=CARD)
    path_row.pack(fill="x", pady=(6, 0))

    path_var = tk.StringVar()
    entry = tk.Entry(
        path_row,
        textvariable=path_var,
        bg=INPUT,
        fg=FG,
        insertbackground=FG,
        relief="flat",
        font=("Segoe UI", 10),
    )
    entry.pack(side="left", fill="x", expand=True, ipady=6, padx=(0, 8))

    def browse():
        chosen = filedialog.askopenfilename(
            title="Select DiscordDevelopment.exe",
            filetypes=[("Discord Phoenix", "DiscordDevelopment.exe"), ("Executables", "*.exe"), ("All files", "*.*")],
        )
        if chosen:
            path_var.set(chosen)

    tk.Button(
        path_row,
        text="Browse...",
        command=browse,
        bg=SECONDARY,
        fg=FG,
        activebackground="#6D6F78",
        activeforeground=FG,
        relief="flat",
        font=("Segoe UI", 9, "bold"),
        padx=14,
        pady=5,
        cursor="hand2",
    ).pack(side="right")

    # Options card
    card2 = tk.Frame(root, bg=CARD, padx=16, pady=12)
    card2.pack(fill="x", padx=20, pady=(0, 12))
    tk.Label(card2, text="PATCHES TO APPLY", font=("Segoe UI", 8, "bold"), bg=CARD, fg=MUTED).pack(anchor="w", pady=(0, 6))

    var_unlimited = tk.BooleanVar(value=True)
    var_reorder = tk.BooleanVar(value=True)
    var_backup = tk.BooleanVar(value=True)

    for text, var in [
        ("Unlimited Accounts (> 5 accounts — bypasses UI cap & prevents restart truncation)", var_unlimited),
        ("Account Reorder (⋮⋮ 60 FPS drag & drop — compiles vers1on.dll from src/)", var_reorder),
        ("Create automatic backup (DiscordDevelopment.exe.bak)", var_backup),
    ]:
        tk.Checkbutton(
            card2,
            text=text,
            variable=var,
            bg=CARD,
            fg=FG,
            selectcolor=INPUT,
            activebackground=CARD,
            activeforeground=FG,
            font=("Segoe UI", 9),
            anchor="w",
        ).pack(fill="x", pady=2)

    # Action buttons
    btn_row = tk.Frame(root, bg=BG, padx=20)
    btn_row.pack(fill="x", pady=(0, 10))

    log_box = tk.Text(
        root,
        bg="#111214",
        fg="#DBDEE1",
        font=("Consolas", 9),
        relief="flat",
        state="disabled",
        wrap="word",
        padx=10,
        pady=8,
    )

    def append_log(msg: str) -> None:
        def _do():
            log_box.configure(state="normal")
            log_box.insert("end", msg + "\n")
            log_box.see("end")
            log_box.configure(state="disabled")
        root.after(0, _do)

    def set_busy(busy: bool) -> None:
        st = "disabled" if busy else "normal"
        root.after(0, lambda: (btn_patch.configure(state=st), btn_restore.configure(state=st)))

    def on_patch():
        p = path_var.get().strip().strip('"')
        if not p:
            browse()
            p = path_var.get().strip().strip('"')
            if not p:
                return
        if not var_unlimited.get() and not var_reorder.get():
            messagebox.showwarning("Nothing selected", "Select at least one patch to apply.")
            return

        set_busy(True)
        append_log("-" * 60)

        def worker():
            try:
                apply_patches(
                    Path(p),
                    repo_root,
                    var_unlimited.get(),
                    var_reorder.get(),
                    var_backup.get(),
                    append_log,
                )
                root.after(0, lambda: messagebox.showinfo("Success", "Discord Phoenix patched successfully!"))
            except Exception as exc:
                append_log(f"[ERROR] {exc}")
                root.after(0, lambda: messagebox.showerror("Patch Failed", str(exc)))
            finally:
                set_busy(False)

        threading.Thread(target=worker, daemon=True).start()

    def on_restore():
        p = path_var.get().strip().strip('"')
        if not p:
            messagebox.showwarning("No file selected", "Select DiscordDevelopment.exe first.")
            return
        exe = Path(p)
        bak = exe.with_suffix(exe.suffix + ".bak")
        if not bak.is_file():
            messagebox.showerror("No backup", f"Backup file not found:\n{bak}")
            return
        try:
            shutil.copy2(bak, exe)
            for extra in ("vers1on.dll", "phoenix_hooks.ini"):
                ep = exe.parent / extra
                if ep.is_file():
                    ep.unlink()
            append_log(f"[OK] Restored {exe.name} from {bak.name} and removed overlay files.")
            messagebox.showinfo("Restored", "Original DiscordDevelopment.exe restored.")
        except PermissionError:
            messagebox.showerror("File in use", "Close Discord Phoenix before restoring.")
        except Exception as exc:
            messagebox.showerror("Restore Failed", str(exc))

    btn_patch = tk.Button(
        btn_row,
        text="Patch Discord",
        command=on_patch,
        bg=BLURPLE,
        fg="#FFFFFF",
        activebackground=BLURPLE_HOVER,
        activeforeground="#FFFFFF",
        relief="flat",
        font=("Segoe UI", 10, "bold"),
        padx=18,
        pady=7,
        cursor="hand2",
    )
    btn_patch.pack(side="left")

    btn_restore = tk.Button(
        btn_row,
        text="Restore Backup",
        command=on_restore,
        bg=SECONDARY,
        fg=FG,
        activebackground="#6D6F78",
        activeforeground=FG,
        relief="flat",
        font=("Segoe UI", 10),
        padx=14,
        pady=7,
        cursor="hand2",
    )
    btn_restore.pack(side="left", padx=(10, 0))

    log_box.pack(fill="both", expand=True, padx=20, pady=(0, 16))
    append_log("Ready. Click 'Browse...' to select your DiscordDevelopment.exe, then click 'Patch Discord'.")

    root.mainloop()


if __name__ == "__main__":
    if len(sys.argv) >= 3 and sys.argv[1] == "--scan-only":
        res = scan_binary(Path(sys.argv[2]), print)
        print("SCAN_OK", res)
    else:
        run_gui()
