"""
Patches Discord Phoenix (DiscordDevelopment.exe, build 2.0.102043 win-x64):
  1. Removes the 5-account limit (MULTI_ACCOUNT_MAX_ACCOUNTS_ERROR)
  2. Redirects static import version.dll -> vers1on.dll
  3. Clears LoadConfig.DependentLoadFlags (0x0800 -> 0x0000) so vers1on.dll loads from the app directory
  4. Copies vers1on.dll next to DiscordDevelopment.exe if present
"""
import shutil
import sys
from pathlib import Path


def patch_exe(exe_path: Path) -> None:
    if not exe_path.is_file():
        raise FileNotFoundError(f"Executable not found: {exe_path}")

    with open(exe_path, "r+b") as f:
        # 1a. Bypass check_can_add (0x14dc2b380 -> file offset 0x0dc2a780)
        f.seek(0x0DC2A780)
        b1 = f.read(6)
        if b1 == bytes.fromhex("55 56 48 83 ec 38"):
            f.seek(0x0DC2A780)
            f.write(bytes.fromhex("b0 01 c3"))
            print("[+] Patched 5-account limit check (0x0dc2a780)")
        elif b1[:3] == bytes.fromhex("b0 01 c3"):
            print("[=] 5-account limit check already patched")
        else:
            raise RuntimeError(f"Unexpected bytes at 0x0dc2a780: {b1.hex()} (wrong build?)")

        # 1b. Always clear at_limit flag (0x14869ec7a -> file offset 0x0869e07a)
        f.seek(0x0869E07A)
        b2 = f.read(7)
        if b2 == bytes.fromhex("48 83 7b 58 04 77 07"):
            f.seek(0x0869E07F)
            f.write(bytes.fromhex("90 90"))
            print("[+] Patched at_limit branch (0x0869e07f)")
        elif b2 == bytes.fromhex("48 83 7b 58 04 90 90"):
            print("[=] at_limit branch already patched")
        else:
            raise RuntimeError(f"Unexpected bytes at 0x0869e07a: {b2.hex()}")

        # 2. Redirect import version.dll -> vers1on.dll (file offset 0x1aeca2b1)
        f.seek(0x1AECA2B1)
        imp = f.read(11)
        if imp == b"version.dll":
            f.seek(0x1AECA2B1)
            f.write(b"vers1on.dll")
            print("[+] Redirected import version.dll -> vers1on.dll")
        elif imp == b"vers1on.dll":
            print("[=] Import already redirected to vers1on.dll")
        else:
            raise RuntimeError(f"Unexpected import string at 0x1aeca2b1: {imp!r}")

        # 3. Clear DependentLoadFlags (0x0800 -> 0x0000 at file offset 0x1ad70f9e)
        f.seek(0x1AD70F9E)
        flags = f.read(2)
        if flags == b"\x00\x08":
            f.seek(0x1AD70F9E)
            f.write(b"\x00\x00")
            print("[+] Cleared LoadConfig.DependentLoadFlags")
        elif flags == b"\x00\x00":
            print("[=] DependentLoadFlags already cleared")
        else:
            raise RuntimeError(f"Unexpected DependentLoadFlags at 0x1ad70f9e: {flags.hex()}")

    dll_src = Path(__file__).resolve().parent.parent / "vers1on.dll"
    if dll_src.is_file():
        dll_dst = exe_path.parent / "vers1on.dll"
        shutil.copy2(dll_src, dll_dst)
        print(f"[+] Copied vers1on.dll -> {dll_dst}")
    else:
        print("[!] vers1on.dll not built yet — run scripts\\build.ps1 first and copy vers1on.dll next to DiscordDevelopment.exe")


if __name__ == "__main__":
    if len(sys.argv) != 2:
        print("Usage: python scripts/patch.py <path/to/DiscordDevelopment.exe>")
        sys.exit(1)
    patch_exe(Path(sys.argv[1]))
