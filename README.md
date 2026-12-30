# Discord Phoenix — Unlimited Accounts (> 5) & Account Reorder (`⋮⋮`)

This plugin is for [DiscordPhoenixPatcher](https://github.com/Vendicated/DiscordPhoenixPatcher) (Discord Phoenix — the native Rust/GPUI desktop client, Windows x64).

## Preview

| Hover on `⋮⋮` handle | Fluid 60 FPS Drag & Drop |
| :---: | :---: |
| ![Hover preview](assets/preview-hover.png) | ![Drag preview](assets/preview-drag.png) |

### 1-Click GUI Patcher (`patcher/patcher.cmd`)

![GUI Patcher](assets/preview-patcher.png)

## Features

- **Unlimited Accounts Patcher (> 5 accounts)**: Removes the 5-account limit both in the **Manage Accounts** UI (`MULTI_ACCOUNT_MAX_ACCOUNTS_ERROR`) **and** in the persistent `accounts.json` save path (`accounts.split_off(5)`), so all 6+ accounts stay saved after closing and reopening Discord.
- **Drag & Drop Account Reorder (`⋮⋮`)**: Adds native-styled 6-dot grip handles (`#ABACB2`, matching `...`) to the right of every account row in **Manage Accounts** with a smooth 60 FPS floating-card animation and preserved `8px` rounded corners.
- **Persistent Custom Order**: Saves your custom order (including the active account's position) in `%APPDATA%\DiscordPhoenix\account_order.json` and syncs `%APPDATA%\DiscordPhoenix\accounts.json`.
- **1-Click GUI Patcher (`patcher/patcher.cmd`) — Zero Hardcoded Offsets**:
  - Opens a clean dark-mode GUI with a Windows File Explorer picker to select `DiscordDevelopment.exe`.
  - Automatically resolves **all** patch offsets and hook RVAs dynamically via PE header parsing and byte-pattern / string-xref scanning (survives Discord Phoenix updates).
  - **100% source-only**: compiles `vers1on.dll` locally from `src/` on the fly (with clear error reporting if MinGW `g++` is missing), and creates an automatic `.bak` backup with 1-click restore.

## Project Structure

```text
DiscordAccountReorder/
├── assets/
│   ├── preview-hover.png   # Blurred preview (hover state)
│   └── preview-drag.png    # Blurred preview (fluid drag state)
├── patcher/
│   ├── patcher.cmd         # 1-click launcher for the GUI patcher
│   └── patcher_gui.py      # Discord-themed Tkinter GUI + dynamic PE/signature scanner
├── src/
│   ├── version_proxy.cpp   # vers1on.dll source (dynamic RVAs via phoenix_hooks.ini + 60 FPS overlay)
│   └── version.def         # PE export forwarders to System32\version.dll
├── scripts/
│   └── build.ps1           # Optional standalone build script for vers1on.dll
├── LICENSE
└── README.md
```

## Quick Start

### Prerequisites
- A Discord Phoenix Windows x64 build created with [DiscordPhoenixPatcher](https://github.com/Vendicated/DiscordPhoenixPatcher)
- **Python 3.10+** (includes `tkinter` by default on Windows)
- **MinGW-w64 `g++`** (for compiling `vers1on.dll` from `src/` — e.g. via [MSYS2](https://www.msys2.org/): `pacman -S mingw-w64-x86_64-gcc`)

### Install
1. Clone or download this repository.
2. Close Discord Phoenix if it is running.
3. Double-click **`patcher/patcher.cmd`**.
4. Click **Browse...** and select your `DiscordDevelopment.exe`.
5. Choose the patches you want (**Unlimited Accounts** and/or **Account Reorder**) and click **Patch Discord**.
6. Launch `DiscordDevelopment.exe` and open **Switch Accounts → Manage Accounts**.

*(You can revert everything at any time by clicking **Restore Backup** in the GUI.)*

## License

MIT
