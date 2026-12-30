# Discord Phoenix — Unlimited Accounts (> 5) & Account Reorder (`⋮⋮`)

This plugin is for [DiscordPhoenixPatcher](https://github.com/Vendicated/DiscordPhoenixPatcher) (Discord Phoenix — the native Rust/GPUI desktop client, Windows x64).

## Preview

| Hover on `⋮⋮` handle | Fluid 60 FPS Drag & Drop |
| :---: | :---: |
| ![Hover preview](assets/preview-hover.png) | ![Drag preview](assets/preview-drag.png) |

## Features

- **Unlimited Accounts Patcher (> 5 accounts)**: Removes the 5-account limit both in the **Manage Accounts** UI (`MULTI_ACCOUNT_MAX_ACCOUNTS_ERROR`) **and** in the persistent `accounts.json` save path (`accounts.split_off(5)`), so all 6+ accounts stay saved after closing and reopening Discord.
- **Drag & Drop Account Reorder (`⋮⋮`)**: Adds native-styled 6-dot grip handles (`#ABACB2`, matching `...`) to the right of every account row in **Manage Accounts** with a smooth 60 FPS floating-card animation and preserved `8px` rounded corners.
- **Persistent Custom Order**: Saves your custom order (including the active account's position) in `%APPDATA%\DiscordPhoenix\account_order.json` and syncs `%APPDATA%\DiscordPhoenix\accounts.json`.
- **Native Dear ImGui (DirectX 11) Patcher (`patcher/patcher.cmd`) — Zero Hardcoded Offsets**:
  - Real native Win32 + DirectX 11 Dear ImGui menu (`Patcher` / `Offsets` / `About` tabs, dark Win11 titlebar, native File Explorer picker to select `DiscordDevelopment.exe`).
  - Automatically resolves **all** patch offsets and hook RVAs dynamically via PE header parsing and byte-pattern / string-xref scanning (survives Discord Phoenix updates).
  - **100% source-only**: compiles both `phoenix_patcher.exe` and `vers1on.dll` locally from source on the fly (with clear compiler error reporting), and creates an automatic `.bak` backup with 1-click restore.

## Project Structure

```text
DiscordAccountReorder/
├── assets/
│   ├── preview-hover.png     # Blurred preview (hover state)
│   └── preview-drag.png      # Blurred preview (fluid drag state)
├── patcher/
│   ├── patcher.cmd           # 1-click builder & launcher for the ImGui DX11 patcher
│   └── imgui_patcher.cpp     # Native Win32 + DirectX 11 Dear ImGui app & dynamic PE/sig scanner
├── src/
│   ├── version_proxy.cpp     # vers1on.dll source (dynamic RVAs via phoenix_hooks.ini + 60 FPS overlay)
│   └── version.def           # PE export forwarders to System32\version.dll
├── vendor/
│   └── imgui/                # Dear ImGui v1.91.8 (Win32 + DX11 backends)
├── scripts/
│   └── build.ps1             # Optional standalone build script for vers1on.dll
├── LICENSE
└── README.md
```

## Quick Start

### Prerequisites
- A Discord Phoenix Windows x64 build created with [DiscordPhoenixPatcher](https://github.com/Vendicated/DiscordPhoenixPatcher)
- **MinGW-w64 `g++`** (for compiling the ImGui patcher & `vers1on.dll` from source — e.g. via [MSYS2](https://www.msys2.org/): `pacman -S mingw-w64-x86_64-gcc`)

### Install
1. Clone or download this repository.
2. Close Discord Phoenix if it is running.
3. Double-click **`patcher/patcher.cmd`** (compiles `phoenix_patcher.exe` from source on first run and opens the Dear ImGui menu).
4. Click **Browse...** and select your `DiscordDevelopment.exe`.
5. Choose the patches you want (**Unlimited Accounts** and/or **Account Reorder**) and click **Patch Discord**.
6. Launch `DiscordDevelopment.exe` and open **Switch Accounts → Manage Accounts**.

*(You can revert everything at any time by clicking **Restore Backup** in the GUI.)*

## License

MIT
