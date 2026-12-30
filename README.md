# Discord Phoenix — Account Reorder & Unlimited Accounts

This plugin is for [DiscordPhoenixPatcher](https://github.com/Vendicated/DiscordPhoenixPatcher) (Discord Phoenix — the native Rust/GPUI desktop client, Windows x64).

## Features

- **Unlimited accounts**: Removes the hardcoded 5-account limit (`MULTI_ACCOUNT_MAX_ACCOUNTS_ERROR`) in **Manage Accounts**.
- **Drag & drop account reordering (`⋮⋮`)**: Adds native-styled 6-dot grip handles (`#ABACB2`, matching `...`) to the right of every account row in **Manage Accounts**.
- **60 FPS fluid animation**: Grabbing a `⋮⋮` handle smoothly lifts the row with a soft shadow while surrounding rows glide out of the way in real time, preserving the list's `8px` rounded corners.
- **Persistent order**: Saves your custom order (including the active account's position) to `%APPDATA%\DiscordPhoenix\account_order.json` and syncs `%APPDATA%\DiscordPhoenix\accounts.json`.

## Supported Build

- **Discord Phoenix `2.0.102043` (Windows x64)** — built with [DiscordPhoenixPatcher](https://github.com/Vendicated/DiscordPhoenixPatcher).
- Because RVAs are build-specific, other builds require updating the 5 RVAs at the top of `src/version_proxy.cpp` and the 4 file offsets in `scripts/patch.py`.

## Project Structure

```text
DiscordAccountReorder/
├── src/
│   ├── version_proxy.cpp   # vers1on.dll: x64 hooks + 60 FPS layered drag-and-drop overlay
│   └── version.def         # PE export forwarders to System32\version.dll
├── scripts/
│   ├── build.ps1           # Compiles vers1on.dll (MinGW-w64 g++)
│   └── patch.py            # Applies binary patches to DiscordDevelopment.exe and installs vers1on.dll
├── LICENSE
└── README.md
```

## Build & Install

### Prerequisites
- [DiscordPhoenixPatcher](https://github.com/Vendicated/DiscordPhoenixPatcher) desktop build (`discord-phoenix-2.0.102043-win-x64`)
- MinGW-w64 (`g++` with C++20 support)
- Python 3.10+

### Steps
1. Build `vers1on.dll`:
   ```powershell
   .\scripts\build.ps1
   ```
2. Close Discord Phoenix if running, then patch `DiscordDevelopment.exe` and copy `vers1on.dll`:
   ```powershell
   python .\scripts\patch.py "C:\path\to\discord-phoenix-2.0.102043-win-x64\DiscordDevelopment.exe"
   ```
3. Launch `DiscordDevelopment.exe` and open **Switch Accounts → Manage Accounts**.

## License

MIT
