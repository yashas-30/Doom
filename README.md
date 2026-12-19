# Doom

Doom is a Windows desktop web browser written in Rust using the Chromium Embedded Framework (CEF) for web rendering and `tao` for window management.

> **Disclaimer:** This is an experimental personal project. It makes **no security or anonymity guarantees**. Use it at your own risk.

## Features

### Browsing & Interface
- **Layouts:** `Arc`, `Compact`, `Top Tabs`, and `Sidebar` modes.
- **Themes:** `Dark`, `Light`, and `Dark Magic`, plus optional custom background images.
- **Tab Management:** New tab, ephemeral (memory-only) tab, reopen closed tab, pin, mute, duplicate, manual/automatic tab sleep (Memory Saver), close other/duplicate/right tabs, and session restore prompt.
- **Split View:** Side-by-side browsing with pane swapping and adjustable divider.
- **Command Bar:** Quick search, tab switching, actions, and live search suggestions.
- **Navigation Tools:** Find in page (`Ctrl+F`), per-tab zoom, reader view, print/PDF, view source, and DevTools inspector (`F12`).
- **Window Controls:** Preset sizes and half-screen/maximize/fullscreen snapping.
- **Search Engines:** Google, DuckDuckGo, Bing, Brave Search, Startpage, Perplexity, and Kagi.

### Content Filtering & Privacy Controls
- **Ad & Cookie Filtering:** Uses the Rust `adblock` crate for network filtering, cosmetic rules, custom filter rules, and cookie/banner handling, with per-site shield toggles.
- **Link & URL Checks:** Tracking-parameter stripping, HTTPS-First mode with fallback for unsupported TLS errors, and Punycode/IDN and credential-in-URL warnings.
- **Anti-IP & Device Controls (best-effort):**
  - Blocks known IP-logger domains and third-party background IP-probe API requests when enabled.
  - Disables non-proxied WebRTC UDP, strips candidate/SDP IP fields, and disables QUIC when Strict Anti-IP or a proxy is enabled.
  - Restricts WebUSB, WebHID, WebSerial, WebBluetooth, WebNFC, Gamepad, MIDI, keyboard layout, local font access, and ungranted `enumerateDevices()` labels/IDs.
  - Optional per-document noise for canvas/audio readbacks and masked WebGL unmasked vendor/renderer strings.
  - Optional HTTP/HTTPS/SOCKS4/SOCKS5/SOCKS5H proxy configuration with restart prompt, local port check (`9050`, `9150`, `1080`, `7890`), and live status indicator (`Direct`, `Proxy Active`, or `Restart Required`).
  - **Note on IP addresses:** Browser settings alone cannot hide your connecting IPv4/IPv6 address from a website you connect to directly. A VPN or proxy is required for that.
- **Site Permissions:** Per-origin prompt/allow/block management stored in local config.
- **Local History Vault:** SQLite database with AES-256-GCM encryption (Windows DPAPI key storage and optional Argon2id passphrase) plus an in-memory-only history toggle.

### Bookmarks, Library & Downloads
- **Bookmarks & Reading List:** Sidebar/library bookmarks, folders, star toggle, reading list, and Netscape HTML import/export.
- **History:** Locally stored encrypted history with titles, timestamps, and duplicate grouping.
- **Downloads:** Multi-stream HTTP range downloader (`reqwest` + `tokio`), basic BitTorrent support (`librqbit`) for `.torrent` files and `magnet:` links, filename sanitization, and basic offline file inspection.
- **Built-in Diagnostics:** Self-check view (`Library → Diagnostics` / `Ctrl+Shift+D`) reporting engine, filter, URL guard, scriptlet, vault, path guard, filename safety, and download checks.

## Keyboard Shortcuts

| Shortcut | Action |
| --- | --- |
| `Ctrl+T` / `Ctrl+Shift+A` | Command Bar (Arc) or New Tab |
| `Ctrl+L` | Focus URL / Command Bar |
| `Ctrl+F` / `F3` | Find in Page |
| `Ctrl+D` | Bookmark current page |
| `Ctrl+H` / `Ctrl+J` | History / Downloads |
| `Ctrl+,` | Settings |
| `Ctrl+Shift+S` / `Ctrl+B` | Toggle Sidebar |
| `Ctrl+Shift+=` | Toggle Split View |
| `Ctrl+R` / `F5` / `Ctrl+Shift+R` | Reload / Hard Reload |
| `Ctrl+W` / `Ctrl+Shift+T` | Close / Reopen Tab |
| `Ctrl+P` / `Ctrl+U` / `F12` | Print / View Source / DevTools |
| `Ctrl+Shift+C` | Copy current URL |
| `Ctrl+Shift+D` | Diagnostics |
| `Ctrl+Shift+Backspace` | Clear session data |

## Building on Windows

### Requirements
- Rust toolchain (Edition 2024)
- Visual Studio Build Tools / C++ toolchain with CMake and Ninja (Visual Studio bundles Ninja under `Common7\IDE\CommonExtensions\Microsoft\CMake\Ninja` if it is not already on `PATH`).

### Build & Test
```powershell
cargo build --release
cargo test --release
```

The compiled executable is placed at `target\release\doom.exe`.

## Known Limitations
- Windows only.
- Proxy changes take effect after restarting Doom.
- Web compatibility or site breakages may occur when strict filtering or anti-fingerprinting scripts are enabled; per-site shields can be toggled off from the omnibox controls.
- No independent security audit has been performed.

## License
No license file has been added yet.
