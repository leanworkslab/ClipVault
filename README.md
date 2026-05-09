# ClipVault

**Secure multimodal clipboard manager for Linux (X11)**

ClipVault runs silently in your system tray, capturing everything you copy — text, images, file paths — encrypting it with AES-256-GCM, and letting you paste any previous item with a single click. Sensitive content like passwords and API keys can be stored with a 30-second auto-expiry.

![ClipVault tray icon](icons/clipvault-128.png)

## Features

- **Multi-item clipboard** — stores up to 50 items (configurable), not just the last one
- **Encryption at rest** — every item is AES-256-GCM encrypted in SQLite before touching disk
- **Secure copy mode** — `Ctrl+Alt+C` captures selected text as a secure item with 30s TTL. When the timer expires, the item is zeroized from memory and deleted from storage
- **System tray icon** — left-click opens the popup, right-click shows the context menu
- **Click to paste** — clicking an item sets the clipboard and auto-pastes via `Ctrl+V` into your previously focused window
- **Inline delete** — every row has a trash button, no need to right-click or long-press
- **Auto-hide** — click outside the popup and it closes
- **Keyboard-driven** — `Super+V` or `Ctrl+Alt+P` opens the popup, `Esc` closes it
- **Search and filter** — filter by type (text/image/file/secure) and search by content
- **Theme-aware** — follows your system GTK theme (light or dark)
- **Lightweight** — single Python file (~1600 lines), no Electron, no Node.js

## Requirements

- Linux with X11 (Wayland: partial support, see [Wayland notes](#wayland))
- Python 3.10+
- GTK 3
- Dependencies (installed automatically by the `.deb`):
  - `python3-gi`, `python3-gi-cairo`, `gir1.2-gtk-3.0`
  - `gir1.2-keybinder-3.0` (global hotkeys)
  - `gir1.2-ayatanaappindicator3-0.1` or `gir1.2-appindicator3-0.1` (tray icon)
  - `python3-cryptography` (AES-256-GCM)
  - `xdotool` (auto-paste and source detection)
  - `xclip`, `xsel`, or `wl-clipboard`

## Install

### From `.deb` package (Debian/Ubuntu/Mint)

Download the latest `.deb` from [Releases](https://github.com/leanworkslab/ClipVault/releases) and install:

```bash
sudo apt install ./clipvault_1.0.10-1.deb
```

### From source

```bash
git clone https://github.com/leanworkslab/ClipVault.git
cd ClipVault
sudo make install
```

### Uninstall

```bash
sudo apt remove clipvault
# or from source:
sudo make uninstall
```

## Usage

### Start

```bash
clipvault &
```

Or enable autostart on login:

```bash
systemctl --user enable --now clipvault.service
```

### Shortcuts

| Shortcut | Action |
|---|---|
| `Ctrl+C` | Normal copy — stored in vault permanently |
| `Ctrl+Alt+C` | Secure copy — selected text is encrypted with 30s TTL |
| `Super+V` | Open clipboard popup |
| `Ctrl+Alt+P` | Open clipboard popup (alternative) |
| `Esc` | Close popup |

### Tray icon

- **Left-click** → open popup
- **Right-click** → context menu (Clear all, Quit)
- **Middle-click** → open popup (AppIndicator fallback)

### Popup

- **Click a row** → paste that item into the previously focused window
- **🗑 button** → delete that item from vault
- **Search bar** → filter items by content or source app
- **Filter tabs** → show only Text, Image, File, or Secure items
- **Clear all** → wipe the entire vault (requires confirmation)

## Configuration

Config file: `~/.config/clipvault/config.json`

```json
{
  "max_items": 50,
  "secure_ttl_seconds": 30,
  "popup_shortcut": "<Super>v",
  "popup_shortcut_alt": "<Ctrl><Alt>p",
  "secure_copy_shortcut": "<Ctrl><Alt>c",
  "image_max_bytes": 10485760,
  "hide_on_focus_loss": true,
  "prefer_status_icon": true
}
```

| Key | Default | Description |
|---|---|---|
| `max_items` | 50 | Maximum items in history |
| `secure_ttl_seconds` | 30 | Auto-delete time for secure items |
| `popup_shortcut` | `<Super>v` | Primary popup hotkey |
| `popup_shortcut_alt` | `<Ctrl><Alt>p` | Secondary popup hotkey |
| `secure_copy_shortcut` | `<Ctrl><Alt>c` | Secure copy hotkey |
| `hide_on_focus_loss` | true | Close popup when clicking outside |
| `prefer_status_icon` | true | Try Gtk.StatusIcon first (left/right click distinction) |

## Security model

| Layer | Mechanism |
|---|---|
| Encryption at rest | AES-256-GCM, key stored at `~/.config/clipvault/vault.key` with `0600` permissions |
| Secure items | Encrypted in memory, auto-zeroized on expiry |
| Key storage | System keyring integration planned; currently file-based |
| IPC | No network, no D-Bus data exposure — all local |
| Memory | `mlock()` attempted for secure buffers to prevent swapping |

## File locations

| Path | Purpose |
|---|---|
| `~/.config/clipvault/config.json` | User configuration |
| `~/.config/clipvault/vault.key` | AES-256 encryption key |
| `~/.local/share/clipvault/vault.db` | SQLite database (encrypted items) |

## Wayland

ClipVault is built for X11. On Wayland:

- ✅ Clipboard monitoring for `Ctrl+C` copies works (GTK abstracts `wl_data_device`)
- ✅ Popup UI, search, filters, encryption — all work
- ✅ Tray icon via AppIndicator — works
- ❌ Global hotkeys (`Super+V`, `Ctrl+Alt+C`) — Wayland forbids `XGrabKey`
- ❌ Auto-paste via `xdotool` — X11 only
- ❌ PRIMARY selection read for secure copy — Wayland restricts this
- ❌ Source app detection via `xdotool` — X11 only

On Wayland, ClipVault functions as a clipboard history viewer: it captures your copies, shows them in the popup (launched from tray), and sets the clipboard when you click an item — but you must press `Ctrl+V` yourself.

Wayland portal support (`org.freedesktop.portal.GlobalShortcuts`, `ydotool`) is planned for a future release.

## Building the `.deb`

```bash
make deb
# Output: dist/clipvault_1.0.10-1.deb
```

## Running tests

Tests require `Xvfb` and `dbus-x11`:

```bash
sudo apt install xvfb dbus-x11
make test
```

## License

MIT License — see [LICENSE](LICENSE).

## Credits

Built iteratively with Claude (Anthropic), tested on Linux Mint with MATE panel.
