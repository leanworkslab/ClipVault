# Changelog

## 1.0.10 (2025-05-09)

### Fixed
- **Ctrl+Alt+C secure copy completely rewritten.** Reads the X11 PRIMARY selection
  directly instead of injecting Ctrl+C via xdotool — eliminates all modifier-key
  race conditions that caused "nothing happens" on many systems.
- Secure mode flag now auto-expires after 1 second if no copy event arrives,
  preventing accidental secure storage of future normal copies.

## 1.0.9 (2025-04-16)

### Fixed
- Added `--clearmodifiers` to the xdotool secure-copy injection (later replaced
  entirely in 1.0.10).
- Secure mode flag auto-expiry after 1 second.

## 1.0.8 (2025-04-16)

### Fixed
- **Copied items not showing immediately in popup.** Reduced clipboard event
  debounce from 150ms to 20ms, added `force_check_now()` on popup open, and
  double-rebuild (instant + deferred at 60ms) ensures newly-copied items appear
  on the first render.

## 1.0.7 (2025-04-15)

### Changed
- **Shortcuts changed** to avoid conflicts: `Ctrl+Alt+C` (secure copy),
  `Ctrl+Alt+P` (popup). Old config values auto-migrated on upgrade.
- **Tray icon: StatusIcon preferred** for left-click/right-click distinction.
  Falls back to AppIndicator if not embedded (modern GNOME).
- **Auto-hide on focus loss** — click outside the popup to close it.
  250ms grace period prevents false triggers during compositor focus animation.

## 1.0.6 (2025-04-12)

### Fixed
- **Root-cause deadlock in VaultStore** — `threading.Lock()` replaced with
  `threading.RLock()`. The non-reentrant lock caused `add()` to deadlock the
  entire GTK main loop on the very first clipboard copy, freezing all UI,
  tray menu callbacks, quit handler, and terminal Ctrl+C.
- Aggressive window show sequence (deiconify + present_with_time + Gdk raise)
  to bypass GNOME's focus-stealing prevention on subsequent opens.
- `_on_tick` wrapped in try/except so timer errors never wedge the main loop.
- Bulletproof quit: `os._exit(0)` fires 300ms after `_quit` as hard fallback.
- Signal handling via `GLib.unix_signal_add` instead of `signal.signal`.

## 1.0.5 (2025-04-12)

### Changed
- AppIndicator as primary tray API (StatusIcon fallback).
- Debug output on all tray and popup actions.
- Strong references to menu items to prevent GC-related silent failures.

## 1.0.4 (2025-04-10)

### Changed
- System-theme-respecting CSS (uses `@theme_bg_color`).
- Inline trash button per row instead of action bar.
- Click-to-paste via xdotool key injection.
- Draggable header, opens at cursor position.
- xdotool promoted to hard dependency.

## 1.0.3 (2025-04-10)

### Fixed
- Tray menu callback fixes (strong refs, named handlers, GLib.idle_add).

## 1.0.2 (2025-04-10)

### Added
- System tray icon (AppIndicator + StatusIcon fallback).
- PNG icons at 8 sizes for crisp rendering.
- Ctrl+Shift+P secondary popup shortcut.

## 1.0.1 (2025-04-10)

### Fixed
- **App freezing on launch.** Replaced blocking `wait_for_text/image/uris`
  clipboard calls with async `request_text/image/uris` callbacks.
- Removed redundant 800ms polling timer.
- Background xdotool source detection (never blocks main thread).
- TTL tick only runs while window is visible.
- Disabled focus-out auto-hide (caused search box to misbehave).
- Window type changed from POPUP_MENU to UTILITY.

## 1.0.0 (2025-04-09)

### Initial release
- Clipboard monitoring (text, images, file URIs).
- AES-256-GCM encryption at rest.
- Secure copy mode with 30-second TTL.
- GTK3 popup with search, filters, pin/unpin.
- SQLite storage with configurable history limit.
- Systemd user service for autostart.
