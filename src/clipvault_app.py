"""
ClipVault — Secure multimodal clipboard manager for Linux.

Single-module architecture for stability and auditability.
All components: clipboard monitor, crypto, storage, UI.
"""

import gi
gi.require_version("Gtk", "3.0")
gi.require_version("Gdk", "3.0")

import os
import sys
import json
import time
import signal
import hashlib
import sqlite3
import struct
import ctypes
import ctypes.util
import tempfile
import argparse
import threading
import subprocess
from pathlib import Path
from datetime import datetime

from gi.repository import Gtk, Gdk, GLib, GdkPixbuf, Pango

try:
    gi.require_version("Keybinder", "3.0")
    from gi.repository import Keybinder
    HAS_KEYBINDER = True
except (ValueError, ImportError):
    HAS_KEYBINDER = False

# Tray icon: try AyatanaAppIndicator3 (modern), then AppIndicator3 (legacy),
# fall back to Gtk.StatusIcon which works everywhere but is deprecated.
HAS_APPINDICATOR = False
AppIndicator = None
try:
    gi.require_version("AyatanaAppIndicator3", "0.1")
    from gi.repository import AyatanaAppIndicator3 as AppIndicator
    HAS_APPINDICATOR = True
except (ValueError, ImportError):
    try:
        gi.require_version("AppIndicator3", "0.1")
        from gi.repository import AppIndicator3 as AppIndicator
        HAS_APPINDICATOR = True
    except (ValueError, ImportError):
        pass

from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives import hashes


# ── CONSTANTS ──────────────────────────────────────────────────────────

APP_ID = "com.clipvault.app"
APP_NAME = "ClipVault"
VERSION = "1.0.10"

CONFIG_DIR = Path(os.environ.get("XDG_CONFIG_HOME", Path.home() / ".config")) / "clipvault"
DATA_DIR = Path(os.environ.get("XDG_DATA_HOME", Path.home() / ".local" / "share")) / "clipvault"
DB_PATH = DATA_DIR / "vault.db"

DEFAULT_CONFIG = {
    "max_items": 50,
    "secure_ttl_seconds": 30,
    "popup_shortcut": "<Super>v",
    "popup_shortcut_alt": "<Ctrl><Alt>p",
    "secure_copy_shortcut": "<Ctrl><Alt>c",
    "image_max_bytes": 10 * 1024 * 1024,  # 10 MB
    "show_notifications": True,
    "clear_on_lock": False,
    "hide_on_focus_loss": True,
    "prefer_status_icon": True,
}

# Content types
TYPE_TEXT = "text"
TYPE_IMAGE = "image"
TYPE_FILE = "file"

# Copy modes
MODE_NORMAL = "normal"
MODE_SECURE = "secure"

# ── LIBC MEMORY LOCKING ───────────────────────────────────────────────

_libc_name = ctypes.util.find_library("c")
_libc = ctypes.CDLL(_libc_name, use_errno=True) if _libc_name else None


def mlock_buffer(buf: bytes) -> bool:
    """Lock buffer in RAM so it cannot be swapped to disk."""
    if _libc is None or not buf:
        return False
    try:
        addr = ctypes.c_char_p(buf)
        ret = _libc.mlock(addr, len(buf))
        return ret == 0
    except Exception:
        return False


def munlock_buffer(buf: bytes) -> bool:
    """Unlock previously locked buffer."""
    if _libc is None or not buf:
        return False
    try:
        addr = ctypes.c_char_p(buf)
        ret = _libc.munlock(addr, len(buf))
        return ret == 0
    except Exception:
        return False


def secure_zero(data: bytearray):
    """Overwrite mutable buffer with zeros."""
    for i in range(len(data)):
        data[i] = 0


# ── CRYPTO ─────────────────────────────────────────────────────────────

class VaultCrypto:
    """AES-256-GCM encryption for clipboard entries."""

    def __init__(self, key_path: Path):
        self._key_path = key_path
        self._key = self._load_or_create_key()

    def _load_or_create_key(self) -> bytes:
        if self._key_path.exists():
            raw = self._key_path.read_bytes()
            mlock_buffer(raw)
            return raw
        # Generate a new 256-bit key
        key = AESGCM.generate_key(bit_length=256)
        self._key_path.parent.mkdir(parents=True, exist_ok=True)
        # Restrictive permissions: owner read/write only
        fd = os.open(str(self._key_path), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        os.write(fd, key)
        os.close(fd)
        mlock_buffer(key)
        return key

    def encrypt(self, plaintext: bytes) -> bytes:
        """Encrypt data. Returns nonce (12 bytes) || ciphertext."""
        nonce = os.urandom(12)
        aesgcm = AESGCM(self._key)
        ct = aesgcm.encrypt(nonce, plaintext, None)
        return nonce + ct

    def decrypt(self, blob: bytes) -> bytes:
        """Decrypt nonce || ciphertext."""
        if len(blob) < 13:
            raise ValueError("Ciphertext too short")
        nonce, ct = blob[:12], blob[12:]
        aesgcm = AESGCM(self._key)
        return aesgcm.decrypt(nonce, ct, None)


# ── SQLITE STORAGE ─────────────────────────────────────────────────────

class VaultStore:
    """SQLite-backed clipboard history with encryption."""

    def __init__(self, db_path: Path, crypto: VaultCrypto, max_items: int = 50):
        self._crypto = crypto
        self._max_items = max_items
        db_path.parent.mkdir(parents=True, exist_ok=True)
        self._conn = sqlite3.connect(str(db_path), check_same_thread=False)
        self._conn.execute("PRAGMA journal_mode=WAL")
        self._conn.execute("PRAGMA synchronous=NORMAL")
        self._lock = threading.RLock()
        self._create_tables()

    def _create_tables(self):
        self._conn.executescript("""
            CREATE TABLE IF NOT EXISTS items (
                id          INTEGER PRIMARY KEY AUTOINCREMENT,
                mode        TEXT NOT NULL DEFAULT 'normal',
                type        TEXT NOT NULL DEFAULT 'text',
                content     BLOB NOT NULL,
                preview     TEXT NOT NULL DEFAULT '',
                source      TEXT NOT NULL DEFAULT '',
                size_bytes  INTEGER NOT NULL DEFAULT 0,
                pinned      INTEGER NOT NULL DEFAULT 0,
                ttl         INTEGER DEFAULT NULL,
                created_at  REAL NOT NULL,
                expires_at  REAL DEFAULT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_items_created ON items(created_at DESC);
            CREATE INDEX IF NOT EXISTS idx_items_expires ON items(expires_at);
        """)
        self._conn.commit()

    def add(self, mode, ctype, content: bytes, preview="", source="", ttl=None) -> int:
        """Add an item. Content is encrypted before storage."""
        encrypted = self._crypto.encrypt(content)
        now = time.time()
        expires = (now + ttl) if ttl else None

        with self._lock:
            cur = self._conn.execute(
                """INSERT INTO items (mode, type, content, preview, source,
                   size_bytes, ttl, created_at, expires_at)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                (mode, ctype, encrypted, preview, source,
                 len(content), ttl, now, expires)
            )
            self._conn.commit()
            item_id = cur.lastrowid
            self._enforce_limit()
            return item_id

    def get_all(self) -> list:
        """Get all non-expired items, decrypting content."""
        self._purge_expired()
        with self._lock:
            rows = self._conn.execute(
                """SELECT id, mode, type, content, preview, source,
                          size_bytes, pinned, ttl, created_at, expires_at
                   FROM items ORDER BY pinned DESC, created_at DESC"""
            ).fetchall()

        items = []
        for row in rows:
            try:
                plain = self._crypto.decrypt(row[3])
            except Exception:
                plain = b"[decryption error]"
            items.append({
                "id": row[0], "mode": row[1], "type": row[2],
                "content": plain, "preview": row[4], "source": row[5],
                "size_bytes": row[6], "pinned": bool(row[7]),
                "ttl": row[8], "created_at": row[9], "expires_at": row[10],
            })
        return items

    def get_content(self, item_id: int) -> bytes | None:
        """Get decrypted content for a single item."""
        with self._lock:
            row = self._conn.execute(
                "SELECT content FROM items WHERE id = ?", (item_id,)
            ).fetchone()
        if not row:
            return None
        try:
            return self._crypto.decrypt(row[0])
        except Exception:
            return None

    def remove(self, item_id: int):
        with self._lock:
            self._conn.execute("DELETE FROM items WHERE id = ?", (item_id,))
            self._conn.commit()

    def toggle_pin(self, item_id: int):
        with self._lock:
            self._conn.execute(
                "UPDATE items SET pinned = NOT pinned WHERE id = ?", (item_id,)
            )
            self._conn.commit()

    def clear_all(self):
        with self._lock:
            self._conn.execute("DELETE FROM items")
            self._conn.commit()

    def _purge_expired(self):
        now = time.time()
        with self._lock:
            self._conn.execute(
                "DELETE FROM items WHERE expires_at IS NOT NULL AND expires_at <= ?",
                (now,)
            )
            self._conn.commit()

    def _enforce_limit(self):
        """Remove oldest unpinned items beyond the limit."""
        with self._lock:
            count = self._conn.execute("SELECT COUNT(*) FROM items").fetchone()[0]
            if count > self._max_items:
                excess = count - self._max_items
                self._conn.execute(
                    """DELETE FROM items WHERE id IN (
                        SELECT id FROM items WHERE pinned = 0
                        ORDER BY created_at ASC LIMIT ?
                    )""", (excess,)
                )
                self._conn.commit()

    def close(self):
        self._conn.close()


# ── CLIPBOARD MONITOR ──────────────────────────────────────────────────

class ClipboardMonitor:
    """Watches system clipboard for changes and stores in vault."""

    def __init__(self, store: VaultStore, config: dict):
        self._store = store
        self._config = config
        self._last_text = None
        self._last_image_hash = None
        self._clipboard = Gtk.Clipboard.get(Gdk.SELECTION_CLIPBOARD)
        self._secure_mode_active = False
        self._secure_mode_activated_at = 0.0
        self._secure_mode_lock = threading.Lock()

    def start(self):
        """Start listening to clipboard owner-change events (no polling)."""
        self._clipboard.connect("owner-change", self._on_owner_change)
        self._checking = False
        self._cached_source = "Unknown"
        self._source_thread = None
        # Refresh source cache in background every 2s
        threading.Thread(target=self._source_updater, daemon=True).start()

    def activate_secure_mode(self):
        """Next clipboard change will be stored as secure. The flag
        auto-expires after 1 second if no copy happens, to avoid the
        next normal copy being mis-stored as secure."""
        with self._secure_mode_lock:
            self._secure_mode_active = True
            self._secure_mode_activated_at = time.time()
        print("[ClipVault] Secure mode armed (1s window)")
        GLib.timeout_add(1000, self._secure_mode_timeout)

    def _secure_mode_timeout(self):
        """Called 1s after activate_secure_mode. Clear the flag unless
        a copy has already consumed it."""
        with self._secure_mode_lock:
            if self._secure_mode_active:
                # Only clear if this is the same activation we armed
                if time.time() - self._secure_mode_activated_at >= 0.95:
                    self._secure_mode_active = False
                    print("[ClipVault] Secure mode expired (no copy detected)")
        return False  # don't repeat

    def _on_owner_change(self, clipboard, event):
        # Debounce: schedule a check, but don't queue up multiple.
        # 20ms is enough to coalesce near-simultaneous events from multi-format
        # clipboards without noticeably delaying the first store.
        if self._checking:
            return
        GLib.timeout_add(20, self._check_clipboard)

    def force_check_now(self):
        """Trigger an immediate clipboard check — used when popup opens,
        to catch clipboard changes that the owner-change event missed or
        hasn't delivered yet."""
        if self._checking:
            return
        # Run on next idle (no delay) instead of via timeout_add
        GLib.idle_add(self._check_clipboard)

    def _check_clipboard(self):
        """Check clipboard using ASYNC requests — never blocks main loop."""
        if self._checking:
            return False
        self._checking = True
        # Request text first (most common case)
        try:
            self._clipboard.request_text(self._on_text_received, None)
        except Exception:
            self._checking = False
        return False  # don't repeat

    def _on_text_received(self, clipboard, text, user_data):
        try:
            if text and text != self._last_text:
                self._last_text = text
                self._store_text(text)
                self._checking = False
                return
            # No text — try image
            try:
                clipboard.request_image(self._on_image_received, None)
            except Exception:
                self._checking = False
        except Exception:
            self._checking = False

    def _on_image_received(self, clipboard, pixbuf, user_data):
        try:
            if pixbuf:
                try:
                    success, png_data = pixbuf.save_to_bufferv("png", [], [])
                    if success:
                        img_hash = hashlib.sha256(png_data).hexdigest()
                        if img_hash != self._last_image_hash:
                            self._last_image_hash = img_hash
                            self._store_image(png_data, pixbuf.get_width(), pixbuf.get_height())
                except Exception:
                    pass
                self._checking = False
                return
            # No image — try URIs
            try:
                clipboard.request_uris(self._on_uris_received, None)
            except Exception:
                self._checking = False
        except Exception:
            self._checking = False

    def _on_uris_received(self, clipboard, uris, user_data):
        try:
            if uris:
                for uri in uris:
                    path = uri.replace("file://", "")
                    if os.path.exists(path):
                        self._store_file(path)
        except Exception:
            pass
        finally:
            self._checking = False

    def _get_mode_and_ttl(self):
        with self._secure_mode_lock:
            if self._secure_mode_active:
                self._secure_mode_active = False
                return MODE_SECURE, self._config["secure_ttl_seconds"]
        return MODE_NORMAL, None

    def _source_updater(self):
        """Background thread that keeps cached source fresh, never blocks UI."""
        while True:
            try:
                result = subprocess.run(
                    ["xdotool", "getactivewindow", "getwindowclassname"],
                    capture_output=True, timeout=0.5, check=False,
                )
                name = result.stdout.decode().strip()
                if name:
                    self._cached_source = name
            except Exception:
                pass  # xdotool missing or failed — just keep last value
            time.sleep(2)

    def _get_source(self):
        """Return the cached source (never blocks)."""
        return self._cached_source

    def _store_text(self, text: str):
        mode, ttl = self._get_mode_and_ttl()
        source = self._get_source()
        preview = text[:100].replace("\n", " ")
        self._store.add(
            mode=mode, ctype=TYPE_TEXT,
            content=text.encode("utf-8"),
            preview=preview, source=source, ttl=ttl,
        )

    def _store_image(self, png_data: bytes, w: int, h: int):
        if len(png_data) > self._config["image_max_bytes"]:
            return
        mode, ttl = self._get_mode_and_ttl()
        source = self._get_source()
        preview = f"Image {w}×{h}"
        self._store.add(
            mode=mode, ctype=TYPE_IMAGE,
            content=png_data,
            preview=preview, source=source, ttl=ttl,
        )

    def _store_file(self, path: str):
        mode, ttl = self._get_mode_and_ttl()
        source = self._get_source()
        name = os.path.basename(path)
        try:
            size = os.path.getsize(path)
        except OSError:
            size = 0
        # Store path reference, not file contents
        payload = json.dumps({"path": path, "name": name, "size": size}).encode()
        self._store.add(
            mode=mode, ctype=TYPE_FILE,
            content=payload,
            preview=name, source=source, ttl=ttl,
        )


# ── FORMAT HELPERS ─────────────────────────────────────────────────────

def fmt_size(b):
    if b < 1024: return f"{b} B"
    if b < 1024**2: return f"{b/1024:.1f} KB"
    return f"{b/1024**2:.1f} MB"


def fmt_ago(ts):
    s = int(time.time() - ts)
    if s < 5: return "now"
    if s < 60: return f"{s}s ago"
    if s < 3600: return f"{s//60}m ago"
    if s < 86400: return f"{s//3600}h ago"
    return f"{s//86400}d ago"


# ── COLORS ─────────────────────────────────────────────────────────────

COLORS = {
    "bg":        Gdk.RGBA(0.075, 0.086, 0.11, 0.96),
    "surface":   Gdk.RGBA(0.10, 0.11, 0.14, 1),
    "fg":        Gdk.RGBA(0.77, 0.80, 0.85, 1),
    "fg_dim":    Gdk.RGBA(0.36, 0.40, 0.45, 1),
    "fg_mute":   Gdk.RGBA(0.23, 0.25, 0.29, 1),
    "blue":      Gdk.RGBA(0.42, 0.71, 1.0, 1),
    "green":     Gdk.RGBA(0.42, 0.79, 0.44, 1),
    "orange":    Gdk.RGBA(0.88, 0.61, 0.29, 1),
    "purple":    Gdk.RGBA(0.70, 0.57, 0.94, 1),
    "red":       Gdk.RGBA(0.90, 0.36, 0.31, 1),
    "border":    Gdk.RGBA(1, 1, 1, 0.05),
}

TYPE_COLORS = {
    TYPE_TEXT:  "#6cb6ff",
    TYPE_IMAGE: "#6bc96f",
    TYPE_FILE:  "#b392f0",
}

MODE_COLORS = {
    MODE_NORMAL: None,   # use type color
    MODE_SECURE: "#e09b4b",
}


# ── CSS THEME ──────────────────────────────────────────────────────────
# Minimal CSS — relies on the system theme (@theme_bg_color, @theme_fg_color)
# so the popup matches the user's panel colors. No forced transparency.

CSS = b"""
#clipvault-window {
    border: 1px solid alpha(@theme_fg_color, 0.15);
    border-radius: 10px;
}

#header-bar {
    padding: 8px 12px 6px 12px;
    border-bottom: 1px solid alpha(@theme_fg_color, 0.08);
}
.header-title {
    font-weight: 700;
    font-size: 13px;
}
.header-subtitle {
    font-size: 10px;
    opacity: 0.55;
}
.header-btn {
    padding: 2px 8px;
    min-height: 22px;
    background: transparent;
    border: 1px solid transparent;
    border-radius: 5px;
}
.header-btn:hover {
    background: alpha(@theme_fg_color, 0.08);
}

#search-entry {
    margin: 6px 10px 2px 10px;
    min-height: 26px;
}

/* Filter bar */
#filter-bar {
    padding: 4px 10px;
}
.filter-btn {
    padding: 2px 9px;
    min-height: 22px;
    font-size: 10px;
    background: transparent;
    border: 1px solid transparent;
    border-radius: 5px;
    opacity: 0.55;
}
.filter-btn:hover {
    opacity: 0.9;
}
.filter-btn.active {
    opacity: 1;
    background: alpha(@theme_fg_color, 0.08);
    border-color: alpha(@theme_fg_color, 0.08);
}

/* List rows */
list, list row {
    background: transparent;
}
list row {
    padding: 6px 8px;
    margin: 1px 6px;
    border-radius: 7px;
    border: 1px solid transparent;
}
list row:hover {
    background: alpha(@theme_fg_color, 0.06);
}
list row:selected {
    background: alpha(@theme_selected_bg_color, 0.25);
    border-color: alpha(@theme_selected_bg_color, 0.5);
}
list row:selected label {
    color: @theme_fg_color;
}

/* Inline delete button */
.row-trash {
    padding: 3px 6px;
    min-width: 24px;
    min-height: 24px;
    background: transparent;
    border: 1px solid transparent;
    border-radius: 5px;
    opacity: 0.35;
}
.row-trash:hover {
    opacity: 1;
    background: alpha(#e55b50, 0.15);
    border-color: alpha(#e55b50, 0.3);
    color: #e55b50;
}

/* Preview label uses monospace for text items */
.mono {
    font-family: 'JetBrains Mono', 'Fira Code', 'Monospace', monospace;
    font-size: 11.5px;
}
.meta {
    font-size: 9.5px;
    opacity: 0.55;
}

/* TTL countdown */
.ttl-label {
    font-weight: 700;
    font-size: 10px;
    color: #e09b4b;
    padding: 1px 5px;
    background: alpha(#e09b4b, 0.12);
    border-radius: 4px;
    margin-right: 4px;
}
.ttl-critical {
    color: #e55b50;
    background: alpha(#e55b50, 0.15);
}

/* Footer */
#footer-bar {
    padding: 6px 12px 8px 12px;
    border-top: 1px solid alpha(@theme_fg_color, 0.08);
    font-size: 9.5px;
    opacity: 0.45;
}

/* Clear-all button */
.clear-btn {
    padding: 2px 9px;
    font-size: 9.5px;
    color: alpha(#e55b50, 0.7);
    background: transparent;
    border: 1px solid alpha(#e55b50, 0.2);
    border-radius: 5px;
    min-height: 22px;
}
.clear-btn:hover {
    background: alpha(#e55b50, 0.12);
    color: #e55b50;
}
.clear-btn.confirm {
    background: alpha(#e55b50, 0.15);
    border-color: alpha(#e55b50, 0.5);
    color: #e55b50;
}

/* Masked secure content */
.masked {
    letter-spacing: 2px;
    opacity: 0.5;
}

/* Empty state */
.empty-label {
    padding: 30px;
    opacity: 0.4;
    font-size: 12px;
}
"""


# ── POPUP WINDOW ───────────────────────────────────────────────────────

class ClipVaultWindow(Gtk.Window):
    """Main popup window for ClipVault.

    Design notes:
    - Uses system theme colors (no forced dark/transparent overrides).
    - Every row has an inline trash button — no disappearing action bar.
    - Clicking a row pastes its contents into the previously focused window
      via xdotool `key ctrl+v`.
    - Opens at the cursor position (near where user clicked the tray).
    - Draggable by the header.
    - TTL labels update in place every second (no full list rebuild).
    """

    def __init__(self, store: VaultStore, monitor: ClipboardMonitor, config: dict):
        super().__init__(title=APP_NAME)
        self._store = store
        self._monitor = monitor
        self._config = config
        self._filter = "all"
        self._revealed = set()
        self._confirm_clear = False
        # Maps item_id -> (row_widget, ttl_label) for in-place updates
        self._row_map = {}

        # Window properties — decorated-less, floating, opens near cursor
        self.set_type_hint(Gdk.WindowTypeHint.DIALOG)
        self.set_keep_above(True)
        self.set_skip_taskbar_hint(True)
        self.set_skip_pager_hint(True)
        self.set_decorated(False)
        self.set_resizable(False)
        self.set_default_size(380, 480)
        self.set_position(Gtk.WindowPosition.MOUSE)
        self.set_name("clipvault-window")

        # CSS
        screen = self.get_screen()
        css_prov = Gtk.CssProvider()
        css_prov.load_from_data(CSS)
        Gtk.StyleContext.add_provider_for_screen(
            screen, css_prov, Gtk.STYLE_PROVIDER_PRIORITY_APPLICATION
        )

        # Key handling
        self.connect("key-press-event", self._on_key)

        # Auto-hide on focus loss — configurable
        if config.get("hide_on_focus_loss", True):
            self.connect("focus-out-event", self._on_focus_out)
        self._just_opened_at = 0.0

        self._build_ui()
        self._rebuild_list()

        # TTL tick — only runs logic while visible
        GLib.timeout_add(1000, self._on_tick)

    # ──────────────────────────────────────────────────────────────────
    #  UI construction
    # ──────────────────────────────────────────────────────────────────

    def _build_ui(self):
        vbox = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=0)
        self.add(vbox)

        # ── Header (draggable) ──
        header_evt = Gtk.EventBox()
        header_evt.set_name("header-bar")
        header_evt.connect("button-press-event", self._on_header_press)

        hdr = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=6)
        header_evt.add(hdr)

        title_box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=0)
        title_lbl = Gtk.Label(label=APP_NAME)
        title_lbl.get_style_context().add_class("header-title")
        title_lbl.set_xalign(0)
        self._subtitle = Gtk.Label(label="")
        self._subtitle.get_style_context().add_class("header-subtitle")
        self._subtitle.set_xalign(0)
        title_box.pack_start(title_lbl, False, False, 0)
        title_box.pack_start(self._subtitle, False, False, 0)
        hdr.pack_start(title_box, True, True, 0)

        close_btn = Gtk.Button(label="✕")
        close_btn.get_style_context().add_class("header-btn")
        close_btn.connect("clicked", lambda w: self.hide())
        hdr.pack_end(close_btn, False, False, 0)

        vbox.pack_start(header_evt, False, False, 0)

        # ── Search ──
        self._search = Gtk.SearchEntry()
        self._search.set_name("search-entry")
        self._search.set_placeholder_text("Search clipboard…")
        self._search.connect("search-changed", lambda e: self._rebuild_list())
        vbox.pack_start(self._search, False, False, 0)

        # ── Filter bar ──
        filter_bar = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=2)
        filter_bar.set_name("filter-bar")

        self._filter_btns = {}
        for key, label in [("all", "All"), ("text", "Text"),
                           ("image", "Image"), ("file", "File"),
                           ("secure", "Secure")]:
            btn = Gtk.Button(label=label)
            btn.get_style_context().add_class("filter-btn")
            if key == "all":
                btn.get_style_context().add_class("active")
            btn.connect("clicked", self._on_filter, key)
            filter_bar.pack_start(btn, False, False, 0)
            self._filter_btns[key] = btn

        filter_bar.pack_start(Gtk.Box(), True, True, 0)  # spacer

        self._clear_btn = Gtk.Button(label="Clear all")
        self._clear_btn.get_style_context().add_class("clear-btn")
        self._clear_btn.connect("clicked", self._on_clear)
        filter_bar.pack_end(self._clear_btn, False, False, 0)

        vbox.pack_start(filter_bar, False, False, 0)

        # ── Item list ──
        sw = Gtk.ScrolledWindow()
        sw.set_policy(Gtk.PolicyType.NEVER, Gtk.PolicyType.AUTOMATIC)
        sw.set_min_content_height(260)
        sw.set_max_content_height(360)
        sw.set_propagate_natural_height(True)

        self._listbox = Gtk.ListBox()
        self._listbox.set_selection_mode(Gtk.SelectionMode.NONE)
        self._listbox.set_activate_on_single_click(True)
        self._listbox.connect("row-activated", self._on_row_activated)
        sw.add(self._listbox)
        vbox.pack_start(sw, True, True, 0)

        # ── Footer ──
        footer = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=8)
        footer.set_name("footer-bar")
        fl = Gtk.Label()
        fl.set_markup(
            '<span size="x-small">Ctrl+C copy · Ctrl+Shift+C secure 30s · Click to paste · Esc close</span>'
        )
        fl.set_xalign(0)
        footer.pack_start(fl, True, True, 0)
        vbox.pack_start(footer, False, False, 0)

    # ──────────────────────────────────────────────────────────────────
    #  List rendering
    # ──────────────────────────────────────────────────────────────────

    def _rebuild_list(self):
        """Full rebuild of the listbox. Only called on state changes."""
        for child in self._listbox.get_children():
            self._listbox.remove(child)
        self._row_map.clear()

        items = self._store.get_all()

        # Update subtitle
        secure_count = sum(1 for i in items if i["mode"] == MODE_SECURE)
        if secure_count:
            self._subtitle.set_text(f"{len(items)} items · {secure_count} secure")
        else:
            self._subtitle.set_text(f"{len(items)} items")

        search = self._search.get_text().lower() if hasattr(self, "_search") else ""
        visible_items = [i for i in items if self._matches_filter(i, search)]

        if not visible_items:
            empty = Gtk.Label(label="Clipboard is empty" if not search else "No matches")
            empty.get_style_context().add_class("empty-label")
            row = Gtk.ListBoxRow()
            row.set_selectable(False)
            row.set_activatable(False)
            row.add(empty)
            self._listbox.add(row)
            self._listbox.show_all()
            return

        for item in visible_items:
            row = self._make_row(item)
            self._listbox.add(row)

        self._listbox.show_all()

    def _rebuild_after_check(self):
        """Called ~60ms after popup opens, once any in-flight clipboard
        async callbacks have had time to store new items. Only rebuilds
        if the window is still visible."""
        if self.get_visible():
            self._rebuild_list()
        return False  # don't repeat

    def _matches_filter(self, item, search=""):
        if self._filter == "secure" and item["mode"] != MODE_SECURE:
            return False
        if self._filter not in ("all", "secure") and item["type"] != self._filter:
            return False
        if search:
            haystack = (item["preview"] + " " + item["source"]).lower()
            if search not in haystack:
                return False
        return True

    def _make_row(self, item):
        row = Gtk.ListBoxRow()
        row.item_data = item

        hbox = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=10)

        # Type icon (unicode, keeps things lightweight & theme-neutral)
        icon_char = {
            TYPE_TEXT: "T",
            TYPE_IMAGE: "▣",
            TYPE_FILE: "▤",
        }.get(item["type"], "•")
        if item["mode"] == MODE_SECURE:
            icon_char = "🔒"

        icon = Gtk.Label(label=icon_char)
        icon.set_size_request(22, 22)
        hbox.pack_start(icon, False, False, 0)

        # Content box (preview + meta)
        content_box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=1)

        # Preview line
        is_secure = item["mode"] == MODE_SECURE
        if is_secure and item["id"] not in self._revealed:
            preview_text = "●" * min(len(item["preview"]), 28)
            preview = Gtk.Label(label=preview_text)
            preview.get_style_context().add_class("masked")
        else:
            text = item["preview"][:70]
            preview = Gtk.Label(label=text)
            preview.get_style_context().add_class("mono")

        preview.set_xalign(0)
        preview.set_ellipsize(Pango.EllipsizeMode.END)
        preview.set_max_width_chars(38)
        content_box.pack_start(preview, False, False, 0)

        # Meta line
        meta_parts = [
            GLib.markup_escape_text(item["source"]),
            fmt_ago(item["created_at"]),
            fmt_size(item["size_bytes"]),
        ]
        if is_secure:
            meta_parts.append("🔒 encrypted")
        meta = Gtk.Label()
        meta.set_markup(f'<span size="x-small">{" · ".join(meta_parts)}</span>')
        meta.get_style_context().add_class("meta")
        meta.set_xalign(0)
        content_box.pack_start(meta, False, False, 0)

        hbox.pack_start(content_box, True, True, 0)

        # TTL label (for secure items)
        ttl_lbl = None
        if item["expires_at"]:
            remaining = max(0, int(item["expires_at"] - time.time()))
            ttl_lbl = Gtk.Label(label=f"{remaining}s")
            ttl_lbl.get_style_context().add_class("ttl-label")
            if remaining <= 5:
                ttl_lbl.get_style_context().add_class("ttl-critical")
            hbox.pack_start(ttl_lbl, False, False, 0)

        # Inline trash button — always visible, per row
        trash = Gtk.Button(label="🗑")
        trash.get_style_context().add_class("row-trash")
        trash.set_relief(Gtk.ReliefStyle.NONE)
        trash.set_tooltip_text("Remove from clipboard")
        trash.connect("clicked", self._on_trash_clicked, item["id"])
        hbox.pack_start(trash, False, False, 0)

        row.add(hbox)
        # Store refs for in-place TTL updates
        self._row_map[item["id"]] = (row, ttl_lbl)
        return row

    # ──────────────────────────────────────────────────────────────────
    #  Callbacks
    # ──────────────────────────────────────────────────────────────────

    def _on_tick(self):
        """Update TTL labels every second. Removes expired items.
        Wrapped in try/except so a bug here cannot wedge the main loop."""
        try:
            if not self.get_visible():
                return True  # keep timer alive, do nothing

            now = time.time()
            # Fetch all items ONCE per tick (not once per row)
            all_items = {i["id"]: i for i in self._store.get_all()}
            expired = False

            for item_id, (row, ttl_lbl) in list(self._row_map.items()):
                if ttl_lbl is None:
                    continue
                item = all_items.get(item_id)
                if not item or not item["expires_at"]:
                    continue
                remaining = max(0, int(item["expires_at"] - now))
                if remaining <= 0:
                    expired = True
                    continue
                ttl_lbl.set_text(f"{remaining}s")
                ctx = ttl_lbl.get_style_context()
                if remaining <= 5:
                    ctx.add_class("ttl-critical")
                else:
                    ctx.remove_class("ttl-critical")

            if expired:
                self._rebuild_list()
        except Exception as e:
            print(f"[ClipVault] tick error (non-fatal): {e}")
            import traceback
            traceback.print_exc()

        return True  # ALWAYS return True so timer keeps firing

    def _on_filter(self, btn, key):
        self._filter = key
        for k, b in self._filter_btns.items():
            ctx = b.get_style_context()
            if k == key:
                ctx.add_class("active")
            else:
                ctx.remove_class("active")
        self._rebuild_list()

    def _on_row_activated(self, listbox, row):
        """Row click = paste."""
        if not hasattr(row, "item_data"):
            return
        self._paste_item(row.item_data["id"])

    def _on_trash_clicked(self, btn, item_id):
        """Inline trash button — remove this item."""
        self._store.remove(item_id)
        self._rebuild_list()

    def _on_clear(self, btn):
        if not self._confirm_clear:
            self._confirm_clear = True
            self._clear_btn.set_label("Confirm?")
            self._clear_btn.get_style_context().add_class("confirm")
            GLib.timeout_add(3000, self._reset_clear)
            return
        self._store.clear_all()
        self._confirm_clear = False
        self._clear_btn.set_label("Clear all")
        self._clear_btn.get_style_context().remove_class("confirm")
        self._rebuild_list()

    def _reset_clear(self):
        self._confirm_clear = False
        self._clear_btn.set_label("Clear all")
        self._clear_btn.get_style_context().remove_class("confirm")
        return False

    def _on_key(self, widget, event):
        key = Gdk.keyval_name(event.keyval)
        if key == "Escape":
            self.hide()
            return True
        return False

    def _on_focus_out(self, widget, event):
        """Hide window on focus loss (click outside).
        Grace period protects against compositor focus dance on open."""
        if time.time() - self._just_opened_at < 0.25:
            return False
        GLib.idle_add(self._maybe_hide)
        return False

    def _maybe_hide(self):
        """Hide only if we truly lost focus."""
        if not self.is_active() and self.get_visible():
            self.hide()
        return False

    def _on_header_press(self, widget, event):
        """Drag window on header press."""
        if event.button == 1:
            self.begin_move_drag(
                event.button, int(event.x_root), int(event.y_root), event.time
            )
            return True
        return False

    # ──────────────────────────────────────────────────────────────────
    #  Paste mechanism — puts content in clipboard, hides window,
    #  then simulates Ctrl+V via xdotool on the previously focused window.
    # ──────────────────────────────────────────────────────────────────

    def _paste_item(self, item_id):
        content = self._store.get_content(item_id)
        if content is None:
            print(f"[ClipVault] paste: could not read item {item_id}")
            return

        item = next((i for i in self._store.get_all() if i["id"] == item_id), None)
        if not item:
            return

        clipboard = Gtk.Clipboard.get(Gdk.SELECTION_CLIPBOARD)

        try:
            if item["type"] == TYPE_IMAGE:
                loader = GdkPixbuf.PixbufLoader()
                loader.write(content)
                loader.close()
                pixbuf = loader.get_pixbuf()
                if pixbuf:
                    clipboard.set_image(pixbuf)
            elif item["type"] == TYPE_FILE:
                try:
                    data = json.loads(content.decode())
                    clipboard.set_text("file://" + data["path"], -1)
                except Exception:
                    clipboard.set_text(content.decode("utf-8", "replace"), -1)
            else:
                clipboard.set_text(content.decode("utf-8", "replace"), -1)
            clipboard.store()
        except Exception as e:
            print(f"[ClipVault] paste set error: {e}")
            return

        # Hide window so focus returns to the previously active window
        self.hide()

        # Simulate Ctrl+V after a short delay — gives compositor time
        # to restore focus to the target window.
        GLib.timeout_add(120, self._send_paste_key)

        # For secure items, clear the clipboard after the TTL elapses
        if item["mode"] == MODE_SECURE:
            ttl_ms = (item.get("ttl") or self._config["secure_ttl_seconds"]) * 1000
            GLib.timeout_add(min(ttl_ms, 60000),
                             self._clear_clipboard_if_unchanged, content)

    def _send_paste_key(self):
        """Simulate Ctrl+V in the currently focused window."""
        try:
            subprocess.Popen(
                ["xdotool", "key", "--clearmodifiers", "ctrl+v"],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
        except FileNotFoundError:
            print("[ClipVault] xdotool not found — content is in clipboard, "
                  "press Ctrl+V manually")
        return False  # don't repeat

    def _clear_clipboard_if_unchanged(self, original_content):
        clipboard = Gtk.Clipboard.get(Gdk.SELECTION_CLIPBOARD)
        current = clipboard.wait_for_text()
        if current and current.encode("utf-8") == original_content:
            clipboard.set_text("", -1)
            clipboard.store()
        return False

    # ──────────────────────────────────────────────────────────────────
    #  Show/hide
    # ──────────────────────────────────────────────────────────────────

    def toggle_visible(self):
        if self.get_visible():
            self.hide()
            return

        # Mark open time so focus-out doesn't fire immediately
        self._just_opened_at = time.time()

        # Reset state on each open
        self._search.set_text("")
        self._filter = "all"
        for k, b in self._filter_btns.items():
            ctx = b.get_style_context()
            if k == "all":
                ctx.add_class("active")
            else:
                ctx.remove_class("active")

        # Force a clipboard check BEFORE rendering. This catches copies
        # that happened so recently the owner-change event hasn't fired
        # (or was missed). The actual store write happens asynchronously,
        # so we rebuild twice: once now for instant feedback, and again
        # after ~50ms to catch the newly-stored item.
        try:
            self._monitor.force_check_now()
        except Exception as e:
            print(f"[ClipVault] force_check_now failed: {e}")

        self._rebuild_list()
        # Rebuild once more after the async clipboard callbacks finish
        GLib.timeout_add(60, self._rebuild_after_check)

        # Open at the cursor (near the tray click). Set position BEFORE
        # show_all so GTK actually applies it.
        self.set_position(Gtk.WindowPosition.MOUSE)

        # Aggressive show sequence — needed because GNOME's compositor
        # sometimes drops present() calls on previously-hidden windows.
        self.deiconify()
        self.set_visible(True)
        self.show_all()
        # present_with_time uses the current X server timestamp, which
        # bypasses focus-stealing prevention on most compositors.
        try:
            timestamp = Gtk.get_current_event_time()
            if timestamp == 0:
                timestamp = Gdk.CURRENT_TIME
            self.present_with_time(timestamp)
        except Exception:
            self.present()

        # Force window manager to actually map and raise the window
        gdk_win = self.get_window()
        if gdk_win is not None:
            try:
                gdk_win.show()
                gdk_win.raise_()
                gdk_win.focus(Gdk.CURRENT_TIME)
            except Exception:
                pass

        self._search.grab_focus()


# ── TRAY ICON ──────────────────────────────────────────────────────────

class TrayIcon:
    """
    System tray icon. Left-click opens the popup.
    Right-click shows a context menu.

    Uses AyatanaAppIndicator3 (modern) or AppIndicator3 (legacy),
    falls back to Gtk.StatusIcon for older desktops.
    """

    def __init__(self, on_open, on_clear, on_quit, config=None):
        self._on_open = on_open
        self._on_clear = on_clear
        self._on_quit = on_quit
        self._config = config or {}
        self._indicator = None
        self._status_icon = None
        # Strong references so GC doesn't eat the menu or its items
        self._menu = None
        self._menu_items = []
        self._build()

    # ── Callback handlers (named methods, not lambdas, easier to debug) ──

    def _handle_open(self, widget):
        print("[ClipVault] Tray: 'Open ClipVault' clicked")
        # Run on the main GTK loop to be safe
        GLib.idle_add(self._run_on_open)

    def _handle_clear(self, widget):
        print("[ClipVault] Tray: 'Clear all items' clicked")
        GLib.idle_add(self._run_on_clear)

    def _handle_quit(self, widget):
        print("[ClipVault] Tray: 'Quit' clicked")
        GLib.idle_add(self._run_on_quit)

    def _run_on_open(self):
        try:
            self._on_open()
        except Exception as e:
            print(f"[ClipVault] ERROR in on_open: {e}")
            import traceback; traceback.print_exc()
        return False  # don't repeat

    def _run_on_clear(self):
        try:
            self._on_clear()
        except Exception as e:
            print(f"[ClipVault] ERROR in on_clear: {e}")
            import traceback; traceback.print_exc()
        return False

    def _run_on_quit(self):
        try:
            self._on_quit()
        except Exception as e:
            print(f"[ClipVault] ERROR in on_quit: {e}")
            import traceback; traceback.print_exc()
        return False

    def _build_menu(self, include_open=False):
        """Right-click menu. Optionally include 'Open ClipVault' for AppIndicator
        path where left-click can't be distinguished from right-click."""
        menu = Gtk.Menu()

        if include_open:
            item_open = Gtk.MenuItem(label="Open ClipVault")
            item_open.connect("activate", self._handle_open)
            menu.append(item_open)
            self._menu_items.append(item_open)

            sep0 = Gtk.SeparatorMenuItem()
            menu.append(sep0)
            self._menu_items.append(sep0)

        item_clear = Gtk.MenuItem(label="Clear all items")
        item_clear.connect("activate", self._handle_clear)
        menu.append(item_clear)
        self._menu_items.append(item_clear)

        sep = Gtk.SeparatorMenuItem()
        menu.append(sep)
        self._menu_items.append(sep)

        item_quit = Gtk.MenuItem(label="Quit ClipVault")
        item_quit.connect("activate", self._handle_quit)
        menu.append(item_quit)
        self._menu_items.append(item_quit)

        menu.show_all()
        return menu

    def _build(self):
        prefer_si = self._config.get("prefer_status_icon", True)

        # Try Gtk.StatusIcon FIRST if config asks for it. It's the only
        # API that distinguishes left/right click. On modern GNOME it
        # silently fails to embed — we detect that and fall back.
        if prefer_si:
            try:
                self._menu = self._build_menu(include_open=False)
                self._status_icon = Gtk.StatusIcon()
                self._status_icon.set_from_icon_name("clipvault")
                self._status_icon.set_tooltip_text(
                    "ClipVault — left-click to open, right-click for menu"
                )
                self._status_icon.set_visible(True)
                self._status_icon.connect("activate", self._on_status_activate)
                self._status_icon.connect("popup-menu", self._on_status_popup)
                # Verify embedding after tray registration delay
                GLib.timeout_add(1500, self._verify_status_icon_embedded)
                print("[ClipVault] Tray: StatusIcon (verifying embed in 1.5s)")
                return
            except Exception as e:
                print(f"[ClipVault] StatusIcon failed: {e}")
                self._status_icon = None
                self._menu = None
                self._menu_items = []

        self._setup_appindicator()

    def _verify_status_icon_embedded(self):
        """Check if StatusIcon actually embedded; if not, fall back."""
        if self._status_icon is None:
            return False
        if self._status_icon.is_embedded():
            print("[ClipVault] Tray ready (StatusIcon). "
                  "Left-click → open. Right-click → menu.")
            return False
        print("[ClipVault] StatusIcon not embedded — "
              "falling back to AppIndicator")
        try:
            self._status_icon.set_visible(False)
        except Exception:
            pass
        self._status_icon = None
        self._menu = None
        self._menu_items = []
        self._setup_appindicator()
        return False

    def _setup_appindicator(self):
        if not HAS_APPINDICATOR:
            print("[ClipVault] FATAL: no tray API available.")
            print("[ClipVault] Use Super+V or Ctrl+Alt+P to open popup.")
            return
        self._menu = self._build_menu(include_open=True)
        self._indicator = AppIndicator.Indicator.new(
            "clipvault",
            "clipvault",
            AppIndicator.IndicatorCategory.APPLICATION_STATUS,
        )
        self._indicator.set_status(AppIndicator.IndicatorStatus.ACTIVE)
        self._indicator.set_title("ClipVault")
        self._indicator.set_menu(self._menu)
        try:
            self._indicator.set_secondary_activate_target(self._menu_items[0])
        except Exception as e:
            print(f"[ClipVault] secondary_activate_target unsupported: {e}")
        print("[ClipVault] Tray ready (AppIndicator). "
              "Left/right-click → menu. Middle-click → open directly.")

    def _on_status_activate(self, icon):
        """Left-click: open popup directly (StatusIcon path only)."""
        print("[ClipVault] Tray: left-click → open")
        self._handle_open(icon)

    def _on_status_popup(self, icon, button, time):
        """Right-click: show context menu (StatusIcon path only)."""
        print("[ClipVault] Tray: right-click → menu")
        self._menu.popup(None, None, Gtk.StatusIcon.position_menu,
                         icon, button, time)


# ── APPLICATION ────────────────────────────────────────────────────────

class ClipVaultApp:
    """Main application controller."""

    def __init__(self, config: dict):
        self._config = config

        # Init crypto & storage
        CONFIG_DIR.mkdir(parents=True, exist_ok=True)
        DATA_DIR.mkdir(parents=True, exist_ok=True)
        key_path = CONFIG_DIR / "vault.key"

        self._crypto = VaultCrypto(key_path)
        self._store = VaultStore(DB_PATH, self._crypto, config["max_items"])
        self._monitor = ClipboardMonitor(self._store, config)
        self._window = ClipVaultWindow(self._store, self._monitor, config)

        # Tray icon
        self._tray = TrayIcon(
            on_open=self._show_popup,
            on_clear=self._clear_all,
            on_quit=self._quit,
            config=config,
        )

        # Register global hotkeys
        self._register_hotkeys()

        # Start clipboard monitoring
        self._monitor.start()

    def _show_popup(self):
        """Open the popup window (or bring it to front)."""
        print("[ClipVault] _show_popup called")
        try:
            if self._window.get_visible():
                print("[ClipVault]   window already visible, presenting")
                self._window.present()
            else:
                print("[ClipVault]   window hidden, showing")
                self._window.toggle_visible()
        except Exception as e:
            print(f"[ClipVault] ERROR showing popup: {e}")
            import traceback; traceback.print_exc()

    def _clear_all(self):
        print("[ClipVault] _clear_all called")
        try:
            self._store.clear_all()
            if self._window.get_visible():
                self._window._rebuild_list()
            print("[ClipVault]   vault cleared")
        except Exception as e:
            print(f"[ClipVault] ERROR clearing: {e}")
            import traceback; traceback.print_exc()

    def _quit(self):
        print("[ClipVault] _quit called — shutting down")
        # Schedule a hard exit no matter what — fires in 300ms regardless
        # of whether Gtk.main_quit succeeds.
        def force_exit():
            print("[ClipVault] Force exit.")
            os._exit(0)
        GLib.timeout_add(300, force_exit)

        try:
            self._store.close()
        except Exception as e:
            print(f"[ClipVault] store close error: {e}")
        try:
            Gtk.main_quit()
        except Exception as e:
            print(f"[ClipVault] main_quit error: {e}")

    def _register_hotkeys(self):
        if not HAS_KEYBINDER:
            print("[ClipVault] Warning: keybinder not available. Use tray icon or 'clipvault --show'.")
            print("[ClipVault] Install gir1.2-keybinder-3.0 for global hotkeys.")
            return

        Keybinder.init()

        # Primary popup shortcut (Super+V by default)
        primary = self._config.get("popup_shortcut", "<Super>v")
        if Keybinder.bind(primary, lambda k: self._show_popup()):
            print(f"[ClipVault] Bound primary popup: {primary}")
        else:
            print(f"[ClipVault] Failed to bind: {primary}")

        # Secondary popup shortcut (Ctrl+Alt+P by default)
        secondary = self._config.get("popup_shortcut_alt", "<Ctrl><Alt>p")
        if Keybinder.bind(secondary, lambda k: self._show_popup()):
            print(f"[ClipVault] Bound secondary popup: {secondary}")
        else:
            print(f"[ClipVault] Failed to bind: {secondary} (likely in use by another app)")

        # Secure copy shortcut (Ctrl+Alt+C)
        secure = self._config.get("secure_copy_shortcut", "<Ctrl><Alt>c")
        if Keybinder.bind(secure, lambda k: self._activate_secure_copy()):
            print(f"[ClipVault] Bound secure copy: {secure}")

    def _activate_secure_copy(self):
        """Secure copy handler.

        Reads the X11 PRIMARY selection — which always contains the text
        the user currently has selected — and stores it directly as a
        secure item. This avoids synthesizing Ctrl+C via xdotool, which
        is unreliable because:
          - The user's Ctrl and Alt are still physically held when our
            hotkey fires, and X11 can't reliably inject 'ctrl+c' while
            other modifiers are pressed.
          - Compositors and apps handle --clearmodifiers inconsistently.

        The tradeoff: PRIMARY only holds text, not images or files. For
        images, the user must use the regular Ctrl+C then mark as secure
        from within the popup (future feature).
        """
        primary = Gtk.Clipboard.get(Gdk.SELECTION_PRIMARY)
        text = primary.wait_for_text()  # safe — PRIMARY is always local
        if not text:
            print("[ClipVault] Ctrl+Alt+C pressed but no text selected")
            return

        # Store directly via the monitor's pipeline (so source detection
        # and encryption happen exactly as with a normal clipboard capture)
        print(f"[ClipVault] Secure-copying {len(text)} chars from selection")
        self._monitor.activate_secure_mode()
        # Also set it as the CLIPBOARD so paste-from-clipboard works
        clipboard = Gtk.Clipboard.get(Gdk.SELECTION_CLIPBOARD)
        clipboard.set_text(text, -1)
        clipboard.store()

    def run(self):
        """Enter GTK main loop."""
        print(f"[ClipVault] Running (PID {os.getpid()})")
        print(f"[ClipVault] Storage: {DB_PATH}")
        print(f"[ClipVault] Key: {CONFIG_DIR / 'vault.key'}")
        print(f"[ClipVault] Press Ctrl+C in terminal to quit")

        # Handle SIGTERM/SIGINT via GLib so signals are delivered to the
        # GTK main loop properly. signal.signal() alone does NOT work
        # with GTK because the C main loop never returns to Python until
        # an event arrives.
        def handle_signal():
            print("\n[ClipVault] Shutting down...")
            try:
                self._store.close()
            except Exception:
                pass
            Gtk.main_quit()
            return False

        try:
            GLib.unix_signal_add(GLib.PRIORITY_HIGH, signal.SIGINT, handle_signal)
            GLib.unix_signal_add(GLib.PRIORITY_HIGH, signal.SIGTERM, handle_signal)
        except Exception as e:
            print(f"[ClipVault] GLib signal setup failed: {e}, using signal module")
            signal.signal(signal.SIGINT, lambda s, f: handle_signal())
            signal.signal(signal.SIGTERM, lambda s, f: handle_signal())

        Gtk.main()
        # After main loop exits — actually exit the process
        print("[ClipVault] Goodbye.")
        os._exit(0)

    def show_popup(self):
        self._show_popup()


# ── CONFIG LOADING ─────────────────────────────────────────────────────

def load_config() -> dict:
    config = DEFAULT_CONFIG.copy()
    config_file = CONFIG_DIR / "config.json"
    if config_file.exists():
        try:
            with open(config_file) as f:
                user_conf = json.load(f)
            config.update(user_conf)
            # Migration: 1.0.7 changed default shortcuts from Ctrl+Shift
            # to Ctrl+Alt (because Ctrl+Shift+C conflicts with browser
            # devtools and terminal copy). If the user has the OLD
            # defaults, upgrade them silently.
            migrated = False
            if config.get("secure_copy_shortcut") == "<Ctrl><Shift>c":
                config["secure_copy_shortcut"] = "<Ctrl><Alt>c"
                migrated = True
            if config.get("popup_shortcut_alt") == "<Ctrl><Shift>p":
                config["popup_shortcut_alt"] = "<Ctrl><Alt>p"
                migrated = True
            # Add new keys if missing
            for k in ("hide_on_focus_loss", "prefer_status_icon"):
                if k not in user_conf:
                    migrated = True
            if migrated:
                print("[ClipVault] Migrating config to new defaults")
                try:
                    with open(config_file, "w") as f:
                        json.dump(config, f, indent=2)
                except Exception as e:
                    print(f"[ClipVault] Could not write migrated config: {e}")
        except Exception as e:
            print(f"[ClipVault] Warning: failed to load config: {e}")
    else:
        # Write default config
        CONFIG_DIR.mkdir(parents=True, exist_ok=True)
        with open(config_file, "w") as f:
            json.dump(config, f, indent=2)
    return config


# ── ENTRY POINT ────────────────────────────────────────────────────────

def main():
    parser = argparse.ArgumentParser(description="ClipVault — Secure clipboard manager")
    parser.add_argument("--show", action="store_true", help="Start and immediately show popup")
    parser.add_argument("--version", action="version", version=f"ClipVault {VERSION}")
    args = parser.parse_args()

    config = load_config()
    app = ClipVaultApp(config)

    if args.show:
        GLib.timeout_add(200, app.show_popup)

    app.run()


if __name__ == "__main__":
    main()
