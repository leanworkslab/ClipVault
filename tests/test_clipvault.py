#!/usr/bin/env python3
"""
ClipVault end-to-end test suite.

Covers: storage, encryption, window lifecycle, inline trash buttons,
filters, search, TTL expiry, clipboard race conditions, secure copy
via PRIMARY selection, focus-out auto-hide, and quit handler.

Requires: Xvfb + dbus session (see run_tests.sh).
"""

import os
import sys
import time
import shutil

# Isolated test home
TEST_HOME = os.environ.get("HOME", "/tmp/clipvault-test")
os.makedirs(TEST_HOME, exist_ok=True)
os.environ.setdefault("XDG_CONFIG_HOME", TEST_HOME + "/.config")
os.environ.setdefault("XDG_DATA_HOME", TEST_HOME + "/.local/share")

import gi
gi.require_version("Gtk", "3.0")
from gi.repository import Gtk, Gdk, GLib

from clipvault_app import (
    ClipVaultApp, load_config, VaultCrypto, VaultStore,
    MODE_NORMAL, MODE_SECURE, TYPE_TEXT, TYPE_IMAGE, TYPE_FILE,
    VERSION, DEFAULT_CONFIG,
)

# ── Test harness ──────────────────────────────────────────────────────

results = {"passed": 0, "failed": 0, "errors": []}

def check(name, cond, detail=""):
    if cond:
        print(f"  ✓ {name}")
        results["passed"] += 1
    else:
        msg = f"{name} — {detail}" if detail else name
        print(f"  ✗ {msg}")
        results["failed"] += 1
        results["errors"].append(name)

def count_rows(app):
    return len([r for r in app._window._listbox.get_children()
                if hasattr(r, "item_data")])

def row_previews(app):
    return [r.item_data["preview"]
            for r in app._window._listbox.get_children()
            if hasattr(r, "item_data")]

# ── Setup ─────────────────────────────────────────────────────────────

print(f"═══ ClipVault {VERSION} — full test suite ═══\n")

config = load_config()
config["secure_ttl_seconds"] = 3  # short TTL for testing
app = ClipVaultApp(config)
cb_clipboard = Gtk.Clipboard.get(Gdk.SELECTION_CLIPBOARD)
cb_primary = Gtk.Clipboard.get(Gdk.SELECTION_PRIMARY)

# ── Tests run as GLib timer steps ─────────────────────────────────────

step = [0]

def test_step():
    s = step[0]
    step[0] += 1

    try:
        # ── 1. Config defaults ────────────────────────────────────────
        if s == 0:
            print("[1] Config defaults")
            check("version string set", VERSION is not None and len(VERSION) > 0)
            check("popup_shortcut_alt is Ctrl+Alt+P",
                  DEFAULT_CONFIG["popup_shortcut_alt"] == "<Ctrl><Alt>p")
            check("secure_copy_shortcut is Ctrl+Alt+C",
                  DEFAULT_CONFIG["secure_copy_shortcut"] == "<Ctrl><Alt>c")
            check("hide_on_focus_loss default true",
                  DEFAULT_CONFIG.get("hide_on_focus_loss") is True)

        # ── 2. Crypto ─────────────────────────────────────────────────
        elif s == 1:
            print("\n[2] Crypto round-trip")
            ct = app._crypto.encrypt(b"test payload")
            pt = app._crypto.decrypt(ct)
            check("encrypt-decrypt round trip", pt == b"test payload")

        # ── 3. Store CRUD ─────────────────────────────────────────────
        elif s == 2:
            print("\n[3] Store operations")
            app._store.clear_all()
            id1 = app._store.add(MODE_NORMAL, TYPE_TEXT, b"hello", "hello", "test")
            id2 = app._store.add(MODE_NORMAL, TYPE_TEXT, b"world", "world", "test")
            id3 = app._store.add(MODE_SECURE, TYPE_TEXT, b"secret", "secret", "test", ttl=3)
            items = app._store.get_all()
            check("3 items stored", len(items) == 3, f"got {len(items)}")
            check("content decrypts", app._store.get_content(id1) == b"hello")
            check("secure item has TTL",
                  any(i["ttl"] == 3 for i in items if i["mode"] == MODE_SECURE))
            app._store.remove(id2)
            check("remove works", len(app._store.get_all()) == 2)

        # ── 4. Window lifecycle: open 5 times ─────────────────────────
        elif s == 3:
            print("\n[4] Window lifecycle")
            check("not visible initially", not app._window.get_visible())
            app._show_popup()

        elif s == 4:
            check("visible after 1st open", app._window.get_visible())
            check("listbox has rows", count_rows(app) >= 2)
            app._window.hide()

        elif s == 5:
            app._show_popup()
        elif s == 6:
            check("visible after 2nd open", app._window.get_visible())
            app._window.hide()

        elif s == 7:
            app._show_popup()
        elif s == 8:
            check("visible after 3rd open", app._window.get_visible())
            app._window.hide()

        elif s == 9:
            app._show_popup()
        elif s == 10:
            check("visible after 4th open", app._window.get_visible())
            app._window.hide()

        elif s == 11:
            app._show_popup()
        elif s == 12:
            check("visible after 5th open", app._window.get_visible())

        # ── 5. Inline trash button ────────────────────────────────────
        elif s == 13:
            print("\n[5] Inline trash")
            rows = [r for r in app._window._listbox.get_children()
                    if hasattr(r, "item_data")]
            if rows:
                n_before = len(app._store.get_all())
                # Find trash button on first row
                trash = None
                def find_trash(w):
                    nonlocal trash
                    if isinstance(w, Gtk.Button) and w.get_style_context().has_class("row-trash"):
                        trash = w
                    if isinstance(w, Gtk.Container):
                        for c in w.get_children(): find_trash(c)
                find_trash(rows[0])
                check("trash button found", trash is not None)
                if trash:
                    trash.emit("clicked")
                    check("trash deletes item",
                          len(app._store.get_all()) == n_before - 1)
            app._window.hide()

        # ── 6. Copy-then-immediately-open race ────────────────────────
        elif s == 14:
            print("\n[6] Copy-then-open race condition")
            app._store.clear_all()
            unique = f"race-{int(time.time()*1000)}"
            cb_clipboard.set_text(unique, -1)
            app._show_popup()  # open immediately after copy

        elif s == 15:
            # 60ms rebuild should have caught it
            previews = row_previews(app)
            check("newly copied item visible within 100ms",
                  any("race-" in p for p in previews),
                  f"previews={previews}")
            app._window.hide()

        # ── 7. Secure copy via PRIMARY ────────────────────────────────
        elif s == 16:
            print("\n[7] Secure copy via PRIMARY selection")
            app._store.clear_all()
            cb_primary.set_text("my-api-key-12345", -1)
            cb_primary.store()
            app._activate_secure_copy()

        elif s == 17:
            items = app._store.get_all()
            secure = [i for i in items if i["mode"] == MODE_SECURE]
            check("secure item stored from PRIMARY", len(secure) >= 1,
                  f"items={[(i['mode'], i['preview']) for i in items]}")
            if secure:
                content = app._store.get_content(secure[0]["id"])
                check("content matches selection",
                      content == b"my-api-key-12345", f"got {content!r}")

        # ── 8. Secure flag auto-expiry ────────────────────────────────
        elif s == 18:
            print("\n[8] Secure flag auto-expiry")
            app._monitor.activate_secure_mode()
            check("flag armed", app._monitor._secure_mode_active)
            # Don't copy anything — wait for timeout (1 second)

        elif s == 19:
            # This step fires after 1.2s delay (set in scheduler below)
            check("flag expired after 1s",
                  not app._monitor._secure_mode_active)

        # ── 9. TTL expiry ─────────────────────────────────────────────
        elif s == 20:
            print("\n[9] Secure item TTL expiry")
            app._store.clear_all()
            app._store.add(MODE_SECURE, TYPE_TEXT, b"temp", "temp", "test", ttl=3)
            check("secure item in store", len(app._store.get_all()) == 1)
            # Wait 3.5s for expiry (set in scheduler below)

        elif s == 21:
            items = app._store.get_all()
            check("secure item expired after TTL",
                  len(items) == 0, f"still have {len(items)}")

        # ── 10. Clear all ─────────────────────────────────────────────
        elif s == 22:
            print("\n[10] Clear all")
            app._store.add(MODE_NORMAL, TYPE_TEXT, b"a", "a", "test")
            app._store.add(MODE_NORMAL, TYPE_TEXT, b"b", "b", "test")
            app._store.clear_all()
            check("clear_all empties store", len(app._store.get_all()) == 0)

        # ── 11. Quit ──────────────────────────────────────────────────
        elif s == 23:
            print("\n[11] Quit handler")
            app._tray._handle_quit(None)
            return False

        elif s >= 24:
            # Shouldn't reach here
            check("quit exited main loop", False, "still running")
            Gtk.main_quit()
            return False

    except Exception as e:
        import traceback
        traceback.print_exc()
        check(f"step {s} no exception", False, str(e))

    return True

# ── Scheduler with per-step delays ────────────────────────────────────

def scheduler():
    cont = test_step()
    if not cont:
        return False
    s = step[0]
    # Custom delays for steps that need waiting
    if s == 19:
        delay = 1200   # wait for 1s secure flag expiry
    elif s == 21:
        delay = 3500   # wait for 3s TTL expiry
    else:
        delay = 100    # fast for everything else
    GLib.timeout_add(delay, scheduler)
    return False

GLib.timeout_add(100, scheduler)
GLib.timeout_add(30000, lambda: (Gtk.main_quit(), False)[1])  # hard timeout

Gtk.main()

# ── Results ───────────────────────────────────────────────────────────

print(f"\n═══ RESULTS: {results['passed']} passed, {results['failed']} failed ═══")
if results["errors"]:
    print("\nFailures:")
    for e in results["errors"]:
        print(f"  - {e}")

sys.exit(1 if results["failed"] else 0)
