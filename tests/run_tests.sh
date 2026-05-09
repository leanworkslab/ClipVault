#!/bin/bash
# Run ClipVault test suite under Xvfb
set -e

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
REPO_DIR="$(dirname "$SCRIPT_DIR")"
PASS=0
FAIL=0

# Check dependencies
for cmd in Xvfb dbus-launch python3; do
    if ! command -v $cmd &>/dev/null; then
        echo "Missing: $cmd (install xvfb dbus-x11 python3)"
        exit 1
    fi
done

python3 -c "import gi; gi.require_version('Gtk','3.0')" 2>/dev/null || {
    echo "Missing: gir1.2-gtk-3.0"; exit 1
}

# Start Xvfb
pkill -9 Xvfb 2>/dev/null || true
sleep 0.5
Xvfb :99 -screen 0 1024x768x24 >/dev/null 2>&1 &
XVFB_PID=$!
sleep 1
export DISPLAY=:99

# Start dbus session
eval $(dbus-launch --sh-syntax) 2>/dev/null

cleanup() {
    kill $DBUS_SESSION_BUS_PID 2>/dev/null
    kill $XVFB_PID 2>/dev/null
    wait 2>/dev/null
}
trap cleanup EXIT

export PYTHONPATH="$REPO_DIR/src"

run_test() {
    local name=$1
    local test_file=$2
    local test_home="/tmp/clipvault-test-$name"

    rm -rf "$test_home"
    mkdir -p "$test_home"
    export HOME="$test_home"
    export XDG_CONFIG_HOME="$test_home/.config"
    export XDG_DATA_HOME="$test_home/.local/share"

    echo ""
    echo "═══ $name ═══"
    if timeout 25 python3 -u "$test_file" 2>&1 \
        | grep -v "xkbcomp\|XF86\|^> Warning\|dbind-WARNING\|Errors from"; then
        PASS=$((PASS + 1))
    else
        FAIL=$((FAIL + 1))
    fi
}

for test_file in "$SCRIPT_DIR"/test_*.py; do
    name=$(basename "$test_file" .py)
    run_test "$name" "$test_file"
done

echo ""
echo "════════════════════════════════"
echo "Test suites: $((PASS + FAIL)) total, $PASS passed, $FAIL failed"
echo "════════════════════════════════"

[ $FAIL -eq 0 ]
