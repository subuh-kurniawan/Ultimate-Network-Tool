#!/bin/bash
# ==============================================================================
# ULTINETMON PRO - UNIVERSAL POSIX CONTROLLER (LINUX & MACOS)
# ==============================================================================
# Compatible with: Ubuntu, Debian, Fedora, Arch, Raspberry Pi OS, macOS
# ==============================================================================

DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PORT=7788
PID_FILE="$DIR/.netscan_data/vedetta.pid"
LOG_FILE="$DIR/.netscan_data/vedetta.log"
OS_TYPE="$(uname -s)"

# Dynamic python detection
if command -v python3 >/dev/null 2>&1; then
    PYTHON_BIN="$(command -v python3)"
elif command -v python >/dev/null 2>&1; then
    PYTHON_BIN="$(command -v python)"
else
    echo "❌ Error: Python 3 not found in PATH."
    exit 1
fi

mkdir -p "$DIR/.netscan_data"

notify_user() {
    TITLE="$1"
    MSG="$2"
    if [ "$OS_TYPE" = "Darwin" ]; then
        osascript -e "display notification \"$MSG\" with title \"$TITLE\"" 2>/dev/null || true
    elif command -v notify-send >/dev/null 2>&1; then
        notify-send "$TITLE" "$MSG" 2>/dev/null || true
    fi
}

open_browser() {
    URL="http://localhost:$PORT"
    if [ "$OS_TYPE" = "Darwin" ]; then
        open "$URL" 2>/dev/null || true
    elif command -v xdg-open >/dev/null 2>&1; then
        xdg-open "$URL" >/dev/null 2>&1 &
    elif command -v sensible-browser >/dev/null 2>&1; then
        sensible-browser "$URL" >/dev/null 2>&1 &
    elif command -v google-chrome >/dev/null 2>&1; then
        google-chrome "$URL" >/dev/null 2>&1 &
    elif command -v firefox >/dev/null 2>&1; then
        firefox "$URL" >/dev/null 2>&1 &
    else
        echo "🌐 Buka browser Anda di: $URL"
    fi
}

is_running() {
    if command -v lsof >/dev/null 2>&1; then
        if lsof -ti:"$PORT" >/dev/null 2>&1; then
            return 0
        fi
    elif command -v fuser >/dev/null 2>&1; then
        if fuser "$PORT/tcp" >/dev/null 2>&1; then
            return 0
        fi
    elif command -v ss >/dev/null 2>&1; then
        if ss -tlpn | grep -q ":$PORT "; then
            return 0
        fi
    fi

    if [ -f "$PID_FILE" ]; then
        PID=$(cat "$PID_FILE" 2>/dev/null)
        if [ -n "$PID" ] && kill -0 "$PID" 2>/dev/null; then
            return 0
        fi
    fi
    return 1
}

get_pid() {
    PID=""
    if command -v lsof >/dev/null 2>&1; then
        PID=$(lsof -ti:"$PORT" 2>/dev/null | head -n 1)
    fi
    if [ -z "$PID" ] && [ -f "$PID_FILE" ]; then
        PID=$(cat "$PID_FILE" 2>/dev/null)
    fi
    echo "$PID"
}

start_service() {
    # 1. Run bootstrap check silently first
    "$PYTHON_BIN" "$DIR/bootstrap.py" >/dev/null 2>&1 || true

    # Launch native macOS menubar item if on Darwin
    if [ "$OS_TYPE" = "Darwin" ] && [ -x "$DIR/ultinetmon_menubar" ]; then
        if ! pgrep -f "ultinetmon_menubar" >/dev/null 2>&1; then
            nohup "$DIR/ultinetmon_menubar" >/dev/null 2>&1 &
        fi
    fi

    if is_running; then
        PID=$(get_pid)
        echo "✅ UltiNetMon SOC is already active on http://localhost:$PORT (PID: $PID)"
        open_browser
        notify_user "UltiNetMon Pro" "Service already running on port $PORT"
        return 0
    fi

    echo "🚀 Starting UltiNetMon SOC background daemon ($OS_TYPE)..."
    nohup "$PYTHON_BIN" "$DIR/netscan.py" web --port "$PORT" > "$LOG_FILE" 2>&1 &
    NEW_PID=$!
    echo "$NEW_PID" > "$PID_FILE"

    # Wait up to 10 seconds for HTTP server to respond
    COUNT=0
    SUCCESS=0
    while [ $COUNT -lt 20 ]; do
        sleep 0.5
        if curl -s -o /dev/null -m 1 "http://localhost:$PORT" 2>/dev/null; then
            SUCCESS=1
            break
        fi
        COUNT=$((COUNT + 1))
    done

    if [ $SUCCESS -eq 1 ]; then
        echo "✔ UltiNetMon SOC is LIVE on http://localhost:$PORT (PID: $NEW_PID)"
        open_browser
        notify_user "UltiNetMon Pro" "Service is now LIVE on http://localhost:7788"
    else
        echo "⚠️ Server started (PID: $NEW_PID). Opening browser..."
        open_browser
    fi
}

stop_service() {
    echo "⏹️ Stopping UltiNetMon SOC daemon..."
    PID=$(get_pid)
    if [ -n "$PID" ]; then
        kill -15 "$PID" 2>/dev/null || true
        sleep 0.8
        if kill -0 "$PID" 2>/dev/null; then
            kill -9 "$PID" 2>/dev/null || true
        fi
    fi

    if command -v lsof >/dev/null 2>&1; then
        lsof -ti:"$PORT" | xargs kill -9 2>/dev/null || true
    elif command -v fuser >/dev/null 2>&1; then
        fuser -k "$PORT/tcp" 2>/dev/null || true
    fi

    rm -f "$PID_FILE"
    echo "✔ UltiNetMon SOC service has been stopped."
    notify_user "UltiNetMon Pro" "Service stopped successfully."
}

status_service() {
    if is_running; then
        PID=$(get_pid)
        echo "🟢 [ONLINE] UltiNetMon SOC is running on PID $PID ($OS_TYPE)"
        echo "🌐 URL: http://localhost:$PORT"
        echo "📁 Log: $LOG_FILE"
        echo "----------------------------------------"
        tail -n 5 "$LOG_FILE" 2>/dev/null || echo "(no logs yet)"
    else
        echo "🔴 [OFFLINE] UltiNetMon SOC is not running."
        echo "👉 Run './vedetta_service.sh start' to launch."
    fi
}

ACTION="${1:-start}"

case "$ACTION" in
    start)   start_service ;;
    stop)    stop_service ;;
    restart) stop_service; sleep 1; start_service ;;
    status)  status_service ;;
    open)    open_browser ;;
    *)
        echo "Usage: $0 {start|stop|restart|status|open}"
        exit 1
        ;;
esac
