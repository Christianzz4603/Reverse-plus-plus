#!/usr/bin/env bash
# Runs inside an Android emulator: installs the APK, starts it, and checks that the app is in the
# foreground, the web server inside it answers, and the WebView loaded the UI and finished booting.
set -uo pipefail
APK="$1"; PKG=org.reversepp.app
adb install -r "$APK" || exit 1
adb logcat -c
adb shell am start -W -n "$PKG/.MainActivity"
sleep 30
adb logcat -d > logcat.txt
adb exec-out screencap -p > screen.png || true
PID="$(adb shell pidof "$PKG" | tr -d '\r')"
echo "pid: ${PID:-none}"
echo "---- foreground"
adb shell dumpsys activity activities | grep -E "mResumedActivity|topResumedActivity|mFocusedApp" | head -5
echo "---- Reverse++ log"
{ grep -E " ReversePP| F DEBUG| E AndroidRuntime|has died|Fatal signal|UnsatisfiedLinkError|dlopen failed|cannot locate symbol|org\.reversepp" logcat.txt
  [ -n "$PID" ] && adb logcat -d --pid="$PID"; } | sort -u | head -150
echo "---- end"
FG="$(adb shell dumpsys activity activities | grep -E 'mResumedActivity|topResumedActivity' | head -1)"
case "$FG" in *reversepp*) echo "Reverse++ is in the foreground";; *) echo "Reverse++ IS NOT IN THE FOREGROUND"; exit 1;; esac

PORT="$(grep -o 'listening on 127.0.0.1:[0-9]*' logcat.txt | head -1 | grep -o '[0-9]*$')"
echo "web server port: ${PORT:-none}"
[ -n "$PORT" ] || { echo "the web server inside the app never started"; exit 1; }
adb forward "tcp:$PORT" "tcp:$PORT"
PING="$(curl -s --max-time 10 "http://127.0.0.1:$PORT/api/ping")"
echo "ping: $PING"
case "$PING" in *'"ok":true'*) ;; *) echo "the server inside the app did not answer"; exit 1;; esac
curl -s --max-time 10 "http://127.0.0.1:$PORT/" | grep -q "Reverse" || { echo "the server did not return the UI page"; exit 1; }
grep -q "page finished" logcat.txt || { echo "the WebView never finished loading the page"; exit 1; }
grep -q "RPP boot ok" logcat.txt || { echo "the page did not finish its start-up checklist"; exit 1; }
if grep -E " js (ERROR)" logcat.txt; then echo "the page logged JavaScript errors"; exit 1; fi
echo "the app is hosting the web UI correctly"
