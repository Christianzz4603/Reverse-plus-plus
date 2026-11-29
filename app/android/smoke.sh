#!/usr/bin/env bash
# Runs inside an Android emulator: installs the APK, starts it, and fails if the app dies.
set -uo pipefail
APK="$1"; PKG=org.reversepp.app
adb install -r "$APK" || exit 1
adb shell pm grant "$PKG" android.permission.READ_EXTERNAL_STORAGE 2>/dev/null || true
adb logcat -c
adb shell am start -W -n "$PKG/android.app.NativeActivity"
sleep 25
adb logcat -d > logcat.txt
adb exec-out screencap -p > screen.png || true
PID="$(adb shell pidof "$PKG" | tr -d '\r')"
echo "pid: ${PID:-none}"
echo "---- app log"
grep -E "ReversePP|FATAL|AndroidRuntime|panicked|panic:|libc.*Fatal|signal [0-9]+|DEBUG.*(backtrace|pid)|Abort|java.lang" logcat.txt | head -80
if [ -z "$PID" ]; then echo "APP IS NOT RUNNING (it crashed or exited)"; exit 1; fi
echo "app still running after 25 s"
