#!/usr/bin/env bash
# Runs inside an Android emulator: installs the APK, starts it, and fails unless Reverse++ is the
# foreground app after 25 seconds.
set -uo pipefail
APK="$1"; PKG=org.reversepp.app
adb install -r "$APK" || exit 1
adb logcat -c
adb shell am start -W -n "$PKG/android.app.NativeActivity"
sleep 25
adb logcat -d > logcat.txt
adb exec-out screencap -p > screen.png || true
PID="$(adb shell pidof "$PKG" | tr -d '\r')"
echo "pid: ${PID:-none}"
echo "---- foreground"
adb shell dumpsys activity activities | grep -E "mResumedActivity|topResumedActivity|mFocusedApp" | head -5
echo "---- Reverse++ log (tag ReversePP, our pid, crashes, linker errors)"
{ grep -E " ReversePP| F DEBUG| E AndroidRuntime|has died|Fatal signal|UnsatisfiedLinkError|dlopen failed|cannot locate symbol|NativeActivity|ANativeActivity|org\.reversepp" logcat.txt
  [ -n "$PID" ] && adb logcat -d --pid="$PID"; } | sort -u | head -120
echo "---- end"
FG="$(adb shell dumpsys activity activities | grep -E 'mResumedActivity|topResumedActivity' | head -1)"
case "$FG" in *reversepp*) echo "Reverse++ is in the foreground";; *) echo "Reverse++ IS NOT IN THE FOREGROUND"; exit 1;; esac
