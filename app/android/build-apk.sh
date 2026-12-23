#!/usr/bin/env bash
# Packages the native library into an installable, debug-signed APK. No Gradle: the one Java file
# (MainActivity, a NativeActivity subclass that hosts the web UI in a WebView) is compiled with javac and
# converted with d8. NativeActivity loads libreverse_pp_app.so.
#
# Needs: the Android SDK (build-tools + a platform), a JDK (javac, keytool), zip.
# Usage: app/android/build-apk.sh <path to jniLibs> <output.apk>
set -euo pipefail

JNI="$(cd "$1" && pwd)"
OUT="$(mkdir -p "$(dirname "$2")" && cd "$(dirname "$2")" && pwd)/$(basename "$2")"
HERE="$(cd "$(dirname "$0")" && pwd)"
SDK="${ANDROID_HOME:-${ANDROID_SDK_ROOT:?set ANDROID_HOME}}"
# Pin to the long-stable 34 toolchain when present: the newest build-tools on the runner made
# aapt2 exit silently. Fall back to the newest stable release otherwise.
if [ -d "$SDK/build-tools/34.0.0" ]; then BT="$SDK/build-tools/34.0.0"; else BT="$(ls -d "$SDK"/build-tools/* | grep -E '/[0-9.]+$' | sort -V | tail -1)"; fi
if [ -d "$SDK/platforms/android-34" ]; then PLATFORM="$SDK/platforms/android-34"; else PLATFORM="$(ls -d "$SDK"/platforms/android-* | grep -E 'android-[0-9]+$' | sort -V | tail -1)"; fi
API="${PLATFORM##*-}"
echo "build-tools: $BT"
echo "platform:    $PLATFORM"

WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

"$BT/aapt2" link -o "$WORK/base.apk" -I "$PLATFORM/android.jar" \
    --manifest "$HERE/AndroidManifest.xml" \
    --min-sdk-version 26 --target-sdk-version "$API" \
    --version-code 1 --version-name 0.1.0 || { echo "aapt2 failed with $?"; exit 1; }

# Java -> classes -> classes.dex
mkdir -p "$WORK/classes" "$WORK/dex"
javac --release 8 -Xlint:-options -classpath "$PLATFORM/android.jar" -d "$WORK/classes" $(find "$HERE/java" -name '*.java')
"$BT/d8" --min-api 26 --lib "$PLATFORM/android.jar" --output "$WORK/dex" $(find "$WORK/classes" -name '*.class')
( cd "$WORK/dex" && zip -q "$WORK/base.apk" classes.dex )

( cd "$JNI/.." && rm -rf "$WORK/stage" && mkdir -p "$WORK/stage" && cp -r "$JNI" "$WORK/stage/lib" )
( cd "$WORK/stage" && zip -r -q "$WORK/base.apk" lib )

"$BT/zipalign" -f -p 4 "$WORK/base.apk" "$WORK/aligned.apk"

KS="$WORK/debug.keystore"
keytool -genkeypair -keystore "$KS" -storepass android -keypass android -alias reversepp \
    -keyalg RSA -keysize 2048 -validity 10000 -dname "CN=ReversePP Debug"
"$BT/apksigner" sign --ks "$KS" --ks-pass pass:android --key-pass pass:android \
    --out "$OUT" "$WORK/aligned.apk"
"$BT/apksigner" verify --verbose "$OUT" | head -5
ls -l "$OUT"
