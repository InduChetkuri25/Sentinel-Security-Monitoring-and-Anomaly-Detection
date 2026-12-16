#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
: "${ANDROID_BUILD_TOOLS:?Set ANDROID_BUILD_TOOLS to the SDK build-tools directory}"
: "${ANDROID_JAR:?Set ANDROID_JAR to the SDK platform android.jar}"
: "${ECJ_JAR:?Set ECJ_JAR to the Eclipse Java compiler jar}"
: "${WORKSPACE_URL:?Set WORKSPACE_URL to the HTTPS Sentinel URL}"
: "${APK_KEYSTORE:?Set APK_KEYSTORE to the signing keystore}"
: "${APK_STORE_PASSWORD:?Set APK_STORE_PASSWORD}"
: "${APK_KEY_PASSWORD:=$APK_STORE_PASSWORD}"
export APK_KEY_PASSWORD
if [[ ! "$WORKSPACE_URL" =~ ^https://[a-zA-Z0-9.-]+(:[0-9]+)?(/[a-zA-Z0-9./_-]*)?$ ]]; then
  echo "Provide a valid HTTPS workspace URL." >&2
  exit 2
fi
build="$(mktemp -d "$PWD/.build.XXXXXX")"
trap 'rm -rf "$build"' EXIT
tools="$ANDROID_BUILD_TOOLS"
printf 'package ai.sentinel.workspace; final class Workspace { static final String URL = "%s"; }\n' "$WORKSPACE_URL" > "$build/Workspace.java"
"$tools/aapt2" compile --dir res -o "$build/resources.zip"
"$tools/aapt2" link -I "$ANDROID_JAR" --manifest AndroidManifest.xml -R "$build/resources.zip" --auto-add-overlay -o "$build/unsigned.apk"
mkdir -p "$build/classes" "$build/dex"
java -jar "$ECJ_JAR" -proc:none -source 8 -target 8 -bootclasspath "$ANDROID_JAR" -d "$build/classes" src/ai/sentinel/workspace/MainActivity.java "$build/Workspace.java"
"$tools/d8" --min-api 23 --lib "$ANDROID_JAR" --output "$build/dex" "$build/classes"/ai/sentinel/workspace/*.class
(cd "$build/dex" && zip -q "$build/unsigned.apk" classes.dex)
"$tools/zipalign" -f 4 "$build/unsigned.apk" "$build/aligned.apk"
"$tools/apksigner" sign --ks "$APK_KEYSTORE" --ks-key-alias "${APK_KEY_ALIAS:-sentinel}" --ks-pass env:APK_STORE_PASSWORD --key-pass env:APK_KEY_PASSWORD --out "$build/sentinel-android.apk" "$build/aligned.apk"
"$tools/apksigner" verify "$build/sentinel-android.apk"
mkdir -p ../sentinel/static/downloads
mv "$build/sentinel-android.apk" ../sentinel/static/downloads/sentinel-android.apk
