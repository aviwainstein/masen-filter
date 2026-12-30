#!/usr/bin/env bash
# Manual APK build (Gradle daemon cannot use localhost in this sandbox).
# Equivalent pipeline: aapt2 -> kotlinc -> d8 -> zipalign -> apksigner (release key, CN=Avi Wainstein).
set -euo pipefail
cd "$(dirname "$0")"
export JAVA_HOME="$PWD/tools/jdk"
export PATH="$JAVA_HOME/bin:$PATH"
SDK="$PWD/tools/android-sdk"
BT="$SDK/build-tools/34.0.0"
ANDROID_JAR="$SDK/platforms/android-34/android.jar"
OUT="$PWD/build/manual"
rm -rf "$OUT"
mkdir -p "$OUT/res" "$OUT/gen" "$OUT/classes"

echo "== aapt2 compile/link =="
"$BT/aapt2" compile --dir app/src/main/res -o "$OUT/res.zip"
"$BT/aapt2" link -o "$OUT/app-unsigned.apk" \
  -I "$ANDROID_JAR" \
  --manifest app/src/main/AndroidManifest.xml \
  -A app/src/main/assets \
  --java "$OUT/gen" \
  --version-code 12 --version-name 2.0 --min-sdk-version 26 --target-sdk-version 34 \
  "$OUT/res.zip"

echo "== kotlinc =="
tools/kotlinc/bin/kotlinc \
  -classpath "$ANDROID_JAR" \
  -jvm-target 17 \
  -d "$OUT/classes.jar" \
  app/src/main/java/com/avi/kosher/*.kt \
  "$OUT/gen/com/avi/kosher/R.java"

echo "== unit tests =="
tools/kotlinc/bin/kotlinc \
  -classpath "$ANDROID_JAR:$OUT/classes.jar:tools/junit.jar:tools/hamcrest.jar:tools/kotlinc/lib/kotlin-stdlib.jar" \
  -jvm-target 17 \
  -d "$OUT/test-classes" \
  app/src/test/java/com/avi/kosher/CoreTest.kt
java -cp "$OUT/test-classes:$OUT/classes.jar:tools/junit.jar:tools/hamcrest.jar:tools/kotlinc/lib/kotlin-stdlib.jar" \
  org.junit.runner.JUnitCore com.avi.kosher.CoreTest

echo "== d8 =="
mkdir -p "$OUT/dex"
"$BT/d8" --lib "$ANDROID_JAR" --min-api 26 --output "$OUT/dex" \
  "$OUT/classes.jar" tools/kotlinc/lib/kotlin-stdlib.jar

echo "== package =="
cp "$OUT/app-unsigned.apk" "$OUT/app-with-dex.apk"
(cd "$OUT/dex" && zip -q "$OUT/app-with-dex.apk" classes.dex)
"$BT/zipalign" -f 4 "$OUT/app-with-dex.apk" "$OUT/app-aligned.apk"

# Release signing ONLY (CN=Avi Wainstein). Password: env KOSHER_RELEASE_KEYSTORE_PASS
# or local tools/release-keystore.pass (never committed). The keystore itself is never committed.
KS_PASS="${KOSHER_RELEASE_KEYSTORE_PASS:-}"
if [ -z "$KS_PASS" ] && [ -f "$PWD/tools/release-keystore.pass" ]; then KS_PASS="$(cat "$PWD/tools/release-keystore.pass")"; fi
if [ -z "$KS_PASS" ]; then echo "Set KOSHER_RELEASE_KEYSTORE_PASS or create tools/release-keystore.pass" >&2; exit 1; fi
if [ ! -f "$PWD/tools/release.keystore" ]; then
  echo "Missing tools/release.keystore — refusing to sign with any other key." >&2; exit 1
fi
mkdir -p "$PWD/app/build/outputs/apk/release"
"$BT/apksigner" sign --ks "$PWD/tools/release.keystore" --ks-key-alias masen --ks-pass "pass:$KS_PASS" --key-pass "pass:$KS_PASS" \
  --out "$PWD/app/build/outputs/apk/release/app-release.apk" "$OUT/app-aligned.apk"
"$BT/apksigner" verify --verbose --print-certs "$PWD/app/build/outputs/apk/release/app-release.apk" | head -8
ls -lh "$PWD/app/build/outputs/apk/release/app-release.apk"
