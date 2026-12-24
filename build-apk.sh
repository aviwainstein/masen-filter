#!/usr/bin/env bash
# Manual APK build (Gradle daemon cannot use localhost in this sandbox).
# Equivalent pipeline: aapt2 -> kotlinc -> d8 -> zipalign -> apksigner (debug key).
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
  --version-code 8 --version-name 1.6 --min-sdk-version 26 --target-sdk-version 34 \
  "$OUT/res.zip"

echo "== kotlinc =="
tools/kotlinc/bin/kotlinc \
  -classpath "$ANDROID_JAR" \
  -jvm-target 17 \
  -d "$OUT/classes.jar" \
  app/src/main/java/com/avi/masen/*.kt \
  "$OUT/gen/com/avi/masen/R.java"

echo "== unit tests =="
tools/kotlinc/bin/kotlinc \
  -classpath "$ANDROID_JAR:$OUT/classes.jar:tools/junit.jar:tools/hamcrest.jar:tools/kotlinc/lib/kotlin-stdlib.jar" \
  -jvm-target 17 \
  -d "$OUT/test-classes" \
  app/src/test/java/com/avi/masen/CoreTest.kt
java -cp "$OUT/test-classes:$OUT/classes.jar:tools/junit.jar:tools/hamcrest.jar:tools/kotlinc/lib/kotlin-stdlib.jar" \
  org.junit.runner.JUnitCore com.avi.masen.CoreTest

echo "== d8 =="
mkdir -p "$OUT/dex"
"$BT/d8" --lib "$ANDROID_JAR" --min-api 26 --output "$OUT/dex" \
  "$OUT/classes.jar" tools/kotlinc/lib/kotlin-stdlib.jar

echo "== package =="
cp "$OUT/app-unsigned.apk" "$OUT/app-with-dex.apk"
(cd "$OUT/dex" && zip -q "$OUT/app-with-dex.apk" classes.dex)
"$BT/zipalign" -f 4 "$OUT/app-with-dex.apk" "$OUT/app-aligned.apk"

# Keystore password: from env MASEN_KEYSTORE_PASS or local tools/keystore.pass (never committed).
KS_PASS="${MASEN_KEYSTORE_PASS:-}"
if [ -z "$KS_PASS" ] && [ -f "$PWD/tools/keystore.pass" ]; then KS_PASS="$(cat "$PWD/tools/keystore.pass")"; fi
if [ -z "$KS_PASS" ]; then echo "Set MASEN_KEYSTORE_PASS or create tools/keystore.pass" >&2; exit 1; fi

if [ ! -f "$PWD/tools/debug.keystore" ]; then
  keytool -genkeypair -keystore "$PWD/tools/debug.keystore" -storepass "$KS_PASS" -keypass "$KS_PASS" \
    -alias androiddebugkey -keyalg RSA -keysize 2048 -validity 10000 \
    -dname "CN=Android Debug,O=Android,C=US" >/dev/null 2>&1
fi
mkdir -p "$PWD/app/build/outputs/apk/debug"
"$BT/apksigner" sign --ks "$PWD/tools/debug.keystore" --ks-pass "pass:$KS_PASS" --key-pass "pass:$KS_PASS" \
  --out "$PWD/app/build/outputs/apk/debug/app-debug.apk" "$OUT/app-aligned.apk"
"$BT/apksigner" verify --verbose "$PWD/app/build/outputs/apk/debug/app-debug.apk" | head -3
ls -lh "$PWD/app/build/outputs/apk/debug/app-debug.apk"
