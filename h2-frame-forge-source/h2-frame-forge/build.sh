#!/usr/bin/env bash
# Build H2 Frame Forge without requiring Gradle.
# Requirements: JDK 17+ and curl. Montoya API is downloaded to ignored build/deps/.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")" && pwd)"
VER="${MONTOYA_VERSION:-2026.7}"
BUILD_DIR="$ROOT/build"
DEPS_DIR="$BUILD_DIR/deps"
CLASSES_DIR="$BUILD_DIR/classes"
MONTOYA_JAR="$DEPS_DIR/montoya-api-${VER}.jar"
URL="https://repo.maven.apache.org/maven2/net/portswigger/burp/extensions/montoya-api/${VER}/montoya-api-${VER}.jar"

mkdir -p "$DEPS_DIR" "$CLASSES_DIR" "$BUILD_DIR/libs"
if [ ! -s "$MONTOYA_JAR" ]; then
  echo "[*] Downloading Montoya API ${VER}..."
  curl -fL --retry 2 -o "$MONTOYA_JAR.tmp" "$URL"
  mv "$MONTOYA_JAR.tmp" "$MONTOYA_JAR"
fi

rm -rf "$CLASSES_DIR"
mkdir -p "$CLASSES_DIR"
find "$ROOT/src/main/java" -name '*.java' -print0 \
  | xargs -0 javac --release 17 -cp "$MONTOYA_JAR" -d "$CLASSES_DIR"

jar --create --file "$BUILD_DIR/libs/h2-frame-forge.jar" -C "$CLASSES_DIR" .
echo "[+] Built: $BUILD_DIR/libs/h2-frame-forge.jar"
