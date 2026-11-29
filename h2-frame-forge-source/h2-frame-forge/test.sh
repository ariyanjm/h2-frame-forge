#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "$0")" && pwd)"
"$ROOT/build.sh"
VER="${MONTOYA_VERSION:-2026.7}"
MONTOYA_JAR="$ROOT/build/deps/montoya-api-${VER}.jar"
TEST_CLASSES="$ROOT/build/test-classes"
mkdir -p "$TEST_CLASSES"
rm -rf "$TEST_CLASSES"/*
find "$ROOT/src/test/java" -name '*.java' -print0 \
  | xargs -0 javac --release 17 -cp "$ROOT/build/classes:$MONTOYA_JAR" -d "$TEST_CLASSES"
java -cp "$ROOT/build/classes:$TEST_CLASSES:$MONTOYA_JAR" h2forge.SelfTest
