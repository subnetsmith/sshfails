#!/bin/sh
# Build and test sshfails with only a JDK (17 or newer). Output: sshfails.jar
set -e
cd "$(dirname "$0")"
BIN="${JAVA_HOME:+$JAVA_HOME/bin/}"

rm -rf build
"${BIN}javac" --release 17 -encoding UTF-8 -d build/test src/sshfails/*.java test/sshfails/*.java
"${BIN}java" -ea -cp build/test sshfails.Tests

"${BIN}javac" --release 17 -encoding UTF-8 -d build/classes src/sshfails/*.java
"${BIN}jar" --create --file sshfails.jar --main-class sshfails.Main -C build/classes .
echo "built sshfails.jar"
