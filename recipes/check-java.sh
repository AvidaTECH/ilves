#!/usr/bin/env bash
# Compiles and runs every Java recipe. Needs JDK 24 or newer.
set -euo pipefail
cd "$(dirname "$0")/java"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
version=1.87
while read -r hash jar; do
  curl -sSfL -o "$work/$jar" "https://repo1.maven.org/maven2/org/bouncycastle/${jar%-"$version".jar}/$version/$jar"
  echo "$hash  $work/$jar" | shasum -a 256 -c - > /dev/null
done << 'EOF'
a44be2660d72ed88673372b8cc2d53a25a5aaf27122fb803ed93f07147536aa1 bcpkix-jdk18on-1.87.jar
12d2d3dd82a9ec15e92ec7c7943ee64f6097c6dc12c07e984f1693b77565b9aa bcprov-jdk18on-1.87.jar
af46dd381553fdc466cd0c18f8bf2144c7dbcb7337eee3e16cab15e96613ddf0 bcutil-jdk18on-1.87.jar
EOF
classpath="$work:$work/bcprov-jdk18on-$version.jar:$work/bcutil-jdk18on-$version.jar:$work/bcpkix-jdk18on-$version.jar"
javac -Xlint:all -Werror -cp "$classpath" -d "$work" ./*.java
for recipe in *.java; do java -cp "$classpath" "${recipe%.java}"; done
