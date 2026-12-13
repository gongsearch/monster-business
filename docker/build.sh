#!/bin/sh
# Builds the bridge image: sh docker/build.sh [tag]   (default monster-business:<version>)
# Works in the public repository (standalone build) and in the app repository (module :monster-business).
set -eu
MODULE=$(cd "$(dirname "$0")/.." && pwd)
if [ -f "$MODULE/settings.gradle" ]; then
  (cd "$MODULE" && sh ./gradlew -q cliJar)
  VERSION=$(sed -n "s/^version = '\(.*\)'/\1/p" "$MODULE/build.gradle")
  JAR="$MODULE/build/libs/monster-business-$VERSION-all.jar"
else
  (cd "$MODULE/.." && sh ./gradlew -q :monster-business:jar)
  VERSION=$(sed -n "s/^version = '\(.*\)'/\1/p" "$MODULE/build.gradle")
  JAR="$MODULE/build/libs/monster-business-$VERSION.jar"
fi
TAG=${1:-monster-business:$VERSION}
CTX=$(mktemp -d)
trap 'rm -rf "$CTX"' EXIT
cp "$MODULE/docker/Dockerfile" "$MODULE/LICENSE" "$CTX/"
cp "$JAR" "$CTX/monster-business.jar"
docker build -q -t "$TAG" "$CTX"
echo "$TAG"
