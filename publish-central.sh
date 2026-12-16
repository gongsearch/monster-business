#!/bin/sh
# Uploads a signed release to Maven Central (Central Portal, namespace monster.mycontact), for maintainers:
#
#   sh publish-central.sh
#
# The portal user token (Account → Generate User Token) comes from $MONSTER_CENTRAL_TOKEN (base64 of "user:password")
# or else from the file ~/.config/mycontact.monster/central-token.properties (mode 600):
#
#   username=<token user>
#   password=<token password>
#
# Signs with gpg (your default key, or -Psigning.gnupg.keyName=… in ~/.gradle/gradle.properties). The upload is
# USER_MANAGED: the portal validates it, then you press "Publish" there (or "Drop").
set -eu
cd "$(dirname "$0")"
FILE=${MONSTER_CENTRAL_TOKEN_FILE:-$HOME/.config/mycontact.monster/central-token.properties}
if [ -z "${MONSTER_CENTRAL_TOKEN:-}" ]; then
  [ -f "$FILE" ] || { echo "no token: set MONSTER_CENTRAL_TOKEN or create $FILE (username=…, password=…)" >&2; exit 2; }
  case "$(stat -c %a "$FILE")" in 600|400) ;; *) echo "$FILE must be readable by you only (chmod 600)" >&2; exit 2;; esac
  U=$(sed -n 's/^username[[:space:]]*=[[:space:]]*//p' "$FILE" | tr -d '\r')
  P=$(sed -n 's/^password[[:space:]]*=[[:space:]]*//p' "$FILE" | tr -d '\r')
  [ -n "$U" ] && [ -n "$P" ] || { echo "$FILE needs username= and password=" >&2; exit 2; }
  MONSTER_CENTRAL_TOKEN=$(printf '%s:%s' "$U" "$P" | base64 -w0)
fi
TOKEN=$MONSTER_CENTRAL_TOKEN
unset MONSTER_CENTRAL_TOKEN # not inherited by Gradle and what it runs (security review 2026-12-15, M10)
VERSION=$(sed -n "s/^version = '\(.*\)'/\1/p" build.gradle)
rm -rf build/staging build/central-bundle.zip
./gradlew -q clean build publishMavenPublicationToStagingRepository -Psign
(cd build/staging && find . -name 'maven-metadata*' -delete && zip -qr ../central-bundle.zip .)
# the token goes to curl as a config on stdin (printf is built into the shell), never on a command line others can see in ps
printf 'header = "Authorization: Bearer %s"\n' "$TOKEN" | curl -fsS -K - -X POST -F "bundle=@build/central-bundle.zip" \
  "https://central.sonatype.com/api/v1/publisher/upload?publishingType=USER_MANAGED&name=monster-business-$VERSION"
echo
echo "uploaded monster-business $VERSION: check and publish it at https://central.sonatype.com/publishing/deployments"
