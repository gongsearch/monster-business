#!/bin/sh
# Uploads a signed release to Maven Central (Central Portal, namespace monster.mycontact), for maintainers:
#
#   MONSTER_CENTRAL_TOKEN=<base64 of "user:password" of a portal user token> sh publish-central.sh
#
# Signs with gpg (your default key, or -Psigning.gnupg.keyName=… in ~/.gradle/gradle.properties). The upload is
# USER_MANAGED: the portal validates it, then you press "Publish" there (or "Drop").
set -eu
cd "$(dirname "$0")"
: "${MONSTER_CENTRAL_TOKEN:?set MONSTER_CENTRAL_TOKEN (portal: Account → Generate User Token, base64 of user:password)}"
VERSION=$(sed -n "s/^version = '\(.*\)'/\1/p" build.gradle)
rm -rf build/staging build/central-bundle.zip
./gradlew -q clean build publishMavenPublicationToStagingRepository -Psign
(cd build/staging && find . -name 'maven-metadata*' -delete && zip -qr ../central-bundle.zip .)
curl -fsS -X POST -H "Authorization: Bearer $MONSTER_CENTRAL_TOKEN" -F "bundle=@build/central-bundle.zip" \
  "https://central.sonatype.com/api/v1/publisher/upload?publishingType=USER_MANAGED&name=monster-business-$VERSION"
echo
echo "uploaded monster-business $VERSION: check and publish it at https://central.sonatype.com/publishing/deployments"
