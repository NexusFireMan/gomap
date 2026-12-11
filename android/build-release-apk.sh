#!/usr/bin/env bash
set -euo pipefail

root="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
source "$root/android/release-config.sh"
validate_android_release_config
export ANDROID_HOME="${ANDROID_HOME:-$HOME/Android/Sdk}"
export JAVA_HOME="${JAVA_HOME:-/usr/lib/jvm/java-21-openjdk-amd64}"
export GOTOOLCHAIN="${GOTOOLCHAIN:-go1.26.12}"
export PATH="$JAVA_HOME/bin:$PATH"

# Do not supply signing credentials to Gradle or dependency-build subprocesses.
bash "$root/android/build-aar.sh"
bash "$root/android/prepare-build-dependencies.sh"
"$root/android/gradlew" -p "$root/android" :app:testDebugUnitTest :app:lintRelease \
  :app:assembleRelease --no-daemon \
  "-PgomapVersionName=$GOMAP_ANDROID_VERSION" "-PgomapVersionCode=$GOMAP_ANDROID_VERSION_CODE"

apk="$root/android/app/build/outputs/apk/release/app-release-unsigned.apk"
bash "$root/android/verify-release-apk.sh" "$apk"
echo "Unsigned release APK verified: $apk (not installable until signed)."
