#!/usr/bin/env bash
set -euo pipefail
root="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
source "$root/android/release-config.sh"
for version in v2.7.0 2.7.1 2.8.0-rc.1 2.8.0+build.2; do
  GOMAP_ANDROID_VERSION="$version" GOMAP_ANDROID_VERSION_CODE=100 validate_android_release_config
done
for version in '' '../../escape' '2.7' '2.7.0;echo bad' '02.7.0' '2.7.0/escape'; do
  if GOMAP_ANDROID_VERSION="$version" GOMAP_ANDROID_VERSION_CODE=100 validate_android_release_config 2>/dev/null; then
    echo "Accepted invalid version: $version" >&2
    exit 1
  fi
done
for code in '' 0 -1 01 2147483648 2100000001 99999999999 '1;echo bad'; do
  if GOMAP_ANDROID_VERSION=2.7.0 GOMAP_ANDROID_VERSION_CODE="$code" validate_android_release_config 2>/dev/null; then
    echo 'Accepted invalid Android version code.' >&2
    exit 1
  fi
done
GOMAP_ANDROID_VERSION=2.7.0 GOMAP_ANDROID_VERSION_CODE=2100000000 validate_android_release_config
echo 'Android release input validation passed.'
