#!/usr/bin/env bash
set -euo pipefail
root="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
source "$root/android/release-config.sh"
validate_android_release_config
apk="${1:?usage: verify-release-manifest.sh path/to/release.apk}"
analyzer="${ANDROID_CMDLINE_TOOLS:-${ANDROID_HOME:-$HOME/Android/Sdk}/cmdline-tools/latest}/bin/apkanalyzer"
[[ "$("$analyzer" manifest application-id "$apk")" == "com.nexusfireman.gomap" ]]
[[ "$("$analyzer" manifest debuggable "$apk")" == "false" ]]
[[ "$("$analyzer" manifest min-sdk "$apk")" == "31" ]]
[[ "$("$analyzer" manifest target-sdk "$apk")" == "37" ]]
[[ "$("$analyzer" manifest version-name "$apk")" == "$GOMAP_ANDROID_VERSION" ]]
[[ "$("$analyzer" manifest version-code "$apk")" == "$GOMAP_ANDROID_VERSION_CODE" ]]
