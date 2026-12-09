#!/usr/bin/env bash
set -euo pipefail
root="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
source "$root/android/release-config.sh"
validate_android_release_config
apk="${1:?usage: verify-release-apk.sh path/to/release.apk}"
apk="$(cd -- "$(dirname -- "$apk")" && pwd)/$(basename -- "$apk")"
export ANDROID_HOME="${ANDROID_HOME:-$HOME/Android/Sdk}"
export JAVA_HOME="${JAVA_HOME:-/usr/lib/jvm/java-21-openjdk-amd64}"
export GOTOOLCHAIN="${GOTOOLCHAIN:-go1.26.10}"
export PATH="$JAVA_HOME/bin:$PATH"
bash "$root/android/verify-release-manifest.sh" "$apk"
analyzer="${ANDROID_CMDLINE_TOOLS:-$ANDROID_HOME/cmdline-tools/latest}/bin/apkanalyzer"
"$ANDROID_HOME/build-tools/36.0.0/zipalign" -c -P 16 4 "$apk"
for class in go.Seq com.nexusfireman.gomap.mobile.Mobile com.nexusfireman.gomap.mobile.Session; do
  "$analyzer" dex code --class "$class" "$apk" > /dev/null
done
(cd "$root/android/bindings" && go run ./cmd/checkaar --native-apk "$apk")
