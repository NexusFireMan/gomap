#!/usr/bin/env bash
set -euo pipefail
# Credentials belong only in this post-build process, never in argv or logs.
set +x
root="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
source "$root/android/release-config.sh"
validate_android_release_config
input="${1:?usage: sign-release-apk.sh unsigned.apk output-directory}"
output="${2:?usage: sign-release-apk.sh unsigned.apk output-directory}"
: "${GOMAP_ANDROID_KEYSTORE:?Set an existing release keystore path}"
: "${GOMAP_ANDROID_KEY_ALIAS:?Set the release key alias}"
: "${GOMAP_ANDROID_STORE_PASSWORD:?Set the keystore password}"
: "${GOMAP_ANDROID_KEY_PASSWORD:?Set the key password}"
: "${GOMAP_ANDROID_CERT_SHA256:?Set the expected signing certificate SHA-256}"
export JAVA_HOME="${JAVA_HOME:-/usr/lib/jvm/java-21-openjdk-amd64}"
export PATH="$JAVA_HOME/bin:$PATH"
tools="${ANDROID_HOME:-$HOME/Android/Sdk}/build-tools/36.0.0"
expected="${GOMAP_ANDROID_CERT_SHA256//:/}"
expected="${expected,,}"
[[ "$expected" =~ ^[0-9a-f]{64}$ ]] || { echo 'Invalid expected signing fingerprint.' >&2; exit 1; }
bash "$root/android/verify-release-manifest.sh" "$input"
"$tools/zipalign" -c -P 16 4 "$input"
mkdir -p "$output"
temporary="$(mktemp -d "$output/.signing.XXXXXX")"
trap 'rm -rf -- "$temporary"' EXIT
apk="$temporary/gomap_${GOMAP_ANDROID_VERSION}_android.apk"
"$tools/apksigner" sign --ks "$GOMAP_ANDROID_KEYSTORE" --ks-key-alias "$GOMAP_ANDROID_KEY_ALIAS" \
  --ks-pass env:GOMAP_ANDROID_STORE_PASSWORD --key-pass env:GOMAP_ANDROID_KEY_PASSWORD \
  --out "$apk" "$input"
"$tools/apksigner" verify --verbose --print-certs "$apk" > "$temporary/certificate.txt"
actual="$(sed -n 's/^Signer #1 certificate SHA-256 digest: //p' "$temporary/certificate.txt")"
[[ "${actual,,}" == "$expected" ]] || { echo 'Signing certificate fingerprint mismatch.' >&2; exit 1; }
"$tools/apksigner" verify --print-certs-pem "$apk" > "$temporary/pem.txt"
sed -n '/^-----BEGIN CERTIFICATE-----$/,/^-----END CERTIFICATE-----$/p' "$temporary/pem.txt" > "$temporary/android-signing-certificate.pem"
[[ -s "$temporary/android-signing-certificate.pem" ]]
"$tools/zipalign" -c -P 16 4 "$apk"
install -m 0644 "$apk" "$output/$(basename "$apk")"
install -m 0644 "$temporary/android-signing-certificate.pem" "$output/android-signing-certificate.pem"
echo 'Release APK signed and certificate fingerprint verified.'
