#!/usr/bin/env bash
set -euo pipefail
root="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
source "$root/android/release-config.sh"
validate_android_release_config
unsigned="${1:?usage: release-signing-test.sh unsigned.apk debug.apk}"
debug="${2:?usage: release-signing-test.sh unsigned.apk debug.apk}"
export JAVA_HOME="${JAVA_HOME:-/usr/lib/jvm/java-21-openjdk-amd64}"
export PATH="$JAVA_HOME/bin:$PATH"
# CI supplies a repository-relative path; native checks must survive their chdir.
bash "$root/android/verify-release-apk.sh" "$unsigned"
directory="$(mktemp -d)"
trap 'rm -rf -- "$directory"' EXIT
export GOMAP_ANDROID_KEYSTORE="$directory/fixture.p12"
export GOMAP_ANDROID_KEY_ALIAS=fixture
export GOMAP_ANDROID_STORE_PASSWORD="$(openssl rand -hex 24)"
export GOMAP_ANDROID_KEY_PASSWORD="$GOMAP_ANDROID_STORE_PASSWORD"
keytool -genkeypair -noprompt -keystore "$GOMAP_ANDROID_KEYSTORE" -storetype PKCS12 \
  -alias "$GOMAP_ANDROID_KEY_ALIAS" -keyalg RSA -keysize 3072 -validity 1 \
  -dname 'CN=GoMap temporary signing fixture' \
  -storepass:env GOMAP_ANDROID_STORE_PASSWORD -keypass:env GOMAP_ANDROID_KEY_PASSWORD > /dev/null 2>&1
keytool -exportcert -keystore "$GOMAP_ANDROID_KEYSTORE" -alias fixture \
  -storepass:env GOMAP_ANDROID_STORE_PASSWORD > "$directory/fixture.der"
export GOMAP_ANDROID_CERT_SHA256="$(sha256sum "$directory/fixture.der" | cut -d ' ' -f1)"
bash "$root/android/sign-release-apk.sh" "$unsigned" "$directory/positive"
cmp "$directory/fixture.der" <(openssl x509 -in "$directory/positive/android-signing-certificate.pem" -outform DER)
if GOMAP_ANDROID_CERT_SHA256="$(printf '%064d' 0)" bash "$root/android/sign-release-apk.sh" "$unsigned" "$directory/wrong-pin" > /dev/null 2>&1; then
  echo 'Signing accepted the wrong certificate fingerprint.' >&2
  exit 1
fi
if bash "$root/android/sign-release-apk.sh" "$debug" "$directory/debug" > /dev/null 2>&1; then
  echo 'Signing accepted a development APK as production.' >&2
  exit 1
fi
if GOMAP_ANDROID_KEYSTORE='' bash "$root/android/sign-release-apk.sh" "$unsigned" "$directory/missing-key" > /dev/null 2>&1; then
  echo 'Signing accepted a missing release key.' >&2
  exit 1
fi
for negative in wrong-pin debug missing-key; do
  if [[ -f "$directory/$negative/gomap_${GOMAP_ANDROID_VERSION}_android.apk" ]]; then
    echo 'Rejected signing attempt exposed a release artifact.' >&2
    exit 1
  fi
done
echo 'Disposable signing fixture passed; no production key or published asset was used.'
