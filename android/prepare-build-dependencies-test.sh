#!/usr/bin/env bash
set -euo pipefail
root="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
directory="$(mktemp -d)"
trap 'rm -rf -- "$directory"' EXIT
install -m 0700 "$root/android/testdata/fake-gradle.sh" "$directory/gradle"
export GOMAP_GRADLE="$directory/gradle"
export GOMAP_DOWNLOAD_RETRY_DELAY_SECONDS=0
for failures in 0 2 3; do
  export GOMAP_FIXTURE_FAILURES="$failures"
  export GOMAP_FIXTURE_COUNT="$directory/count-$failures"
  status=0
  bash "$root/android/prepare-build-dependencies.sh" > /dev/null 2>&1 || status=$?
  read -r count < "$GOMAP_FIXTURE_COUNT"
  if (( failures < 3 )); then
    [[ "$status" == 0 && "$count" == "$((failures + 1))" ]]
  else
    [[ "$status" == 23 && "$count" == 3 ]]
  fi
done
echo 'Dependency preparation retries are bounded and invoke no test/build tasks.'
