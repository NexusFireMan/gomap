#!/usr/bin/env bash
set -euo pipefail
root="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
gradle="${GOMAP_GRADLE:-$root/android/gradlew}"
delay="${GOMAP_DOWNLOAD_RETRY_DELAY_SECONDS:-15}"
[[ "$delay" =~ ^[0-9]{1,3}$ ]] || { echo 'Invalid dependency retry delay.' >&2; exit 64; }
status=1
for attempt in 1 2 3; do
  arguments=(-p "$root/android" :app:prepareBuildDependencies --no-daemon)
  if (( attempt > 1 )); then arguments+=(--refresh-dependencies); fi
  if (( attempt == 3 )); then arguments+=(--info); fi
  if "$gradle" "${arguments[@]}"; then
    exit 0
  else
    status=$?
  fi
  if (( attempt < 3 )); then
    echo "Dependency preparation failed (attempt $attempt/3); no tests have run. Retrying after backoff." >&2
    sleep "$((delay * attempt))"
  fi
done
exit "$status"
