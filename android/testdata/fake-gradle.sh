#!/usr/bin/env bash
set -euo pipefail
[[ "$#" -ge 4 && "$#" -le 6 && "$1" == -p && "$3" == :app:prepareBuildDependencies && "$4" == --no-daemon ]]
count=0
if [[ -f "$GOMAP_FIXTURE_COUNT" ]]; then read -r count < "$GOMAP_FIXTURE_COUNT"; fi
count=$((count + 1))
printf '%s\n' "$count" > "$GOMAP_FIXTURE_COUNT"
if ((count == 1)); then
  [[ "$#" == 4 ]]
else
  [[ "$5" == --refresh-dependencies ]]
fi
if ((count == 3)); then [[ "$#" == 6 && "$6" == --info ]]; fi
if ((count <= GOMAP_FIXTURE_FAILURES)); then exit 23; fi
