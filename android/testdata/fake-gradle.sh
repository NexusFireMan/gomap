#!/usr/bin/env bash
set -euo pipefail
[[ "$#" == 4 && "$1" == -p && "$3" == :app:prepareBuildDependencies && "$4" == --no-daemon ]]
count=0
if [[ -f "$GOMAP_FIXTURE_COUNT" ]]; then read -r count < "$GOMAP_FIXTURE_COUNT"; fi
count=$((count + 1))
printf '%s\n' "$count" > "$GOMAP_FIXTURE_COUNT"
if ((count <= GOMAP_FIXTURE_FAILURES)); then exit 23; fi
