#!/usr/bin/env bash
# Shared validation runs before SDK access or any signing operation.
validate_android_release_config() {
  local version="${GOMAP_ANDROID_VERSION:-}" code="${GOMAP_ANDROID_VERSION_CODE:-}"
  version="${version#v}"
  if [[ ${#version} -gt 120 || ! "$version" =~ ^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(-[0-9A-Za-z-]+(\.[0-9A-Za-z-]+)*)?(\+[0-9A-Za-z-]+(\.[0-9A-Za-z-]+)*)?$ ]]; then
    echo 'Set GOMAP_ANDROID_VERSION to a release version (for example v2.7.0).' >&2
    return 1
  fi
  if [[ ! "$code" =~ ^[1-9][0-9]{0,9}$ ]] || (( 10#$code > 2100000000 )); then
    echo 'Set GOMAP_ANDROID_VERSION_CODE to a positive, increasing Android integer (max 2100000000).' >&2
    return 1
  fi
  export GOMAP_ANDROID_VERSION="$version"
}
