#!/usr/bin/env bash
# Prints the GitHub release notes for a tag: its section of CHANGELOG.md,
# with repository-relative links made absolute, and the image to pull.
# Usage: release-notes.sh v0.13.3 [CHANGELOG.md]
set -euo pipefail
tag="$1"
changelog="${2:-CHANGELOG.md}"
version="${tag#v}"
repo="https://github.com/getreeldev/reel-vex"

section=$(awk -v head="## [${version}]" '
  index($0, "## [") == 1 { if (found) exit; if (index($0, head) == 1) { found = 1; next } }
  found && /^\[[^]]+\]: / { exit }
  found { print }
' "$changelog" | sed -e 's#](\./#](#g' -e "s#](\([A-Za-z0-9_.-][^):]*\.md\)#](${repo}/blob/${tag}/\1#g")

if [ -z "$(printf '%s' "$section" | tr -d '[:space:]')" ]; then
  if [[ "$tag" == *-* ]]; then
    section="Release candidate for ${version%%-*}. Its changes are listed under that version in [CHANGELOG.md](${repo}/blob/main/CHANGELOG.md)."
  else
    section="See [CHANGELOG.md](${repo}/blob/${tag}/CHANGELOG.md)."
  fi
fi

printf '%s\n' "$(printf '%s' "$section" | sed -e '/./,$!d')"

# The release workflow publishes the image before the release, so it exists.
# For a backfill, set CHECK_IMAGE=1 to print the line only if Docker Hub has the tag.
if [ "${CHECK_IMAGE:-0}" != 1 ] || curl -fsS -o /dev/null "https://hub.docker.com/v2/repositories/getreel/vex-hub/tags/${tag}"; then
  printf '\n---\n\n**Image:** `docker pull getreel/vex-hub:%s`\n' "$tag"
fi
