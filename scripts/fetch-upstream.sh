#!/usr/bin/env sh
# Download the pinned upstream SQL listed in upstream.lock and verify each checksum.
set -eu
root=$(cd "$(dirname "$0")/.." && pwd)
dest="$root/upstream"
mkdir -p "$dest"
grep -v '^#' "$root/upstream.lock" | grep -v '^$' | while IFS='|' read -r name repo commit path sha; do
  out="$dest/$name.sql"
  if [ -f "$out" ] && echo "$sha  $out" | sha256sum -c --status 2>/dev/null; then
    echo "ok      $name (cached)"
    continue
  fi
  url="https://raw.githubusercontent.com/$repo/$commit/$path"
  curl -fsSL "$url" -o "$out.tmp"
  if ! echo "$sha  $out.tmp" | sha256sum -c --status; then
    echo "checksum mismatch for $name ($url)" >&2
    rm -f "$out.tmp"
    exit 1
  fi
  mv "$out.tmp" "$out"
  echo "fetched $name @ ${commit%"${commit#????????????}"}"
done
