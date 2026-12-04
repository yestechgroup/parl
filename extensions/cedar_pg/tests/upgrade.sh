#!/usr/bin/env bash
# Upgrade test for cedar_pg. Run it after `cargo pgrx install`, as a role that can create
# databases and extensions, with the usual libpq variables (PGHOST, PGUSER, PGPASSWORD, ...):
#
#   PG_CONFIG=/usr/bin/pg_config extensions/cedar_pg/tests/upgrade.sh
#
# 1. Installs the frozen 0.1.0 install script (tests/fixtures/) into the server's extension
#    directory, which must be writable by the caller (set SUDO=sudo otherwise).
# 2. Creates cedar_pg at 0.1.0 in a scratch database, loads policies, templates, links,
#    entities and a schema, and records every decision (tests/upgrade/before.sql).
# 3. Runs ALTER EXTENSION cedar_pg UPDATE (to the version in Cargo.toml) and checks in a new
#    session that every decision, listing, validation result and introspection result is
#    unchanged (tests/upgrade/after.sql, which has one section per batch).
# 4. Creates the extension fresh in a second database, checks it gets the new version and that
#    tests/smoke.sql passes there, and requires that both databases describe the extension's
#    objects identically (tests/upgrade/catalog.sql).
#
# The scratch databases (cedar_upgrade, cedar_upgrade_fresh) are dropped at the start of each
# run and left behind afterwards for inspection.
set -euo pipefail

here=$(cd "$(dirname "$0")" && pwd)
ext=$(cd "$here/.." && pwd)
pg_config=${PG_CONFIG:-pg_config}
from_version=${FROM_VERSION:-0.1.0}
to_version=$(sed -n 's/^version = "\(.*\)"$/\1/p' "$ext/Cargo.toml" | head -n1)
extdir="$("$pg_config" --sharedir)/extension"
db_up=${UPGRADE_DB:-cedar_upgrade}
db_fresh=${UPGRADE_FRESH_DB:-cedar_upgrade_fresh}
psql=(psql -X -v ON_ERROR_STOP=1 -q)

echo "cedar_pg upgrade test: $from_version -> $to_version ($extdir)"

for f in "cedar_pg--$to_version.sql" cedar_pg.control; do
  [ -f "$extdir/$f" ] || { echo "missing $extdir/$f: run cargo pgrx install first" >&2; exit 1; }
done
ls "$extdir"/cedar_pg--"$from_version"--*.sql >/dev/null 2>&1 \
  || { echo "no upgrade script from $from_version in $extdir: cargo pgrx install ships sql/*.sql" >&2; exit 1; }

# The old install script is a frozen fixture; pgrx only ships the current one.
${SUDO:-} install -m 0644 "$here/fixtures/cedar_pg--$from_version.sql" "$extdir/cedar_pg--$from_version.sql"

PGOPTIONS='-c client_min_messages=warning' dropdb --if-exists "$db_up"
PGOPTIONS='-c client_min_messages=warning' dropdb --if-exists "$db_fresh"
createdb "$db_up"
createdb "$db_fresh"

# Old version: load and record.
"${psql[@]}" -d "$db_up" -v from_version="$from_version" -f "$here/upgrade/before.sql"

# Upgrade, in its own session (as an operator would after installing the new library).
"${psql[@]}" -d "$db_up" -c "alter extension cedar_pg update"

# New session: decisions unchanged, then each batch's checks.
"${psql[@]}" -d "$db_up" -v to_version="$to_version" -f "$here/upgrade/after.sql"

# Fresh install at the new version: default version, smoke test.
"${psql[@]}" -d "$db_fresh" -f "$ext/tests/smoke.sql"
got=$("${psql[@]}" -d "$db_fresh" -Atc "select extversion from pg_extension where extname = 'cedar_pg'")
[ "$got" = "$to_version" ] || { echo "fresh CREATE EXTENSION gave $got, expected $to_version" >&2; exit 1; }
echo "upgrade test: fresh CREATE EXTENSION is $to_version and smoke.sql passes"

# The upgraded extension must be indistinguishable from the fresh one.
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
"${psql[@]}" -d "$db_up" -f "$here/upgrade/catalog.sql" -o "$tmp/upgraded.txt"
"${psql[@]}" -d "$db_fresh" -f "$here/upgrade/catalog.sql" -o "$tmp/fresh.txt"
if ! diff -u --label "fresh $to_version" --label "upgraded $from_version -> $to_version" \
       "$tmp/fresh.txt" "$tmp/upgraded.txt"; then
  echo "upgrade test FAILED: the upgraded extension differs from a fresh install (see diff above)" >&2
  exit 1
fi
echo "upgrade test: upgraded catalog matches a fresh install ($(wc -l < "$tmp/fresh.txt") catalog lines compared)"

echo "cedar_pg upgrade test passed"
