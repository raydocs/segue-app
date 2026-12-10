#!/bin/sh
# SQLite snapshots for the origin: a consistent copy (VACUUM INTO) every
# BACKUP_INTERVAL_SECS, gzipped into /backups, pruned after BACKUP_KEEP_DAYS.
#   backup-loop.sh        run forever (the compose `backup` service)
#   backup-loop.sh once   take one snapshot now
set -eu

interval="${BACKUP_INTERVAL_SECS:-21600}"
keep_days="${BACKUP_KEEP_DAYS:-14}"
db="${SQLITE_DB_PATH:-/data/segue-cloud.db}"

backup_once() {
  out="/backups/segue-cloud-$(date -u +%Y%m%dT%H%M%SZ).db"
  node /app/scripts/backup-sqlite.mjs --db "$db" --out "$out"
  gzip -f "$out"
  echo "{\"level\":\"info\",\"msg\":\"backup written\",\"file\":\"$out.gz\"}"
  find /backups -maxdepth 1 -name 'segue-cloud-*.db.gz' -mtime "+$keep_days" -print -delete
}

if [ "${1:-}" = "once" ]; then
  backup_once
  exit 0
fi

while true; do
  backup_once || echo '{"level":"error","msg":"backup failed"}' >&2
  sleep "$interval"
done
