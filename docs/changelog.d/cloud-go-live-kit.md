- Cloud go-live kit in `services/cloud/deploy/production/`: `deploy.sh origin`
  (Docker: Node + SQLite origin, Caddy TLS for the direct and Cloudflare entries,
  6-hourly `VACUUM INTO` backups kept 14 days, json-file log rotation, container
  health check), `deploy.sh forwarder` (Caddy-only entry C), `deploy.sh
  cloud-json` (production `cloud.json` from the three entries and public keys;
  refuses private key material, placeholders, http and IP hosts),
  `keygen-offline.sh` (two keys per class via `pnpm ops keygen`), and a Chinese
  runbook with the Cloudflare settings for entry B. Only Cloudflare's ranges and
  the forwarder may state the client address to the origin.
