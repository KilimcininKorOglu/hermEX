#!/usr/bin/env bash
# Promote Pod 1's local MariaDB read-only GTID replica to standalone primary
# and switch hermEX on Pod 1 from Pod 0's remote MariaDB DSN to 127.0.0.1:3306.
# Default mode is dry-run; pass --apply to execute changes. Pass --force only when
# the primary DB host is still reachable and you intentionally want to override.

set -euo pipefail

PRIMARY_IP="${HERMEX_PRIMARY_DB_HOST:-10.77.0.1}"
PRIMARY_PORT="${HERMEX_PRIMARY_DB_PORT:-3306}"
REPLICA_CNF="${HERMEX_REPLICA_CNF:-/etc/my.cnf.d/99-hermex-replica.cnf}"
HERMEX_CFG="${HERMEX_CONFIG_PATH:-/etc/hermex/config.json}"

APPLY=0
FORCE=0

usage() {
	cat <<'EOF'
Usage: promote-mariadb.sh [--apply] [--force]

Options:
  --apply    Execute the promotion (default is dry-run).
  --force    Allow promotion even if primary DB host is still reachable on port 3306.
  -h, --help Show this help message.
EOF
}

while [[ $# -gt 0 ]]; do
	case "$1" in
	--apply)
		APPLY=1
		shift
		;;
	--force)
		FORCE=1
		shift
		;;
	-h | --help)
		usage
		exit 0
		;;
	*)
		printf 'promote-mariadb.sh: unknown option: %s\n' "$1" >&2
		exit 1
		;;
	esac
done

if [[ "$(id -u)" -ne 0 ]]; then
	printf 'promote-mariadb.sh: must be run as root\n' >&2
	exit 1
fi

if [[ ! -f "$HERMEX_CFG" ]]; then
	printf 'promote-mariadb.sh: missing config file: %s\n' "$HERMEX_CFG" >&2
	exit 1
fi

case "$PRIMARY_PORT" in
'' | *[!0-9]*)
	printf 'promote-mariadb.sh: invalid port: %s\n' "$PRIMARY_PORT" >&2
	exit 1
	;;
esac

TMP_CNF=""
TMP_CFG=""
cleanup() {
	if [[ -n "$TMP_CNF" && -f "$TMP_CNF" ]]; then rm -f "$TMP_CNF"; fi
	if [[ -n "$TMP_CFG" && -f "$TMP_CFG" ]]; then rm -f "$TMP_CFG"; fi
}
trap cleanup EXIT

primary_reachable=0
if python3 -c "import socket, sys; s=socket.create_connection((sys.argv[1], int(sys.argv[2])), 2); s.close()" "$PRIMARY_IP" "$PRIMARY_PORT" 2>/dev/null; then
	primary_reachable=1
fi

if [[ "$primary_reachable" -eq 1 && "$FORCE" -ne 1 ]]; then
	printf 'WARNING: primary %s:%s is still reachable; refusing automatic override to prevent split-brain (pass --force to override).\n' \
		"$PRIMARY_IP" "$PRIMARY_PORT" >&2
	if [[ "$APPLY" -eq 1 ]]; then
		exit 1
	fi
fi

if [[ "$APPLY" -ne 1 ]]; then
	printf '[DRY-RUN] Primary %s:%s reachable=%s\n' "$PRIMARY_IP" "$PRIMARY_PORT" "$primary_reachable"
	printf '[DRY-RUN] Current MariaDB replica status:\n'
	slave_out="$(mariadb --protocol=socket -u root -e "SHOW SLAVE STATUS\G" 2>/dev/null || true)"
	if [[ -n "$slave_out" ]]; then
		printf '%s\n' "$slave_out" | grep -E 'Slave_IO_Running|Slave_SQL_Running|Seconds_Behind_Master|Gtid_IO_Pos' || true
	else
		printf '  (no active slave state or mariadb not running)\n'
	fi
	printf '[DRY-RUN] Would run: STOP SLAVE; RESET SLAVE ALL; SET GLOBAL read_only = OFF;\n'
	printf '[DRY-RUN] Would update %s (read_only = OFF)\n' "$REPLICA_CNF"
	printf '[DRY-RUN] Would rewrite database_dsn/relay_database_dsn/log_database_dsn host in %s to 127.0.0.1:%s\n' "$HERMEX_CFG" "$PRIMARY_PORT"
	printf '[DRY-RUN] Would run: systemctl restart hermex.target && hermex-admin status\n'
	printf '[DRY-RUN] Re-run with --apply to promote Pod 1 MariaDB to standalone primary.\n'
	exit 0
fi

printf '==> Stopping replica and enabling writes on local MariaDB...\n'
mariadb --protocol=socket -u root <<'SQL'
STOP SLAVE;
RESET SLAVE ALL;
SET GLOBAL read_only = OFF;
SQL

if [[ -f "$REPLICA_CNF" ]]; then
	TMP_CNF="$(mktemp "${REPLICA_CNF}.XXXXXX")"
	sed -e 's/^read_only *= *ON/read_only = OFF/' "$REPLICA_CNF" >"$TMP_CNF"
	chmod 0644 "$TMP_CNF"
	chown root:root "$TMP_CNF"
	mv -f "$TMP_CNF" "$REPLICA_CNF"
	TMP_CNF=""
fi

printf '==> Switching hermEX config.json database DSNs to 127.0.0.1:%s...\n' "$PRIMARY_PORT"
TMP_CFG="$(mktemp "${HERMEX_CFG}.XXXXXX")"
python3 - "$HERMEX_CFG" "$TMP_CFG" "$PRIMARY_PORT" <<'PY'
import json
import re
import sys

src, dst, port = sys.argv[1], sys.argv[2], sys.argv[3]
with open(src, "r", encoding="utf-8") as fh:
    cfg = json.load(fh)

pat = re.compile(r"@tcp\([^)]*\)")
for key in ("database_dsn", "relay_database_dsn", "log_database_dsn"):
    val = cfg.get(key, "")
    if isinstance(val, str) and val.strip():
        cfg[key] = pat.sub(f"@tcp(127.0.0.1:{port})", val)

with open(dst, "w", encoding="utf-8") as fh:
    json.dump(cfg, fh, indent=2)
    fh.write("\n")
PY
chown root:hermex "$TMP_CFG"
chmod 0640 "$TMP_CFG"
mv -f "$TMP_CFG" "$HERMEX_CFG"
TMP_CFG=""

printf '==> Restarting hermex.target and verifying status...\n'
systemctl restart hermex.target
hermex-admin -config "$HERMEX_CFG" ensure-schema >/dev/null
hermex-admin -config "$HERMEX_CFG" status
printf '==> Pod 1 MariaDB promoted to standalone primary.\n'
