#!/usr/bin/env bash
# hermEX bare-metal installer and updater.
#
#   install.sh install --hostname mail.example.com [--version X.Y.Z | --from FILE]
#              [--domain example.com] [--acme-email you@example.com --agree-tos [--mtasts]]
#              [--admin-hostname admin.example.com] [--open-ldap]
#   install.sh update  [--version X.Y.Z | --from FILE] [--include-logs] [--drain] [--drain-timeout SEC] [--open-ldap]
#   install.sh rollback [--restore-db]
#
# Use hermex-admin directly for day-to-day CLI operations (status, backup-db,
# directory, DNS, DKIM, logs, audit, queue).
#
# install  sets up MariaDB and ClamAV from their packages, creates the
#          hermex system user, the directory database, /etc/hermex/config.json
#          (only when absent), the systemd units and the firewall rules, then
#          installs and starts the release. It then asks for the first mail
#          domain (or takes --domain), creates its postmaster administrator,
#          DKIM key and antivirus setting, writes the DNS records to publish to
#          /root/hermex-dns-<domain>.txt, and offers Let's Encrypt certificates and an MTA-STS policy in testing mode.
# update   backs up the directory database, stops every daemon, switches to the
#          new release, applies its schema migrations and starts it again.
# rollback switches back to the release before the last update. Across Expand-only
#          migrations the live MariaDB database is kept intact; pass --restore-db
#          (or across a Contract boundary) to restore the pre-update DB backup.
#
# Releases come from GitHub (linux/amd64 and linux/arm64), verified against the
# release's SHA256SUMS. --from installs a local archive instead; the SHA256SUMS
# file must sit next to it.
#
# Supported: RHEL, AlmaLinux and Rocky Linux 9; Debian 12; Ubuntu 22.04 and
# 24.04. These are the releases the package repositories below are verified for.
#
# No umask is set: the package managers and the tools this script runs create
# files other system users must read. Every file this script writes itself gets
# an explicit mode instead.

set -Eeuo pipefail

readonly REPO="KilimcininKorOglu/hermEX"
readonly PREFIX="/opt/hermex"
readonly ETC="/etc/hermex"
readonly STATE="/var/lib/hermex"
readonly CONFIG="${ETC}/config.json"
readonly SVC_USER="hermex"
readonly MARIADB_SERIES="11.8"
readonly KEEP_RELEASES=3

# Daemons: name, binary, extra arguments, whether it binds a port below 1024,
# and its /healthz port on the loopback. The name is the one the daemon reports
# itself as (config health_addrs key and Live status name).
readonly DAEMONS=(
	"mta|hermex-mta||bind|8701"
	"imap|hermex-imap||bind|8702"
	"pop3|hermex-pop3||bind|8703"
	"webmail|hermex-webmail|||8704"
	"dav|hermex-dav|||8705"
	"activesync|hermex-activesync|||8706"
	"ews|hermex-ews|||8707"
	"mapi|hermex-mapi|||8708"
	"notify|hermex-notify|||8709"
	"gateway|hermex-gateway||bind|8710"
	"admin|hermex-admin|serve||8711"
	"fetchmail|hermex-fetchmail|||8712"
	"sieve|hermex-sieve|||8713"
	"jmap|hermex-jmap|||8714"
	"ldap|hermex-ldap||bind|8715"
)

OS_FAMILY="" OS_ID="" OS_CODENAME="" ARCH="" WORK=""
ARG_HOSTNAME="" ARG_VERSION="" ARG_FROM="" ARG_DOMAIN="" ARG_ACME_EMAIL="" ARG_AGREE_TOS="" ARG_MTASTS="" ARG_ADMIN_HOST="" ARG_INCLUDE_LOGS="" ARG_RESTORE_DB="" ARG_DRAIN="" ARG_DRAIN_TIMEOUT="300" ARG_OPEN_LDAP=""
MAIL_DOMAIN="" ADMIN_HOST=""

log() { printf '==> %s\n' "$*"; }
die() {
	printf 'install.sh: %s\n' "$*" >&2
	exit 1
}
on_error() { die "failed at line $1: $2"; }
trap 'on_error "$LINENO" "$BASH_COMMAND"' ERR
# cleanup must end with status 0: under errtrace a failing EXIT trap command
# fires the ERR trap and turns a clean run into a reported failure.
cleanup() {
	if [[ -n "$WORK" && -d "$WORK" ]]; then rm -rf "$WORK"; fi
}
trap cleanup EXIT

# write_file PATH MODE OWNER: writes stdin to PATH atomically (temporary file in
# the same directory, flushed, then renamed over the target), so a crash never
# leaves a half-written file.
write_file() {
	local path="$1" mode="$2" owner="$3" tmp
	tmp="$(mktemp "${path}.XXXXXX")"
	cat >"$tmp"
	chmod "$mode" "$tmp"
	chown "$owner" "$tmp"
	sync "$tmp"
	mv -f "$tmp" "$path"
}

require_root() { [[ $EUID -eq 0 ]] || die "run as root"; }

detect_os() {
	# shellcheck disable=SC1091
	. /etc/os-release
	OS_ID="$ID"
	OS_CODENAME="${VERSION_CODENAME:-}"
	case "$ID:${VERSION_ID%%.*}" in
	rhel:9 | almalinux:9 | rocky:9) OS_FAMILY="rhel" ;;
	debian:12) OS_FAMILY="debian" ;;
	ubuntu:22 | ubuntu:24) OS_FAMILY="debian" ;;
	*) die "unsupported distribution: $PRETTY_NAME (supported: RHEL/AlmaLinux/Rocky 9, Debian 12, Ubuntu 22.04/24.04)" ;;
	esac
	case "$(uname -m)" in
	x86_64) ARCH="amd64" ;;
	aarch64 | arm64) ARCH="arm64" ;;
	*) die "unsupported architecture: $(uname -m)" ;;
	esac
}

parse_args() {
	while (($#)); do
		case "$1" in
		--hostname) ARG_HOSTNAME="${2:?--hostname needs a value}" && shift ;;
		--version) ARG_VERSION="${2:?--version needs a value}" && shift ;;
		--from) ARG_FROM="${2:?--from needs a value}" && shift ;;
		--domain) ARG_DOMAIN="${2:?--domain needs a value}" && shift ;;
		--acme-email) ARG_ACME_EMAIL="${2:?--acme-email needs a value}" && shift ;;
		--agree-tos) ARG_AGREE_TOS="yes" ;;
		--mtasts) ARG_MTASTS="yes" ;;
		--admin-hostname) ARG_ADMIN_HOST="${2:?--admin-hostname needs a value}" && shift ;;
		--include-logs) ARG_INCLUDE_LOGS="yes" ;;
		--restore-db) ARG_RESTORE_DB="yes" ;;
		--drain) ARG_DRAIN="yes" ;;
		--drain-timeout) ARG_DRAIN_TIMEOUT="${2:?--drain-timeout needs a value}" && shift ;;
		--open-ldap) ARG_OPEN_LDAP="yes" ;;
		*) die "unknown option: $1" ;;
		esac
		shift
	done
	[[ -z "$ARG_VERSION" || "$ARG_VERSION" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || die "--version takes X.Y.Z"
	[[ -z "$ARG_VERSION" || -z "$ARG_FROM" ]] || die "--version and --from exclude each other"
	if ! [[ "$ARG_DRAIN_TIMEOUT" =~ ^[0-9]+$ ]] || ((10#$ARG_DRAIN_TIMEOUT < 5 || 10#$ARG_DRAIN_TIMEOUT > 3600)); then
		die "--drain-timeout must be 5..3600"
	fi
}

# ---------------------------------------------------------------- packages ---

install_rhel_packages() {
	if [[ "$OS_ID" == "rhel" ]]; then
		dnf -y install "https://dl.fedoraproject.org/pub/epel/epel-release-latest-9.noarch.rpm"
	else
		dnf -y install epel-release
	fi
	dnf -y module enable "mariadb:${MARIADB_SERIES}"
	dnf -y install mariadb-server clamd clamav-freshclam openssl tar curl policycoreutils
}

# add_apt_key URL DEST: stores a repository signing key in the binary form apt
# reads from a signed-by path, whether the source serves it armored or not.
add_apt_key() {
	local url="$1" dest="$2" raw
	raw="$(mktemp)"
	curl -fsSL "$url" -o "$raw"
	if grep -q -- '-----BEGIN PGP' "$raw"; then
		gpg --batch --yes --dearmor -o "$dest" "$raw"
	else
		install -m 0644 "$raw" "$dest"
	fi
	chmod 0644 "$dest"
	rm -f "$raw"
}

install_debian_packages() {
	export DEBIAN_FRONTEND=noninteractive
	apt-get update
	apt-get install -y ca-certificates curl gnupg openssl tar
	install -d -m 0755 /etc/apt/keyrings
	add_apt_key "https://mariadb.org/mariadb_release_signing_key.pgp" /etc/apt/keyrings/mariadb-keyring.gpg
	write_file /etc/apt/sources.list.d/mariadb.list 0644 root:root <<EOF
deb [signed-by=/etc/apt/keyrings/mariadb-keyring.gpg] https://dlm.mariadb.com/repo/mariadb-server/${MARIADB_SERIES}/repo/${OS_ID} ${OS_CODENAME} main
EOF
	local packages=(mariadb-server clamav-daemon clamav-freshclam)
	apt-get update
	apt-get install -y "${packages[@]}"
}

clamd_socket() {
	if [[ "$OS_FAMILY" == "rhel" ]]; then
		echo "/run/clamd.scan/clamd.sock"
	else
		echo "/var/run/clamav/clamd.ctl"
	fi
}

clamd_unit() {
	if [[ "$OS_FAMILY" == "rhel" ]]; then echo "clamd@hermex.service"; else echo "clamav-daemon.service"; fi
}

# setup_clamav fetches the signature database before clamd starts, since clamd
# refuses to start without one and an unreachable clamd temp-fails inbound mail.
setup_clamav() {
	if [[ "$OS_FAMILY" == "rhel" ]]; then
		write_file /etc/clamd.d/hermex.conf 0644 root:root <<EOF
# Written by hermEX install.sh: the clamd instance hermEX scans mail with.
LogSyslog yes
User clamscan
LocalSocket $(clamd_socket)
LocalSocketGroup virusgroup
LocalSocketMode 660
DatabaseDirectory /var/lib/clamav
EOF
		usermod -aG virusgroup "$SVC_USER"
		systemd-tmpfiles --create clamd.scan.conf
	fi
	log "fetching the ClamAV signature database (the first run downloads all of it)"
	systemctl stop clamav-freshclam.service || true
	# clamd reads the database as another user. An earlier version of this script
	# ran freshclam under umask 027 and left the files unreadable to it.
	freshclam --quiet
	find /var/lib/clamav -maxdepth 1 -type f -name '*.c[lv]d' -exec chmod 0644 {} +
	systemctl enable --now clamav-freshclam.service
	systemctl enable --now "$(clamd_unit)"
}

setup_services() {
	systemctl enable --now mariadb.service
}

# ------------------------------------------------------------------ layout ---

create_user() {
	getent group "$SVC_USER" >/dev/null || groupadd --system "$SVC_USER"
	getent passwd "$SVC_USER" >/dev/null ||
		useradd --system --gid "$SVC_USER" --home-dir "$STATE" --no-create-home --shell /usr/sbin/nologin "$SVC_USER"
}

create_dirs() {
	install -d -m 0755 -o root -g root "$PREFIX" "$PREFIX/releases"
	install -d -m 0750 -o root -g "$SVC_USER" "$ETC" "$ETC/tls"
	install -d -m 0750 -o "$SVC_USER" -g "$SVC_USER" "$STATE" "$STATE/mail" "$STATE/acme" "$STATE/spill" "$STATE/backup"
}

random_secret() { openssl rand -hex 32; }

# create_database makes the directory database and its account. It runs only
# with a fresh configuration, which is where the generated password is kept.
create_database() {
	local password="$1"
	mariadb --protocol=socket -u root <<EOF
CREATE DATABASE IF NOT EXISTS email CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;
CREATE USER IF NOT EXISTS 'hermex'@'localhost' IDENTIFIED BY '${password}';
ALTER USER 'hermex'@'localhost' IDENTIFIED BY '${password}';
GRANT ALL PRIVILEGES ON email.* TO 'hermex'@'localhost';
FLUSH PRIVILEGES;
EOF
}

# create_internal_cert issues the self-signed certificate every listener starts
# with, so IMAPS, POP3S, SMTPS, the gateway and the loopback hops between the
# gateway and its backends all speak TLS from the first start. A certificate the
# admin panel stores or obtains through ACME replaces it per server name without
# a restart.
create_internal_cert() {
	local host="$1"
	[[ -s "$ETC/tls/cert.pem" ]] && return 0
	openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 825 \
		-subj "/CN=${host}" -addext "subjectAltName=DNS:${host},IP:127.0.0.1" \
		-keyout "$ETC/tls/key.pem.new" -out "$ETC/tls/cert.pem.new" 2>/dev/null
	chown root:"$SVC_USER" "$ETC/tls/key.pem.new" "$ETC/tls/cert.pem.new"
	chmod 0640 "$ETC/tls/key.pem.new" "$ETC/tls/cert.pem.new"
	mv -f "$ETC/tls/key.pem.new" "$ETC/tls/key.pem"
	mv -f "$ETC/tls/cert.pem.new" "$ETC/tls/cert.pem"
}

health_addrs_json() {
	local entry name port sep=""
	for entry in "${DAEMONS[@]}"; do
		IFS='|' read -r name _ _ _ port <<<"$entry"
		printf '%s\n    "%s": "127.0.0.1:%s"' "$sep" "$name" "$port"
		sep=","
	done
}

# write_config creates config.json once. An existing file is never rewritten:
# it holds key_secret, and losing it leaves every stored DKIM and TLS private key
# undecryptable.
write_config() {
	local host="$1" db_password
	if [[ -e "$CONFIG" ]]; then
		log "keeping the existing $CONFIG"
		return 0
	fi
	db_password="$(random_secret)"
	create_database "$db_password"
	write_file "$CONFIG" 0640 root:"$SVC_USER" <<EOF
{
  "database_dsn": "hermex:${db_password}@tcp(127.0.0.1:3306)/email?charset=utf8mb4",
  "data_dir": "${STATE}/mail",
  "hostname": "${host}",
  "tls_cert": "${ETC}/tls/cert.pem",
  "tls_key": "${ETC}/tls/key.pem",
  "smtp_addr": ":25",
  "smtps_addr": ":465",
  "submission_addr": ":587",
  "lmtp_addr": "127.0.0.1:24",
  "lmtps_addr": "",
  "milter_addr": "",
  "pop3_addr": ":110",
  "pop3s_addr": ":995",
  "imap_addr": ":143",
  "imaps_addr": ":993",
  "sieve_addr": ":4190",
  "ldap_addr": ":389",
  "ldaps_addr": ":636",
  "gateway_addr": ":443",
  "gateway_http_addr": ":80",
  "webmail_addr": "127.0.0.1:8601",
  "dav_addr": "127.0.0.1:8602",
  "activesync_addr": "127.0.0.1:8603",
  "ews_addr": "127.0.0.1:8604",
  "mapi_addr": "127.0.0.1:8605",
  "mta_http_addr": "127.0.0.1:8606",
  "notify_addr": "127.0.0.1:8607",
  "admin_addr": "127.0.0.1:8608",
  "jmap_addr": "127.0.0.1:8609",
  "gateway_backend_webmail": "https://127.0.0.1:8601",
  "gateway_backend_dav": "https://127.0.0.1:8602",
  "gateway_backend_activesync": "https://127.0.0.1:8603",
  "gateway_backend_ews": "https://127.0.0.1:8604",
  "gateway_backend_mapi": "https://127.0.0.1:8605",
  "gateway_backend_mta": "https://127.0.0.1:8606",
  "gateway_backend_admin": "https://127.0.0.1:8608",
  "gateway_backend_jmap": "https://127.0.0.1:8609",
  "admin_hostname": "${ADMIN_HOST}",
  "notify_url": "https://127.0.0.1:8607",
  "webmail_dist": "${PREFIX}/current/webmail",
  "acme_storage": "${STATE}/acme",
  "log_database_dsn": "",
  "relay_database_dsn": "",
  "log_spill_dir": "${STATE}/spill",
  "clamd_addr": "unix://$(clamd_socket)",
  "health_addrs": {$(health_addrs_json)
  },
  "webmail_secret": "$(random_secret)",
  "admin_secret": "$(random_secret)",
  "key_secret": "$(random_secret)",
  "digest_secret": "$(random_secret)",
  "notify_secret": "$(random_secret)"
}
EOF
	log "wrote $CONFIG; back it up separately: its key_secret decrypts the stored DKIM and TLS keys"
}

# ----------------------------------------------------------------- release ---

download() {
	local url="$1" dest="$2"
	curl -fsSL --retry 3 --proto '=https' --tlsv1.2 -o "$dest" "$url" || die "download failed: $url"
}

# fetch_release leaves the verified archive at $WORK/hermex.tar.gz.
fetch_release() {
	local asset="hermex-linux-${ARCH}.tar.gz" base
	WORK="$(mktemp -d "${PREFIX}/.fetch.XXXXXX")"
	if [[ -n "$ARG_FROM" ]]; then
		[[ -f "$ARG_FROM" ]] || die "no such archive: $ARG_FROM"
		cp "$ARG_FROM" "$WORK/$asset"
		cp "$(dirname "$ARG_FROM")/SHA256SUMS" "$WORK/SHA256SUMS" || die "SHA256SUMS must sit next to $ARG_FROM"
	else
		base="https://github.com/${REPO}/releases/latest/download"
		[[ -n "$ARG_VERSION" ]] && base="https://github.com/${REPO}/releases/download/v${ARG_VERSION}"
		download "$base/$asset" "$WORK/$asset"
		download "$base/SHA256SUMS" "$WORK/SHA256SUMS"
	fi
	(cd "$WORK" && grep -E "  ${asset}\$" SHA256SUMS | sha256sum -c --status -) ||
		die "checksum mismatch for $asset; refusing to install it"
	mv "$WORK/$asset" "$WORK/hermex.tar.gz"
}

# unpack_release extracts the verified archive into the work directory (under
# $PREFIX, never /tmp, so SELinux labels it like the rest of the tree) and prints
# its build id: the release number, or number-dev+commit for an untagged build.
# Nothing under releases/ is touched yet.
unpack_release() {
	local build
	tar -xzf "$WORK/hermex.tar.gz" -C "$WORK"
	build="$(tr -d '[:space:]' <"$WORK/hermex/BUILD")"
	[[ "$build" =~ ^[0-9]+\.[0-9]+\.[0-9]+(-dev\+[0-9a-f]+(-dirty)?)?$ ]] || die "the archive carries no valid BUILD id"
	echo "$build"
}

# place_release moves the unpacked build to releases/<build>. The directory the
# running daemons execute from is never replaced: that build is installed
# already, and the callers stop before reaching here.
place_release() {
	local build="$1" dest="$PREFIX/releases/$1"
	[[ "$build" != "$(current_version)" ]] || die "refusing to replace the running release $build"
	rm -rf "$dest"
	mv "$WORK/hermex" "$dest"
	chown -R root:root "$dest"
	chmod -R u=rwX,go=rX "$dest"
	if command -v restorecon >/dev/null; then restorecon -R "$dest"; fi
}

current_version() { [[ -L "$PREFIX/current" ]] && basename "$(readlink "$PREFIX/current")" || true; }

# activate points $PREFIX/current at a release with an atomic rename, so a
# daemon never sees a half-switched tree.
activate() {
	local version="$1"
	ln -sfn "$PREFIX/releases/$version" "$PREFIX/.current.new"
	mv -Tf "$PREFIX/.current.new" "$PREFIX/current"
	ln -sfn "$PREFIX/current/bin/hermex-admin" /usr/local/bin/hermex-admin
	if [[ -x "$PREFIX/current/bin/hermex-bench" ]]; then
		ln -sfn "$PREFIX/current/bin/hermex-bench" /usr/local/bin/hermex-bench
	fi
}

# prune_releases keeps the newest KEEP_RELEASES releases by install time (a
# build id does not sort by age), and always the running one and the rollback
# target recorded on the first line of previous-release.
prune_releases() {
	local keep="" current
	current="$(current_version)"
	if [[ -s "$STATE/previous-release" ]]; then read -r keep <"$STATE/previous-release"; fi
	find "$PREFIX/releases" -mindepth 1 -maxdepth 1 -type d -printf '%T@ %f\n' | sort -rn |
		tail -n "+$((KEEP_RELEASES + 1))" | while read -r _ v; do
		[[ "$v" == "$current" || "$v" == "$keep" ]] || rm -rf "${PREFIX:?}/releases/$v"
	done
}

# ----------------------------------------------------------------- systemd ---

write_unit() {
	local name="$1" binary="$2" args="$3" bind="$4" caps=""
	[[ "$bind" == "bind" ]] && caps=$'AmbientCapabilities=CAP_NET_BIND_SERVICE\nCapabilityBoundingSet=CAP_NET_BIND_SERVICE'
	[[ "$bind" == "bind" ]] || caps="CapabilityBoundingSet="
	write_file "/etc/systemd/system/hermex-${name}.service" 0644 root:root <<EOF
[Unit]
Description=hermEX ${name}
PartOf=hermex.target
After=network-online.target mariadb.service $(clamd_unit)
Wants=network-online.target mariadb.service $(clamd_unit)

[Service]
User=${SVC_USER}
Group=${SVC_USER}
ExecStart=${PREFIX}/current/bin/${binary} -config ${CONFIG} ${args}
ExecReload=/bin/kill -HUP \$MAINPID
Restart=on-failure
RestartSec=5
LimitNOFILE=65536
${caps}
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectControlGroups=yes
RestrictSUIDSGID=yes
ReadWritePaths=${STATE}

[Install]
WantedBy=hermex.target
EOF
}

write_units() {
	local entry name binary args bind
	for entry in "${DAEMONS[@]}"; do
		IFS='|' read -r name binary args bind _ <<<"$entry"
		write_unit "$name" "$binary" "$args" "$bind"
	done
	write_file /etc/systemd/system/hermex.target 0644 root:root <<EOF
[Unit]
Description=hermEX mail server
After=network-online.target

[Install]
WantedBy=multi-user.target
EOF
	systemctl daemon-reload
	systemctl enable hermex.target
	for entry in "${DAEMONS[@]}"; do
		IFS='|' read -r name _ <<<"$entry"
		systemctl enable "hermex-${name}.service"
	done
}

stop_all() { systemctl stop hermex.target; }
start_all() { systemctl start hermex.target; }

# wait_healthy polls every daemon's /healthz for up to 60 seconds and fails with
# the names of those still down.
wait_healthy() {
	local entry name port down deadline=$((SECONDS + 60))
	while :; do
		down=""
		for entry in "${DAEMONS[@]}"; do
			IFS='|' read -r name _ _ _ port <<<"$entry"
			curl -fsS --max-time 3 "http://127.0.0.1:${port}/healthz" >/dev/null 2>&1 || down+=" $name"
		done
		[[ -z "$down" ]] && return 0
		((SECONDS < deadline)) || die "not healthy after 60s:${down}; see journalctl -u 'hermex-*'"
		sleep 2
	done
}

admin_cli() { "$PREFIX/current/bin/hermex-admin" -config "$CONFIG" "$@"; }

register_health_targets() {
	local entry name port
	for entry in "${DAEMONS[@]}"; do
		IFS='|' read -r name _ _ _ port <<<"$entry"
		admin_cli add-health-target "$name" "http://127.0.0.1:${port}/healthz" >/dev/null
	done
}

# ---------------------------------------------------------------- firewall ---

open_firewall() {
	# firewalld names the 587/tcp service smtp-submission.
	local services=(smtp smtps smtp-submission imap imaps pop3 pop3s http https)
	local ports=(25 465 587 143 993 110 995 80 443 4190)
	if systemctl is-active --quiet firewalld; then
		local s
		for s in "${services[@]}"; do firewall-cmd -q --permanent --add-service="$s"; done
		firewall-cmd -q --permanent --add-port=4190/tcp
		firewall-cmd -q --permanent --add-port=443/udp
		firewall-cmd -q --reload
		log "firewalld: opened ${services[*]}, 4190/tcp and 443/udp"
	elif command -v ufw >/dev/null && ufw status | grep -q '^Status: active'; then
		local p
		for p in "${ports[@]}"; do ufw allow "${p}/tcp" >/dev/null; done
		ufw allow 443/udp >/dev/null
		log "ufw: opened ${ports[*]}/tcp and 443/udp"
	else
		log "no active firewalld or ufw; open TCP ${ports[*]} and UDP 443 on your firewall"
	fi
}

ensure_sieve_firewall_port() {
	if systemctl is-active --quiet firewalld; then
		firewall-cmd -q --permanent --add-port=4190/tcp
		firewall-cmd -q --reload
	elif command -v ufw >/dev/null && ufw status | grep -q '^Status: active'; then
		ufw allow 4190/tcp >/dev/null
	fi
}

ensure_http3_firewall_port() {
	if systemctl is-active --quiet firewalld; then
		firewall-cmd -q --permanent --add-port=443/udp
		firewall-cmd -q --reload
	elif command -v ufw >/dev/null && ufw status | grep -q '^Status: active'; then
		ufw allow 443/udp >/dev/null
	fi
}

ensure_ldap_firewall_ports() {
	if systemctl is-active --quiet firewalld; then
		firewall-cmd -q --permanent --add-port=389/tcp
		firewall-cmd -q --permanent --add-port=636/tcp
		firewall-cmd -q --reload
		log "firewalld: opened 389/tcp and 636/tcp"
	elif command -v ufw >/dev/null && ufw status | grep -q '^Status: active'; then
		ufw allow 389/tcp >/dev/null
		ufw allow 636/tcp >/dev/null
		log "ufw: opened 389/tcp and 636/tcp"
	else
		log "no active firewalld or ufw; open TCP 389 and 636 on your firewall"
	fi
}

# Keep the system journal across reboots. With Storage=auto, journald writes to
# disk only when /var/log/journal exists; without it the journal of a crashed
# or hung boot is gone after the restart that recovers it.
persistent_journal() {
	[[ -d /var/log/journal ]] && return 0
	mkdir -p /var/log/journal
	systemd-tmpfiles --create --prefix /var/log/journal
	journalctl --flush
	log "system journal is now kept on disk"
}

# ---------------------------------------------------------------- commands ---

backup_database() {
	local dest has_logs
	dest="$STATE/backup/email-$(date -u +%Y%m%dT%H%M%SZ).sql.gz"
	install -m 0600 /dev/null "$dest.tmp"
	if [[ "$ARG_INCLUDE_LOGS" == "yes" || "${HERMEX_BACKUP_INCLUDE_LOGS:-0}" == "1" ]]; then
		mariadb-dump --single-transaction --routines --triggers email | gzip >"$dest.tmp"
	else
		has_logs="$(mariadb -NBe "SHOW TABLES LIKE 'system_logs'" email || true)"
		{
			mariadb-dump --single-transaction --routines --triggers --ignore-table=email.system_logs email
			if [[ -n "$has_logs" ]]; then
				mariadb-dump --single-transaction --no-data email system_logs
			fi
		} | gzip >"$dest.tmp"
	fi
	sync "$dest.tmp"
	mv -f "$dest.tmp" "$dest"
	echo "$dest"
}

cmd_install() {
	local host version
	host="${ARG_HOSTNAME:-$(hostname -f)}"
	[[ "$host" == *.* ]] || die "--hostname must be the server's fully qualified name"
	[[ -L "$PREFIX/current" ]] && die "hermEX is already installed; use update"
	ask_setup "$host"
	log "installing hermEX on $host (${OS_ID} ${OS_CODENAME:-} ${ARCH})"
	if [[ "$OS_FAMILY" == "rhel" ]]; then install_rhel_packages; else install_debian_packages; fi
	create_user
	create_dirs
	persistent_journal
	setup_services
	setup_clamav
	create_internal_cert "$host"
	write_config "$host"
	fetch_release
	version="$(unpack_release)"
	place_release "$version"
	activate "$version"
	install -d -m 0750 -o "$SVC_USER" -g "$SVC_USER" "$STATE/backup"
	chown "$SVC_USER:$SVC_USER" "$STATE/backup"
	chmod 0750 "$STATE/backup"
	write_units
	admin_cli ensure-schema >/dev/null
	start_all
	wait_healthy
	register_health_targets
	open_firewall
	if [[ "$ARG_OPEN_LDAP" == "yes" ]]; then
		ensure_ldap_firewall_ports
	fi
	log "hermEX $version is running"
	setup_mail "$host"
	print_next_steps
}

# has_tty: whether an operator can be asked on a terminal.
has_tty() { [[ -r /dev/tty ]] && { : </dev/tty; } 2>/dev/null; }

# ask PROMPT DEFAULT: prints the answer read from the terminal, or DEFAULT when
# there is no terminal, so an unattended install takes the flags and defaults.
ask() {
	local answer=""
	if has_tty; then
		read -r -p "$1${2:+ [$2]}: " answer </dev/tty || true
	fi
	echo "${answer:-$2}"
}

# valid_name NAME: whether NAME is a DNS host name (letters, digits, hyphens and
# dots, at least two labels). The names are written into config.json and into a
# file path under /root, so nothing else may pass.
valid_name() { [[ "$1" =~ ^[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?)+$ ]]; }

# ask_setup HOST: asks the install's questions up front, so the rest runs
# unattended: the first mail domain and the host name the admin panel is
# published under. The panel is published only when asked for: unattended, only
# --admin-hostname publishes it, since it puts the operator login on the internet.
ask_setup() {
	local host="$1"
	MAIL_DOMAIN="${ARG_DOMAIN:-$(ask "First mail domain (empty to skip)" "${host#*.}")}"
	if [[ -n "$MAIL_DOMAIN" ]] && ! valid_name "$MAIL_DOMAIN"; then die "not a domain name: $MAIL_DOMAIN"; fi
	ADMIN_HOST="$ARG_ADMIN_HOST"
	if [[ -z "$ADMIN_HOST" && -n "$MAIL_DOMAIN" ]] && has_tty; then
		ADMIN_HOST="$(ask "Publish the admin panel under this host name (empty: SSH tunnel only)" "admin.${MAIL_DOMAIN}")"
	fi
	if [[ -n "$ADMIN_HOST" ]] && ! valid_name "$ADMIN_HOST"; then die "not a host name: $ADMIN_HOST"; fi
}

# setup_mail HOST: creates the first domain with its postmaster account (a
# system administrator), turns its antivirus scanning on, gives it a DKIM key
# and writes the DNS records it needs to /root, then offers ACME certificates.
setup_mail() {
	local host="$1" domain="$MAIL_DOMAIN" admin password
	[[ -n "$domain" ]] || return 0
	admin="postmaster@${domain}"
	password="$(openssl rand -base64 18)"
	admin_cli create-domain "$domain" >/dev/null
	admin_cli create-user "$admin" "$password" --name="Postmaster" >/dev/null
	admin_cli grant-admin "$admin" system >/dev/null
	admin_cli set-av-scan "$domain" on >/dev/null
	admin_cli generate-dkim "$domain" >/dev/null
	log "created ${domain} and ${admin} (system administrator)"
	printf '\n%s password (shown once, stored nowhere): %s\n\n' "$admin" "$password"
	if setup_acme "$host" "$admin"; then
		setup_mtasts "$host" "$domain"
		# The gateway picks its certificate source and names at startup.
		systemctl restart hermex-gateway.service
		log "the gateway obtains its Let's Encrypt certificates now"
	fi
	write_records "$domain" "$host"
}

# write_records DOMAIN HOST: saves the DNS records the domain needs to /root and
# prints them. It runs after the ACME and MTA-STS choices, since publishing
# MTA-STS adds its records to the list.
write_records() {
	local domain="$1" host="$2" records="/root/hermex-dns-${1}.txt"
	{
		echo "# DNS records for ${domain}: type, name, value (tab separated)."
		echo "# After the DKIM record is published, start signing with:"
		echo "#   hermex-admin enable-dkim ${domain}"
		admin_cli dns-records "$domain"
		# The gateway serves the admin panel under this name and gets its certificate.
		if [[ -n "$ADMIN_HOST" ]]; then printf 'CNAME\t%s\t%s\n' "$ADMIN_HOST" "$host"; fi
	} | write_file "$records" 0600 root:root
	log "DNS records to publish, also saved to ${records}:"
	column -t -s $'\t' "$records" 2>/dev/null || cat "$records"
}

# resolves_here NAME: whether NAME's IPv4 address is one of this server's.
resolves_here() {
	local addr
	addr="$(getent ahostsv4 "$1" | awk 'NR==1{print $1}')"
	[[ -n "$addr" ]] && ip -4 -o addr show | grep -qF " ${addr}/"
}

# setup_acme HOST CONTACT: switches the front door to Let's Encrypt when the
# operator accepts the CA's terms and HOST already resolves to this server, since
# the CA validates by connecting to it. It returns 1 when ACME stays off; the
# caller restarts the gateway.
setup_acme() {
	local host="$1" email agree
	email="${ARG_ACME_EMAIL:-$(ask "Let's Encrypt contact email (empty to keep the self-signed certificate)" "$2")}"
	[[ -n "$email" ]] || return 1
	agree="${ARG_AGREE_TOS:-$(ask "Accept the Let's Encrypt terms (https://letsencrypt.org/repository/)? yes/no" "no")}"
	if [[ "$agree" != "yes" ]]; then
		log "ACME not enabled; the self-signed certificate stays"
		return 1
	fi
	if ! resolves_here "$host"; then
		log "ACME not enabled: ${host} does not resolve to this server; publish its A record, then run: hermex-admin set-tls-acme ${email} --agree-tos && systemctl restart hermex-gateway"
		return 1
	fi
	admin_cli set-tls-acme "$email" --agree-tos >/dev/null
}

# setup_mtasts HOST DOMAIN: publishes the MTA-STS policy in testing mode (RFC
# 8461: senders report TLS failures but still deliver) when the operator agrees.
# The policy is served from mta-sts.DOMAIN over HTTPS, so that name must already
# point at this server for the gateway to get its certificate; otherwise the
# steps to take later are printed.
setup_mtasts() {
	local host="$1" domain="$2" answer
	answer="${ARG_MTASTS:-$(ask "Publish MTA-STS in testing mode for ${domain}? yes/no" "no")}"
	[[ "$answer" == "yes" ]] || return 0
	if ! resolves_here "mta-sts.${domain}"; then
		log "MTA-STS not enabled: publish mta-sts.${domain} CNAME ${host}, then run: hermex-admin set-mtasts testing && systemctl restart hermex-gateway && hermex-admin dns-records ${domain}"
		return 0
	fi
	admin_cli set-mtasts testing >/dev/null
	log "MTA-STS published in testing mode"
}

print_next_steps() {
	cat <<EOF

Next steps:
  1. Publish the DNS records listed above (saved under /root/hermex-dns-*.txt),
     then enable DKIM signing: hermex-admin enable-dkim <domain>
  2. Unless it was published under its own host name (admin_hostname in
     $CONFIG), the admin panel is reached through an SSH tunnel (ssh -L 8608:127.0.0.1:8608
     root@<server>, then https://127.0.0.1:8608/admin/ui/ in a browser; the
     certificate is the self-signed internal one).
  3. Check live daemon health at any time with: hermex-admin status
  4. Back up $CONFIG off this server: without it the stored keys are lost.
EOF
}

cmd_update() {
	local old new dump
	old="$(current_version)"
	[[ -n "$old" ]] || die "hermEX is not installed; use install"
	fetch_release
	new="$(unpack_release)"
	if [[ "$new" == "$old" ]]; then
		log "release $new is already installed"
		return 0
	fi
	place_release "$new"
	# Clean up deprecated hermex-webmail2.service if upgrading from older release.
	if [[ -f /etc/systemd/system/hermex-webmail2.service ]]; then
		systemctl stop hermex-webmail2.service 2>/dev/null || true
		systemctl disable hermex-webmail2.service 2>/dev/null || true
		rm -f /etc/systemd/system/hermex-webmail2.service
	fi
	# Migrate legacy webmail2 keys in config.json if upgrading from older release.
	if [[ -f "$CONFIG" ]] && grep -q '"webmail2' "$CONFIG"; then
		python3 -c '
import json
with open("'"$CONFIG"'", "r") as f:
    cfg = json.load(f)
migrations = [
    ("webmail2_addr", "webmail_addr"),
    ("webmail2_dist", "webmail_dist"),
    ("webmail2_secret", "webmail_secret"),
]
for old_k, new_k in migrations:
    if old_k in cfg:
        cfg[new_k] = cfg.pop(old_k)
if "webmail_dist" in cfg and cfg["webmail_dist"].endswith("/webmail2"):
    cfg["webmail_dist"] = cfg["webmail_dist"][:-1]
if "health_addrs" in cfg and "webmail2" in cfg["health_addrs"]:
    cfg["health_addrs"]["webmail"] = cfg["health_addrs"].pop("webmail2")
with open("'"$CONFIG"'", "w") as f:
    json.dump(cfg, f, indent=2)
'
		log "migrated legacy webmail2 keys in $CONFIG"
	fi
	# Ensure ManageSieve and JMAP listener/backend keys exist in config.json.
	if [[ -f "$CONFIG" ]]; then
		python3 -c '
import json
with open("'"$CONFIG"'", "r") as f:
    cfg = json.load(f)
changed = False
defaults = {
    "sieve_addr": ":4190",
    "jmap_addr": "127.0.0.1:8609",
    "ldap_addr": ":389",
    "ldaps_addr": ":636",
    "lmtp_addr": "127.0.0.1:24",
    "lmtps_addr": "",
    "milter_addr": "",
    "gateway_backend_jmap": "https://127.0.0.1:8609",
    "log_database_dsn": "",
    "relay_database_dsn": "",
}
for k, v in defaults.items():
    if k not in cfg:
        cfg[k] = v
        changed = True
for legacy_k in ("mongo_uri", "log_database"):
    if legacy_k in cfg:
        cfg.pop(legacy_k, None)
        changed = True
ha = cfg.setdefault("health_addrs", {})
for name, addr in (("sieve", "127.0.0.1:8713"), ("jmap", "127.0.0.1:8714"), ("ldap", "127.0.0.1:8715")):
    if name not in ha:
        ha[name] = addr
        changed = True
if changed:
    with open("'"$CONFIG"'", "w") as f:
        json.dump(cfg, f, indent=2)
'
	fi
	install -d -m 0750 -o "$SVC_USER" -g "$SVC_USER" "$STATE/backup"
	chown "$SVC_USER:$SVC_USER" "$STATE/backup"
	chmod 0750 "$STATE/backup"
	write_units
	ensure_sieve_firewall_port
	ensure_http3_firewall_port
	if [[ "$ARG_OPEN_LDAP" == "yes" ]]; then
		ensure_ldap_firewall_ports
	fi
	# An install made before the journal was kept on disk gets it on its next update.
	persistent_journal
	if [[ "$ARG_DRAIN" == "yes" ]]; then
		local node_id
		node_id="$(python3 -c 'import json; c=json.load(open("'"$CONFIG"'")); print(c.get("node_id", 0))')"
		log "draining local pod node_id=${node_id} (timeout=${ARG_DRAIN_TIMEOUT}s)"
		admin_cli cluster-drain start --node "$node_id" --reason "install.sh update" --timeout "$ARG_DRAIN_TIMEOUT" --ignore-deferred
	fi
	stop_all
	if systemctl list-unit-files mongod.service >/dev/null 2>&1; then
		systemctl stop mongod.service 2>/dev/null || true
		systemctl disable mongod.service 2>/dev/null || true
		log "stopped and disabled obsolete mongod.service"
	fi
	# The dump is taken with every daemon stopped, so it is the exact state the
	# old release left and a rollback returns to it.
	dump="$(backup_database)"
	log "database backed up to $dump"
	printf '%s\n%s\n' "$old" "$dump" | write_file "$STATE/previous-release" 0600 root:root
	activate "$new"
	admin_cli ensure-schema >/dev/null
	start_all
	wait_healthy
	register_health_targets
	if [[ "$ARG_DRAIN" == "yes" ]]; then
		local node_id
		node_id="$(python3 -c 'import json; c=json.load(open("'"$CONFIG"'")); print(c.get("node_id", 0))')"
		admin_cli cluster-drain resume --node "$node_id"
		log "resumed local pod node_id=${node_id}"
	fi
	prune_releases
	log "updated hermEX $old -> $new"
}

# read_schema_compat SCHEMA_FILE DB VAR_VER [VAR_MIN]: reads "<db> <ver> [min]"
# from SCHEMA_FILE, failing closed to min = ver for legacy 2-column files.
read_schema_compat() {
	local file="$1" db="$2" ver="" min=""
	read -r _ ver min _ <<<"$(grep "^${db} " "$file" || true)"
	[[ -n "$ver" ]] || die "missing $db entry in $file"
	[[ -n "$min" ]] || min="$ver"
	printf -v "$3" '%s' "$ver"
	if [[ -n "${4:-}" ]]; then
		printf -v "$4" '%s' "$min"
	fi
}

# check_rollback_schema refuses a rollback across a Contract migration of the
# per-mailbox stores, while allowing rollback across Expand steps whose
# min_compatible floor is <= the previous release version.
check_rollback_schema() {
	local previous="$PREFIX/releases/$1/SCHEMA" current="$PREFIX/releases/$2/SCHEMA" db prev_ver curr_ver curr_min
	[[ -s "$previous" && -s "$current" ]] || die "a release lacks its SCHEMA list; cannot tell whether a rollback is safe"
	for db in objects index; do
		read_schema_compat "$previous" "$db" prev_ver
		read_schema_compat "$current" "$db" curr_ver curr_min
		((prev_ver >= curr_min)) ||
			die "$2 contracted the $db schema (version $curr_ver, min_compatible $curr_min) past $1 (version $prev_ver); the mailboxes cannot be rolled back with the database dump"
	done
}

# directory_needs_db_restore returns 0 when rolling back across a Contract
# migration of the MariaDB schemas (directory or relay), or when --restore-db is
# requested, and 1 when the older binary is compatible with the live Expand schema.
directory_needs_db_restore() {
	local previous="$PREFIX/releases/$1/SCHEMA" current="$PREFIX/releases/$2/SCHEMA" db prev_ver curr_ver curr_min
	[[ "$ARG_RESTORE_DB" == "yes" ]] && return 0
	for db in directory relay; do
		read_schema_compat "$previous" "$db" prev_ver
		read_schema_compat "$current" "$db" curr_ver curr_min
		((prev_ver < curr_min)) && return 0
	done
	return 1
}

cmd_rollback() {
	local previous dump current restore_db="no"
	[[ -s "$STATE/previous-release" ]] || die "no update to roll back"
	{
		read -r previous
		read -r dump
	} <"$STATE/previous-release"
	current="$(current_version)"
	[[ -d "$PREFIX/releases/$previous" ]] || die "release $previous is no longer on disk"
	check_rollback_schema "$previous" "$current"
	if directory_needs_db_restore "$previous" "$current"; then
		restore_db="yes"
		[[ -s "$dump" ]] || die "the database backup $dump is missing"
		log "rolling back $current -> $previous and restoring $dump"
	else
		log "rolling back $current -> $previous (keeping live MariaDB directory across Expand schema; pass --restore-db to restore $dump)"
	fi
	stop_all
	if [[ "$restore_db" == "yes" ]]; then
		# The dump holds only what the old schema had; recreating the database first
		# also removes the tables and rows the newer release's migrations added.
		mariadb -e 'DROP DATABASE email; CREATE DATABASE email CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;'
		gunzip -c "$dump" | mariadb email
	fi
	activate "$previous"
	start_all
	wait_healthy
	rm -f "$STATE/previous-release"
	log "rolled back to $previous; mail received since the update is still in the mailboxes"
}

main() {
	local command="${1:-}"
	[[ $# -gt 0 ]] && shift
	case "$command" in
	install | update | rollback) ;;
	*) die "usage: $0 install|update|rollback [options]" ;;
	esac
	require_root
	parse_args "$@"
	detect_os
	"cmd_${command//-/_}"
}

main "$@"
