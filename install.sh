#!/usr/bin/env bash
# obacht-agent bootstrap installer.
#
#   curl -fsSL https://github.com/obacht-dev/obacht-agent/releases/latest/download/install.sh \
#     | sudo bash -s -- \
#         --device-id <uuid> \
#         --token     <install-token> \
#         --api-url   https://api.eu.obacht.dev
#
# What this does, in order:
#   1. Verify deps (docker, systemd, curl, tar)
#   2. Resolve the latest agent release for the host's GOOS/GOARCH
#   3. Download + verify (sha256) the tarball into /opt/obacht-agent/
#   4. Write /etc/obacht/agent-v2.yml with the install token
#   5. Install + enable the systemd unit
#   6. Wait for the agent to validate the install token with the api
#
# Designed to be safely re-runnable: re-running upgrades the binary in place.

set -euo pipefail

REPO="${OBACHT_AGENT_REPO:-obacht-dev/obacht-agent}"
RELEASE_TAG="${OBACHT_AGENT_VERSION:-latest}"
INSTALL_DIR="/opt/obacht-agent"
CONFIG_DIR="/etc/obacht"
CONFIG_FILE="$CONFIG_DIR/agent-v2.yml"
STATE_DIR="/var/lib/obacht"
RUNTIME_DIR="/run/obacht"
SERVICE_NAME="obacht-agent.service"
SERVICE_FILE="/etc/systemd/system/$SERVICE_NAME"

DEVICE_ID=""
TOKEN=""
API_URL="https://api.eu.obacht.dev"
REGISTRY_URL="https://registry.eu.obacht.dev"
SKIP_START="${OBACHT_AGENT_SKIP_START:-0}"
USER_SIGNING_PUBKEY="${OBACHT_USER_SIGNING_PUBKEY:-}"

usage() {
  cat <<USAGE
obacht-agent installer

  --device-id      <uuid>   device id (required)
  --token          <token>  one-time install token (required)
  --api-url        <url>    api base url (default: $API_URL)
  --registry-url   <url>    template registry url (default: $REGISTRY_URL)
  --version        <tag>    release tag (default: latest)
  --user-pubkey    <line>   OpenSSH ed25519 public key to pin for signed
                            mutations (optional; env OBACHT_USER_SIGNING_PUBKEY)
  --help                    show this help

env:
  OBACHT_AGENT_REPO=$REPO
  OBACHT_AGENT_VERSION=$RELEASE_TAG
  OBACHT_AGENT_SKIP_START=0|1   skip 'systemctl start' (for tests)
USAGE
}

while [ $# -gt 0 ]; do
  case "$1" in
    --device-id) DEVICE_ID="$2"; shift 2 ;;
    --token)     TOKEN="$2";     shift 2 ;;
    --api-url)   API_URL="$2";   shift 2 ;;
    --registry-url) REGISTRY_URL="$2"; shift 2 ;;
    --version)   RELEASE_TAG="$2"; shift 2 ;;
    --user-pubkey) USER_SIGNING_PUBKEY="$2"; shift 2 ;;
    --self-update) SELF_UPDATE=1; shift 1 ;;
    --help|-h)   usage; exit 0 ;;
    *) echo "unknown arg: $1" >&2; usage >&2; exit 2 ;;
  esac
done

if [ "$(id -u)" -ne 0 ]; then
  echo "please run as root (sudo)" >&2
  exit 1
fi
# In --self-update mode we re-use the existing /etc/obacht/agent-v2.yml
# (device id + token already provisioned). Skip the required-args check.
if [ "${SELF_UPDATE:-0}" = "1" ]; then
  if [ ! -f "$CONFIG_FILE" ]; then
    echo "--self-update requires an existing $CONFIG_FILE" >&2
    exit 2
  fi
  # Pull current device-id + token from the YAML so the rest of the
  # install script (which writes the config) regenerates the same
  # values. Cheap parsing - config is owned by us.
  DEVICE_ID="${DEVICE_ID:-$(awk '/^[[:space:]]*deviceId:/{print $2; exit}' "$CONFIG_FILE")}"
  TOKEN="${TOKEN:-$(awk '/^[[:space:]]*authToken:/{print $2; exit}' "$CONFIG_FILE")}"
fi
if [ -z "$DEVICE_ID" ] || [ -z "$TOKEN" ]; then
  echo "--device-id and --token are required" >&2
  usage >&2
  exit 2
fi

need() { command -v "$1" >/dev/null 2>&1 || { echo "missing dependency: $1" >&2; exit 1; }; }
need curl
need tar
need sha256sum
need systemctl
need docker

uname_s="$(uname -s | tr '[:upper:]' '[:lower:]')"
case "$uname_s" in
  linux) goos="linux" ;;
  darwin) goos="darwin" ;;
  *) echo "unsupported os: $uname_s" >&2; exit 1 ;;
esac
uname_m="$(uname -m)"
case "$uname_m" in
  x86_64|amd64) goarch="amd64" ;;
  aarch64|arm64) goarch="arm64" ;;
  armv7l|armv7) goarch="armv7" ;;
  *) echo "unsupported arch: $uname_m" >&2; exit 1 ;;
esac

# Downloads must not hang forever on a peer that accepts the connection and
# then stops sending (in self-update mode that would hold the wrapper's
# unit-name lock). Abort below 1 KiB/s for 60 s; no overall cap, the
# tarball can take minutes on a slow link.
CURL_LIMITS=(--connect-timeout 30 --speed-limit 1024 --speed-time 60)

if [ "$RELEASE_TAG" = "latest" ]; then
  resolved_tag="$(curl -fsSL "${CURL_LIMITS[@]}" "https://api.github.com/repos/$REPO/releases/latest" \
    | sed -n 's/.*"tag_name": *"\([^"]*\)".*/\1/p' | head -1)"
  if [ -z "$resolved_tag" ]; then
    echo "failed to resolve latest release for $REPO" >&2
    exit 1
  fi
  RELEASE_TAG="$resolved_tag"
fi

asset="obacht-agent_${RELEASE_TAG}_${goos}_${goarch}.tar.gz"
base_url="https://github.com/$REPO/releases/download/$RELEASE_TAG"

echo "==> downloading $asset"
tmpdir="$(mktemp -d)"
trap 'rm -rf "$tmpdir"' EXIT
curl -fsSL "${CURL_LIMITS[@]}" -o "$tmpdir/$asset"        "$base_url/$asset"
curl -fsSL "${CURL_LIMITS[@]}" -o "$tmpdir/$asset.sha256" "$base_url/$asset.sha256"

echo "==> verifying checksum"
( cd "$tmpdir" && sha256sum -c "$asset.sha256" )

# Signed-release verification (defence beyond sha256, which comes from the
# same GitHub release). The minisig is verified by the CURRENTLY installed,
# already-trusted agent binary against its EMBEDDED offline release key -
# NOT by the freshly-downloaded code - so a compromised release publisher
# cannot bypass the check. Exit codes from `obacht-agent verify-release`:
#   0 verified  / 1 signature REJECTED (abort)  / 2 cannot verify (migration).
# On a fresh install there is no prior binary to anchor trust in, so this
# is a self-update-only gate; fresh installs rest on TLS + sha256 (TOFU),
# unchanged.
#
# CRITICAL GUARD (VERIFY_SUPPORT_MARKER): only invoke `verify-release` when
# the CURRENTLY installed binary actually implements that subcommand. Agents
# released before this feature (<= v0.4.0) treat "verify-release" as an
# unknown positional, fall through to flag.Parse and START THE DAEMON - which
# would hang the update and disrupt the running agent's socket. The marker is
# written (below) only by a verify-capable install.sh right after it installs
# a verify-capable binary, so its presence <=> the installed binary supports
# the check. Forward-only fleet, so downgrades (which would leave a stale
# marker) are out of scope; a manual downgrade must remove the marker.
installed_agent="$INSTALL_DIR/obacht-agent"
VERIFY_SUPPORT_MARKER="$INSTALL_DIR/.verify-release-supported"
# Fail closed: once the installed binary can verify, a missing or
# unverifiable signature aborts the update exactly like a bad one
# (security audit 2026-10-22). Only a verified release is installed.
if [ "${SELF_UPDATE:-0}" = "1" ] && [ -x "$installed_agent" ] && [ -f "$VERIFY_SUPPORT_MARKER" ]; then
  if ! curl -fsSL "${CURL_LIMITS[@]}" -o "$tmpdir/$asset.minisig" "$base_url/$asset.minisig" 2>/dev/null; then
    echo "FATAL: no .minisig for $asset - refusing to self-update an unsigned release" >&2
    exit 1
  fi
  echo "==> verifying release signature"
  set +e
  "$installed_agent" verify-release --file "$tmpdir/$asset" --sig "$tmpdir/$asset.minisig"
  vr=$?
  set -e
  case "$vr" in
    0) : ;;  # verified
    1) echo "FATAL: release signature REJECTED - refusing to self-update" >&2; exit 1 ;;
    *) echo "FATAL: could not verify release signature (exit $vr) - refusing to self-update" >&2; exit 1 ;;
  esac
elif [ "${SELF_UPDATE:-0}" = "1" ]; then
  echo "==> installed agent predates signed releases; skipping signature check (sha256 only)"
fi

# Release index check. The self-update wrapper sets OBACHT_RELEASE_INDEX to a
# release.json it has already verified with the installed agent. The tarball
# must match the index entry for exactly this asset, in addition to the
# checks above. Missing entry or mismatch aborts before anything is replaced.
# BEGIN release-index-check
if [ -n "${OBACHT_RELEASE_INDEX:-}" ]; then
  echo "==> checking $asset against the release index"
  if [ ! -f "$OBACHT_RELEASE_INDEX" ]; then
    echo "FATAL: release index $OBACHT_RELEASE_INDEX not found - refusing to install" >&2
    exit 1
  fi
  asset_re="$(printf '%s' "$asset" | sed 's/[.]/\\./g')"
  idx_hit="$(LC_ALL=C tr -d ' \t\r\n' < "$OBACHT_RELEASE_INDEX" \
    | grep -o "\"$asset_re\":\"sha256:[0-9a-f]\{64\}\"" || true)"
  if [ -z "$idx_hit" ] || [ "$(printf '%s\n' "$idx_hit" | grep -c .)" != "1" ]; then
    echo "FATAL: no single release index entry for $asset - refusing to install" >&2
    exit 1
  fi
  idx_sha="${idx_hit##*sha256:}"
  idx_sha="${idx_sha%\"}"
  got_sha="$(sha256sum "$tmpdir/$asset" | cut -d' ' -f1)"
  if [ "$got_sha" != "$idx_sha" ]; then
    echo "FATAL: $asset does not match the release index - refusing to install" >&2
    exit 1
  fi
fi
# END release-index-check

echo "==> installing to $INSTALL_DIR"
mkdir -p "$INSTALL_DIR" "$CONFIG_DIR" "$STATE_DIR" "$RUNTIME_DIR" /var/log/obacht
# Ensure INSTALL_DIR is traversable - a previous failed install may have left
# it at 0700 (leaked umask). Fix idempotently on every run.
chmod 0755 "$INSTALL_DIR"
tar -xzf "$tmpdir/$asset" -C "$tmpdir"
src_dir="$(find "$tmpdir" -maxdepth 1 -type d -name 'obacht-agent_*' | head -1)"
install -m 0755 "$src_dir/obacht-agent" "$INSTALL_DIR/obacht-agent"
install -m 0755 "$src_dir/obachtctl"    "$INSTALL_DIR/obachtctl" 2>/dev/null || true
# Mark that the just-installed binary implements `verify-release`, so the
# NEXT self-update knows it may safely invoke it (see VERIFY_SUPPORT_MARKER
# above). This install.sh only ships verify-capable binaries, hence the
# unconditional write. Presence of this marker <=> installed binary supports
# signature verification.
: > "$INSTALL_DIR/.verify-release-supported"
# Same for `verify-release-index` and `version` (agent >= v0.8.0): the
# self-update wrapper only fetches and checks the release index, and only
# health-checks and rolls back, when this marker is present.
: > "$INSTALL_DIR/.verify-release-index-supported"
# S6.5: symlink obachtctl into PATH so the ssh-gateway can invoke it
# by name (without a hard-coded absolute path). Idempotent - ln -sf
# overwrites any stale symlink left by a previous install.
ln -sf "$INSTALL_DIR/obachtctl" /usr/local/bin/obachtctl
# S5: privileged helper. Lives outside INSTALL_DIR because the
# bootstrap sudoers fragment pins this exact path; moving it would
# require a coordinated sudoers update.
if [ -f "$src_dir/obacht-power-toggle" ]; then
  install -m 0755 "$src_dir/obacht-power-toggle" /usr/local/sbin/obacht-power-toggle
fi

# Kiosk session script (spec v2.8 kiosk flavor). Fixed-content, agent-shipped
# at a pinned path referenced by the kiosk unit's ExecStart. Runs as the
# unprivileged obacht-kiosk user; reads only /etc/obacht/kiosk/config.env for
# the URL and display options. Prefers cage (single-app kiosk compositor);
# falls back to labwc with an autostart. Never a shell out of the config.
echo "==> writing $INSTALL_DIR/libexec/obacht-kiosk-session"
mkdir -p "$INSTALL_DIR/libexec"
cat > "$INSTALL_DIR/libexec/obacht-kiosk-session" <<'KIOSK'
#!/usr/bin/env bash
# Managed by obacht-agent install.sh - fixed content. Launches a fullscreen
# Chromium kiosk on the device's preinstalled desktop compositor.
set -eu

CONF=/etc/obacht/kiosk/config.env
KIOSK_URL="https://obacht.dev"
KIOSK_ZOOM=""
KIOSK_HIDE_CURSOR="true"

# Parse config.env as strict KEY=value DATA -- never `source` it. `read` reads
# one physical line, so a value cannot inject a newline+statement, and the
# values are only ever used as quoted data below. This is the security
# boundary against a hostile config.env (the template author / install caller
# controls its content).
if [ -r "$CONF" ]; then
  while IFS='=' read -r _k _v || [ -n "$_k" ]; do
    case "$_k" in
      KIOSK_URL)         KIOSK_URL="$_v" ;;
      KIOSK_ZOOM)        KIOSK_ZOOM="$_v" ;;
      KIOSK_HIDE_CURSOR) KIOSK_HIDE_CURSOR="$_v" ;;
    esac
  done < "$CONF"
fi

# Validate each value before use (defence in depth; the values are already
# quoted data, but keep them well-formed).
case "$KIOSK_URL" in
  http://*|https://*) : ;;
  *) KIOSK_URL="https://obacht.dev" ;;
esac
# Zoom must be a bare decimal or it is ignored.
case "$KIOSK_ZOOM" in
  ''|*[!0-9.]*) KIOSK_ZOOM="" ;;
esac
[ "$KIOSK_HIDE_CURSOR" = "false" ] || KIOSK_HIDE_CURSOR="true"

export XDG_RUNTIME_DIR="${XDG_RUNTIME_DIR:-/run/user/$(id -u)}"
export HOME="${HOME:-/var/lib/obacht-kiosk}"
PROFILE="$HOME/.config/obacht-kiosk-profile"
mkdir -p "$PROFILE"

# Locate the Chromium binary (Bookworm: chromium-browser; Trixie: chromium).
CHROME=""
for c in /usr/bin/chromium /usr/bin/chromium-browser; do
  [ -x "$c" ] && CHROME="$c" && break
done
[ -n "$CHROME" ] || { echo "no chromium binary found" >&2; exit 1; }

CHROME_ARGS=(
  --kiosk
  --noerrdialogs
  --disable-infobars
  --no-first-run
  --disable-session-crashed-bubble
  --disable-features=Translate
  --ozone-platform=wayland
  --user-data-dir="$PROFILE"
)
[ -n "$KIOSK_ZOOM" ] && CHROME_ARGS+=("--force-device-scale-factor=$KIOSK_ZOOM")
CHROME_ARGS+=("$KIOSK_URL")

# Prefer cage (a single-application kiosk compositor); fall back to labwc.
if command -v cage >/dev/null 2>&1; then
  HIDE=()
  [ "$KIOSK_HIDE_CURSOR" = "true" ] && HIDE=(-d)
  exec cage "${HIDE[@]}" -- "$CHROME" "${CHROME_ARGS[@]}"
elif command -v labwc >/dev/null 2>&1; then
  AUTO="$HOME/.config/labwc"
  mkdir -p "$AUTO"
  {
    printf '%s' "$CHROME"
    for a in "${CHROME_ARGS[@]}"; do printf ' %q' "$a"; done
    printf ' &\n'
  } > "$AUTO/autostart"
  chmod 0755 "$AUTO/autostart"
  exec labwc
else
  echo "no supported wayland compositor (cage/labwc) found" >&2
  exit 1
fi
KIOSK
chmod 0755 "$INSTALL_DIR/libexec/obacht-kiosk-session"

# S5: privileged self-update wrapper. Same trust model as
# obacht-power-toggle: a fixed-content shell script at a pinned path,
# allowed via sudoers. Lets the obacht user (and through it, the
# webapp via ssh-gateway -> obachtctl) re-run this very installer to
# upgrade the agent in place.
echo "==> writing /usr/local/sbin/obacht-self-update"
# Write the wrapper to a temp file and rename it into place. During a
# self-update this install.sh is run BY the old wrapper: rewriting the file in
# place would make the still-running bash continue reading the new content at
# its old offset (seen on v0.7.0 -> v0.7.1: syntax error after a successful
# install). rename() gives the new wrapper a new inode, so the old process
# reads its own file to the end.
wrapper_tmp="/usr/local/sbin/.obacht-self-update.new.$$"
cat > "$wrapper_tmp" <<'SELF'
#!/usr/bin/env bash
# Managed by obacht-agent install.sh - fixed content.
#
#   obacht-self-update <latest|vX.Y.Z> [--auto]
#
# The daemon calls it as `sudo -n /usr/local/sbin/obacht-self-update vX.Y.Z
# --auto`; a manual update (obachtctl system update-agent) leaves out --auto.
#
# Trust anchor: this file is fixed content on the device (pinned by sudoers),
# not re-downloaded. The freshly-downloaded release index and install.sh are
# verified against the EMBEDDED offline release key by the CURRENTLY installed
# (trusted) agent binary BEFORE anything is executed. Without this, a
# compromised release publisher could ship an install.sh that simply skips the
# tarball check. Fail closed: a missing, rejected or unverifiable signature
# aborts the update.
#
# Nothing here is configurable from outside: every path and URL below is
# fixed. sudo resets the environment; the only env this script reads is
# OBACHT_SU_DETACHED and OBACHT_SU_TOKEN (set by its own systemd-run
# re-exec) and the root-only downgrade override OBACHT_SU_ALLOW_DOWNGRADE
# (see below).
#
# Result: one journal file per run in /var/lib/obacht/update-journal/, read
# (and deleted) by the agent. Exit 0 for installed / up_to_date, 1 otherwise.
set -euo pipefail
umask 022
PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
export PATH

SELF_PATH=/usr/local/sbin/obacht-self-update
INSTALL_DIR=/opt/obacht-agent
PREV_DIR=/opt/obacht-agent/.prev
JOURNAL_DIR=/var/lib/obacht/update-journal
AGENT_SOCKET=/run/obacht/agent-v2.sock
RELEASES=https://github.com/obacht-dev/obacht-agent/releases
SERVICE=obacht-agent.service
SU_UNIT=obacht-self-update
# Root-only (/run is not writable by obacht): the detached run writes its
# token here so the caller can tell "my unit ran" from "the unit name was
# taken by another run" when systemd-run fails.
SU_STARTED=/run/obacht-self-update.started
# Upper bound for one detached run. A stalled download must not hold the
# unit name (the lock) forever. Below the daemon's 30 min no_result timeout,
# so the run's own journal (rollback included) lands first.
SU_MAX_SEC=1500
HEALTH_TIMEOUT=120
HEALTH_STABLE=20
HEALTH_POLL=2
HEALTH_CALL_TIMEOUT=5

installed_agent="$INSTALL_DIR/obacht-agent"
# Marker files, written by install.sh right after it installs a binary that
# implements the subcommand. Their presence <=> the installed binary supports
# it. Agents <= v0.4.0 lack `verify-release` and agents < v0.8.0 lack
# `verify-release-index` / `version`: they treat the word as an unknown
# positional, fall through to flag.Parse and START THE DAEMON, which would
# hang the update. Never call a subcommand without its marker.
VERIFY_MARKER="$INSTALL_DIR/.verify-release-supported"
INDEX_MARKER="$INSTALL_DIR/.verify-release-index-supported"

started_at="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
journal_id="$(date -u +%Y%m%dT%H%M%SZ)-$$"
trigger="manual"
j_from=""
j_to=""
outcome=""
error_code=""
journal_done=0
phase="pre"   # pre | legacy | replacing (install.sh started) | done
work=""

log() { echo "==> obacht-self-update: $*"; }
err() { echo "obacht-self-update: $*" >&2; }

# clean: keep only version-ish characters, so nothing from a command's output
# can break the journal JSON (no raw command output in the journal).
clean() { printf '%s' "${1:-}" | LC_ALL=C tr -cd 'A-Za-z0-9._+-' | cut -c1-32; }

# as_obacht <cmd...>: run a command as the unprivileged obacht user (uid,
# gid and no supplementary groups).
as_obacht() {
  local uid gid
  uid="$(id -u obacht 2>/dev/null)" || return 1
  gid="$(id -g obacht 2>/dev/null)" || return 1
  case "$uid:$gid" in *[!0-9:]*|:*|*:|0:*) return 1 ;; esac
  if command -v setpriv >/dev/null 2>&1; then
    setpriv --reuid="$uid" --regid="$gid" --clear-groups -- "$@"
  elif command -v runuser >/dev/null 2>&1; then
    runuser -u obacht -- "$@"
  else
    return 1
  fi
}

# write_journal: atomic (tmp + rename), obacht:obacht 0640. The journal dir
# lives in /var/lib/obacht, which the obacht user owns, so root must not
# create, chown, chmod or rename anything there: obacht could swap a path
# for a symlink between a check and the action. The file is written AS
# obacht instead (content on stdin), so a planted link only ever reaches
# what obacht could write anyway.
write_journal() {
  [ "$journal_done" = "1" ] && return 0
  journal_done=1
  local fin
  fin="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
  printf '{"schema":1,"id":"%s","component":"agent","trigger":"%s","from":"%s","to":"%s","outcome":"%s","error_code":"%s","started_at":"%s","finished_at":"%s"}\n' \
      "$journal_id" "$trigger" "$(clean "$j_from")" "$(clean "$j_to")" "$outcome" "$error_code" "$started_at" "$fin" \
    | as_obacht /bin/sh -c '
umask 027
mkdir -p "$1" || exit 1
t="$(mktemp "$1/.journal.XXXXXX")" || exit 1
if cat > "$t" && chmod 0640 "$t" && mv -f "$t" "$1/$2"; then exit 0; fi
rm -f "$t"
exit 1' obacht-self-update-journal "$JOURNAL_DIR" "$journal_id.json" \
    || err "WARN: cannot write the journal"
}

# finish <outcome> [error_code]: write the journal and exit.
finish() {
  outcome="$1"
  error_code="${2:-}"
  phase="done"
  write_journal
  case "$outcome" in
    installed|up_to_date) log "result: $outcome"; exit 0 ;;
    *) err "result: $outcome ${error_code}"; exit 1 ;;
  esac
}

# restore_prev: put the binaries and marker files from .prev back. A marker
# that did not exist before the update is removed, so the markers keep
# matching the restored binary. The agent DB is NOT restored (agent
# migrations are additive: an older binary keeps working on a newer DB).
restore_prev() {
  local b m name
  [ -f "$PREV_DIR/obacht-agent" ] || return 1
  for b in obacht-agent obachtctl; do
    if [ -f "$PREV_DIR/$b" ]; then
      cp -p "$PREV_DIR/$b" "$INSTALL_DIR/.$b.rollback" || return 1
      mv -f "$INSTALL_DIR/.$b.rollback" "$INSTALL_DIR/$b" || return 1
    fi
  done
  for m in "$INSTALL_DIR"/.verify-release-*; do
    [ -e "$m" ] || continue
    name="${m##*/}"
    [ -f "$PREV_DIR/$name" ] || rm -f "$m" || return 1
  done
  for m in "$PREV_DIR"/.verify-release-*; do
    [ -f "$m" ] || continue
    cp -p "$m" "$INSTALL_DIR/" || return 1
  done
  return 0
}

# rollback <error_code>: only after install.sh started replacing binaries.
rollback() {
  err "update failed ($1) - rolling back to the previous binaries"
  if restore_prev && systemctl restart "$SERVICE"; then
    finish rolled_back "$1"
  fi
  finish rollback_failed rollback_failed
}

on_exit() {
  local rc=$?
  set +e
  if [ "$journal_done" != "1" ]; then
    # Unexpected exit (set -e, signal). Never leave a half-replaced agent.
    if [ "$phase" = "replacing" ]; then
      err "unexpected exit during the update - rolling back"
      if restore_prev && systemctl restart "$SERVICE"; then
        outcome="rolled_back"; error_code="install_failed"
      else
        outcome="rollback_failed"; error_code="rollback_failed"
      fi
    else
      outcome="failed"; error_code="${error_code:-install_failed}"
    fi
    write_journal
    rc=1
  fi
  [ -n "$work" ] && rm -rf "$work"
  exit "$rc"
}
trap on_exit EXIT
trap 'exit 1' TERM INT HUP

# fetch <url> <out>: 0 ok, 22 = HTTP error (404 etc.), anything else = network.
# Bounded: a peer that accepts the connection and then sends nothing must
# not hang the run (and with it the unit-name lock).
fetch() {
  local rc=0
  curl -fsSL --proto '=https' --retry 2 --connect-timeout 20 --max-time 120 -o "$2" "$1" || rc=$?
  return "$rc"
}

# run_to <seconds> <cmd...>: bound a command's runtime when coreutils
# timeout exists.
run_to() {
  local s="$1"
  shift
  if command -v timeout >/dev/null 2>&1; then timeout "$s" "$@"; else "$@"; fi
}

# ---- 1. arguments --------------------------------------------------------
ver="latest"
if [ $# -ge 1 ]; then ver="$1"; fi
args_ok=1
if [ $# -gt 2 ]; then args_ok=0; fi
if [ $# -eq 2 ]; then
  if [ "$2" = "--auto" ]; then trigger="auto"; else args_ok=0; fi
fi
ver_re='^v[0-9]{1,9}\.[0-9]{1,9}\.[0-9]{1,9}$'
if [ "$ver" != "latest" ] && ! [[ $ver =~ $ver_re ]]; then args_ok=0; fi
if [ "$args_ok" != "1" ]; then
  err "invalid arguments (usage: obacht-self-update <latest|vX.Y.Z> [--auto])"
  finish failed invalid_version
fi
if [ "$ver" != "latest" ]; then j_to="${ver#v}"; fi

# Downgrade override: only for a human running this as root, including from
# a `sudo -i` / `sudo -s` root shell (which keeps SUDO_USER of the admin).
# The obacht user's sudoers rule has no SETENV, so env_reset strips the
# variable for the daemon and obachtctl; the SUDO_USER check is a second
# line against exactly that caller. Never for --auto.
allow_downgrade=0
if [ "${OBACHT_SU_ALLOW_DOWNGRADE:-0}" = "1" ]; then
  if [ "$trigger" = "manual" ] && [ "$(id -u)" = "0" ] && [ "${SUDO_USER:-}" != "obacht" ]; then
    allow_downgrade=1
  else
    err "WARN: OBACHT_SU_ALLOW_DOWNGRADE=1 ignored (only for a manual run by root, never via the obacht user or --auto)"
  fi
fi

# ---- 2. detach -----------------------------------------------------------
# When the daemon starts us we live in its cgroup, and the
# `systemctl restart obacht-agent` inside install.sh would kill us halfway.
# Re-exec in our own transient unit. The fixed unit name is the lock.
if [ "${OBACHT_SU_DETACHED:-0}" != "1" ] && command -v systemd-run >/dev/null 2>&1; then
  su_state="$(systemctl show -p ActiveState "$SU_UNIT.service" 2>/dev/null || true)"
  su_state="${su_state#ActiveState=}"
  case "$su_state" in
    active|activating|deactivating|reloading|refreshing)
      err "another self-update is running"
      j_to=""   # not an attempt at this version
      finish failed busy ;;
    failed) systemctl reset-failed "$SU_UNIT.service" >/dev/null 2>&1 || true ;;
  esac
  set -- "$ver"
  if [ "$trigger" = "auto" ]; then set -- "$ver" --auto; fi
  su_token="$journal_id"
  su_env=(--setenv=OBACHT_SU_DETACHED=1 "--setenv=OBACHT_SU_TOKEN=$su_token")
  if [ "$allow_downgrade" = "1" ]; then su_env+=(--setenv=OBACHT_SU_ALLOW_DOWNGRADE=1); fi
  journal_done=1   # the detached run writes the journal
  set +e
  systemd-run --quiet --unit="$SU_UNIT" --collect --wait --pipe \
    "--property=RuntimeMaxSec=$SU_MAX_SEC" "${su_env[@]}" "$SELF_PATH" "$@"
  su_rc=$?
  set -e
  # The state check above and systemd-run are not atomic: a run that
  # started in between takes the unit name and ours never runs. Only the
  # detached run writes our token, so without it nothing wrote a journal
  # for this call yet.
  if [ "$su_rc" -ne 0 ] && [ "$(cat "$SU_STARTED" 2>/dev/null || true)" != "$su_token" ]; then
    journal_done=0
    su_state="$(systemctl show -p ActiveState "$SU_UNIT.service" 2>/dev/null || true)"
    case "${su_state#ActiveState=}" in
      active|activating|deactivating|reloading|refreshing)
        err "another self-update is running"
        j_to=""
        finish failed busy ;;
    esac
    err "could not start the detached update (systemd-run exit $su_rc)"
    finish failed install_failed
  fi
  exit "$su_rc"
fi

if [ "${OBACHT_SU_DETACHED:-0}" = "1" ]; then
  # Tell the caller this run started (see SU_STARTED). Root-only path.
  su_token="$(clean "${OBACHT_SU_TOKEN:-}")"
  if [ -n "$su_token" ]; then
    { printf '%s\n' "$su_token" > "$SU_STARTED.$$" && mv -f "$SU_STARTED.$$" "$SU_STARTED"; } 2>/dev/null || true
  fi
  # Our stdout/stderr are the caller's (systemd-run --pipe). The daemon that
  # started us dies on the restart; writing to its dead pipe would SIGPIPE us
  # halfway through. Relay output through a reader that ignores write errors
  # and also copies every line to the journal. The relay also ignores the
  # stop signals: when the unit is stopped (RuntimeMaxSec) every process in
  # it gets SIGTERM, and the rollback that follows still writes output.
  exec 3>&1
  exec > >(
    trap '' PIPE TERM INT HUP
    while IFS= read -r line || [ -n "$line" ]; do
      printf '%s\n' "$line" >&3 2>/dev/null || true
      logger -t obacht-self-update -- "$line" >/dev/null 2>&1 || true
    done
  ) 2>&1
fi

work="$(mktemp -d)"

# ---- legacy path (installed binary predates the release index) ----------
if ! { [ -x "$installed_agent" ] && [ -f "$INDEX_MARKER" ]; }; then
  phase="legacy"
  # Only strictly newer versions may be installed automatically, and only the
  # index can tell. A daemon that sends --auto always has the marker.
  if [ "$trigger" = "auto" ]; then
    err "--auto needs an agent that can verify the release index"
    finish failed index_missing
  fi
  if [ "$ver" = "latest" ]; then
    base="$RELEASES/latest/download"
  else
    base="$RELEASES/download/${ver}"
  fi
  url="$base/install.sh"
  log "fetching $url"
  fetch "$url" "$work/install.sh" || finish failed download_failed
  # 0 verified / 1 REJECTED / 2 cannot verify: only 0 lets install.sh run.
  if [ -x "$installed_agent" ] && [ -f "$VERIFY_MARKER" ]; then
    if ! fetch "$url.minisig" "$work/install.sh.minisig" 2>/dev/null; then
      err "FATAL: no install.sh.minisig - aborting self-update of an unsigned release"
      finish failed signature_rejected
    fi
    set +e
    "$installed_agent" verify-release --file "$work/install.sh" --sig "$work/install.sh.minisig"
    vr=$?
    set -e
    case "$vr" in
      0) log "install.sh signature OK" ;;
      1) err "FATAL: install.sh signature REJECTED - aborting self-update"; finish failed signature_rejected ;;
      *) err "FATAL: could not verify install.sh signature (exit $vr) - aborting self-update"; finish failed signature_rejected ;;
    esac
  else
    err "WARN: installed agent predates signed releases; install.sh not verified"
  fi
  chmod +x "$work/install.sh"
  set +e
  OBACHT_AGENT_VERSION="$ver" bash "$work/install.sh" --self-update
  irc=$?
  set -e
  if [ "$irc" -eq 0 ]; then finish installed; fi
  finish failed install_failed
fi

# ---- 3. release index ----------------------------------------------------
j_from="$("$installed_agent" version 2>/dev/null || true)"
if [ "$ver" = "latest" ]; then
  ibase="$RELEASES/latest/download"
else
  ibase="$RELEASES/download/${ver}"
fi
log "fetching $ibase/release.json"
for f in release.json release.json.minisig; do
  rc=0
  fetch "$ibase/$f" "$work/$f" || rc=$?
  case "$rc" in
    0) ;;
    22) err "FATAL: $f missing from the release - refusing to update"; finish failed index_missing ;;
    *) err "download of $f failed (curl exit $rc)"; finish failed download_failed ;;
  esac
done

# index_single <regex>: the single match of a key/value in the index (after
# whitespace is stripped), or fail. Only used by the downgrade override, on
# an index the installed binary has accepted.
index_single() {
  local m
  m="$(LC_ALL=C tr -d ' \t\r\n' < "$work/release.json" | grep -o "$1" || true)"
  [ -n "$m" ] && [ "$(printf '%s\n' "$m" | grep -c .)" = "1" ] || return 1
  printf '%s' "$m"
}

# The version comes from the installed binary, which parses the verified
# index as JSON: a pinned tag is checked with --expect-version, `latest` is
# resolved with --print-version (first stdout line on exit 0, 3 and 4).
target=""
if [ "$ver" != "latest" ]; then target="${ver#v}"; fi
vri=(verify-release-index --file "$work/release.json" --sig "$work/release.json.minisig" --asset install.sh)
if [ -n "$target" ]; then
  vri+=(--expect-version "$target")
else
  vri+=(--print-version)
fi
if [ "$trigger" = "manual" ]; then vri+=(--allow-same); fi
set +e
vri_out="$("$installed_agent" "${vri[@]}")"
vr=$?
set -e
inst_sha="$vri_out"
if [ -z "$target" ]; then
  case "$vr" in
    0|3|4)
      target="$(printf '%s\n' "$vri_out" | sed -n 1p)"
      inst_sha="$(printf '%s\n' "$vri_out" | sed -n '2,$p')"
      ver_ok='^[0-9]{1,9}\.[0-9]{1,9}\.[0-9]{1,9}$'
      if ! [[ $target =~ $ver_ok ]]; then
        target=""
        err "FATAL: cannot read the version of the release index"
        finish failed signature_rejected
      fi ;;
  esac
fi
j_to="$target"
tag="v$target"
case "$vr" in
  0) log "release index for $tag OK" ;;
  3|4)
    if [ "$allow_downgrade" = "1" ]; then
      # Exit 3/4 come after the signature, index, version and asset checks,
      # so the index is genuine; only the "newer" rule is overridden.
      err "WARN: OBACHT_SU_ALLOW_DOWNGRADE=1 - installing $tag without the newer-version check"
      m="$(index_single '"install\.sh":"sha256:[0-9a-f]\{64\}"')" || finish failed signature_rejected
      inst_sha="${m##*sha256:}"
      inst_sha="${inst_sha%\"}"
    elif [ "$vr" = "3" ]; then
      log "$tag is not newer than the installed agent"
      finish up_to_date
    else
      err "installed agent version is not comparable - not updating"
      finish failed not_newer
    fi ;;
  *) err "FATAL: release index rejected (exit $vr) - refusing to update"; finish failed signature_rejected ;;
esac
case "$inst_sha" in
  *[!0-9a-f]*|'') finish failed signature_rejected ;;
esac
[ "${#inst_sha}" -eq 64 ] || finish failed signature_rejected

# ---- 4. install.sh: index hash AND its own signature ---------------------
url="$RELEASES/download/$tag/install.sh"
log "fetching $url"
fetch "$url" "$work/install.sh" || finish failed download_failed
got_sha="$(sha256sum "$work/install.sh" | cut -d' ' -f1)"
if [ "$got_sha" != "$inst_sha" ]; then
  err "FATAL: install.sh does not match the release index - refusing to update"
  finish failed hash_mismatch
fi
rc=0
fetch "$url.minisig" "$work/install.sh.minisig" || rc=$?
case "$rc" in
  0) ;;
  22) err "FATAL: no install.sh.minisig - refusing to update"; finish failed signature_rejected ;;
  *) finish failed download_failed ;;
esac
set +e
"$installed_agent" verify-release --file "$work/install.sh" --sig "$work/install.sh.minisig"
vr=$?
set -e
if [ "$vr" -ne 0 ]; then
  err "FATAL: install.sh signature not accepted (exit $vr) - refusing to update"
  finish failed signature_rejected
fi
log "install.sh signature OK"

# ---- 5. backup -----------------------------------------------------------
rm -rf "$PREV_DIR"
mkdir -m 0700 "$PREV_DIR" || finish failed install_failed
cp -p "$installed_agent" "$PREV_DIR/obacht-agent" || finish failed install_failed
if [ -f "$INSTALL_DIR/obachtctl" ]; then
  cp -p "$INSTALL_DIR/obachtctl" "$PREV_DIR/obachtctl" || finish failed install_failed
fi
for m in "$INSTALL_DIR"/.verify-release-*; do
  [ -f "$m" ] || continue
  cp -p "$m" "$PREV_DIR/" || finish failed install_failed
done

# ---- 6. install ----------------------------------------------------------
phase="replacing"
chmod +x "$work/install.sh"
set +e
OBACHT_AGENT_VERSION="$tag" OBACHT_RELEASE_INDEX="$work/release.json" OBACHT_SU_HEALTH=wrapper \
  bash "$work/install.sh" --self-update
irc=$?
set -e
if [ "$irc" -ne 0 ]; then
  if cmp -s "$installed_agent" "$PREV_DIR/obacht-agent"; then
    phase="pre"
    finish failed install_failed
  fi
  rollback install_failed
fi

# ---- 7. health (no WS/API dependency: an API outage must never roll back) -
status_ok() {
  local out v
  out="$(run_to "$HEALTH_CALL_TIMEOUT" "$INSTALL_DIR/obachtctl" --socket="$AGENT_SOCKET" system status 2>/dev/null)" || return 1
  v="$(printf '%s' "$out" | LC_ALL=C tr -d ' \t\r\n' | grep -o '"agent_version":"[^"]*"' | head -1 || true)"
  v="${v#\"agent_version\":\"}"
  v="${v%\"}"
  [ "$(clean "${v#v}")" = "$target" ]
}
main_pid() {
  local p
  p="$(systemctl show -p MainPID "$SERVICE" 2>/dev/null || true)"
  printf '%s' "${p#MainPID=}"
}
# HEALTH_TIMEOUT is wall-clock time (SECONDS), not a count of polls: a new
# agent whose socket accepts and then hangs costs HEALTH_CALL_TIMEOUT per
# call and must not stretch the 120 s budget (and the busy lock) to many
# minutes. The poll count stays as a second bound.
healthy() {
  local i=0 n ok=0 pid s=0 deadline
  n=$((HEALTH_TIMEOUT / HEALTH_POLL))
  deadline=$((SECONDS + HEALTH_TIMEOUT))
  while [ "$i" -lt "$n" ] && [ "$SECONDS" -lt "$deadline" ]; do
    sleep "$HEALTH_POLL"
    i=$((i + 1))
    systemctl is-active --quiet "$SERVICE" || continue
    [ "$(clean "$(run_to "$HEALTH_CALL_TIMEOUT" "$installed_agent" version 2>/dev/null || true)")" = "$target" ] || continue
    status_ok || continue
    ok=1
    break
  done
  [ "$ok" = "1" ] || return 1
  pid="$(main_pid)"
  case "$pid" in ''|0|*[!0-9]*) return 1 ;; esac
  # Must stay up (same process, no restart loop) for HEALTH_STABLE seconds.
  while [ "$s" -lt "$HEALTH_STABLE" ]; do
    sleep "$HEALTH_POLL"
    s=$((s + HEALTH_POLL))
    systemctl is-active --quiet "$SERVICE" || return 1
    [ "$(main_pid)" = "$pid" ] || return 1
  done
  status_ok
}
log "waiting for the agent to come up on $tag"
if healthy; then
  phase="done"
  finish installed
fi
rollback health_failed
SELF
chmod 0755 "$wrapper_tmp"
mv -f "$wrapper_tmp" /usr/local/sbin/obacht-self-update

# ---------------------------------------------------------------------------
# S5: create the unprivileged `obacht` user that the agent runs as.
#
# Why: if the agent itself is compromised (the most likely surface - it
# talks to the network and runs untrusted manifest configs), we want
# the blast radius to be the docker daemon and a tightly-scoped
# sudoers entry, NOT free root on the host.
#
# The user is added with --no-create-home (we use $STATE_DIR instead)
# and slotted into the docker group so it can run containers, plus
# systemd-journal so journalctl works for diagnostics.
# ---------------------------------------------------------------------------
if ! id -u obacht >/dev/null 2>&1; then
  echo "==> creating unprivileged user 'obacht'"
  useradd --system --no-create-home --shell /usr/sbin/nologin \
          --home-dir "$STATE_DIR" obacht
fi
# Idempotent group adds (errors-on-already-member, hence the || true).
usermod -a -G docker obacht || true
if getent group systemd-journal >/dev/null 2>&1; then
  usermod -a -G systemd-journal obacht || true
fi
# v2.8 system-runtime (managed services) working dirs.
#
# Split by who needs to read them:
#   staging (/var/lib/obacht/system/staging) -- agent writes generated units;
#     only the root helper reads them, so it stays in the agent-private 0750
#     tree.
#   bin (/opt/obacht/system/bin), svc (/opt/obacht/svc), config (/etc/obacht/svc)
#     -- the managed-service workload runs as a transient systemd DynamicUser
#     that is NOT the obacht user nor in its group, so it must be able to
#     TRAVERSE these paths to exec its binary and read its config. They live
#     under world-traversable roots (/opt, /etc), NOT under the 0750
#     /var/lib/obacht (which holds secrets.db). The dirs are obacht-owned so
#     the unprivileged agent can still write into them; 0755 lets the
#     DynamicUser traverse (files themselves are the access gate).
mkdir -p "$STATE_DIR/system/staging"
mkdir -p /opt/obacht/system/bin /opt/obacht/svc "$CONFIG_DIR/svc"
# Update journal: the self-update wrapper drops one result file per run
# here (written as obacht); the agent reads and deletes them
# (obacht:obacht 0750). $STATE_DIR belongs to obacht, so root never chmods
# or chowns this path directly (a chmod would follow a symlink swapped in
# after any check): the mode is set at creation, an existing dir keeps its
# mode (mkdir -p), and chown -R does not follow symlinks.
if [ -L "$STATE_DIR/update-journal" ]; then rm -f "$STATE_DIR/update-journal"; fi
mkdir -p -m 0750 "$STATE_DIR/update-journal"
chown -R obacht:obacht "$STATE_DIR" "$RUNTIME_DIR"
chown obacht:obacht "$CONFIG_DIR"
# /opt/obacht and its subtree world-traversable + obacht-owned.
chmod 0755 /opt/obacht /opt/obacht/system /opt/obacht/system/bin /opt/obacht/svc
chown -R obacht:obacht /opt/obacht
# /etc/obacht must stay world-traversable so the DynamicUser can reach its
# instance config under /etc/obacht/svc/<id>/.
chmod 0755 "$CONFIG_DIR" "$CONFIG_DIR/svc"
chown obacht:obacht "$CONFIG_DIR/svc"
# S6.5: the unix-domain socket /run/obacht/agent-v2.sock is mode 0660
# (obacht:obacht), which is correct for the daemon but means obachtctl
# invocations over SSH must run as a user that is in the `obacht`
# group. The ssh-gateway connects as the operator's SSH login (e.g.
# `pi`), so we add SUDO_USER to the obacht group on every install.
# Idempotent: usermod -a -G is a no-op when already a member.
# Override via OBACHT_SSH_USER env, falling back to SUDO_USER, falling
# back to nothing (user added pi manually).
ssh_user="${OBACHT_SSH_USER:-${SUDO_USER:-}}"
if [ -n "$ssh_user" ] && [ "$ssh_user" != "root" ] && id -u "$ssh_user" >/dev/null 2>&1; then
  echo "==> adding $ssh_user to obacht group (for obachtctl IPC over SSH)"
  usermod -a -G obacht "$ssh_user" || true
fi
# S1/S5: audit log lives under /var/log/obacht. Owned by obacht so the
# unprivileged agent can append; group `adm` (when present) lets ops
# read the log without sudo, mirroring journald conventions.
log_group="obacht"
if getent group adm >/dev/null 2>&1; then log_group="adm"; fi
chown -R "obacht:$log_group" /var/log/obacht
chmod 0750 /var/log/obacht

# ---------------------------------------------------------------------------
# C3 (PLAN-DEVICE-RESPONSIVENESS): cap parallel image-layer downloads so a
# large template pull does not starve sshd/the agent on SD-card devices.
# FRESH INSTALLS ONLY and only when the host has no daemon.json at all -
# existing devices are never reconfigured remotely (self-update skips this
# block entirely), and a hand-crafted daemon.json is never overwritten.
# ---------------------------------------------------------------------------
if [ "${SELF_UPDATE:-0}" != "1" ] && [ ! -f /etc/docker/daemon.json ]; then
  echo "==> writing /etc/docker/daemon.json (max-concurrent-downloads: 2)"
  mkdir -p /etc/docker
  printf '{\n  "max-concurrent-downloads": 2\n}\n' > /etc/docker/daemon.json
  # Fresh device: restarting dockerd is safe (no user containers yet).
  systemctl restart docker || echo "WARN: docker restart failed; setting applies on next docker restart"
fi

# ---------------------------------------------------------------------------
# S5.4: scrub the v1 NOPASSWD:ALL sudoers fragment if it's still around.
# v1 (Python agent) installed `/etc/sudoers.d/obacht` with full passwordless
# root - exactly the blast radius v2 is designed to remove. We drop it on
# every v2 install so a Pi that gets re-bootstrapped is immediately back to
# restricted-by-default, even if the operator forgets to wipe /etc.
# ---------------------------------------------------------------------------
if [ -f /etc/sudoers.d/obacht ]; then
  echo "==> removing legacy /etc/sudoers.d/obacht (v1 NOPASSWD:ALL)"
  rm -f /etc/sudoers.d/obacht
fi
# Same for the older Power Mode fragment - obacht-power-toggle is the
# canonical writer now; if it's there from a previous v2 run it gets
# rewritten by `obachtctl system unlock-power`. Removing it here means
# fresh installs always start LOCKED.
if [ -f /etc/sudoers.d/obacht-power ]; then
  echo "==> removing /etc/sudoers.d/obacht-power (start locked)"
  rm -f /etc/sudoers.d/obacht-power
fi

# ---------------------------------------------------------------------------
# S5: bootstrap sudoers fragment. The ONLY thing the obacht user is
# allowed to run as root is /usr/local/sbin/obacht-power-toggle, with
# its two fixed argv values. Power-level templates can only run after
# the operator deliberately enables Power Mode - see PLAN-AGENT-V2 S5.
# ---------------------------------------------------------------------------
if [ -x /usr/local/sbin/obacht-power-toggle ]; then
  echo "==> writing /etc/sudoers.d/obacht-bootstrap"
  tmp_sudoers="$(mktemp)"
  cat > "$tmp_sudoers" <<'SUDO'
# Managed by obacht-agent install.sh. Do not edit by hand.
# Phase S5: lets the unprivileged `obacht` user flip Power Mode on/off
# via a fixed-content helper (see /usr/local/sbin/obacht-power-toggle).
# This is the ONLY sudoers grant the agent gets at install time.
obacht ALL=(root) NOPASSWD: /usr/local/sbin/obacht-power-toggle enable
obacht ALL=(root) NOPASSWD: /usr/local/sbin/obacht-power-toggle disable
# Phase F3: lets the same user trigger an in-place upgrade by re-running
# install.sh. The helper accepts a version tag (or "latest") plus an
# optional --auto and downloads + verifies the release index and
# install.sh from the pinned GitHub release URL. The sudoers wildcard is
# narrowed by the strict argv check inside the helper itself.
obacht ALL=(root) NOPASSWD: /usr/local/sbin/obacht-self-update *
SUDO
  chmod 0440 "$tmp_sudoers"
  if command -v visudo >/dev/null 2>&1; then
    visudo -c -f "$tmp_sudoers" >/dev/null
  fi
  mv "$tmp_sudoers" /etc/sudoers.d/obacht-bootstrap
fi


echo "==> writing $CONFIG_FILE"
# umask in a subshell so we don't leave the rest of the install with 0077
# (the systemd unit, sudoers fragment etc. would otherwise come out 0600
# instead of the intended 0644/0440).
( umask 077
cat > "$CONFIG_FILE" <<YAML
# Managed by obacht-agent install.sh - overwritten on re-install.
server:
  url: $API_URL
  deviceId: $DEVICE_ID
  # The bootstrap exchanges this one-time install-token for a long-lived
  # device JWT on first connect; the agent persists the JWT back into this
  # file, replacing the install token.
  authToken: $TOKEN
registry:
  url: $REGISTRY_URL
paths:
  stateDb: $STATE_DIR/agent-v2.db
  socket: $RUNTIME_DIR/agent-v2.sock
  caddyData: $STATE_DIR/caddy/data
  caddyConfig: $STATE_DIR/caddy/config
YAML
)
chmod 0600 "$CONFIG_FILE"
# S5: bootstrap exchange rewrites this file (token -> JWT), so the
# unprivileged agent must own it. CONFIG_DIR ownership was set above.
chown obacht:obacht "$CONFIG_FILE"

# Signed mutations (PLAN-PI-SIGNED-MUTATIONS A3): pin the user's signing
# pubkey BEFORE the agent first starts, so the device advertises the
# signed-mutation capability from its very first agent:register. Same
# TOFU trust level as the authorized_keys line the platform install
# script provisions - it is the same key.
if [ -n "$USER_SIGNING_PUBKEY" ]; then
  case "$USER_SIGNING_PUBKEY" in
    ssh-ed25519\ *)
      echo "==> pinning user signing key for signed mutations"
      install -d -m 0700 -o obacht -g obacht "$STATE_DIR/user-keys.d"
      ( umask 077; printf '%s\n' "$USER_SIGNING_PUBKEY" > "$STATE_DIR/user-keys.d/default.pub" )
      chown obacht:obacht "$STATE_DIR/user-keys.d/default.pub"
      ;;
    *)
      echo "WARN: --user-pubkey is not an ssh-ed25519 line, skipping pin" >&2
      ;;
  esac
fi

echo "==> installing systemd unit"
cat > "$SERVICE_FILE" <<UNIT
[Unit]
Description=Obacht Pi Agent v2
After=network-online.target docker.service
Wants=network-online.target docker.service

[Service]
Type=simple
# S5: drop privileges. The agent does not need root for its core job
# (Docker via group membership, Caddy as a child process binding
# unprivileged ports first then handed elevated caps via systemd).
# The only privileged action - flipping Power Mode - goes through the
# obacht-power-toggle binary via the bootstrap sudoers entry.
User=obacht
Group=obacht
# Bind-mount dirs for templates are pre-created by the agent and must be
# writable by the container's runtime uid (often non-root, e.g. grafana=472)
# AND by the agent's own file-browser. The agent owns the dir but needs
# CAP_CHOWN to hand ownership to the container uid (and CAP_FOWNER to fix a
# pre-existing root-owned dir). This adds no real privilege: the agent is in
# the docker group and can already launch privileged containers.
AmbientCapabilities=CAP_CHOWN CAP_FOWNER
ExecStart=$INSTALL_DIR/obacht-agent -config $CONFIG_FILE
Restart=always
RestartSec=3
RuntimeDirectory=obacht
RuntimeDirectoryMode=0755
StateDirectory=obacht
StateDirectoryMode=0750

[Install]
WantedBy=multi-user.target
UNIT

systemctl daemon-reload
systemctl enable "$SERVICE_NAME"

if [ "$SKIP_START" = "1" ]; then
  echo "==> SKIP_START=1 set, not starting service"
  exit 0
fi

echo "==> starting $SERVICE_NAME"
systemctl restart "$SERVICE_NAME"

# A wrapper that does its own health check (and rollback) sets
# OBACHT_SU_HEALTH=wrapper. It must not depend on the WS connection: an API
# outage must never fail an update. Older wrappers do not set it and keep the
# wait below.
if [ "${SELF_UPDATE:-0}" = "1" ] && [ "${OBACHT_SU_HEALTH:-}" = "wrapper" ]; then
  echo "==> obacht-agent $RELEASE_TAG installed; health check is up to obacht-self-update"
  exit 0
fi

# Wait up to ~120s for the agent to come up + connect. Cold first boot on a
# slow SD card can take 30-60s just to JIT-init the Go runtime + open the
# WebSocket against the api, so the previous 30s budget was too tight on
# real hardware. Tolerate both JSON-structured (`"msg":"ws connected"`)
# and plain (`ws connected`) log lines so a logger format change doesn't
# silently turn this check into an exit-1.
echo "==> waiting for agent to come online (up to 120s)"
ok=0
for i in $(seq 1 60); do
  sleep 2
  if systemctl is-active --quiet "$SERVICE_NAME"; then
    # No `grep -q` here: with pipefail, grep leaving early makes journalctl
    # die of SIGPIPE on a chatty journal and the whole check reads as failed
    # although the agent is connected (seen on a Pi, v0.9.0). grep -c reads
    # all of its input.
    if [ "$(journalctl -u "$SERVICE_NAME" --since "180 seconds ago" --no-pager 2>/dev/null \
        | grep -cE '("msg":"ws connected"|ws connected)' || true)" -gt 0 ]; then
      ok=1
      break
    fi
  fi
done

if [ "$ok" -ne 1 ]; then
  echo "agent did not connect within 120s - last 40 log lines:" >&2
  journalctl -u "$SERVICE_NAME" --no-pager -n 40 >&2 || true
  echo "check 'journalctl -u $SERVICE_NAME -f' for ongoing retries" >&2
  exit 1
fi

echo "==> obacht-agent $RELEASE_TAG installed and connected"
