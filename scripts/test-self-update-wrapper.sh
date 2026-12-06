#!/usr/bin/env bash
# Tests the obacht-self-update wrapper that install.sh writes to devices.
#
# It extracts the wrapper body verbatim from install.sh into a temp copy and
# rewrites its fixed paths (/opt/obacht-agent, /var/lib, /run/obacht,
# /usr/local/sbin), its PATH line and its health timings with sed. The
# production wrapper has no knob for any of this: every path is a literal and
# it reads no env apart from its own re-exec flag and the root-only
# downgrade override.
#
# Stubs (in $work/bin, first on the rewritten PATH): curl serves files from
# $work/rel, systemd-run re-execs in place, systemctl/sleep/logger/id are
# fakes. The installed agent and obachtctl are shell stubs whose answers come
# from env vars per case. The downloaded install.sh is a stub that replaces
# the agent binary and records what it was given.
#
# Rules under test:
#   - on an agent that can verify, only a verified install.sh runs (security
#     audit 2026-10-22): missing, rejected or unverifiable signatures abort.
#   - with the release-index marker, the signed index decides: missing index
#     or signature fails closed, not newer = up_to_date, install.sh must
#     match the index hash, a failed health check rolls back to .prev.
#   - every run leaves exactly one journal file with the right outcome.
#
# Run: scripts/test-self-update-wrapper.sh   (no root, no network)
set -euo pipefail

here="$(cd "$(dirname "$0")/.." && pwd)"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

mkdir -p "$work/opt" "$work/bin" "$work/sbin" "$work/run" "$work/rel" \
         "$work/var/lib/obacht" "$work/log"

# 1. Extract the wrapper and redirect its fixed paths into $work.
awk "/<<'SELF'\$/{f=1;next} /^SELF\$/{f=0} f" "$here/install.sh" \
  | sed -e "s#^PATH=/usr/local/sbin:.*\$#PATH=\"$work/bin:/usr/bin:/bin:/usr/sbin:/sbin\"#" \
        -e "s#/opt/obacht-agent#$work/opt#g" \
        -e "s#/var/lib#$work/var/lib#g" \
        -e "s#/run/obacht#$work/run#g" \
        -e "s#/usr/local/sbin#$work/sbin#g" \
        -e "s#^HEALTH_TIMEOUT=.*#HEALTH_TIMEOUT=6#" \
        -e "s#^HEALTH_STABLE=.*#HEALTH_STABLE=4#" \
  > "$work/sbin/obacht-self-update"
chmod +x "$work/sbin/obacht-self-update"
W="$work/sbin/obacht-self-update"
grep -q 'verify-release-index' "$W" || { echo "could not extract wrapper"; exit 1; }
grep -q "^PATH=\"$work/bin" "$W" || { echo "could not rewrite the wrapper PATH"; exit 1; }
if grep -qE '(^|[^/A-Za-z0-9._-])/(opt/obacht-agent|usr/local/sbin|run/obacht|var/lib)' "$W"; then
  echo "wrapper still has an un-rewritten fixed path"; exit 1
fi

# 2. Stubs.
# curl: serves $WORK/rel/<path after /releases/>, 22 when the file is missing.
cat > "$work/bin/curl" <<'EOF'
#!/usr/bin/env bash
out=""; url=""
while [ $# -gt 0 ]; do
  case "$1" in
    -o) out="$2"; shift 2 ;;
    --proto|--retry|--connect-timeout|--max-time|--speed-limit|--speed-time) shift 2 ;;
    -*) shift ;;
    *) url="$1"; shift ;;
  esac
done
echo "$url" >> "$WORK/log/curl"
[ "${CURL_NET_FAIL:-0}" = "1" ] && exit 7
rel="${url#https://github.com/obacht-dev/obacht-agent/releases/}"
[ "$rel" != "$url" ] || exit 6
[ -f "$WORK/rel/$rel" ] || exit 22
cp "$WORK/rel/$rel" "$out"
EOF
# systemd-run: log argv, then run the command with the --setenv values.
# SU_RUN_EXISTS=1: another run took the unit name first (it is now active).
cat > "$work/bin/systemd-run" <<'EOF'
#!/usr/bin/env bash
echo "$*" >> "$WORK/log/systemd-run"
if [ "${SU_RUN_EXISTS:-0}" = "1" ]; then
  touch "$WORK/log/su-active"
  echo "Failed to start transient service unit: Unit obacht-self-update.service already exists." >&2
  exit 1
fi
envs=()
while [ $# -gt 0 ]; do
  case "$1" in --setenv=*) envs+=("${1#--setenv=}"); shift ;; -*) shift ;; *) break ;; esac
done
exec env "${envs[@]}" "$@"
EOF
# systemctl: service state from env; restarts are logged.
cat > "$work/bin/systemctl" <<'EOF'
#!/usr/bin/env bash
case "$1" in
  is-active) exit "${SVC_ACTIVE_RC:-0}" ;;
  show)
    case "$*" in
      *ActiveState*)
        if [ -f "$WORK/log/su-active" ]; then echo "ActiveState=active"; else echo "ActiveState=${SU_STATE:-inactive}"; fi ;;
      *MainPID*)
        if [ "${MAINPID_FLAP:-0}" = "1" ]; then
          n="$(cat "$WORK/log/mainpid" 2>/dev/null || echo 4000)"; n=$((n + 1)); echo "$n" > "$WORK/log/mainpid"
          echo "MainPID=$n"
        else
          echo "MainPID=4242"
        fi ;;
    esac ;;
  restart) echo "restart $2" >> "$WORK/log/systemctl"; exit "${RESTART_RC:-0}" ;;
  reset-failed) echo "reset-failed $2" >> "$WORK/log/systemctl" ;;
esac
exit 0
EOF
printf '#!/usr/bin/env bash\nexit 0\n' > "$work/bin/sleep"
printf '#!/usr/bin/env bash\nexit 0\n' > "$work/bin/logger"
# id: "-u" alone is the caller (FAKE_UID); "-u/-g <user>" resolves the
# obacht user.
cat > "$work/bin/id" <<'EOF'
#!/usr/bin/env bash
if [ $# -ge 2 ] && { [ "$1" = "-u" ] || [ "$1" = "-g" ]; }; then echo 1000; exit 0; fi
[ "$1" = "-u" ] && { echo "${FAKE_UID:-1000}"; exit 0; }
exec /usr/bin/id "$@"
EOF
# setpriv: logs its options and runs the command as the current user.
cat > "$work/bin/setpriv" <<'EOF'
#!/usr/bin/env bash
opts=()
while [ $# -gt 0 ]; do case "$1" in --) shift; break ;; -*) opts+=("$1"); shift ;; *) break ;; esac; done
echo "${opts[*]} $1" >> "$WORK/log/setpriv"
exec "$@"
EOF
chmod +x "$work/bin/"*

# make_agent <version> <path>: agent stub. verify-release exits $VR,
# verify-release-index exits $VRI and prints $IDX_SHA on 0 with --asset.
# Kept in a file so the install.sh stub can use it too.
cat > "$work/make_agent.sh" <<'MK'
make_agent() {
  cat > "$2" <<EOF
#!/usr/bin/env bash
case "\$1" in
  version) echo "$1"; exit 0 ;;
  verify-release) exit "\${VR:-0}" ;;
  verify-release-index)
    shift; echo "\$*" >> "\$WORK/log/vri"
    rc="\${VRI:-0}"; file=""; pv=0; asset=0
    while [ \$# -gt 0 ]; do
      case "\$1" in --file) file="\$2"; shift 2 ;; --asset) asset=1; shift 2 ;; --print-version) pv=1; shift ;; *) shift ;; esac
    done
    # --print-version: the index version first (exit 0, 3, 4), from
    # IDX_VER or else the first "version" key of the file.
    if [ "\$pv" = 1 ]; then
      case "\$rc" in 0|3|4)
        echo "\${IDX_VER:-\$(tr -d ' \n' < "\$file" | grep -o '"version":"[0-9.]*"' | head -1 | cut -d'"' -f4)}" ;;
      esac
    fi
    [ "\$rc" = 0 ] && [ "\$asset" = 1 ] && echo "\$IDX_SHA"
    exit "\$rc" ;;
esac
exit 0
EOF
  chmod +x "$2"
}
MK
. "$work/make_agent.sh"
# obachtctl stub: "system status" reports the installed agent's version.
cat > "$work/obachtctl.stub" <<'EOF'
#!/usr/bin/env bash
echo status >> "$WORK/log/obachtctl"
[ -n "${CTL_SLEEP:-}" ] && /bin/sleep "$CTL_SLEEP"
[ "${CTL_FAIL:-0}" = "1" ] && exit 1
v="$("$(dirname "$0")/obacht-agent" version)"
printf '{"agent_version": "%s", "uptime_s": 3}\n' "$v"
EOF
chmod +x "$work/obachtctl.stub"

# The downloaded install.sh: records its env, replaces the agent with
# $NEW_VER (default: the tag), exits $INSTALL_RC. INSTALL_NOREPLACE=1 fails
# before touching anything.
cat > "$work/install-stub.sh" <<'EOF'
#!/usr/bin/env bash
touch "$WORK/RAN"
{ echo "args=$*"; echo "version=${OBACHT_AGENT_VERSION:-}"; echo "health=${OBACHT_SU_HEALTH:-}"
  echo "index=${OBACHT_RELEASE_INDEX:-}"; [ -n "${OBACHT_RELEASE_INDEX:-}" ] && [ -f "$OBACHT_RELEASE_INDEX" ] && echo "index_present=1"
} > "$WORK/log/install-env"
[ "${INSTALL_NOREPLACE:-0}" = "1" ] && exit 1
v="${NEW_VER:-${OBACHT_AGENT_VERSION#v}}"
. "$WORK/make_agent.sh"
make_agent "$v" "$WORK/opt/obacht-agent.new" && mv -f "$WORK/opt/obacht-agent.new" "$WORK/opt/obacht-agent"
: > "$WORK/opt/.verify-release-supported"
: > "$WORK/opt/.verify-release-index-supported"
exit "${INSTALL_RC:-0}"
EOF
inst_sha="$(sha256sum "$work/install-stub.sh" 2>/dev/null | cut -d' ' -f1 || shasum -a 256 "$work/install-stub.sh" | cut -d' ' -f1)"

# publish <tag> [no-index] [no-index-sig] [no-sig] [nested-version]: put a
# release in $work/rel. nested-version adds a forward-compatible unknown
# top-level key that holds its own "version".
publish() {
  local tag="$1" d="$work/rel/download/$1" extra=""; shift
  rm -rf "$work/rel"; mkdir -p "$d" "$work/rel/latest/download"
  cp "$work/install-stub.sh" "$d/install.sh"
  echo sig > "$d/install.sh.minisig"
  case " $* " in *" nested-version "*) extra='  "compat": {"version": "9.9.9"},\n' ;; esac
  printf '{\n  "schema": 1,\n'"$extra"'  "version": "%s",\n  "assets": {\n    "install.sh": "sha256:%s"\n  },\n  "update": {"mode": "auto", "notes": "say \\"version\\":\\"0.0.1\\""}\n}\n' \
    "${tag#v}" "$inst_sha" > "$d/release.json"
  echo sig > "$d/release.json.minisig"
  local a
  for a in "$@"; do
    case "$a" in
      no-index) rm -f "$d/release.json" ;;
      no-index-sig) rm -f "$d/release.json.minisig" ;;
      no-sig) rm -f "$d/install.sh.minisig" ;;
    esac
  done
  cp "$d"/* "$work/rel/latest/download/" 2>/dev/null || true
}

# reset <installed-version> <marker: none|verify|index>
reset() {
  rm -rf "$work/opt" "$work/log" "$work/RAN" "$work/var/lib/obacht/update-journal" "$work/out"
  mkdir -p "$work/opt" "$work/log"
  make_agent "$1" "$work/opt/obacht-agent"
  cp "$work/obachtctl.stub" "$work/opt/obachtctl"
  case "$2" in
    verify) touch "$work/opt/.verify-release-supported" ;;
    index)  touch "$work/opt/.verify-release-supported" "$work/opt/.verify-release-index-supported" ;;
  esac
  cp "$work/opt/obacht-agent" "$work/agent.before"
}

fails=0
ok()   { echo "ok   - $1"; }
bad()  { echo "FAIL - $1"; fails=$((fails+1)); }
check() { if [ "$2" = "$3" ]; then ok "$1"; else bad "$1 (expected '$3', got '$2')"; fi; }

# run_w <args...>: runs the wrapper with the case env, sets $rc.
run_w() {
  set +e
  env PATH="$work/bin:$PATH" WORK="$work" "$@" >"$work/out" 2>&1
  rc=$?
  set -e
}
journal_file() { ls "$work/var/lib/obacht/update-journal/" 2>/dev/null | grep '\.json$' || true; }
jget() { # key -> value from the single journal file
  local f; f="$(journal_file)"
  [ "$(printf '%s\n' "$f" | grep -c .)" = 1 ] || { echo "<$(printf '%s\n' "$f" | grep -c .) journals>"; return; }
  tr -d '\n' < "$work/var/lib/obacht/update-journal/$f" | grep -o "\"$1\":\"[^\"]*\"" | sed 's/.*:"\(.*\)"/\1/'
}
ran() { if [ -f "$work/RAN" ]; then echo ran; else echo blocked; fi; }
# expect <name> <rc> <ran|blocked> <outcome> <error_code>
expect() {
  local got="rc=$rc $(ran) $(jget outcome)/$(jget error_code)"
  local want="rc=$2 $3 $4/$5"
  if [ "$got" = "$want" ]; then ok "$1"; else bad "$1 (expected '$want', got '$got'; out: $(tail -n 3 "$work/out" | tr '\n' '|' | head -c 300))"; fi
}

# --- legacy path (no index marker): behaviour as before -------------------
reset 0.7.3 verify; publish v9.9.9
run_w "$W" v9.9.9;                expect "legacy: verified install.sh runs" 0 ran installed ""
reset 0.7.3 verify; publish v9.9.9 no-sig
run_w "$W" v9.9.9;                expect "legacy: missing .minisig is refused" 1 blocked failed signature_rejected
reset 0.7.3 verify; publish v9.9.9
run_w VR=1 "$W" v9.9.9;           expect "legacy: rejected signature is refused" 1 blocked failed signature_rejected
reset 0.7.3 verify; publish v9.9.9
run_w VR=2 "$W" v9.9.9;           expect "legacy: unverifiable signature (exit 2) is refused" 1 blocked failed signature_rejected
reset 0.4.0 none; publish v9.9.9 no-sig
run_w "$W" v9.9.9;                expect "legacy: pre-signing agent (no marker) still updates" 0 ran installed ""
check "legacy: install.sh gets the tag and no wrapper health flag" "$(grep -c '^health=$' "$work/log/install-env")" 1
reset 0.7.3 verify; publish v9.9.9
run_w "$W" v9.9.9 --auto;         expect "legacy: --auto without index support is refused" 1 blocked failed index_missing
reset 0.7.3 verify; publish v9.9.9
run_w INSTALL_RC=1 "$W" v9.9.9;   expect "legacy: failing install.sh = failed" 1 ran failed install_failed

# --- argument validation ---------------------------------------------------
for v in v1.2 v1.2.3.4 1.2.3 v1.2.3-rc1 'v1*' 'v1.2.3 ' 'latest;id' v1234567890.1.1 '' '--auto' 'v1.2.3
v1.2.4'; do
  reset 0.8.0 index; publish v9.9.9
  run_w "$W" "$v"
  expect "invalid version '$(printf '%s' "$v" | tr '\n' '~')' refused" 1 blocked failed invalid_version
done
reset 0.8.0 index; publish v9.9.9
run_w "$W" v9.9.9 --force;        expect "unknown flag refused" 1 blocked failed invalid_version
reset 0.8.0 index; publish v9.9.9
run_w "$W" v9.9.9 --auto extra;   expect "extra argument refused" 1 blocked failed invalid_version
check "invalid version: journal 'to' stays empty" "$(jget to)" ""
check "invalid version: nothing downloaded" "$(cat "$work/log/curl" 2>/dev/null | wc -l | tr -d ' ')" 0

# --- index path: happy case ------------------------------------------------
reset 0.8.0 index; publish v0.8.1
run_w IDX_SHA="$inst_sha" "$W" v0.8.1 --auto
expect "index: verified newer release installs" 0 ran installed ""
check "index: journal trigger" "$(jget trigger)" auto
check "index: journal from" "$(jget from)" 0.8.0
check "index: journal to" "$(jget to)" 0.8.1
check "index: journal schema/component" "$(tr -d '\n' < "$work/var/lib/obacht/update-journal/$(journal_file)" | grep -o '"schema":1,"id":"[0-9]\{8\}T[0-9]\{6\}Z-[0-9]*","component":"agent"' | wc -l | tr -d ' ')" 1
check "index: journal is valid JSON" "$(python3 -c 'import json,sys; json.load(open(sys.argv[1])); print("ok")' "$work/var/lib/obacht/update-journal/$(journal_file)" 2>/dev/null || echo bad)" ok
jf="$work/var/lib/obacht/update-journal/$(journal_file)"
if stat -c '%a' "$jf" >/dev/null 2>&1; then mode="$(stat -c '%a' "$jf")"; else mode="$(stat -f '%Lp' "$jf")"; fi
check "index: journal mode 0640" "$mode" 640
check "index: no journal staging leftovers" "$(ls -A "$work/var/lib" | grep -c obacht-su-journal || true)" 0
check "index: auto passes --expect-version, no --allow-same" "$(grep -c -- '--asset install.sh --expect-version 0.8.1$' "$work/log/vri")" 1
check "index: install.sh got OBACHT_SU_HEALTH=wrapper" "$(grep -c '^health=wrapper$' "$work/log/install-env")" 1
check "index: install.sh got the tag" "$(grep -c '^version=v0.8.1$' "$work/log/install-env")" 1
check "index: install.sh got the verified index" "$(grep -c '^index_present=1$' "$work/log/install-env")" 1
check "index: install.sh ran with --self-update" "$(grep -c '^args=--self-update$' "$work/log/install-env")" 1
check "index: .prev holds the old binary" "$(cmp -s "$work/opt/.prev/obacht-agent" "$work/agent.before" && echo same)" same
check "index: .prev holds obachtctl and markers" "$(ls -A "$work/opt/.prev" | LC_ALL=C sort | tr '\n' ' ')" ".verify-release-index-supported .verify-release-supported obacht-agent obachtctl "
check "index: detached via systemd-run with the fixed unit and a runtime cap" \
  "$(grep -c -- "^--quiet --unit=obacht-self-update --collect --wait --pipe --property=RuntimeMaxSec=1500 --setenv=OBACHT_SU_DETACHED=1 --setenv=OBACHT_SU_TOKEN=[0-9]\{8\}T[0-9]\{6\}Z-[0-9]* $W v0.8.1 --auto\$" "$work/log/systemd-run")" 1
check "index: no restart from the wrapper on success" "$(cat "$work/log/systemctl" 2>/dev/null | grep -c restart || true)" 0
check "index: journal written as the obacht user, not as root" \
  "$(grep -c -- '^--reuid=1000 --regid=1000 --clear-groups /bin/sh$' "$work/log/setpriv" 2>/dev/null || true)" 1
check "index: journal tmp file not left behind" "$(ls -A "$work/var/lib/obacht/update-journal" | grep -c '^\.' || true)" 0

reset 0.8.0 index; publish v0.8.1
run_w IDX_SHA="$inst_sha" "$W" v0.8.1
expect "index: manual update installs" 0 ran installed ""
check "index: manual passes --allow-same" "$(grep -c -- '--allow-same' "$work/log/vri")" 1
check "index: manual journal trigger" "$(jget trigger)" manual

reset 0.8.0 index; publish v0.8.1
run_w IDX_SHA="$inst_sha" OBACHT_SU_DETACHED=1 "$W" v0.8.1 --auto
expect "index: already detached runs inline" 0 ran installed ""
check "index: already detached does not re-exec" "$(cat "$work/log/systemd-run" 2>/dev/null | wc -l | tr -d ' ')" 0

reset 0.8.0 index; publish v0.8.2
run_w IDX_SHA="$inst_sha" "$W" latest
expect "index: latest resolves to the index version" 0 ran installed ""
check "index: latest journal to" "$(jget to)" 0.8.2
check "index: latest reads the index from releases/latest" "$(grep -c 'releases/latest/download/release.json$' "$work/log/curl")" 1
check "index: latest fetches install.sh of the resolved tag" "$(grep -c 'releases/download/v0.8.2/install.sh$' "$work/log/curl")" 1
check "index: latest takes the version from the binary (--print-version)" "$(grep -c -- '--print-version' "$work/log/vri")" 1
check "index: latest passes no --expect-version" "$(grep -c -- '--expect-version' "$work/log/vri" || true)" 0

# A forward-compatible nested "version" key must not break `latest` (the
# installed binary parses the JSON; IDX_VER stands in for it).
reset 0.8.0 index; publish v0.8.2 nested-version
run_w IDX_SHA="$inst_sha" IDX_VER=0.8.2 "$W" latest
expect "index: latest with a nested version key installs" 0 ran installed ""
check "index: nested version key: journal to" "$(jget to)" 0.8.2
reset 0.8.0 index; publish v0.8.2
run_w IDX_SHA="$inst_sha" IDX_VER='0.8.2;id' "$W" latest
expect "index: latest with a bad version from the binary is refused" 1 blocked failed signature_rejected
reset 0.8.2 index; publish v0.8.2
run_w IDX_SHA="$inst_sha" VRI=3 "$W" latest
expect "index: latest not newer = up_to_date" 0 blocked up_to_date ""
check "index: latest up_to_date journal to" "$(jget to)" 0.8.2

# --- index path: fail closed -----------------------------------------------
reset 0.8.0 index; publish v0.8.1 no-index
run_w IDX_SHA="$inst_sha" "$W" v0.8.1 --auto
expect "index: missing release.json fails closed" 1 blocked failed index_missing
reset 0.8.0 index; publish v0.8.1 no-index-sig
run_w IDX_SHA="$inst_sha" "$W" v0.8.1 --auto
expect "index: missing release.json.minisig fails closed" 1 blocked failed index_missing
reset 0.8.0 index; publish v0.8.1
run_w IDX_SHA="$inst_sha" CURL_NET_FAIL=1 "$W" v0.8.1 --auto
expect "index: network error = download_failed" 1 blocked failed download_failed
for vri in 1 2 5; do
  reset 0.8.0 index; publish v0.8.1
  run_w IDX_SHA="$inst_sha" VRI=$vri "$W" v0.8.1 --auto
  expect "index: verify-release-index exit $vri rejects" 1 blocked failed signature_rejected
done
reset 0.8.0 index; publish v0.8.1
run_w IDX_SHA="nothex" "$W" v0.8.1 --auto
expect "index: garbage asset hash rejects" 1 blocked failed signature_rejected
reset 0.8.0 index; publish v0.8.0
run_w IDX_SHA="$inst_sha" VRI=3 "$W" v0.8.0 --auto
expect "index: not newer = up_to_date" 0 blocked up_to_date ""
check "index: up_to_date downloads no install.sh" "$(grep -c 'install.sh$' "$work/log/curl" || true)" 0
reset dev index; publish v0.8.1
run_w IDX_SHA="$inst_sha" VRI=4 "$W" v0.8.1
expect "index: installed version not comparable" 1 blocked failed not_newer
reset 0.8.0 index; publish v0.8.1
run_w IDX_SHA="$(printf '%064d' 0)" "$W" v0.8.1 --auto
expect "index: install.sh hash mismatch refused" 1 blocked failed hash_mismatch
reset 0.8.0 index; publish v0.8.1 no-sig
run_w IDX_SHA="$inst_sha" "$W" v0.8.1 --auto
expect "index: missing install.sh.minisig refused" 1 blocked failed signature_rejected
reset 0.8.0 index; publish v0.8.1
run_w IDX_SHA="$inst_sha" VR=1 "$W" v0.8.1 --auto
expect "index: rejected install.sh signature refused" 1 blocked failed signature_rejected
reset 0.8.0 index; publish v0.8.1
run_w IDX_SHA="$inst_sha" SU_STATE=active "$W" v0.8.1 --auto
expect "busy: running self-update unit = busy" 1 blocked failed busy
check "busy: no second systemd-run" "$(cat "$work/log/systemd-run" 2>/dev/null | wc -l | tr -d ' ')" 0
check "busy: journal 'to' empty (no attempt)" "$(jget to)" ""
# Another run takes the unit name between the state check and systemd-run.
reset 0.8.0 index; publish v0.8.1
run_w IDX_SHA="$inst_sha" SU_RUN_EXISTS=1 "$W" v0.8.1 --auto
expect "busy: lost the race for the unit name = busy journal" 1 blocked failed busy
check "busy: race journal 'to' empty (no attempt)" "$(jget to)" ""
# A detached run that fails on its own leaves exactly its own journal.
reset 0.8.0 index; publish v0.8.1
run_w IDX_SHA="$(printf '%064d' 0)" "$W" v0.8.1 --auto
expect "busy: failing detached run is not reported as busy" 1 blocked failed hash_mismatch

# --- install / health failures and rollback --------------------------------
reset 0.8.0 index; publish v0.8.1
run_w IDX_SHA="$inst_sha" INSTALL_NOREPLACE=1 "$W" v0.8.1 --auto
expect "install.sh fails before replacing = failed" 1 ran failed install_failed
check "install fail before replace: binary untouched" "$(cmp -s "$work/opt/obacht-agent" "$work/agent.before" && echo same)" same

reset 0.8.0 index; publish v0.8.1
run_w IDX_SHA="$inst_sha" INSTALL_RC=1 "$W" v0.8.1 --auto
expect "install.sh fails after replacing = rolled_back" 1 ran rolled_back install_failed
check "install fail after replace: .prev restored" "$(cmp -s "$work/opt/obacht-agent" "$work/agent.before" && echo same)" same

reset 0.8.0 index; publish v0.8.1
run_w IDX_SHA="$inst_sha" CTL_FAIL=1 "$W" v0.8.1 --auto
expect "health: obachtctl status fails = rolled_back" 1 ran rolled_back health_failed
check "health: .prev binary restored" "$(cmp -s "$work/opt/obacht-agent" "$work/agent.before" && echo same)" same
check "health: service restarted after restore" "$(grep -c '^restart obacht-agent.service$' "$work/log/systemctl")" 1

reset 0.8.0 index; publish v0.8.1
run_w IDX_SHA="$inst_sha" NEW_VER=0.8.0 "$W" v0.8.1 --auto
expect "health: wrong version after install = rolled_back" 1 ran rolled_back health_failed

reset 0.8.0 index; publish v0.8.1
run_w IDX_SHA="$inst_sha" SVC_ACTIVE_RC=3 "$W" v0.8.1 --auto
expect "health: service not active = rolled_back" 1 ran rolled_back health_failed

reset 0.8.0 index; publish v0.8.1
run_w IDX_SHA="$inst_sha" MAINPID_FLAP=1 "$W" v0.8.1 --auto
expect "health: restart loop (MainPID changes) = rolled_back" 1 ran rolled_back health_failed

reset 0.8.0 index; rm -f "$work/opt/.verify-release-supported"; publish v0.8.1
run_w IDX_SHA="$inst_sha" CTL_FAIL=1 "$W" v0.8.1 --auto
check "rollback: marker absent before update is removed again" "$(ls -A "$work/opt" | grep -c '^.verify-release-supported$' || true)" 0
check "rollback: marker present before update is kept" "$(ls -A "$work/opt" | grep -c '^.verify-release-index-supported$' || true)" 1

reset 0.8.0 index; publish v0.8.1
run_w IDX_SHA="$inst_sha" CTL_FAIL=1 RESTART_RC=1 "$W" v0.8.1 --auto
expect "rollback: restart fails = rollback_failed" 1 ran rollback_failed rollback_failed

# The health budget is wall-clock time: a socket that hangs on every call
# must not stretch it by poll count. 3 s budget, 1 s polls (3 polls), each
# status call hangs 2 s: the deadline stops after 2 calls.
W2="$work/sbin/obacht-self-update-short"
sed -e 's#^HEALTH_TIMEOUT=.*#HEALTH_TIMEOUT=3#' -e 's#^HEALTH_POLL=.*#HEALTH_POLL=1#' "$W" > "$W2"
chmod +x "$W2"
reset 0.8.0 index; publish v0.8.1
run_w IDX_SHA="$inst_sha" CTL_FAIL=1 CTL_SLEEP=2 OBACHT_SU_DETACHED=1 "$W2" v0.8.1 --auto
expect "health: hanging socket = rolled_back" 1 ran rolled_back health_failed
check "health: wall-clock deadline ends the polls" "$(wc -l < "$work/log/obachtctl" | tr -d ' ')" 2
rm -f "$W2"

# --- downgrade override ----------------------------------------------------
reset 0.8.1 index; publish v0.8.0
run_w IDX_SHA="$inst_sha" VRI=3 FAKE_UID=0 OBACHT_SU_ALLOW_DOWNGRADE=1 "$W" v0.8.0
expect "downgrade: root override installs a lower version" 0 ran installed ""
check "downgrade: override passed to the detached unit" "$(grep -c -- '--setenv=OBACHT_SU_ALLOW_DOWNGRADE=1' "$work/log/systemd-run")" 1
reset 0.8.1 index; publish v0.8.0
run_w IDX_SHA="$inst_sha" VRI=3 FAKE_UID=0 OBACHT_SU_ALLOW_DOWNGRADE=1 SUDO_USER=obacht "$W" v0.8.0
expect "downgrade: ignored under sudo by the obacht user" 0 blocked up_to_date ""
check "downgrade: not passed on under sudo by the obacht user" "$(grep -c 'ALLOW_DOWNGRADE' "$work/log/systemd-run" || true)" 0
check "downgrade: ignored override is reported" "$(grep -q 'OBACHT_SU_ALLOW_DOWNGRADE=1 ignored' "$work/out" && echo yes)" yes
reset 0.8.1 index; publish v0.8.0
run_w IDX_SHA="$inst_sha" VRI=3 FAKE_UID=0 OBACHT_SU_ALLOW_DOWNGRADE=1 SUDO_USER=pi SUDO_UID=1000 SUDO_COMMAND=/bin/bash "$W" v0.8.0
expect "downgrade: works from an admin's sudo -i root shell" 0 ran installed ""
reset 0.8.1 index; publish v0.8.0
run_w IDX_SHA="$inst_sha" VRI=3 FAKE_UID=1000 OBACHT_SU_ALLOW_DOWNGRADE=1 "$W" v0.8.0
expect "downgrade: ignored for non-root" 0 blocked up_to_date ""
reset 0.8.1 index; publish v0.8.0
run_w IDX_SHA="$inst_sha" VRI=3 FAKE_UID=0 OBACHT_SU_ALLOW_DOWNGRADE=1 "$W" v0.8.0 --auto
expect "downgrade: never for --auto" 0 blocked up_to_date ""

# --- install.sh: release-index check of the tarball ------------------------
blk="$work/index-check.sh"
awk '/^# BEGIN release-index-check$/{f=1;next} /^# END release-index-check$/{f=0} f' "$here/install.sh" > "$blk"
grep -q OBACHT_RELEASE_INDEX "$blk" || { echo "could not extract the install.sh index check"; exit 1; }
tdir="$work/tarball"; mkdir -p "$tdir"
asset="obacht-agent_v0.8.1_linux_arm64.tar.gz"
echo "tarball" > "$tdir/$asset"
tsha="$(sha256sum "$tdir/$asset" | cut -d' ' -f1)"
idx_check() { # index-content -> prints rc
  printf '%s' "$1" > "$work/idx.json"
  set +e
  ( set -euo pipefail; asset="$asset"; tmpdir="$tdir"; OBACHT_RELEASE_INDEX="$work/idx.json"; . "$blk" ) >/dev/null 2>&1
  echo $?
  set -e
}
# (JSON built in variables first: bash 3.2 mangles braces inside "$(f "...")")
zero="$(printf '%064d' 0)"
j_ok='{"assets":{"install.sh":"sha256:'"$inst_sha"'","'"$asset"'": "sha256:'"$tsha"'"}}'
j_bad='{"assets":{"'"$asset"'":"sha256:'"$zero"'"}}'
j_other='{"assets":{"obacht-agent_v0.8.1_linux_amd64.tar.gz":"sha256:'"$tsha"'"}}'
j_dots='{"assets":{"obacht-agent_v0x8x1_linux_arm64xtarxgz":"sha256:'"$tsha"'"}}'
j_dup='{"assets":{"'"$asset"'":"sha256:'"$tsha"'","'"$asset"'":"sha256:'"$tsha"'"}}'
check "install.sh: tarball matching the index passes" "$(idx_check "$j_ok")" 0
check "install.sh: tarball hash mismatch aborts" "$(idx_check "$j_bad")" 1
check "install.sh: missing index entry aborts" "$(idx_check "$j_other")" 1
check "install.sh: dot in asset name is literal" "$(idx_check "$j_dots")" 1
check "install.sh: duplicate entry aborts" "$(idx_check "$j_dup")" 1
set +e
( set -euo pipefail; asset="$asset"; tmpdir="$tdir"; OBACHT_RELEASE_INDEX="$work/nope.json"; . "$blk" ) >/dev/null 2>&1
r=$?; set -e
check "install.sh: missing index file aborts" "$r" 1
set +e
( set -euo pipefail; asset="$asset"; tmpdir="$tdir"; OBACHT_RELEASE_INDEX=""; . "$blk" ) >/dev/null 2>&1
r=$?; set -e
check "install.sh: no index = check skipped (fresh install, old wrapper)" "$r" 0

# --- self-overwrite --------------------------------------------------------
# install.sh replaces the wrapper while the old wrapper is still running it.
# The old bash must finish its own file and must not read into the new one.
# Uses the real wrapper-writing block from install.sh.
mkdir -p "$work/ow"
{
  echo 'set -e'
  # the block as install.sh has it, from the line that writes the wrapper to
  # the line that installs it, with paths pointed into $work
  awk '/obacht-self-update/ && /cat >|wrapper_tmp=/ {f=1} f {print} f && /^(mv -f|chmod 0755) .*\/usr\/local\/sbin\/obacht-self-update$/ {exit}' "$here/install.sh"
} | sed "s#/usr/local/sbin#$work/ow#g" > "$work/write-wrapper.sh"
printf '#!/usr/bin/env bash\nbash "%s"\necho old-wrapper-done\n' "$work/write-wrapper.sh" > "$work/ow/obacht-self-update"
set +e
out="$(bash "$work/ow/obacht-self-update" 2>&1)"; rc=$?
set -e
if [ "$rc" -eq 0 ] && [ "$out" = "old-wrapper-done" ] && grep -q 'verify-release-index' "$work/ow/obacht-self-update"; then
  ok "wrapper replaced while running: old process ends cleanly"
else
  bad "wrapper replaced while running (rc=$rc, output: $(echo "$out" | head -c 120))"
fi

[ "$fails" -eq 0 ] && echo "all wrapper cases passed" || { echo "$fails case(s) failed"; exit 1; }
