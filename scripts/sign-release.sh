#!/usr/bin/env bash
# sign-release.sh — attach offline minisign signatures to a published
# obacht-agent GitHub release.
#
# Runs on the RELEASE ENGINEER'S WORKSTATION, after CI has built and
# published the release (CI never sees the secret key — that is the whole
# point). It downloads every release artifact, re-checks its sha256,
# minisign-signs it, verifies the signature against the embedded public
# key, and uploads the .minisig back onto the release.
#
# Signed artifacts: every *.tar.gz  AND  install.sh (the wrapper verifies
# install.sh before running it; install.sh verifies the tarball).
#
# It also writes the signed release index (release.json +
# release.json.minisig, contract C1 of the auto-update plan): version,
# sha256 of every asset and the rollout hint the devices read. Devices only
# auto-update to releases that carry a valid signed index.
#
# Usage:
#   MINISIGN_PASSWORD='…' ./scripts/sign-release.sh [flags] v0.8.0
#
# Flags (all optional, they end up in release.json "update"):
#   --manual           devices never install this release on their own
#                      (mode "manual"; default "auto")
#   --min-from X.Y.Z   installs older than X.Y.Z have to update by hand
#   --security         mark as a security release
#   --notes "text"     short note for the device UI (max 500 chars, one line)
#
# Prereqs: minisign, gh (authenticated), curl, sha256sum/shasum.
# Key:     ~/.config/obacht/obacht-agent-release-1.key  (override with
#          OBACHT_AGENT_RELEASE_KEY). Generate once with:
#   minisign -G -s ~/.config/obacht/obacht-agent-release-1.key \
#            -p ~/.config/obacht/obacht-agent-release-1.pub
#   then paste the .pub into internal/selfupdate/embedded.go and ship an
#   agent release before signing with it.

set -euo pipefail

REPO="${OBACHT_AGENT_REPO:-obacht-dev/obacht-agent}"
KEY="${OBACHT_AGENT_RELEASE_KEY:-$HOME/.config/obacht/obacht-agent-release-1.key}"
usage() {
  echo "usage: MINISIGN_PASSWORD=… $0 [--manual] [--min-from X.Y.Z] [--security] [--notes \"text\"] <tag>" >&2
  exit 2
}

TAG=""
MODE="auto"
MIN_FROM=""
SECURITY="false"
NOTES=""
while [ "$#" -gt 0 ]; do
  case "$1" in
    --manual) MODE="manual"; shift ;;
    --security) SECURITY="true"; shift ;;
    --min-from)
      [ "$#" -ge 2 ] || usage
      MIN_FROM="${2#v}"; shift 2 ;;
    --min-from=*) MIN_FROM="${1#--min-from=}"; MIN_FROM="${MIN_FROM#v}"; shift ;;
    --notes)
      [ "$#" -ge 2 ] || usage
      NOTES="$2"; shift 2 ;;
    --notes=*) NOTES="${1#--notes=}"; shift ;;
    -h|--help) usage ;;
    -*) echo "unknown flag: $1" >&2; usage ;;
    *)
      [ -z "$TAG" ] || { echo "only one tag allowed" >&2; usage; }
      TAG="$1"; shift ;;
  esac
done

if [ -z "$TAG" ]; then
  usage
fi

# Strict X.Y.Z, digits only, no leading zeros (matches the agent's
# selfupdate.ParseVersion). Devices ignore anything else.
is_strict_version() {
  printf '%s' "$1" | grep -Eq '^(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})$'
}
VERSION="${TAG#v}"
if [ "$TAG" != "v$VERSION" ] || ! is_strict_version "$VERSION"; then
  echo "tag must be v<MAJOR>.<MINOR>.<PATCH> (got $TAG): release.json needs a strict version" >&2
  exit 2
fi
if [ -n "$MIN_FROM" ] && ! is_strict_version "$MIN_FROM"; then
  echo "--min-from must be X.Y.Z (got $MIN_FROM)" >&2
  exit 2
fi
case "$NOTES" in
  *[[:cntrl:]]*) echo "--notes must be a single line without control characters" >&2; exit 2 ;;
esac
if [ "$(printf '%s' "$NOTES" | LC_ALL=en_US.UTF-8 wc -m | tr -d ' ')" -gt 500 ]; then
  echo "--notes is longer than 500 characters" >&2
  exit 2
fi
if [ -z "${MINISIGN_PASSWORD:-}" ]; then
  echo "MINISIGN_PASSWORD env var required (secret key passphrase)" >&2
  exit 2
fi
if [ ! -f "$KEY" ]; then
  echo "secret key not found at $KEY (set OBACHT_AGENT_RELEASE_KEY)" >&2
  exit 2
fi
for bin in minisign gh curl; do
  command -v "$bin" >/dev/null 2>&1 || { echo "missing dependency: $bin" >&2; exit 2; }
done
sha_check() { # portable "sha256sum -c"
  if command -v sha256sum >/dev/null 2>&1; then ( cd "$1" && sha256sum -c "$2" )
  else ( cd "$1" && shasum -a 256 -c "$2" ); fi
}
sha256_of() { # portable "sha256sum <file>" -> lowercase hex only
  if command -v sha256sum >/dev/null 2>&1; then sha256sum "$1"
  else shasum -a 256 "$1"; fi | awk '{print $1}' | tr 'A-F' 'a-f'
}
json_escape() { # control chars are rejected earlier; escape \ and "
  printf '%s' "$1" | sed -e 's/\\/\\\\/g' -e 's/"/\\"/g'
}

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

echo "==> downloading release assets for $TAG"
gh release download "$TAG" --repo "$REPO" --dir "$work" --clobber \
  --pattern '*.tar.gz' --pattern '*.tar.gz.sha256' --pattern 'install.sh'

# Collect the artifacts to sign: all tarballs + install.sh. Skip anything
# already carrying a .minisig (idempotent re-runs). Portable to bash 3.2
# (macOS) — no mapfile.
artifacts=()
while IFS= read -r f; do
  [ -n "$f" ] && artifacts+=("$f")
done < <(cd "$work" && ls -1 ./*.tar.gz install.sh 2>/dev/null | sed 's#^\./##' || true)
if [ "${#artifacts[@]}" -eq 0 ]; then
  echo "no signable artifacts found in the release" >&2
  exit 1
fi

PUBKEY_FILE="${OBACHT_AGENT_RELEASE_PUB:-${KEY%.key}.pub}"

uploads=()
for a in "${artifacts[@]}"; do
  # Re-verify the checksum for tarballs before signing (never sign a
  # corrupt download).
  if [ -f "$work/$a.sha256" ]; then
    echo "==> checksum $a"
    sha_check "$work" "$a.sha256"
  fi
  echo "==> signing $a"
  rm -f "$work/$a.minisig"
  # Passphrase on stdin (same pattern as the registry signer). Default sig
  # path is <artifact>.minisig.
  echo "$MINISIGN_PASSWORD" | minisign -S -s "$KEY" -m "$work/$a" \
    -t "obacht-agent release $TAG" >/dev/null
  # Re-verify so a wrong passphrase can't silently produce a useless sig.
  if [ -f "$PUBKEY_FILE" ]; then
    minisign -Vm "$work/$a" -x "$work/$a.minisig" -p "$PUBKEY_FILE" >/dev/null
  fi
  uploads+=("$work/$a.minisig")
done

# ---- release index (release.json) -------------------------------------
# Built from the downloaded assets we just checked and signed, so the
# hashes devices compare against are exactly what is on the release.
case " ${artifacts[*]} " in
  *" install.sh "*) ;;
  *) echo "install.sh missing from the release; cannot build release.json" >&2; exit 1 ;;
esac
index="$work/release.json"
echo "==> writing release.json (mode=$MODE min_from=${MIN_FROM:-none} security=$SECURITY)"
{
  printf '{\n'
  printf '  "schema": 1,\n'
  printf '  "version": "%s",\n' "$VERSION"
  printf '  "released_at": "%s",\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)"
  printf '  "assets": {\n'
  n=0
  for a in "${artifacts[@]}"; do
    h="$(sha256_of "$work/$a")"
    if ! printf '%s' "$h" | grep -Eq '^[0-9a-f]{64}$'; then
      echo "bad sha256 for $a: $h" >&2
      exit 1
    fi
    n=$((n + 1))
    sep=","
    [ "$n" -eq "${#artifacts[@]}" ] && sep=""
    printf '    "%s": "sha256:%s"%s\n' "$(json_escape "$a")" "$h" "$sep"
  done
  printf '  },\n'
  printf '  "update": {\n'
  printf '    "mode": "%s",\n' "$MODE"
  printf '    "min_from": "%s",\n' "$MIN_FROM"
  printf '    "security": %s,\n' "$SECURITY"
  printf '    "notes": "%s"\n' "$(json_escape "$NOTES")"
  printf '  }\n'
  printf '}\n'
} > "$index"

# Sanity check the JSON before it gets signed (jq or python3, whichever is
# there; skip if neither).
if command -v jq >/dev/null 2>&1; then
  jq -e '.schema == 1 and (.assets["install.sh"] | type == "string")' "$index" >/dev/null \
    || { echo "generated release.json is invalid" >&2; cat "$index" >&2; exit 1; }
elif command -v python3 >/dev/null 2>&1; then
  python3 -I -m json.tool "$index" >/dev/null \
    || { echo "generated release.json is invalid" >&2; cat "$index" >&2; exit 1; }
else
  echo "    (no jq or python3, skipping JSON check)"
fi
if [ "$(wc -c < "$index" | tr -d ' ')" -gt 65536 ]; then
  echo "generated release.json is larger than 64 KiB" >&2
  exit 1
fi

echo "==> signing release.json"
rm -f "$index.minisig"
echo "$MINISIGN_PASSWORD" | minisign -S -s "$KEY" -m "$index" \
  -t "obacht-agent release-index $TAG" >/dev/null
if [ -f "$PUBKEY_FILE" ]; then
  minisign -Vm "$index" -x "$index.minisig" -p "$PUBKEY_FILE" >/dev/null
fi
uploads+=("$index" "$index.minisig")

echo "==> uploading ${#uploads[@]} files (signatures + release index) to $TAG"
gh release upload "$TAG" --repo "$REPO" --clobber "${uploads[@]}"

# CI creates releases as drafts so devices never see an unsigned release
# (security audit 2026-10-22). Publish only now, once every artifact has its
# signature, and mark it latest so /releases/latest/download resolves to it.
echo "==> publishing $TAG"
gh release edit "$TAG" --repo "$REPO" --draft=false --latest

echo "==> done. signed:"
printf '   %s\n' "${artifacts[@]}" release.json
echo
echo "release.json:"
cat "$index"
echo
echo "Verify locally with the embedded key, e.g.:"
echo "  go run ./cmd/obacht-agent verify-release \\"
echo "    --file <(gh release download $TAG -R $REPO -p 'obacht-agent_${TAG}_linux_arm64.tar.gz' -O -) ..."
