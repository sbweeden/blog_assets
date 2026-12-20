#!/usr/bin/env bash
#
# Update the pubKeyCredParams (supported public key algorithms) of the FIDO2
# relying party definition in an IBM Verify SaaS tenant.
#
# Flow:
#   1. client_credentials grant against the tenant token endpoint (admin API client)
#   2. List FIDO2 relying parties and find the one whose rpId == tenant hostname
#   3. Read that relying party definition and display its enabled algorithms
#   4. If the algorithms/order differ from DESIRED_ALGS, offer to update ONLY
#      pubKeyCredParams (all other properties are sent back unchanged)
#
# API reference: https://docs.verify.ibm.com/verify/reference
#   POST /v1.0/endpoint/default/token
#   GET  /config/v2.0/factors/fido2/relyingparties
#   GET  /config/v2.0/factors/fido2/relyingparties/{id}
#   PUT  /config/v2.0/factors/fido2/relyingparties/{id}
#
# The API client needs the manageMFAMethods entitlement (readMFAMethods is
# enough for the read-only steps).
#
# Requires: bash, curl, jq
#
# NOTE: do not commit real credentials. Either fill in the values below locally
# only, or leave them empty and define API_CLIENT_ID, API_CLIENT_SECRET and
# ISV_TENANT in the .env file located in the same directory as this script.
# Values defined in this script take precedence over the .env file.

# ---------------------------------------------------------------------------
# Configuration - fill these in (or leave empty to use the .env file)
# ---------------------------------------------------------------------------
API_CLIENT_ID=""          # Administrator API client id
API_CLIENT_SECRET=""      # Administrator API client secret
ISV_TENANT=""             # e.g. mytenant.verify.ibm.com (hostname only, no https://). Also used as the RPID.

# Desired ordered list of COSE algorithm identifiers
DESIRED_ALGS=(-36 -35 -257 -8 -7)
#DESIRED_ALGS=(-7 -257)

# ---------------------------------------------------------------------------

set -euo pipefail

ENV_FILE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/.env"

# Set the named variable from the .env file if it is currently empty/unset.
# The file is parsed, not sourced, so its contents are never executed.
load_env_default() {
  local name="$1" line val q
  local pattern="^[[:space:]]*(export[[:space:]]+)?${name}[[:space:]]*=(.*)$"
  if [[ -n "${!name:-}" || ! -f "$ENV_FILE" ]]; then
    return 0
  fi
  while IFS= read -r line || [[ -n "$line" ]]; do
    line="${line%$'\r'}"
    [[ "$line" =~ $pattern ]] || continue
    val="${BASH_REMATCH[2]}"
    val="${val#"${val%%[![:space:]]*}"}"
    val="${val%"${val##*[![:space:]]}"}"
    q="${val:0:1}"
    if [[ ${#val} -ge 2 && ( "$q" == '"' || "$q" == "'" ) && "${val: -1}" == "$q" ]]; then
      val="${val:1:${#val}-2}"
    fi
    printf -v "$name" '%s' "$val"
  done <"$ENV_FILE"
}
for _var in API_CLIENT_ID API_CLIENT_SECRET ISV_TENANT; do
  load_env_default "$_var"
done

CURL_TIMEOUT=30
RESPONSE_FILE=""
AUTH_HEADER_FILE=""
cleanup() { rm -f "$RESPONSE_FILE" "$AUTH_HEADER_FILE"; }
trap cleanup EXIT

die() { echo "ERROR: $*" >&2; exit 1; }

# Map a COSE algorithm identifier to a human readable name.
cose_alg_name() {
  case "$1" in
    -7)     echo "ES256" ;;
    -8)     echo "EdDSA" ;;
    -9)     echo "ESP256" ;;
    -19)    echo "Ed25519" ;;
    -35)    echo "ES384" ;;
    -36)    echo "ES512" ;;
    -37)    echo "PS256" ;;
    -38)    echo "PS384" ;;
    -39)    echo "PS512" ;;
    -47)    echo "ES256K" ;;
    -48)    echo "ML-DSA-44" ;;
    -49)    echo "ML-DSA-65" ;;
    -50)    echo "ML-DSA-87" ;;
    -51)    echo "ESP384" ;;
    -52)    echo "ESP512" ;;
    -53)    echo "Ed448" ;;
    -54)    echo "ML-DSA-44-ES256" ;;
    -55)    echo "ML-DSA-65-ES256" ;;
    -56)    echo "ML-DSA-65-ES384" ;;
    -57)    echo "ML-DSA-87-ES384" ;;
    -58)    echo "ML-DSA-44-Ed25519" ;;
    -257)   echo "RS256" ;;
    -258)   echo "RS384" ;;
    -259)   echo "RS512" ;;
    -265)   echo "ESB256" ;;
    -266)   echo "ESB320" ;;
    -267)   echo "ESB384" ;;
    -268)   echo "ESB512" ;;
    -65535) echo "RS1" ;;
    *)      echo "unknown" ;;
  esac
}

# Print a numbered list of algorithm ids (arguments) with their names.
print_algs() {
  if [[ $# -eq 0 ]]; then
    echo "    (none)"
    return
  fi
  local i=1 alg
  for alg in "$@"; do
    printf '    %d. %-7s %s\n' "$i" "$alg" "$(cose_alg_name "$alg")"
    i=$((i + 1))
  done
}

# Perform an authenticated API call.
#   api_call METHOD PATH [JSON_BODY]
# The response body is written to $RESPONSE_FILE and the HTTP status is
# returned on stdout. The access token is passed via a header file ($AUTH_HEADER_FILE,
# mode 600) so it never appears on the command line.
api_call() {
  local method="$1" path="$2" body="${3:-}"
  local -a args=(
    --silent --show-error --tlsv1.2 --max-time "$CURL_TIMEOUT"
    --request "$method"
    --header "@${AUTH_HEADER_FILE}"
    --header 'Accept: application/json'
    --output "$RESPONSE_FILE"
    --write-out '%{http_code}'
  )
  if [[ -n "$body" ]]; then
    args+=(--header 'Content-Type: application/json' --data-binary @-)
    printf '%s' "$body" | curl "${args[@]}" "https://${ISV_TENANT}${path}"
  else
    curl "${args[@]}" "https://${ISV_TENANT}${path}"
  fi
}

# Fail with the API error message unless the HTTP status matches one of the
# expected statuses (second and later arguments).
check_status() {
  local status="$1" what="$2" s
  shift 2
  for s in "$@"; do
    [[ "$status" == "$s" ]] && return 0
  done
  local detail
  detail=$(jq -r '[.messageId, .messageDescription] | map(select(. != null)) | join(": ")' \
    "$RESPONSE_FILE" 2>/dev/null || true)
  die "$what failed (HTTP $status)${detail:+ - $detail}"
}

# ---------------------------------------------------------------------------
# Validate configuration and dependencies
# ---------------------------------------------------------------------------
for cmd in curl jq; do
  command -v "$cmd" >/dev/null 2>&1 || die "'$cmd' is required but not installed"
done
[[ -n "$API_CLIENT_ID" && -n "$API_CLIENT_SECRET" && -n "$ISV_TENANT" ]] ||
  die "API_CLIENT_ID, API_CLIENT_SECRET and ISV_TENANT must be set at the top of this script or in $ENV_FILE"
[[ "$ISV_TENANT" != *"://"* && "$ISV_TENANT" != */* ]] ||
  die "ISV_TENANT must be a hostname only (no scheme or path)"

RESPONSE_FILE=$(mktemp)
AUTH_HEADER_FILE=$(mktemp)

# ---------------------------------------------------------------------------
# 1. Obtain an admin access token (client_credentials)
# ---------------------------------------------------------------------------
echo "Requesting access token from ${ISV_TENANT} ..."
# The form body is passed on stdin so the client secret never appears in the
# process list.
TOKEN_STATUS=$(
  jq -jn --arg id "$API_CLIENT_ID" --arg secret "$API_CLIENT_SECRET" \
    '"grant_type=client_credentials&client_id=\($id | @uri)&client_secret=\($secret | @uri)"' |
  curl --silent --show-error --tlsv1.2 --max-time "$CURL_TIMEOUT" \
    --request POST \
    --header 'Content-Type: application/x-www-form-urlencoded' \
    --header 'Accept: application/json' \
    --data-binary @- \
    --output "$RESPONSE_FILE" --write-out '%{http_code}' \
    "https://${ISV_TENANT}/v1.0/endpoint/default/token"
)
if [[ "$TOKEN_STATUS" != "200" ]]; then
  detail=$(jq -r '[.error, .error_description] | map(select(. != null)) | join(": ")' \
    "$RESPONSE_FILE" 2>/dev/null || true)
  die "Token request failed (HTTP $TOKEN_STATUS)${detail:+ - $detail}"
fi
ACCESS_TOKEN=$(jq -r '.access_token // empty' "$RESPONSE_FILE")
[[ -n "$ACCESS_TOKEN" ]] || die "Token response did not contain an access_token"
printf 'Authorization: Bearer %s\n' "$ACCESS_TOKEN" >"$AUTH_HEADER_FILE"

# ---------------------------------------------------------------------------
# 2. Discover the relying party whose rpId matches the tenant hostname
# ---------------------------------------------------------------------------
echo "Looking up FIDO2 relying party with rpId '${ISV_TENANT}' ..."
STATUS=$(api_call GET "/config/v2.0/factors/fido2/relyingparties")
check_status "$STATUS" "Listing FIDO2 relying parties" 200

RP_ID=$(jq -r --arg rpid "$ISV_TENANT" \
  '[.relyingparties[]? | select((.rpId | ascii_downcase) == ($rpid | ascii_downcase)) | .id] | first // empty' \
  "$RESPONSE_FILE")
[[ -n "$RP_ID" ]] || die "No FIDO2 relying party found with rpId '${ISV_TENANT}'"
echo "Found relying party id: ${RP_ID}"

# ---------------------------------------------------------------------------
# 3. Read the relying party definition and show the current algorithms
# ---------------------------------------------------------------------------
STATUS=$(api_call GET "/config/v2.0/factors/fido2/relyingparties/${RP_ID}")
check_status "$STATUS" "Reading FIDO2 relying party" 200
RP_JSON=$(<"$RESPONSE_FILE")

RP_NAME=$(jq -r '.name // ""' <<<"$RP_JSON")
echo
echo "Relying party: ${RP_NAME} (rpId: ${ISV_TENANT})"

CURRENT_ALGS=()
while IFS= read -r alg; do
  [[ -n "$alg" ]] && CURRENT_ALGS+=("$alg")
done < <(jq -r '.pubKeyCredParams[]?.alg' <<<"$RP_JSON")

echo "Currently enabled public key algorithms (in order of preference):"
print_algs ${CURRENT_ALGS[@]+"${CURRENT_ALGS[@]}"}

# ---------------------------------------------------------------------------
# 4. Compare with the desired list and offer to update
# ---------------------------------------------------------------------------
CURRENT_JSON=$(jq -c '[.pubKeyCredParams[]?.alg]' <<<"$RP_JSON")
DESIRED_JSON=$(printf '%s\n' "${DESIRED_ALGS[@]}" | jq -sc '.')

if [[ "$CURRENT_JSON" == "$DESIRED_JSON" ]]; then
  echo
  echo "The relying party already has the desired algorithms in the desired order. No update needed."
  exit 0
fi

echo
echo "Desired public key algorithms:"
print_algs "${DESIRED_ALGS[@]}"
echo

read -r -p "Update the relying party to use the desired list? [y/N] " ANSWER
case "$ANSWER" in
  y | Y | yes | YES) ;;
  *)
    echo "No changes made."
    exit 0
    ;;
esac

# Only pubKeyCredParams is changed; every other property is sent back as read.
UPDATED_JSON=$(jq -c --argjson algs "$DESIRED_JSON" \
  '.pubKeyCredParams = ($algs | map({alg: ., type: "public-key"}))' <<<"$RP_JSON")

STATUS=$(api_call PUT "/config/v2.0/factors/fido2/relyingparties/${RP_ID}" "$UPDATED_JSON")
check_status "$STATUS" "Updating FIDO2 relying party" 200 204

# Read back to confirm the change.
STATUS=$(api_call GET "/config/v2.0/factors/fido2/relyingparties/${RP_ID}")
check_status "$STATUS" "Re-reading FIDO2 relying party" 200

NEW_ALGS=()
while IFS= read -r alg; do
  [[ -n "$alg" ]] && NEW_ALGS+=("$alg")
done < <(jq -r '.pubKeyCredParams[]?.alg' "$RESPONSE_FILE")

echo
echo "Relying party updated. Enabled public key algorithms are now:"
print_algs ${NEW_ALGS[@]+"${NEW_ALGS[@]}"}
