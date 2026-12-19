#!/usr/bin/env bash
#
# Manage custom static JavaScript templates in an IBM Security Verify SaaS tenant
# using the branding registration and customization APIs.
#
# Usage:
#   ./javascript_helper.sh [options] <filename>
#
# Arguments:
#   <filename>                   Path or name of the JavaScript file to manage (compulsory)
#
# Options:
#   -o, --operation <op>         Operation to perform: upload, replace, or delete
#                                (default: upload)
#   -t, --theme <theme_id>       Theme ID to associate with or target
#                                (default: default)
#   -h, --help                   Show this help message and exit
#
# Flow:
#   1. Parse and validate arguments (filename is compulsory, operation defaults to upload)
#   2. client_credentials grant against the tenant token endpoint (admin API client)
#   3. Query custom static template registrations for type 'js'
#   4. Execute the requested operation:
#        - upload:  Registers the file; if already registered, deregisters the
#                   previous version first and re-registers the new file.
#        - replace: Replaces an existing registration by deregistering and
#                   re-registering the file.
#        - delete:  Deregisters/deletes the registered JavaScript template file.
#   5. Confirm and display the updated registration status or revision.
#
# API reference:
#   https://www.ibm.com/docs/en/security-verify?topic=apis-managing-custom-static-templates
#   https://docs.verify.ibm.com/verify/reference/tenantbasedregistertemplate
#   https://docs.verify.ibm.com/verify/reference/gettenantbasedtemplateregistrationsontype
#   https://docs.verify.ibm.com/verify/reference/tenantbasedderegistertemplate
#
#   POST   /v1.0/endpoint/default/token
#   GET    /v1.0/branding/registration/{type}
#   POST   /v1.0/branding/registration/{type}
#   DELETE /v1.0/branding/registration/{type}/{fileName}
#
# The API client needs the manageTemplates entitlement (readTemplates is
# enough for read-only listing).
#
# Limits for 'js' type:
#   - File extension: .js
#   - Maximum size per file: 300 KB
#   - Maximum files per type: 15
#
# Requires: bash, curl, jq
#
# NOTE: do not commit real credentials. Fill in the values below locally only.

# ---------------------------------------------------------------------------
# Configuration - fill these in
# ---------------------------------------------------------------------------
CLIENT_ID=""              # Administrator API client id
CLIENT_SECRET=""          # Administrator API client secret
TENANT_HOST=""            # e.g. mytenant.verify.ibm.com (hostname only, no https://)
THEME_ID="default"        # Default theme ID (can be overridden with -t / --theme)

# ---------------------------------------------------------------------------

set -euo pipefail

ASSET_TYPE="js"
MAX_FILE_SIZE_BYTES=307200 # 300 KB limit for js templates

CURL_TIMEOUT=30
RESPONSE_FILE=""
AUTH_HEADER_FILE=""
cleanup() { rm -f "$RESPONSE_FILE" "$AUTH_HEADER_FILE"; }
trap cleanup EXIT

die() { echo "ERROR: $*" >&2; exit 1; }

print_usage() {
  cat <<EOF
Usage: $(basename "$0") [options] <filename>

Manage custom static JavaScript template files in IBM Security Verify.

Arguments:
  <filename>                     Path to the .js file to manage (compulsory)

Options:
  -o, --operation <operation>    Operation to perform: upload, replace, or delete
                                 (default: upload)
  -t, --theme <theme_id>         Theme ID (default: ${THEME_ID})
  -h, --help                     Show this help message and exit

Examples:
  $(basename "$0") passkeyhelpers.js
  $(basename "$0") -o replace passkeyhelpers.js
  $(basename "$0") -o delete passkeyhelpers.js
  $(basename "$0") -t my-custom-theme -o upload passkeyhelpers.js
EOF
}

# ---------------------------------------------------------------------------
# Parse command-line arguments
# ---------------------------------------------------------------------------
OPERATION="upload"
THEME="${THEME_ID}"
TARGET_FILE=""

while [[ $# -gt 0 ]]; do
  case "$1" in
    -o|--operation|--op)
      [[ $# -ge 2 ]] || die "Option $1 requires an argument (upload, replace, or delete)"
      OPERATION="$2"
      shift 2
      ;;
    -t|--theme)
      [[ $# -ge 2 ]] || die "Option $1 requires a theme ID argument"
      THEME="$2"
      shift 2
      ;;
    -h|--help)
      print_usage
      exit 0
      ;;
    -*)
      die "Unknown option: $1. Run with -h or --help for usage."
      ;;
    *)
      if [[ -z "$TARGET_FILE" ]]; then
        TARGET_FILE="$1"
      else
        die "Unexpected extra argument: $1. Only one filename is accepted."
      fi
      shift
      ;;
  esac
done

# Validate compulsory filename parameter
[[ -n "$TARGET_FILE" ]] || {
  print_usage >&2
  echo >&2
  die "Filename parameter is compulsory."
}

FILE_NAME="$(basename "$TARGET_FILE")"
[[ "$FILE_NAME" == *.js ]] || die "Filename must have a .js extension: '$FILE_NAME'"

case "$OPERATION" in
  upload|replace|delete) ;;
  *)
    die "Invalid operation: '$OPERATION'. Allowed values: upload, replace, delete"
    ;;
esac

if [[ "$OPERATION" == "upload" || "$OPERATION" == "replace" ]]; then
  [[ -f "$TARGET_FILE" ]] || die "File not found: '$TARGET_FILE'"
  FILE_SIZE=$(wc -c <"$TARGET_FILE" | tr -d ' ')
  if (( FILE_SIZE > MAX_FILE_SIZE_BYTES )); then
    die "File size (${FILE_SIZE} bytes) exceeds maximum allowed for '${ASSET_TYPE}' (${MAX_FILE_SIZE_BYTES} bytes)"
  fi
fi

# ---------------------------------------------------------------------------
# Helper functions
# ---------------------------------------------------------------------------

# Perform an authenticated API call.
#   api_call METHOD PATH [JSON_BODY]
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
    printf '%s' "$body" | curl "${args[@]}" "https://${TENANT_HOST}${path}"
  else
    curl "${args[@]}" "https://${TENANT_HOST}${path}"
  fi
}

# Perform an authenticated multipart/form-data upload.
#   upload_file PATH_ENDPOINT FILE_PATH
upload_file() {
  local path="$1" file_path="$2"
  curl \
    --silent --show-error --tlsv1.2 --max-time "$CURL_TIMEOUT" \
    --request POST \
    --header "@${AUTH_HEADER_FILE}" \
    --header 'Accept: application/json' \
    --form "file=@${file_path}" \
    --output "$RESPONSE_FILE" \
    --write-out '%{http_code}' \
    "https://${TENANT_HOST}${path}"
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

# Find registration entry for a given filename in $RESPONSE_FILE
find_registration() {
  local fn="$1"
  jq -c --arg fn "$fn" '
    if type == "array" then
      .[]
    elif .registrations? then
      .registrations[]
    else
      .
    end | select(.id?.name == $fn)
  ' "$RESPONSE_FILE" | head -n 1 || true
}

# ---------------------------------------------------------------------------
# Validate configuration and dependencies
# ---------------------------------------------------------------------------
for cmd in curl jq; do
  command -v "$cmd" >/dev/null 2>&1 || die "'$cmd' is required but not installed"
done
[[ -n "$CLIENT_ID" && -n "$CLIENT_SECRET" && -n "$TENANT_HOST" ]] ||
  die "CLIENT_ID, CLIENT_SECRET and TENANT_HOST must be set at the top of this script"
[[ "$TENANT_HOST" != *"://"* && "$TENANT_HOST" != */* ]] ||
  die "TENANT_HOST must be a hostname only (no scheme or path)"

RESPONSE_FILE=$(mktemp)
AUTH_HEADER_FILE=$(mktemp)

echo "Operation: ${OPERATION}"
echo "Target file: ${FILE_NAME}"
echo "Theme ID: ${THEME}"
echo

# ---------------------------------------------------------------------------
# 1. Obtain an admin access token (client_credentials)
# ---------------------------------------------------------------------------
echo "Requesting access token from ${TENANT_HOST} ..."
TOKEN_STATUS=$(
  jq -jn --arg id "$CLIENT_ID" --arg secret "$CLIENT_SECRET" \
    '"grant_type=client_credentials&client_id=\($id | @uri)&client_secret=\($secret | @uri)"' |
  curl --silent --show-error --tlsv1.2 --max-time "$CURL_TIMEOUT" \
    --request POST \
    --header 'Content-Type: application/x-www-form-urlencoded' \
    --header 'Accept: application/json' \
    --data-binary @- \
    --output "$RESPONSE_FILE" --write-out '%{http_code}' \
    "https://${TENANT_HOST}/v1.0/endpoint/default/token"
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
# 2. Check existing custom static template registrations
# ---------------------------------------------------------------------------
echo "Checking registered custom '${ASSET_TYPE}' template files on ${TENANT_HOST} ..."
STATUS=$(api_call GET "/v1.0/branding/registration/${ASSET_TYPE}")
check_status "$STATUS" "Listing registered ${ASSET_TYPE} templates" 200

EXISTING_ENTRY=$(find_registration "$FILE_NAME")

# ---------------------------------------------------------------------------
# 3. Perform the requested operation
# ---------------------------------------------------------------------------
case "$OPERATION" in
  delete)
    if [[ -z "$EXISTING_ENTRY" ]]; then
      echo "File '${FILE_NAME}' is not currently registered on ${TENANT_HOST}."
      exit 0
    fi
    REVISION=$(jq -r '.id.revision // "unknown"' <<<"$EXISTING_ENTRY")
    echo "Found existing registration for '${FILE_NAME}' (revision: ${REVISION})."
    echo "Deregistering '${FILE_NAME}' ..."
    STATUS=$(api_call DELETE "/v1.0/branding/registration/${ASSET_TYPE}/${FILE_NAME}")
    check_status "$STATUS" "Deregistering ${FILE_NAME}" 204
    echo "Successfully deleted/deregistered '${FILE_NAME}'."
    ;;

  upload|replace)
    if [[ -n "$EXISTING_ENTRY" ]]; then
      REVISION=$(jq -r '.id.revision // "unknown"' <<<"$EXISTING_ENTRY")
      echo "Found existing registration for '${FILE_NAME}' (revision: ${REVISION})."
      echo "Removing previous registration before re-registering..."
      STATUS=$(api_call DELETE "/v1.0/branding/registration/${ASSET_TYPE}/${FILE_NAME}")
      check_status "$STATUS" "Deregistering previous version of ${FILE_NAME}" 204
    fi

    echo "Uploading and registering '${FILE_NAME}' (${FILE_SIZE} bytes) ..."
    STATUS=$(upload_file "/v1.0/branding/registration/${ASSET_TYPE}" "$TARGET_FILE")
    check_status "$STATUS" "Registering ${FILE_NAME}" 201
    echo "File '${FILE_NAME}' successfully uploaded and registered."

    # Verify registration and output details
    STATUS=$(api_call GET "/v1.0/branding/registration/${ASSET_TYPE}")
    check_status "$STATUS" "Verifying ${ASSET_TYPE} template registration" 200

    NEW_ENTRY=$(find_registration "$FILE_NAME")
    if [[ -n "$NEW_ENTRY" ]]; then
      NEW_REVISION=$(jq -r '.id.revision // "unknown"' <<<"$NEW_ENTRY")
      MAX_SIZE=$(jq -r '.contentMaxSize // "unknown"' <<<"$NEW_ENTRY")
      echo
      echo "Registration details:"
      echo "  Asset name:   ${FILE_NAME}"
      echo "  Asset type:   ${ASSET_TYPE}"
      echo "  Theme ID:     ${THEME}"
      echo "  Revision:     ${NEW_REVISION}"
      echo "  Max size:     ${MAX_SIZE} bytes"
    fi
    ;;
esac
