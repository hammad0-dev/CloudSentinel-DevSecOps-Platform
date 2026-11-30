#!/usr/bin/env bash
# Create a CloudSentinel project secret in AWS Secrets Manager (Module 9, FR-20.1). Encrypted with KMS by Secrets Manager.
# The key/value JSON object arrives on STDIN (never on the command line); it is written to a private file only for the
# AWS CLI call (RAM-backed /run/user/<uid> when available, dir 0700, file 0600, removed on exit) and is never printed.
#
#   echo '{"API_KEY":"..."}' | scripts/create-secret.sh --secret-id cloudsentinel/p-42/payments [--profile P]
#
# Only secret ids cloudsentinel/p-<n>/<name> are accepted; protected projects 11, 13 and 17 are refused. Region fixed
# to ap-south-1. Fails if the secret already exists (no overwrite). Output: "created: <name> <version id>".
set -euo pipefail
secret="" profile="${AWS_PROFILE:-cloudsentinel-dev}"
while [[ $# -gt 0 ]]; do
  case "$1" in
    --secret-id) secret="${2:?}"; shift 2 ;;
    --profile) profile="${2:?}"; shift 2 ;;
    *) echo "unknown argument $1" >&2; exit 2 ;;
  esac
done
[[ "$secret" =~ ^cloudsentinel/p-([1-9][0-9]*)/([a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?)$ ]] || { echo "secret id must be cloudsentinel/p-<n>/<name>" >&2; exit 2; }
case "${BASH_REMATCH[1]}" in 11|13|17) echo "project ${BASH_REMATCH[1]} is protected" >&2; exit 2 ;; esac
[[ "$profile" =~ ^[A-Za-z0-9_-]{1,64}$ ]] || { echo "bad profile" >&2; exit 2; }
export AWS_PAGER=""
umask 077
tmpd=$(mktemp -d "${XDG_RUNTIME_DIR:-/tmp}/cs-create.XXXXXX"); trap 'rm -rf "$tmpd"' EXIT
# Validate the JSON (object of string values, 1-20 keys) and wrap it as the create-secret request; nothing is echoed.
python3 -I -c '
import json, sys
secret = sys.argv[1]
values = json.load(sys.stdin)
if not isinstance(values, dict) or not 1 <= len(values) <= 20 or not all(isinstance(k, str) and isinstance(v, str) for k, v in values.items()):
    sys.stderr.write("stdin must be a JSON object of 1-20 string values\n"); sys.exit(2)
json.dump({"Name": secret, "SecretString": json.dumps(values), "Description": "Created from the CloudSentinel Secrets page"}, sys.stdout)
' "$secret" > "$tmpd/req.json"
out=$(aws secretsmanager create-secret --cli-input-json "file://$tmpd/req.json" --region ap-south-1 --profile "$profile" \
        --query '{id:Name,version:VersionId}' --output text 2>&1) || {
  if grep -qi 'ResourceExistsException' <<<"$out"; then echo "a secret with this name already exists" >&2
  elif grep -qiE 'expired|sso|login' <<<"$out"; then echo "AWS login for profile $profile has expired" >&2
  else echo "create-secret failed: $(sed -E 's/[A-Za-z0-9+/]{32,}/[REDACTED]/g' <<<"$out" | head -c 300)" >&2; fi
  exit 1; }
echo "created: $out"
