#!/usr/bin/env bash
# Create terraform/environments/aws-demo/local.tfvars (gitignored) with api_public_cidrs = ["<your public IP>/32"]:
# the only address the shared EKS API accepts (docs/auto-deploy.md, "Shared environment"). Same logic as
# scripts/eks-shared-plan.sh, which calls this script. No AWS call; the IP comes from https://checkip.amazonaws.com.
#
#   scripts/init-local-tfvars.sh            # create it; refuses to overwrite an existing file
#   scripts/init-local-tfvars.sh --force    # refresh it after your public IP changed
#
# After --force on a RUNNING cluster, the new CIDR still has to be applied by hand (admin profile), see
# docs/auto-deploy.md "Cluster unreachable". The automatic flow only creates, it never updates the cluster.
set -euo pipefail
force=0
case "${1:-}" in
  --force) force=1 ;;
  "") ;;
  *) echo "usage: $0 [--force]" >&2; exit 2 ;;
esac
dir="$(cd "$(dirname "${BASH_SOURCE[0]}")/../terraform/environments/aws-demo" && pwd)"
out="$dir/local.tfvars"
if [[ -f "$out" && $force -eq 0 ]]; then
  echo "local.tfvars already exists; use --force to refresh it with your current public IP" >&2; exit 1
fi
ip=$(curl -s --max-time 10 https://checkip.amazonaws.com | tr -d '[:space:]')
[[ "$ip" =~ ^[0-9]{1,3}(\.[0-9]{1,3}){3}$ ]] || { echo "could not read the public IP" >&2; exit 1; }
IFS=. read -r a b c d <<<"$ip"
for o in "$a" "$b" "$c" "$d"; do (( o <= 255 )) || { echo "could not read the public IP" >&2; exit 1; }; done
tmp=$(mktemp "$dir/.local.tfvars.XXXXXX")
printf 'api_public_cidrs = ["%s/32"]\n' "$ip" > "$tmp"
mv "$tmp" "$out"
echo "local.tfvars written: api_public_cidrs = [\"$ip/32\"]"
