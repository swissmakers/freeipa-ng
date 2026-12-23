#!/bin/bash
set -euo pipefail

repo=swissmakers/freeipa-ng
if [[ ${1:-} != --apply ]]; then
    echo "After the first push, run $0 --apply as a GitHub repository administrator."
    echo "Enable private reporting, then protect main with four checks and one review."
    exit 0
fi
export GH_HOST=github.com
base="repos/$repo"
[[ $(gh api "$base" --jq '.permissions.admin') == true ]]
gh api --method PUT "$base/private-vulnerability-reporting"
[[ $(gh api "$base/private-vulnerability-reporting" --jq '.enabled') == true ]]
if [[ $(gh api "$base/branches/main" --jq '.protected') == true ]]; then
    echo "Existing protection detected. Review the active policy before changing it." >&2
    exit 1
fi
gh api --method PUT "$base/branches/main/protection" --input - <<'JSON'
{
  "required_status_checks": {
    "strict": true,
    "contexts": ["public-source", "webui", "server", "container"]
  },
  "enforce_admins": true,
  "required_pull_request_reviews": {
    "dismiss_stale_reviews": true,
    "required_approving_review_count": 1
  },
  "restrictions": null,
  "allow_force_pushes": false,
  "allow_deletions": false
}
JSON
gh api "$base/branches/main/protection" --jq '.required_status_checks.contexts'
