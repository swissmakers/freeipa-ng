#!/bin/bash
set -euo pipefail

out=${1:?Use a new output directory outside the checkout}
rpm_dir=${2:-}
cd "$(git rev-parse --show-toplevel)"
out=$(realpath -m "$out")
[[ "$out" != "$PWD" && "$out" != "$PWD/"* && ! -e "$out" ]]
[[ -z $(git status --porcelain) ]]
python3 contrib/ng/public-tree.py check
revision=$(git rev-parse HEAD)
name="freeipa-ng-${revision:0:12}"
mkdir -p "$out"
git archive --prefix="$name/" "$revision" | gzip -n > "$out/$name.tar.gz"
printf '%s\n' "$revision" > "$out/REVISION"
if [[ -n "$rpm_dir" ]]; then
    cp -r "$rpm_dir" "$out/rpms"
fi
cd "$out"
find . -type f ! -name SHA256SUMS -print0 | LC_ALL=C sort -z | xargs -0 sha256sum > SHA256SUMS
sha256sum --quiet -c SHA256SUMS
if [[ -n ${NG_SIGNING_KEY:-} ]]; then
    gpg --local-user "$NG_SIGNING_KEY" --armor --detach-sign SHA256SUMS
    gpg --verify SHA256SUMS.asc SHA256SUMS
else
    echo 'Unsigned evaluation artifacts. Provide NG_SIGNING_KEY for release signing.'
fi
