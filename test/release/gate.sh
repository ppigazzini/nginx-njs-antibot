#!/usr/bin/env bash
#
# The release workflow's guards, applied against GitHub. Run from the
# repository root.
#
#   gate.sh preflight   before the build: checks the version in package.json
#   gate.sh publish     before signing: checks dist/antibot.js against
#                       BUILT_SHA256 and the version stamped in it, and
#                       writes existing=<commit or nothing> to GITHUB_OUTPUT
#
# Both read INPUT_TAG, GITHUB_REF, GITHUB_REPOSITORY and GITHUB_SHA from the
# environment, and refuse a ref other than main, a tag that is not v and a
# version core, a tag that does not name the version, a tag that has a
# release, and a tag on another commit. A failed gh call refuses: an error is
# never read as an absent tag.
set -euo pipefail

here=$(cd "$(dirname "$0")" && pwd)
# shellcheck source=test/release/guards.sh
. "$here/guards.sh"

phase=${1:-}
case "$phase" in
    preflight | publish) ;;
    *)
        echo "usage: gate.sh preflight|publish"
        exit 2
        ;;
esac

release_check_ref "$GITHUB_REF"
release_check_tag_shape "$INPUT_TAG"

if [ "$phase" = preflight ]; then
    version=$(node -p 'require("./package.json").version')
else
    release_check_digest "${BUILT_SHA256:-}" \
        "$(sha256sum dist/antibot.js | cut -d' ' -f1)"
    version=$(sed -n 's/^const ANTIBOT_VERSION = "\(.*\)";$/\1/p' dist/antibot.js)
fi
release_check_version "$INPUT_TAG" "$version"

releases=$(gh api --paginate "repos/$GITHUB_REPOSITORY/releases" --jq '.[].tag_name')
release_check_unreleased "$INPUT_TAG" "$releases"

# matching-refs answers an absent tag with an empty list, so a non-zero exit
# is an error and nothing else.
refs=$(gh api "repos/$GITHUB_REPOSITORY/git/matching-refs/tags/$INPUT_TAG" --jq '.[].ref')
existing=""
if release_listed "refs/tags/$INPUT_TAG" "$refs"; then
    existing=$(gh api "repos/$GITHUB_REPOSITORY/commits/tags/$INPUT_TAG" --jq .sha)
fi
release_check_tag_target "$INPUT_TAG" "$existing" "$GITHUB_SHA"

if [ "$phase" = publish ]; then
    echo "existing=$existing" >> "$GITHUB_OUTPUT"
fi
