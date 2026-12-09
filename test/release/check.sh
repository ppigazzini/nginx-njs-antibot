#!/usr/bin/env bash
#
# Exercise the release guards, the gate that applies them, and the workflow
# that runs the gate. They run once per release and refused the first one, so
# they are checked here rather than at the next release.
set -euo pipefail
cd "$(dirname "$0")"
here=$(pwd)
# shellcheck source=test/release/guards.sh
. ./guards.sh

failures=0
readonly SHA=1111111111111111111111111111111111111111
readonly OTHER=2222222222222222222222222222222222222222

expect() {
    # Scoped: these functions are sourced into this shell, and a guard that
    # assigned a bare `want` would otherwise decide its own result.
    local want=$1
    shift
    local label=$1
    shift
    local got
    if "$@" >/dev/null 2>&1; then
        got=pass
    else
        got=refuse
    fi
    if [ "$got" = "$want" ]; then
        echo "  ok: $label"
    else
        echo "  FAIL: $label: expected $want, got $got"
        failures=$((failures + 1))
    fi
}

echo "== the tag is v and the version =="
expect pass   "v0.1.0"          release_check_tag_shape v0.1.0
expect pass   "v10.20.30"       release_check_tag_shape v10.20.30
expect refuse "v10.2.3-rc.1"    release_check_tag_shape v10.2.3-rc.1
expect refuse "0.1.0"           release_check_tag_shape 0.1.0
expect refuse "release-1"       release_check_tag_shape release-1
expect refuse "empty"           release_check_tag_shape ""
expect refuse "trailing space"  release_check_tag_shape "v0.1.0 "
expect refuse "trailing newline" release_check_tag_shape $'v0.1.0\n'
expect refuse "a path"          release_check_tag_shape v1/../../x
expect refuse "leading zero"    release_check_tag_shape v01.0.0
expect refuse "two numbers"     release_check_tag_shape v1.2
expect refuse "build metadata"  release_check_tag_shape v1.2.3+b1

echo "== a name is listed exactly =="
expect pass   "listed"          release_listed v0.1.0 $'v0.0.9\nv0.1.0'
expect refuse "a longer name"   release_listed v0.1.0 $'v0.1.00\nv0.1.0x'
expect refuse "empty list"      release_listed v0.1.0 ""
expect pass   "unreleased"      release_check_unreleased v0.1.0 $'v0.0.9\nv0.1.0x'
expect refuse "released"        release_check_unreleased v0.1.0 $'v0.0.9\nv0.1.0'

echo "== the tag does not already point elsewhere =="
# The first release: the tag does not exist. This is the case that refused.
expect pass   "tag absent"      release_check_tag_target v0.1.0 "" "$SHA"
expect pass   "tag on this sha" release_check_tag_target v0.1.0 "$SHA" "$SHA"
expect refuse "tag on another"  release_check_tag_target v0.1.0 "$OTHER" "$SHA"

echo "== the tag names the built version =="
expect pass   "v0.1.0 / 0.1.0"  release_check_version v0.1.0 0.1.0
expect refuse "v0.1.0 / 0.2.0"  release_check_version v0.1.0 0.2.0
expect refuse "v0.1.0 / v0.1.0" release_check_version v0.1.0 v0.1.0
expect refuse "nothing stamped" release_check_version v0.1.0 ""
expect refuse "unbuilt module"  release_check_version v0.1.0 0.0.0-unbuilt

echo "== the release is made from main =="
expect pass   "refs/heads/main"          release_check_ref refs/heads/main
expect refuse "refs/heads/feature"       release_check_ref refs/heads/feature
expect refuse "refs/heads/main-x"        release_check_ref refs/heads/main-x
expect refuse "refs/tags/v0.1.0"         release_check_ref refs/tags/v0.1.0
expect refuse "empty"                    release_check_ref ""

echo "== the signed file is the file the build tested =="
expect pass   "same digest"     release_check_digest "$SHA" "$SHA"
expect refuse "another digest"  release_check_digest "$SHA" "$OTHER"
expect refuse "none recorded"   release_check_digest "" "$SHA"

# gate.sh against a gh that answers from STUB_* in the environment, in a tree
# holding a package.json and a built file at version 0.1.0.
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
mkdir -p "$work/bin" "$work/tree/dist"
cat > "$work/bin/gh" <<'EOF'
#!/usr/bin/env bash
path=""
for a in "$@"; do
    case $a in repos/*) path=$a ;; esac
done
# shellcheck disable=SC2254 # STUB_FAIL is a pattern
case $path in
    ${STUB_FAIL:-^}) echo "gh: HTTP 502" >&2; exit 1 ;;
    */releases) printf '%s' "${STUB_RELEASES:-}" ;;
    */git/matching-refs/tags/*) printf '%s' "${STUB_REFS:-}" ;;
    */commits/tags/*) printf '%s\n' "${STUB_TAG_SHA:-}" ;;
    *) echo "gh stub: unexpected $*" >&2; exit 1 ;;
esac
EOF
chmod 755 "$work/bin/gh"
printf '{\n  "version": "0.1.0"\n}\n' > "$work/tree/package.json"
printf 'const ANTIBOT_VERSION = "0.1.0";\n' > "$work/tree/dist/antibot.js"
built=$(sha256sum "$work/tree/dist/antibot.js" | cut -d' ' -f1)

gate() {
    # gate PHASE [NAME=value...]: the defaults describe a release that passes.
    local phase=$1
    shift
    (cd "$work/tree" && env PATH="$work/bin:$PATH" \
        GITHUB_REF=refs/heads/main GITHUB_REPOSITORY=o/r GITHUB_SHA="$SHA" \
        INPUT_TAG=v0.1.0 BUILT_SHA256="$built" GITHUB_OUTPUT="$work/output" \
        STUB_RELEASES=v0.0.9 STUB_REFS=refs/tags/v0.0.9 STUB_TAG_SHA="$SHA" \
        "$@" "$here/gate.sh" "$phase")
}

for phase in preflight publish; do
    echo "== gate.sh $phase =="
    expect pass   "a new tag"           gate "$phase"
    expect pass   "a tag on this commit" gate "$phase" STUB_REFS=refs/tags/v0.1.0
    expect pass   "a longer tag only"   gate "$phase" STUB_REFS=refs/tags/v0.1.00
    expect refuse "a tag elsewhere"     gate "$phase" STUB_REFS=refs/tags/v0.1.0 STUB_TAG_SHA="$OTHER"
    expect refuse "released"            gate "$phase" STUB_RELEASES=v0.1.0
    expect refuse "another branch"      gate "$phase" GITHUB_REF=refs/heads/feature
    expect refuse "a pre-release tag"   gate "$phase" INPUT_TAG=v0.1.0-rc.1
    expect refuse "another version"     gate "$phase" INPUT_TAG=v0.2.0
    expect refuse "the releases fail"   gate "$phase" 'STUB_FAIL=*/releases'
    expect refuse "the refs fail"       gate "$phase" 'STUB_FAIL=*/matching-refs/*'
    expect refuse "the commit fails"    gate "$phase" STUB_REFS=refs/tags/v0.1.0 'STUB_FAIL=*/commits/*'
    expect refuse "an unknown phase"    gate "$phase-x"
done
expect refuse "publish: another digest" gate publish BUILT_SHA256="$OTHER"
expect refuse "publish: no digest"      gate publish BUILT_SHA256=
: > "$work/output"
gate publish STUB_REFS=refs/tags/v0.1.0 >/dev/null 2>&1 || true
expect pass   "publish: names the tag's commit" grep -qx "existing=$SHA" "$work/output"
: > "$work/output"
gate publish >/dev/null 2>&1 || true
expect pass   "publish: names no commit for a new tag" grep -qx "existing=" "$work/output"

# The gate decides nothing unless the workflow runs it: preflight before the
# build, publish before anything is signed.
echo "== release.yml runs the gate =="
workflow=../../.github/workflows/release.yml
line_of() {
    grep -nF -- "$1" "$workflow" | head -1 | cut -d: -f1
}
before() {
    local first second
    first=$(line_of "$1")
    second=$(line_of "$2")
    [ -n "$first" ] && [ -n "$second" ] && [ "$first" -lt "$second" ]
}
expect pass "preflight runs the gate"   grep -qF 'run: ./test/release/gate.sh preflight' "$workflow"
expect pass "the build needs preflight" grep -qE '^    needs: preflight$' "$workflow"
expect pass "publish gates, then signs" before 'run: ./test/release/gate.sh publish' 'uses: actions/attest@'

# A release changes the version in package.json, and the status sample in
# docs/configuration.md shows it.
echo "== the documented version is package.json's =="
version=$(node -p 'require("../../package.json").version')
expect pass "docs/configuration.md shows $version" \
    grep -qx "version $version" ../../docs/configuration.md
echo
if [ "$failures" -eq 0 ]; then
    echo "all release guards behave"
else
    echo "$failures FAILURE(S)"
    exit 1
fi
