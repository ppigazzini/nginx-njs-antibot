# shellcheck shell=bash
#
# Guards the release workflow applies before it publishes. Kept here as
# functions over values so they can be exercised without publishing anything:
# the workflow reads GitHub, these decide.
#
# Each prints why it refused and returns non-zero.

# The tag is v and a version core: three numbers separated by dots, none
# with a leading zero (SemVer 2.0.0, item 2). SemVer states that "v1.2.3" is
# not a semantic version and illustrates its tag as `git tag v1.2.3`, so the
# version in package.json is 1.2.3 and the tag for it is v1.2.3. A pre-release
# tag is refused: the release it made would be marked the latest. The whole
# tag is matched, so a trailing space or newline, a path or a suffix is
# refused before the tag reaches a URL.
release_check_tag_shape() {
    local tag=$1
    local core='(0|[1-9][0-9]*)'
    if [[ $tag =~ ^v$core\.$core\.$core$ ]]; then
        return 0
    fi
    if [[ v$tag =~ ^v$core\.$core\.$core$ ]]; then
        echo "refusing to release '$tag': the tag is v$tag"
        return 1
    fi
    echo "refusing to release '$tag': expected a tag such as v0.1.0"
    return 1
}

# Whether a list printed one name per line holds the name exactly. GitHub's
# matching-refs lists every ref that begins with the name, so the list for
# v0.1.0 also holds v0.1.0x.
release_listed() {
    local name=$1
    local list=$2
    grep -qxF -- "$name" <<<"$list"
}

# A tag that already has a release is refused: gh release create would fail
# after the file is signed.
release_check_unreleased() {
    local tag=$1
    local releases=$2
    if release_listed "$tag" "$releases"; then
        echo "a release named $tag exists"
        return 1
    fi
    return 0
}

# gh release create --target only applies when the tag is new, so a tag that
# already points elsewhere would publish this build against the old commit.
# An empty second argument means the tag does not exist yet.
release_check_tag_target() {
    local tag=$1
    local existing=$2
    local current=$3
    if [ -z "$existing" ]; then
        return 0
    fi
    if [ "$existing" != "$current" ]; then
        echo "tag $tag already points at $existing, not $current"
        return 1
    fi
    return 0
}

# The tag names the version stamped into the artifact, which build.sh took
# from package.json.
release_check_version() {
    local tag=$1
    local built=$2
    if [ -z "$built" ]; then
        echo "no version is stamped in the artifact"
        return 1
    fi
    # package.json holds the version; the tag is v and the version.
    if [ "$tag" != "v$built" ]; then
        echo "tag $tag does not match the built version $built"
        echo "set package.json to ${tag#v} and rebuild"
        return 1
    fi
    return 0
}

# A release is made from main. The provenance check in docs/installation.md
# names the workflow on refs/heads/main exactly, so a release from any other
# ref would publish a file its own check refuses.
release_check_ref() {
    local ref=$1
    if [ "$ref" != "refs/heads/main" ]; then
        echo "refusing to release from '$ref': releases are made from refs/heads/main"
        return 1
    fi
    return 0
}

# The file the publish job signs is the file the build job tested. Every job
# in the run holds a token that can replace an artifact, so the digest the
# build job recorded is compared before anything is signed.
release_check_digest() {
    local recorded=$1
    local downloaded=$2
    if [ -z "$recorded" ]; then
        echo "the build job recorded no digest for antibot.js"
        return 1
    fi
    if [ "$downloaded" != "$recorded" ]; then
        echo "antibot.js is $downloaded, and the build job recorded $recorded"
        return 1
    fi
    return 0
}
