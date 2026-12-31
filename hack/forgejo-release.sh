#!/bin/sh
# Creates the Forgejo release for a tag, or updates it if it exists.
#
# The body is the release notes file followed by the image refs with the
# digest the publish job pushed. Called by the release job in
# .github/workflows/publish-image.yml; hack/release-scripts-test.sh tests it
# with a fake curl. The checks, the body and the request are in
# hack/release-lib.sh, shared with hack/github-release.sh.
#
# Input, all from the environment:
#   TAG                  release tag, for example v0.0.2
#   NOTES                file with the release notes (hack/changelog-section.sh)
#   REGISTRY, PROJECT, IMAGE
#                        the Harbor image is REGISTRY/PROJECT/IMAGE
#   GHCR_IMAGE           the GHCR image, without a tag
#   DIGEST               sha256:<64 hex>, the digest the publish job pushed
#   GHCR_COPIED          "true" if the publish job copied the image to GHCR
#   FORGEJO_TOKEN        token allowed to write releases; it is sent as a
#                        header on curl's stdin, never on a command line, and
#                        never printed
#   GITHUB_SERVER_URL, GITHUB_REPOSITORY
#                        set by the runner
#
# The release is looked up with GET releases/tags/{tag}: on 200 it is updated
# with PATCH releases/{id}, on 404 it is created with POST releases, and any
# other answer fails without writing anything. Re-running leaves one release
# per tag.
set -eu

# shellcheck source=hack/release-lib.sh
. "$(dirname "$0")/release-lib.sh"

missing=
for name in TAG NOTES REGISTRY PROJECT IMAGE GHCR_IMAGE DIGEST GHCR_COPIED \
	FORGEJO_TOKEN GITHUB_SERVER_URL GITHUB_REPOSITORY; do
	eval "value=\${$name:-}"
	if [ -z "$value" ]; then
		missing="$missing $name"
	fi
done
if [ -n "$missing" ]; then
	echo "::error::missing environment:$missing" >&2
	exit 1
fi

release_check_digest
release_check_tag
release_check_notes
prerelease=$(release_prerelease "$TAG")

tmp=$(mktemp -d "${RUNNER_TEMP:-${TMPDIR:-/tmp}}/forgejo-release.XXXXXX")
trap 'rm -rf "$tmp"' EXIT
body=$tmp/body.md
request=$tmp/request.json
resp=$tmp/response.json

release_body "$body"
release_request "$body" "$TAG" "$prerelease" >"$request"

api=$GITHUB_SERVER_URL/api/v1/repos/$GITHUB_REPOSITORY

# call METHOD URL [JSON file]: prints the HTTP status, writes the body to $resp.
call() {
	if [ $# -ge 3 ]; then
		printf 'Authorization: token %s\n' "$FORGEJO_TOKEN" |
			curl -sS -X "$1" -H @- -H 'Accept: application/json' \
				-H 'Content-Type: application/json' --data-binary "@$3" \
				-o "$resp" -w '%{http_code}' "$2"
	else
		printf 'Authorization: token %s\n' "$FORGEJO_TOKEN" |
			curl -sS -X "$1" -H @- -H 'Accept: application/json' \
				-o "$resp" -w '%{http_code}' "$2"
	fi
}

if ! code=$(call GET "$api/releases/tags/$TAG"); then
	echo "::error::GET releases/tags/$TAG failed" >&2
	exit 1
fi

case $code in
200)
	# Only the top-level id: a nested one (author.id) is never taken.
	id=$(release_json_field id "$resp")
	if [ -z "$id" ]; then
		echo "::error::GET releases/tags/$TAG returned 200 without a top-level release id" >&2
		exit 1
	fi
	action=updated
	method=PATCH
	url=$api/releases/$id
	want=200
	;;
404)
	action=created
	method=POST
	url=$api/releases
	want=201
	;;
*)
	echo "::error::GET releases/tags/$TAG returned $code" >&2
	cat "$resp" >&2 2>/dev/null || true
	exit 1
	;;
esac

if ! code=$(call "$method" "$url" "$request"); then
	echo "::error::$method $url failed" >&2
	exit 1
fi
if [ "$code" != "$want" ]; then
	echo "::error::$method $url returned $code, expected $want" >&2
	cat "$resp" >&2 2>/dev/null || true
	exit 1
fi

if [ -z "${id:-}" ]; then
	id=$(release_json_field id "$resp")
fi
html_url=$(release_json_field html_url "$resp")

line="$action release $TAG (id ${id:-unknown})"
echo "$line"
if [ -n "$html_url" ]; then
	echo "$html_url"
fi
if [ -n "${GITHUB_STEP_SUMMARY:-}" ]; then
	{
		printf '\n**Forgejo release**\n\n%s\n' "$line"
		if [ -n "$html_url" ]; then
			printf '\n%s\n' "$html_url"
		fi
	} >>"$GITHUB_STEP_SUMMARY"
fi
