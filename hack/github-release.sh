#!/bin/sh
# Creates the release for a tag on the GitHub copy of the repository, or
# updates it if it exists, with the same notes as the Forgejo release.
#
# The body is built by hack/release-lib.sh, as for hack/forgejo-release.sh,
# but without the two Harbor refs: the Harbor host is internal, and the
# GitHub page is public. The GHCR refs stay. Called by the github-release job
# in .github/workflows/publish-image.yml; hack/release-scripts-test.sh tests
# it with a fake curl.
#
# Input, all from the environment:
#   GHCR_TOKEN           classic PAT allowed to write releases on GITHUB_REPO.
#                        While it is empty the script prints a notice and
#                        exits 0 without calling anything. It is sent as a
#                        header on curl's stdin, never on a command line, and
#                        never printed.
#   TAG, NOTES, DIGEST, GHCR_COPIED, GHCR_IMAGE
#                        as for hack/forgejo-release.sh
#   COMMIT               the commit the tag points to (40 lowercase hex), sent
#                        as target_commitish
#   RELEASE_TAGS         the repository's v* tags, separated by whitespace;
#                        the release is marked latest only if TAG is the
#                        highest stable one
#   GITHUB_REPO          owner/repo on GitHub. The runner's GITHUB_REPOSITORY
#                        names the Forgejo repository and is not used.
#   GITHUB_API           default https://api.github.com. The runner's
#                        GITHUB_API_URL points at Forgejo and is not used.
#
# The release is looked up with GET releases/tags/{tag}: on 200 it is updated
# with PATCH releases/{id}, on 404 it is created with POST releases, and any
# other answer fails without writing anything. Re-running leaves one release
# per tag.
set -eu

# shellcheck source=hack/release-lib.sh
. "$(dirname "$0")/release-lib.sh"

if [ -z "${GHCR_TOKEN:-}" ]; then
	notice='GHCR_TOKEN not set, skipping the GitHub release'
	echo "::notice::$notice"
	if [ -n "${GITHUB_STEP_SUMMARY:-}" ]; then
		printf '\n%s\n' "$notice" >>"$GITHUB_STEP_SUMMARY"
	fi
	exit 0
fi

missing=
for name in TAG NOTES DIGEST GHCR_COPIED GHCR_IMAGE COMMIT RELEASE_TAGS \
	GITHUB_REPO; do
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

if [ ${#COMMIT} -ne 40 ] || [ -n "$(printf '%s' "$COMMIT" | tr -d '0123456789abcdef')" ]; then
	echo "::error::COMMIT is not a 40-character lowercase hex commit: $COMMIT" >&2
	exit 1
fi

case $GITHUB_REPO in
*/*/* | /* | */ | ./* | ../* | */. | */..) repo_ok=false ;;
*/*) repo_ok=true ;;
*) repo_ok=false ;;
esac
if [ "$repo_ok" != true ] || [ -n "$(printf '%s' "$GITHUB_REPO" | tr -d 'A-Za-z0-9._/-')" ]; then
	echo "::error::GITHUB_REPO is not owner/repo: $GITHUB_REPO" >&2
	exit 1
fi

GITHUB_API=${GITHUB_API:-https://api.github.com}
case $GITHUB_API in
https://*) ;;
*)
	echo "::error::GITHUB_API does not start with https://: $GITHUB_API" >&2
	exit 1
	;;
esac

prerelease=$(release_prerelease "$TAG")

# Latest only for the highest stable tag, comparing major, minor and patch
# as numbers (v0.0.10 > v0.0.9). A pre-release is never latest.
latest=$(printf '%s\n%s\n' "$RELEASE_TAGS" "$TAG" | tr ' \t' '\n\n' | awk -v tag="$TAG" '
	function stable(t) { return t ~ /^v[0-9]+\.[0-9]+\.[0-9]+$/ }
	function newer(a, b,    x, y, i) {
		split(substr(a, 2), x, ".")
		split(substr(b, 2), y, ".")
		for (i = 1; i <= 3; i++) {
			if (x[i] + 0 > y[i] + 0) return 1
			if (x[i] + 0 < y[i] + 0) return 0
		}
		return 0
	}
	stable($0) && (max == "" || newer($0, max)) { max = $0 }
	END {
		if (stable(tag) && max != "" && !newer(max, tag)) print "true"
		else print "false"
	}
')

tmp=$(mktemp -d "${RUNNER_TEMP:-${TMPDIR:-/tmp}}/github-release.XXXXXX")
trap 'rm -rf "$tmp"' EXIT
body=$tmp/body.md
request=$tmp/request.json
resp=$tmp/response.json

RELEASE_HARBOR_REFS=false
release_body "$body"
release_request "$body" "$TAG" "$prerelease" \
	",\"target_commitish\":\"$COMMIT\",\"make_latest\":\"$latest\"" >"$request"

api=$GITHUB_API/repos/$GITHUB_REPO

# call METHOD URL [JSON file]: prints the HTTP status, writes the body to $resp.
call() {
	if [ $# -ge 3 ]; then
		printf 'Authorization: Bearer %s\n' "$GHCR_TOKEN" |
			curl -sS -X "$1" -H @- -H 'Accept: application/vnd.github+json' \
				-H 'X-GitHub-Api-Version: 2022-11-28' \
				-H 'Content-Type: application/json' --data-binary "@$3" \
				-o "$resp" -w '%{http_code}' "$2"
	else
		printf 'Authorization: Bearer %s\n' "$GHCR_TOKEN" |
			curl -sS -X "$1" -H @- -H 'Accept: application/vnd.github+json' \
				-H 'X-GitHub-Api-Version: 2022-11-28' \
				-o "$resp" -w '%{http_code}' "$2"
	fi
}

# hint CODE: one more ::error:: line saying what a failed status usually means.
hint() {
	case $1 in
	401 | 403 | 404)
		echo "::error::GHCR_TOKEN cannot write releases on $GITHUB_REPO: it needs the repo scope (public_repo once the repository is public) and access to the repository" >&2
		;;
	422)
		echo "::error::GitHub rejected the release; usually commit $COMMIT is not on GitHub yet because the push mirror has not carried it. Wait for the mirror and re-run" >&2
		;;
	esac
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
	echo "::error::GET releases/tags/$TAG returned $code, expected 200 or 404" >&2
	case $code in 401 | 403) hint "$code" ;; esac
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
	hint "$code"
	cat "$resp" >&2 2>/dev/null || true
	exit 1
fi

if [ -z "${id:-}" ]; then
	id=$(release_json_field id "$resp")
fi
html_url=$(release_json_field html_url "$resp")

line="$action GitHub release $TAG (id ${id:-unknown})"
echo "$line"
if [ -n "$html_url" ]; then
	echo "$html_url"
fi
if [ -n "${GITHUB_STEP_SUMMARY:-}" ]; then
	{
		printf '\n**GitHub release**\n\n%s\n' "$line"
		if [ -n "$html_url" ]; then
			printf '\n%s\n' "$html_url"
		fi
	} >>"$GITHUB_STEP_SUMMARY"
fi
