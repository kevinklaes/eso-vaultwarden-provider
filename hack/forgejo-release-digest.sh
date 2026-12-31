#!/bin/sh
# Reads the image digest from the Forgejo release of a tag, for a manual run
# of the github-release job (.github/workflows/publish-image.yml) that mirrors
# an existing release without building anything.
#
# The digest is the one on the Harbor ref REGISTRY/PROJECT/IMAGE@sha256:...
# that hack/forgejo-release.sh wrote into the release body; a digest quoted
# anywhere else in the notes is ignored. Exactly one distinct digest is
# required. GHCR_COPIED is true when the body also has GHCR_IMAGE@<digest>.
#
# Input, all from the environment:
#   TAG                  release tag, for example v0.0.2
#   REGISTRY, PROJECT, IMAGE
#                        the Harbor image is REGISTRY/PROJECT/IMAGE
#   GHCR_IMAGE           the GHCR image, without a tag
#   FORGEJO_TOKEN        token allowed to read releases; it is sent as a
#                        header on curl's stdin, never on a command line, and
#                        never printed
#   GITHUB_SERVER_URL, GITHUB_REPOSITORY
#                        set by the runner
#
# Output, on stdout and nothing else (for $GITHUB_OUTPUT):
#   digest=sha256:<64 hex>
#   ghcr=true|false
set -eu

# shellcheck source=hack/release-lib.sh
. "$(dirname "$0")/release-lib.sh"

missing=
for name in TAG REGISTRY PROJECT IMAGE GHCR_IMAGE FORGEJO_TOKEN \
	GITHUB_SERVER_URL GITHUB_REPOSITORY; do
	eval "value=\${$name:-}"
	if [ -z "$value" ]; then
		missing="$missing $name"
	fi
done
if [ -n "$missing" ]; then
	echo "::error::missing environment:$missing" >&2
	exit 1
fi

release_check_tag

tmp=$(mktemp -d "${RUNNER_TEMP:-${TMPDIR:-/tmp}}/forgejo-release-digest.XXXXXX")
trap 'rm -rf "$tmp"' EXIT
resp=$tmp/response.json

url=$GITHUB_SERVER_URL/api/v1/repos/$GITHUB_REPOSITORY/releases/tags/$TAG
if ! code=$(printf 'Authorization: token %s\n' "$FORGEJO_TOKEN" |
	curl -sS -X GET -H @- -H 'Accept: application/json' \
		-o "$resp" -w '%{http_code}' "$url"); then
	echo "::error::GET releases/tags/$TAG failed" >&2
	exit 1
fi

case $code in
200) ;;
404)
	echo "::error::no Forgejo release for $TAG; push the tag or re-run its release job first" >&2
	exit 1
	;;
*)
	echo "::error::GET releases/tags/$TAG returned $code, expected 200" >&2
	cat "$resp" >&2 2>/dev/null || true
	exit 1
	;;
esac

# The Harbor ref is matched as a literal string (REGISTRY has dots), then the
# 64 hex characters after it are checked. JSON escapes none of these
# characters, so the ref is found as written in the escaped body.
digests=$(LC_ALL=C awk -v prefix="$REGISTRY/$PROJECT/$IMAGE@sha256:" '
	{
		s = $0
		while ((i = index(s, prefix)) > 0) {
			s = substr(s, i + length(prefix))
			hex = substr(s, 1, 64)
			if (hex ~ /^[0-9a-f]+$/ && length(hex) == 64 && substr(s, 65, 1) !~ /[0-9a-f]/)
				print "sha256:" hex
		}
	}
' "$resp" | sort -u)

count=$(printf '%s' "$digests" | grep -c . || true)
if [ "$count" -eq 0 ]; then
	echo "::error::the Forgejo release for $TAG has no Harbor digest ($REGISTRY/$PROJECT/$IMAGE@sha256:...)" >&2
	exit 1
fi
if [ "$count" -gt 1 ]; then
	echo "::error::the Forgejo release for $TAG has more than one Harbor digest: $(printf "%s" "$digests" | tr "\n" " ")" >&2
	exit 1
fi
digest=$digests

if grep -qF -- "$GHCR_IMAGE@$digest" "$resp"; then
	ghcr=true
else
	ghcr=false
fi

echo "digest=$digest"
echo "ghcr=$ghcr"
