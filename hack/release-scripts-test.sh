#!/bin/sh
# Tests hack/changelog-section.sh, hack/forgejo-release.sh,
# hack/github-release.sh and hack/forgejo-release-digest.sh without network:
# a fake curl first on PATH answers the Forgejo and GitHub APIs from a
# scenario.
#
# usage: sh hack/release-scripts-test.sh   (or make release-scripts)
set -eu

root=$(cd "$(dirname "$0")/.." && pwd)
section=$root/hack/changelog-section.sh
release=$root/hack/forgejo-release.sh
github=$root/hack/github-release.sh
digestsh=$root/hack/forgejo-release-digest.sh

tmp=$(mktemp -d "${TMPDIR:-/tmp}/release-scripts-test.XXXXXX")
trap 'rm -rf "$tmp"' EXIT

failures=0
ok() { echo "ok   $1"; }
fail() {
	echo "FAIL $1"
	failures=$((failures + 1))
}
# check NAME COMMAND...: the command's exit status decides.
check() {
	name=$1
	shift
	if "$@"; then ok "$name"; else fail "$name"; fi
}
has() { grep -qF -- "$2" "$1"; }
hasnt() { ! grep -qF -- "$2" "$1"; }
is() { [ "$(cat "$1")" = "$2" ]; }

# ---------------------------------------------------------------------------
# changelog-section.sh

out=$tmp/out
err=$tmp/err

rc=0
sh "$section" v0.0.2 "$root/CHANGELOG.md" >"$out" 2>"$err" || rc=$?
check "v0.0.2: exit 0" [ "$rc" -eq 0 ]
check "v0.0.2: starts with ### Added" [ "$(sed -n 1p "$out")" = "### Added" ]
check "v0.0.2: has the Fixed bullet" has "$out" "### Fixed"
check "v0.0.2: nothing from 0.0.1" hasnt "$out" "0.0.1"
check "v0.0.2: no heading" hasnt "$out" "## [0.0.2]"

rc=0
sh "$section" v0.0.1 "$root/CHANGELOG.md" >"$out" 2>"$err" || rc=$?
check "v0.0.1: exit 0" [ "$rc" -eq 0 ]
check "v0.0.1: starts with First version." [ "$(sed -n 1p "$out")" = "First version." ]
check "v0.0.1: ends with the last bullet" [ "$(tail -n 1 "$out")" = "  External Secrets Operator 2.15." ]
check "v0.0.1: no link references" hasnt "$out" "]: https://"

rc=0
sh "$section" v9.9.9 "$root/CHANGELOG.md" >"$out" 2>"$err" || rc=$?
check "v9.9.9: exit 1" [ "$rc" -eq 1 ]
check "v9.9.9: empty stdout" [ ! -s "$out" ]
check "v9.9.9: ::error:: names tag and heading" has "$err" '::error::CHANGELOG.md has no section "## [9.9.9]" for tag v9.9.9'

fixture=$tmp/CHANGELOG.md
cat >"$fixture" <<'EOF'
# Changelog

## [Unreleased]

## [2.0.0] - 2027-01-01

## [1x2x3] - 2026-06-01

- not 1.2.3

## [1.2.3]

- undated

## [1.0.0] - 2026-01-01

- first

[1.0.0]: https://example.com/releases/tag/v1.0.0
EOF

rc=0
sh "$section" v2.0.0 "$fixture" >"$out" 2>"$err" || rc=$?
check "empty section: exit 1" [ "$rc" -eq 1 ]
check "empty section: empty stdout" [ ! -s "$out" ]
check "empty section: ::error::" has "$err" '::error::CHANGELOG.md section "## [2.0.0]" for tag v2.0.0 is empty'

rc=0
sh "$section" v1.2.3 "$fixture" >"$out" 2>"$err" || rc=$?
check "undated heading: exit 0" [ "$rc" -eq 0 ]
check "undated heading matches" is "$out" "- undated"
check "version is not a regex" hasnt "$out" "not 1.2.3"

rc=0
sh "$section" v1.0.0 "$fixture" >"$out" 2>"$err" || rc=$?
check "last section: exit 0" [ "$rc" -eq 0 ]
check "last section without link refs" is "$out" "- first"

# ---------------------------------------------------------------------------
# forgejo-release.sh with a fake curl

bin=$tmp/bin
mkdir "$bin"
cat >"$bin/curl" <<'EOF'
#!/bin/sh
# Fake curl: records the call to $FAKE_LOG (never the header from stdin) and
# the other -H values to $FAKE_LOG.headers, answers from FAKE_GET_CODE /
# FAKE_GET_BODY / FAKE_WRITE_CODE / FAKE_WRITE_BODY. The stdin header must be
# $FAKE_AUTH, by default the Forgejo token header.
set -eu
method=GET out= data= url=
while [ $# -gt 0 ]; do
	case $1 in
	-X) method=$2; shift ;;
	-o) out=$2; shift ;;
	--data-binary) data=${2#@}; shift ;;
	-H)
		if [ "$2" != @- ]; then echo "$2" >>"$FAKE_LOG.headers"; fi
		shift
		;;
	-w) shift ;;
	-*) ;;
	*) url=$1 ;;
	esac
	shift
done
header=$(cat)
if [ "$header" = "${FAKE_AUTH:-Authorization: token ${FORGEJO_TOKEN:-}}" ]; then auth=ok; else auth=bad; fi
echo "$method $url auth=$auth" >>"$FAKE_LOG"
if [ -n "$data" ]; then cp "$data" "$FAKE_LOG.$method.json"; fi
case $method in
GET) code=$FAKE_GET_CODE body=$FAKE_GET_BODY ;;
*) code=$FAKE_WRITE_CODE body=${FAKE_WRITE_BODY:-'{"id":43,"tag_name":"x","html_url":"https://forge.example/o/r/releases/tag/x","author":{"id":7,"html_url":"https://forge.example/u"}}'} ;;
esac
printf '%s\n' "$body" >"$out"
printf '%s' "$code"
EOF
chmod +x "$bin/curl"

token=fake-token-5f3c9a
digest=sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef
notes=$tmp/notes.md
printf '### Added\n\n- A "quoted" word, a back\\slash and a\ttab.\n' >"$notes"

log=$tmp/curl.log
summary=$tmp/summary.md

# run_release NAME [VAR=value...]: runs forgejo-release.sh with the defaults
# overridden by the arguments; sets rc, and writes $out, $err, $log, $summary.
run_release() {
	rm -f "$log" "$log".* "$summary"
	: >"$log"
	rc=0
	env PATH="$bin:$PATH" FAKE_LOG="$log" \
		FAKE_GET_CODE=404 FAKE_GET_BODY='{"message":"not found"}' FAKE_WRITE_CODE=201 \
		TAG=v0.0.2 NOTES="$notes" REGISTRY=harbor.example PROJECT=proj \
		IMAGE=img GHCR_IMAGE=ghcr.io/owner/img DIGEST="$digest" GHCR_COPIED=true \
		FORGEJO_TOKEN="$token" GITHUB_SERVER_URL=https://forge.example \
		GITHUB_REPOSITORY=owner/repo GITHUB_STEP_SUMMARY="$summary" \
		RUNNER_TEMP="$tmp" "$@" sh "$release" >"$out" 2>"$err" || rc=$?
}
no_token() {
	for f in "$out" "$err" "$summary" "$log" "$log".*; do
		[ -f "$f" ] || continue
		if grep -qF "$token" "$f"; then return 1; fi
	done
}

run_release
post=$log.POST.json
check "404: exit 0" [ "$rc" -eq 0 ]
check "404: GET by tag" has "$log" "GET https://forge.example/api/v1/repos/owner/repo/releases/tags/v0.0.2 auth=ok"
check "404: POST releases" has "$log" "POST https://forge.example/api/v1/repos/owner/repo/releases auth=ok"
check "404: no PATCH" hasnt "$log" "PATCH"
check "404: Harbor tag ref" has "$post" "\`harbor.example/proj/img:v0.0.2\`"
check "404: Harbor digest ref" has "$post" "\`harbor.example/proj/img@$digest\`"
check "404: GHCR tag ref" has "$post" "\`ghcr.io/owner/img:v0.0.2\`"
check "404: GHCR digest ref" has "$post" "\`ghcr.io/owner/img@$digest\`"
check "404: tag and name" has "$post" '{"tag_name":"v0.0.2","name":"v0.0.2","body":"### Added\n\n'
check "404: not draft, not prerelease" has "$post" '"draft":false,"prerelease":false}'
check "404: JSON escapes" has "$post" 'A \"quoted\" word, a back\\slash and a\ttab.'
check "404: request is one line" [ "$(wc -l <"$post" | tr -d ' ')" -eq 1 ]
check "404: prints created" has "$out" "created release v0.0.2 (id 43)"
check "404: prints html_url" has "$out" "https://forge.example/o/r/releases/tag/x"
check "404: step summary" has "$summary" "created release v0.0.2 (id 43)"
check "404: token never printed" no_token

run_release FAKE_GET_CODE=200 FAKE_GET_BODY='{
  "id": 42,
  "tag_name": "v0.0.2",
  "author": {"id": 7}
}' FAKE_WRITE_CODE=200
check "200: exit 0" [ "$rc" -eq 0 ]
check "200: PATCH releases/42" has "$log" "PATCH https://forge.example/api/v1/repos/owner/repo/releases/42 auth=ok"
check "200: no POST" hasnt "$log" "POST"
check "200: prints updated" has "$out" "updated release v0.0.2 (id 42)"
check "200: token never printed" no_token

run_release FAKE_GET_CODE=200 FAKE_GET_BODY='{"tag_name":"v0.0.2","author":{"id":7}}' FAKE_WRITE_CODE=200
check "200 without leading id: exit 1" [ "$rc" -eq 1 ]
check "200 without leading id: no write" [ "$(wc -l <"$log" | tr -d ' ')" -eq 1 ]

run_release FAKE_GET_CODE=500 FAKE_GET_BODY='{"message":"boom"}'
check "500: exit 1" [ "$rc" -eq 1 ]
check "500: ::error:: with code" has "$err" "::error::GET releases/tags/v0.0.2 returned 500"
check "500: no POST or PATCH" [ "$(wc -l <"$log" | tr -d ' ')" -eq 1 ]
check "500: token never printed" no_token

run_release FAKE_WRITE_CODE=403
check "POST 403: exit 1" [ "$rc" -eq 1 ]
check "POST 403: ::error:: with code" has "$err" "returned 403, expected 201"
check "POST 403: token never printed" no_token

run_release GHCR_COPIED=false
check "GHCR skipped: exit 0" [ "$rc" -eq 0 ]
check "GHCR skipped: line" has "$post" "- GHCR copy skipped (GHCR_TOKEN not set); see the Mirror release to GHCR workflow."
check "GHCR skipped: no ghcr.io ref" hasnt "$post" "ghcr.io"
check "GHCR skipped: Harbor digest ref" has "$post" "\`harbor.example/proj/img@$digest\`"

run_release TAG=v1.0.0-rc.1
check "rc tag: prerelease" has "$post" '"prerelease":true}'

run_release DIGEST=sha256:abc
check "bad digest: exit 1" [ "$rc" -eq 1 ]
check "bad digest: no curl call" [ ! -s "$log" ]

run_release DIGEST="sha256:0123456789ABCDEF0123456789abcdef0123456789abcdef0123456789abcdef"
check "uppercase digest: exit 1" [ "$rc" -eq 1 ]

run_release TAG='v1.0.0/../x'
check "bad tag: exit 1" [ "$rc" -eq 1 ]
check "bad tag: no curl call" [ ! -s "$log" ]

run_release FORGEJO_TOKEN=
check "no token: exit 1" [ "$rc" -eq 1 ]
check "no token: names it" has "$err" "FORGEJO_TOKEN"
check "no token: no curl call" [ ! -s "$log" ]

printf 'bad\001byte\n' >"$tmp/ctrl.md"
run_release NOTES="$tmp/ctrl.md"
check "control character: exit 1" [ "$rc" -eq 1 ]
check "control character: no curl call" [ ! -s "$log" ]

# ---------------------------------------------------------------------------
# github-release.sh with a fake curl

commit=3746436917adf43faf82c2dbe8fa283b155d93fa
gh_write_body='{"url":"https://api.example/repos/owner/repo/releases/77","html_url":"https://github.example/owner/repo/releases/tag/v0.0.2","id":77,"author":{"login":"k","id":7,"html_url":"https://github.example/k"}}'

# run_github [VAR=value...]: runs github-release.sh like run_release.
run_github() {
	rm -f "$log" "$log".* "$summary"
	: >"$log"
	rc=0
	env PATH="$bin:$PATH" FAKE_LOG="$log" FAKE_AUTH="Authorization: Bearer $token" \
		FAKE_GET_CODE=404 FAKE_GET_BODY='{"message":"Not Found"}' FAKE_WRITE_CODE=201 \
		FAKE_WRITE_BODY="$gh_write_body" \
		TAG=v0.0.2 NOTES="$notes" GHCR_IMAGE=ghcr.io/owner/img DIGEST="$digest" \
		GHCR_COPIED=true COMMIT="$commit" RELEASE_TAGS='v0.0.1 v0.0.2' \
		GITHUB_REPO=owner/repo GITHUB_API=https://api.example GHCR_TOKEN="$token" \
		GITHUB_STEP_SUMMARY="$summary" RUNNER_TEMP="$tmp" \
		"$@" sh "$github" >"$out" 2>"$err" || rc=$?
}
# lines FILE: the number of lines in FILE.
lines() { wc -l <"$1" | tr -d ' '; }

run_github
post=$log.POST.json
check "github create: exit 0" [ "$rc" -eq 0 ]
check "github create: GET by tag" has "$log" "GET https://api.example/repos/owner/repo/releases/tags/v0.0.2 auth=ok"
check "github create: POST releases" has "$log" "POST https://api.example/repos/owner/repo/releases auth=ok"
check "github create: no PATCH" hasnt "$log" "PATCH"
check "github create: tag and name" has "$post" '{"tag_name":"v0.0.2","name":"v0.0.2","body":"### Added\n\n'
check "github create: not draft, not prerelease" has "$post" '"draft":false,"prerelease":false,'
check "github create: target_commitish" has "$post" "\"target_commitish\":\"$commit\""
check "github create: latest" has "$post" '"make_latest":"true"}'
check "github create: GHCR digest ref" has "$post" "\`ghcr.io/owner/img@$digest\`"
check "github create: request is one line" [ "$(lines "$post")" -eq 1 ]
check "github create: prints created" has "$out" "created GitHub release v0.0.2 (id 77)"
check "github create: prints release html_url" has "$out" "https://github.example/owner/repo/releases/tag/v0.0.2"
check "github create: not the author's html_url" hasnt "$out" "https://github.example/k"
check "github create: step summary" has "$summary" "created GitHub release v0.0.2 (id 77)"
check "github create: token never printed" no_token

run_github FAKE_GET_CODE=200 FAKE_GET_BODY='{"url":"https://api.example/repos/owner/repo/releases/77","html_url":"https://github.example/owner/repo/releases/tag/v0.0.2","id":77,"author":{"login":"k","id":7},"body":"has \"id\":5 inside"}' FAKE_WRITE_CODE=200
check "github update: exit 0" [ "$rc" -eq 0 ]
check "github update: PATCH releases/77" has "$log" "PATCH https://api.example/repos/owner/repo/releases/77 auth=ok"
check "github update: not the author id" hasnt "$log" "/releases/7 "
check "github update: not the id in the body" hasnt "$log" "/releases/5"
check "github update: no POST" hasnt "$log" "POST"
check "github update: prints updated" has "$out" "updated GitHub release v0.0.2 (id 77)"
check "github update: token never printed" no_token

run_github FAKE_GET_CODE=200 FAKE_GET_BODY='{"url":"https://api.example/x","author":{"id":7}}' FAKE_WRITE_CODE=200
check "github without top-level id: exit 1" [ "$rc" -eq 1 ]
check "github without top-level id: no write" [ "$(lines "$log")" -eq 1 ]
check "github without top-level id: token never printed" no_token

run_github
check "github headers: Accept" has "$log.headers" "Accept: application/vnd.github+json"
check "github headers: API version" has "$log.headers" "X-GitHub-Api-Version: 2022-11-28"
check "github headers: Bearer auth" hasnt "$log" "auth=bad"
run_github FAKE_AUTH="Authorization: token $token"
check "github headers: not the token form" has "$log" "auth=bad"
check "github headers: token never printed" no_token

run_github GHCR_TOKEN=
check "github unset token: exit 0" [ "$rc" -eq 0 ]
check "github unset token: notice" has "$out" "::notice::GHCR_TOKEN not set, skipping the GitHub release"
check "github unset token: step summary" has "$summary" "GHCR_TOKEN not set, skipping the GitHub release"
check "github unset token: no curl call" [ ! -s "$log" ]

run_github TAG=v0.0.1
check "github latest: older tag is not latest" has "$post" '"make_latest":"false"}'
run_github TAG=v0.0.10 RELEASE_TAGS='v0.0.9 v0.0.10'
check "github latest: v0.0.10 > v0.0.9" has "$post" '"make_latest":"true"}'
run_github TAG=v0.0.9 RELEASE_TAGS='v0.0.9 v0.0.10'
check "github latest: v0.0.9 < v0.0.10" has "$post" '"make_latest":"false"}'
run_github TAG=v1.0.0-rc.1 RELEASE_TAGS='v0.0.2 v1.0.0-rc.1'
check "github latest: rc is prerelease" has "$post" '"prerelease":true,'
check "github latest: rc is not latest" has "$post" '"make_latest":"false"}'
check "github latest: token never printed" no_token

# request_body FILE: the "body" string of a request, as written in the JSON.
request_body() { sed 's/.*"body":"\(.*\)","draft":.*/\1/' "$1"; }
for copied in true false; do
	run_release GHCR_COPIED=$copied
	request_body "$log.POST.json" >"$tmp/forgejo-body"
	run_github GHCR_COPIED=$copied
	request_body "$log.POST.json" >"$tmp/github-body"
	sed 's/\\n- `harbor\.example\/proj\/img:v0\.0\.2`\\n- `harbor\.example\/proj\/img@sha256:[0-9a-f]*`//' \
		"$tmp/forgejo-body" >"$tmp/forgejo-body-no-harbor"
	check "same body (GHCR $copied): the Forgejo body has the Harbor refs" has "$tmp/forgejo-body" "harbor.example"
	check "same body (GHCR $copied): GitHub = Forgejo without Harbor" cmp -s "$tmp/forgejo-body-no-harbor" "$tmp/github-body"
	check "same body (GHCR $copied): no Harbor host on GitHub" hasnt "$log.POST.json" "harbor.example"
done

# The Harbor refs are left out, so REGISTRY, PROJECT and IMAGE are not needed.
rm -f "$log" "$log".* "$summary"
: >"$log"
rc=0
env -u REGISTRY -u PROJECT -u IMAGE PATH="$bin:$PATH" FAKE_LOG="$log" \
	FAKE_AUTH="Authorization: Bearer $token" FAKE_GET_CODE=404 FAKE_GET_BODY='{}' \
	FAKE_WRITE_CODE=201 FAKE_WRITE_BODY="$gh_write_body" \
	TAG=v0.0.2 NOTES="$notes" GHCR_IMAGE=ghcr.io/owner/img DIGEST="$digest" \
	GHCR_COPIED=true COMMIT="$commit" RELEASE_TAGS=v0.0.2 GITHUB_REPO=owner/repo \
	GITHUB_API=https://api.example GHCR_TOKEN="$token" RUNNER_TEMP="$tmp" \
	sh "$github" >"$out" 2>"$err" || rc=$?
check "github without REGISTRY PROJECT IMAGE: exit 0" [ "$rc" -eq 0 ]
check "github without REGISTRY PROJECT IMAGE: POST" has "$log" "POST https://api.example/repos/owner/repo/releases auth=ok"

run_github FAKE_GET_CODE=500 FAKE_GET_BODY='{"message":"boom"}'
check "github GET 500: exit 1" [ "$rc" -eq 1 ]
check "github GET 500: ::error:: with code" has "$err" "::error::GET releases/tags/v0.0.2 returned 500"
check "github GET 500: no POST or PATCH" [ "$(lines "$log")" -eq 1 ]
check "github GET 500: token never printed" no_token

run_github FAKE_GET_CODE=401 FAKE_GET_BODY='{"message":"Bad credentials"}'
check "github GET 401: exit 1" [ "$rc" -eq 1 ]
check "github GET 401: scope hint" has "$err" "repo scope"
check "github GET 401: token never printed" no_token

run_github FAKE_WRITE_CODE=422 FAKE_WRITE_BODY='{"message":"Validation Failed"}'
check "github POST 422: exit 1" [ "$rc" -eq 1 ]
check "github POST 422: ::error:: with code" has "$err" "returned 422, expected 201"
check "github POST 422: mirror hint" has "$err" "push mirror"
check "github POST 422: token never printed" no_token

run_github FAKE_WRITE_CODE=403 FAKE_WRITE_BODY='{"message":"Resource not accessible"}'
check "github POST 403: exit 1" [ "$rc" -eq 1 ]
check "github POST 403: ::error:: with code" has "$err" "returned 403, expected 201"
check "github POST 403: scope hint" has "$err" "repo scope"
check "github POST 403: token never printed" no_token

for bad in COMMIT=abc GITHUB_REPO=evil GITHUB_REPO=owner/../x GITHUB_API=http://x \
	DIGEST=sha256:abc TAG='v1.0.0/../x' RELEASE_TAGS=; do
	run_github "$bad"
	check "github $bad: exit 1" [ "$rc" -eq 1 ]
	check "github $bad: no curl call" [ ! -s "$log" ]
	check "github $bad: token never printed" no_token
done

# ---------------------------------------------------------------------------
# forgejo-release-digest.sh with a fake curl

other=sha256:fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210

# run_digest BODY [VAR=value...]: runs forgejo-release-digest.sh with the
# Forgejo release body string BODY (as escaped in JSON).
run_digest() {
	rm -f "$log" "$log".*
	: >"$log"
	rc=0
	release_json="{\"id\":42,\"tag_name\":\"v0.0.2\",\"body\":\"$1\",\"author\":{\"id\":7}}"
	shift
	env PATH="$bin:$PATH" FAKE_LOG="$log" FAKE_GET_CODE=200 \
		FAKE_GET_BODY="$release_json" FAKE_WRITE_CODE=500 \
		TAG=v0.0.2 REGISTRY=harbor.example PROJECT=proj IMAGE=img \
		GHCR_IMAGE=ghcr.io/owner/img FORGEJO_TOKEN="$token" \
		GITHUB_SERVER_URL=https://forge.example GITHUB_REPOSITORY=owner/repo \
		RUNNER_TEMP="$tmp" "$@" sh "$digestsh" >"$out" 2>"$err" || rc=$?
}
images() {
	printf '### Added\\n\\n- `x`\\n\\n### Images\\n\\n- `harbor.example/proj/img:v0.0.2`\\n- `harbor.example/proj/img@%s`\\n%s' "$1" "$2"
}
ghcr_lines="- \`ghcr.io/owner/img:v0.0.2\`\\n- \`ghcr.io/owner/img@$digest\`\\n"
skip_line='- GHCR copy skipped (GHCR_TOKEN not set); see the Mirror release to GHCR workflow.\n'

run_digest "$(images "$digest" "$ghcr_lines")"
check "digest both refs: exit 0" [ "$rc" -eq 0 ]
check "digest both refs: GET by tag" has "$log" "GET https://forge.example/api/v1/repos/owner/repo/releases/tags/v0.0.2 auth=ok"
check "digest both refs: one curl call" [ "$(lines "$log")" -eq 1 ]
check "digest both refs: stdout" is "$out" "digest=$digest
ghcr=true"
check "digest both refs: token never printed" no_token

run_digest "$(images "$digest" "$skip_line")"
check "digest GHCR skipped: exit 0" [ "$rc" -eq 0 ]
check "digest GHCR skipped: stdout" is "$out" "digest=$digest
ghcr=false"

run_digest "- pinned \`other.example/proj/img@$other\` and \`harbor.example/proj/imgx@$other\`\\n$(images "$digest" "$ghcr_lines")"
check "digest in the notes: exit 0" [ "$rc" -eq 0 ]
check "digest in the notes: ignored" is "$out" "digest=$digest
ghcr=true"

# A regex would let the dots in REGISTRY match any character.
run_digest "- \`harborXexample/proj/img@$other\`\\n$(images "$digest" "$ghcr_lines")"
check "digest registry dots are literal: exit 0" [ "$rc" -eq 0 ]
check "digest registry dots are literal: Harbor digest only" is "$out" "digest=$digest
ghcr=true"

run_digest "$(images "$digest" "- \`harbor.example/proj/img@$other\`\\n")"
check "digest two Harbor digests: exit 1" [ "$rc" -eq 1 ]
check "digest two Harbor digests: ::error::" has "$err" "::error::the Forgejo release for v0.0.2 has more than one Harbor digest"
check "digest two Harbor digests: empty stdout" [ ! -s "$out" ]

run_digest '### Added\n\n- nothing'
check "digest none: exit 1" [ "$rc" -eq 1 ]
check "digest none: ::error:: names the tag" has "$err" "::error::the Forgejo release for v0.0.2 has no Harbor digest"
check "digest none: empty stdout" [ ! -s "$out" ]

run_digest x FAKE_GET_CODE=404 FAKE_GET_BODY='{"message":"not found"}'
check "digest 404: exit 1" [ "$rc" -eq 1 ]
check "digest 404: ::error::" has "$err" "::error::no Forgejo release for v0.0.2"
check "digest 404: empty stdout" [ ! -s "$out" ]
check "digest 404: token never printed" no_token

run_digest x FAKE_GET_CODE=500 FAKE_GET_BODY='{"message":"boom"}'
check "digest 500: exit 1" [ "$rc" -eq 1 ]
check "digest 500: ::error:: with code" has "$err" "::error::GET releases/tags/v0.0.2 returned 500"
check "digest 500: token never printed" no_token

run_digest x TAG='v1/../x'
check "digest bad tag: exit 1" [ "$rc" -eq 1 ]
check "digest bad tag: no curl call" [ ! -s "$log" ]

run_digest x FORGEJO_TOKEN=
check "digest no token: exit 1" [ "$rc" -eq 1 ]
check "digest no token: no curl call" [ ! -s "$log" ]

if [ "$failures" -gt 0 ]; then
	echo "$failures failed"
	exit 1
fi
echo "all ok"
