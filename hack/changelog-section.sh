#!/bin/sh
# Prints the CHANGELOG.md section for a release tag, without its heading.
#
# usage: hack/changelog-section.sh <tag> [changelog]
#
# <tag> is a release tag such as v0.0.2; one leading "v" is dropped to get the
# version. [changelog] defaults to CHANGELOG.md.
#
# The section starts at the line "## [X.Y.Z]" (a date after it, as in
# "## [X.Y.Z] - 2026-12-17", is allowed) and ends before the next line that
# starts with "## [". Link reference lines ("[x]: url") and the blank lines
# around the section are left out. The version is compared as a literal
# string, not as a regular expression.
#
# Exits 1 with an ::error:: line on stderr, and prints nothing on stdout, when
# the section is missing or empty. The release job in
# .github/workflows/publish-image.yml uses this for the release body.
set -eu

if [ $# -lt 1 ] || [ $# -gt 2 ]; then
	echo "usage: $0 <tag> [changelog]" >&2
	exit 2
fi

tag=$1
changelog=${2:-CHANGELOG.md}
version=${tag#v}
if [ -z "$version" ]; then
	echo "usage: $0 <tag> [changelog]" >&2
	exit 2
fi
if [ ! -r "$changelog" ]; then
	echo "::error::cannot read $changelog" >&2
	exit 1
fi
name=$(basename "$changelog")

# found: 0 no heading, 1 heading but empty section, 2 section printed.
out=$(awk -v heading="## [$version]" '
	BEGIN { inside = 0; found = 0; n = 0 }
	{ sub(/\r$/, "") }
	inside && substr($0, 1, 4) == "## [" { inside = 0; done = 1 }
	inside {
		if ($0 ~ /^\[[^]]+\]: /) next
		lines[++n] = $0
		next
	}
	!done && !found && ($0 == heading || substr($0, 1, length(heading) + 1) == heading " ") {
		inside = 1; found = 1
	}
	END {
		first = 0; last = 0
		for (i = 1; i <= n; i++) {
			if (lines[i] ~ /[^ \t]/) { if (!first) first = i; last = i }
		}
		if (!found) { print "0"; exit }
		if (!first) { print "1"; exit }
		print "2"
		for (i = first; i <= last; i++) print lines[i]
	}
' "$changelog")

case $out in
2*)
	printf '%s\n' "$out" | sed '1d'
	;;
1*)
	echo "::error::$name section \"## [$version]\" for tag $tag is empty" >&2
	exit 1
	;;
*)
	echo "::error::$name has no section \"## [$version]\" for tag $tag" >&2
	exit 1
	;;
esac
