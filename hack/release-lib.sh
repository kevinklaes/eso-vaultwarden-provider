# Shared code for the release scripts; sourced, not run:
#
#   . "$(dirname "$0")/release-lib.sh"
#
# Used by hack/forgejo-release.sh and hack/github-release.sh (the checks, the
# body, the request) and hack/forgejo-release-digest.sh (the tag check), so
# the release body and its JSON are built in one place. POSIX sh: no
# `local`, so function variables carry an rl_ prefix.

# release_check_digest: DIGEST must be sha256:<64 lowercase hex>.
release_check_digest() {
	case $DIGEST in
	sha256:*) rl_hex=${DIGEST#sha256:} ;;
	*) rl_hex= ;;
	esac
	if [ ${#rl_hex} -ne 64 ] || [ -n "$(printf '%s' "$rl_hex" | tr -d '0123456789abcdef')" ]; then
		echo "::error::DIGEST is not sha256:<64 lowercase hex>: $DIGEST" >&2
		exit 1
	fi
}

# release_check_tag: TAG must start with v and use only A-Za-z0-9._-, so it
# is safe in a URL path and in JSON.
release_check_tag() {
	case $TAG in
	v*) ;;
	*)
		echo "::error::TAG does not start with v: $TAG" >&2
		exit 1
		;;
	esac
	if [ -n "$(printf '%s' "$TAG" | tr -d 'A-Za-z0-9._-')" ]; then
		echo "::error::TAG has characters other than A-Z a-z 0-9 . _ -: $TAG" >&2
		exit 1
	fi
}

# release_check_notes: NOTES must be a readable file.
release_check_notes() {
	if [ ! -r "$NOTES" ]; then
		echo "::error::cannot read release notes $NOTES" >&2
		exit 1
	fi
}

# release_prerelease TAG: prints true for a tag with a -, false otherwise.
release_prerelease() {
	case $1 in
	*-*) echo true ;;
	*) echo false ;;
	esac
}

# release_body OUT: writes the release body to OUT: the NOTES file, then the
# image refs with DIGEST. The Harbor refs (REGISTRY/PROJECT/IMAGE) come first
# unless RELEASE_HARBOR_REFS is false; then the GHCR refs if GHCR_COPIED is
# true, else a line saying the copy was skipped. Fails on control characters
# other than tab, which the JSON escaper does not handle.
release_body() {
	{
		cat "$NOTES"
		printf '\n### Images\n\n'
		if [ "${RELEASE_HARBOR_REFS:-true}" != false ]; then
			rl_harbor=$REGISTRY/$PROJECT/$IMAGE
			printf -- "- \`%s:%s\`\n" "$rl_harbor" "$TAG"
			printf -- "- \`%s@%s\`\n" "$rl_harbor" "$DIGEST"
		fi
		if [ "$GHCR_COPIED" = true ]; then
			printf -- "- \`%s:%s\`\n" "$GHCR_IMAGE" "$TAG"
			printf -- "- \`%s@%s\`\n" "$GHCR_IMAGE" "$DIGEST"
		else
			echo '- GHCR copy skipped (GHCR_TOKEN not set); see the Mirror release to GHCR workflow.'
		fi
	} >"$1"

	# Tabs are escaped by release_request; any other control character
	# would make invalid JSON, so it is refused.
	if tr -d '\t' <"$1" | LC_ALL=C grep -q '[[:cntrl:]]'; then
		echo "::error::release body has control characters other than tab" >&2
		exit 1
	fi
}

# release_request BODY TAG PRERELEASE [EXTRA]: prints the release request as
# one line of JSON. EXTRA is put in as-is before the closing brace, so it
# must be valid JSON members starting with a comma, built from values the
# caller has already validated.
release_request() {
	LC_ALL=C awk -v tag="$2" -v prerelease="$3" -v extra="${4:-}" '
		# One character at a time: awks disagree on backslashes in gsub.
		function esc(s,    out, i, c) {
			out = ""
			for (i = 1; i <= length(s); i++) {
				c = substr(s, i, 1)
				if (c == "\\") out = out "\\\\"
				else if (c == "\"") out = out "\\\""
				else if (c == "\t") out = out "\\t"
				else out = out c
			}
			return out
		}
		{ body = body (NR > 1 ? "\\n" : "") esc($0) }
		END {
			printf "{\"tag_name\":\"%s\",\"name\":\"%s\",\"body\":\"%s\",\"draft\":false,\"prerelease\":%s%s}\n", tag, tag, body, prerelease, extra
		}
	' "$1"
}

# release_json_field KEY FILE: prints the top-level value of KEY in the JSON
# object in FILE, if it is a number or a string (a string is printed as it is
# written, without decoding escapes). Keys of nested objects and text inside
# strings are never matched. Prints nothing if the key is not there.
release_json_field() {
	tr -d '\n' <"$2" | LC_ALL=C awk -v key="$1" '
		{
			s = $0
			n = length(s)
			depth = 0; instr = 0; cur = ""; last = ""
			for (i = 1; i <= n; i++) {
				c = substr(s, i, 1)
				if (instr) {
					if (c == "\\") { cur = cur c substr(s, i + 1, 1); i++; continue }
					if (c == "\"") { instr = 0; last = cur; continue }
					cur = cur c
					continue
				}
				if (c == "\"") { instr = 1; cur = ""; continue }
				if (c == "{" || c == "[") { depth++; last = ""; continue }
				if (c == "}" || c == "]") { depth--; last = ""; continue }
				if (c == ",") { last = ""; continue }
				if (c == ":" && depth == 1 && last == key) {
					j = i + 1
					while (j <= n && index(" \t\r", substr(s, j, 1))) j++
					c = substr(s, j, 1)
					if (c == "\"") {
						v = ""
						for (j++; j <= n; j++) {
							c = substr(s, j, 1)
							if (c == "\\") { v = v c substr(s, j + 1, 1); j++; continue }
							if (c == "\"") break
							v = v c
						}
						print v
					} else {
						v = ""
						while (j <= n && index("0123456789", substr(s, j, 1))) { v = v substr(s, j, 1); j++ }
						if (v != "") print v
					}
					exit
				}
				if (c == ":") { last = "" }
			}
		}
	'
}
