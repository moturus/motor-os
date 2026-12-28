#!/usr/bin/env bash
# Stamp all HTML documentation pages under img_files/motor-toolchain/user/lib/www/
# with a small gray footer line naming the latest commit on the current branch.
# Run manually; not invoked automatically by build or test scripts.

set -euo pipefail

if [ "$#" -ne 0 ]; then
	printf 'usage: %s\n' "$0" >&2
	exit 2
fi

ROOT_DIR="$(cd "$(dirname "$0")/../.." && pwd -P)"
WWW_DIR="$ROOT_DIR/img_files/motor-toolchain/user/lib/www"

git_meta="$(git -C "$ROOT_DIR" log -1 --format='%H %cs' HEAD)"
read -r full_hash commit_date <<< "$git_meta"
commit="${full_hash:0:6}"
if [[ ! "$commit" =~ ^[0-9a-f]{6}$ || ! "$commit_date" =~ ^[0-9]{4}-[0-9]{2}-[0-9]{2}$ ]]; then
	echo "tag-docs: unexpected git metadata: $git_meta" >&2
	exit 1
fi

css_rule='.foot .commit { font-size: .75rem; color: #808080; margin: .75rem 0 0; }'
footer_line="    <p class=\"commit\">Motor OS commit $commit $commit_date</p>"

tmp=""
trap 'rm -f "$tmp"' EXIT

tagged=0
updated=0

shopt -s nullglob
for file in "$WWW_DIR"/*.html; do
	# Skip HTML fragments such as sidebar.html.
	read -r first_line < "$file" || continue
	[[ "${first_line,,}" == "<!doctype html>"* ]] || continue

	has_css=0
	if grep -qE '^\.foot \.commit[[:space:]]*\{' "$file"; then
		has_css=1
	fi

	tmp="$(mktemp "$WWW_DIR/.tag-docs.XXXXXX")"
	if ! awk -v has_css="$has_css" -v css_rule="$css_rule" -v footer_line="$footer_line" '
		/<style>/ { in_style = 1; saw_style = 1 }
		/<\/style>/ { in_style = 0 }
		/<footer class="foot">/ { in_foot = 1 }

		in_style && /^\.foot \.commit[[:space:]]*\{/ {
			print css_rule
			wrote_css = 1
			next
		}
		in_style && !has_css && !wrote_css && /^\.foot p[[:space:]]*\{/ {
			print
			print css_rule
			wrote_css = 1
			next
		}

		in_foot && /^[[:space:]]*<p class="commit">.*<\/p>[[:space:]]*$/ {
			print footer_line
			wrote_commit = 1
			next
		}
		in_foot && !wrote_commit && /^[[:space:]]*<\/div>[[:space:]]*$/ {
			print footer_line
			print
			wrote_commit = 1
			next
		}
		in_foot && /^[[:space:]]*<\/footer>[[:space:]]*$/ {
			if (!wrote_commit) {
				print footer_line
				wrote_commit = 1
			}
			in_foot = 0
			print
			next
		}

		{ print }

		END {
			if (saw_style && !wrote_css) {
				print "tag-docs: missing .foot CSS rule" > "/dev/stderr"
				exit 1
			}
			if (!wrote_commit) {
				print "tag-docs: missing <footer class=\"foot\">" > "/dev/stderr"
				exit 1
			}
		}
	' "$file" > "$tmp"; then
		echo "tag-docs: failed to tag $file" >&2
		exit 1
	fi

	tagged=$((tagged + 1))
	if ! cmp -s "$tmp" "$file"; then
		chmod --reference="$file" "$tmp"
		mv -f "$tmp" "$file"
		updated=$((updated + 1))
	else
		rm -f "$tmp"
	fi
	tmp=""
done

if [ "$tagged" -eq 0 ]; then
	echo "tag-docs: no HTML doc pages found in $WWW_DIR" >&2
	exit 1
fi

printf 'Tagged %d HTML doc pages (%d updated) with: Motor OS commit %s %s\n' \
	"$tagged" "$updated" "$commit" "$commit_date"
