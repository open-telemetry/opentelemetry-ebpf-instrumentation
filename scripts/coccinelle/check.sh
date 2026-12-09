#!/usr/bin/env bash
# Copyright The OpenTelemetry Authors
# Copyright Authors of Tetragon
# SPDX-License-Identifier: Apache-2.0

# Run the Coccinelle checks (*.cocci) in this directory on the eBPF code, and
# fail if any of them reports something. Requires spatch with Python support,
# see coccinelle.Dockerfile and the docker-coccicheck make target. Based on
# contrib/coccinelle/check.sh from cilium/tetragon#6007 (commit 35fa01d3).
#
# Each check is first run on its test cases, tests/<check>.c, which every check
# must have: the lines ending with a "// REPORT" comment, at least one, must be
# reported, and nothing else.

set -euo pipefail

dir=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$dir/../.." && pwd)

# spatch lists the files with an unquoted find and reads --ignore as a regex.
case $root in
*[!A-Za-z0-9_./-]*)
	echo "spatch can't handle the path $root, run make docker-coccicheck instead." >&2
	exit 1
	;;
esac

jobs=$(getconf _NPROCESSORS_ONLN 2>/dev/null || nproc)

# spatch writes temporary files in its working directory with --jobs, while the
# sources can be read-only.
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
cd "$tmp"

# spatch_report <cocci> <spatch arguments>: print the reports of a check, with
# paths relative to the repository.
spatch_report() {
	local cocci=$1 out
	shift
	if ! out=$(spatch --very-quiet -D report --no-includes \
		--macro-file-builtins "$dir/macros.h" \
		--sp-file "$cocci" "$@" 2>&1); then
		echo "$out" >&2
		echo "spatch failed on $(basename "$cocci")" >&2
		exit 1
	fi
	if [ -n "$out" ]; then
		while IFS= read -r line; do
			echo "${line#"$root/"}"
		done <<<"$out" | sort
	fi
}

# bpfcore holds copied libbpf and generated vmlinux headers, tests holds
# userspace unit tests: neither contains OBI programs. spatch --ignore matches a
# regex from the start of the path, so the trailing slash keeps e.g.
# bpf/tests_x/ checked.
ignored=(bpf/bpfcore/ bpf/tests/)
tree_args=(--include-headers --jobs "$jobs" --dir "$root/bpf")
for path in "${ignored[@]}"; do
	tree_args+=(--ignore "$root/$path")
done

ret=0

for cocci in "$dir"/*.cocci; do
	test="$dir/tests/$(basename "$cocci" .cocci).c"
	name=${test#"$root/"}
	if [ ! -f "$test" ]; then
		echo "$name: missing test file"
		ret=1
		continue
	fi
	expected=$(grep -n '// REPORT$' "$test" | cut -d: -f1 | sort || true)
	if [ -z "$expected" ]; then
		echo "$name: no line ends with // REPORT"
		ret=1
		continue
	fi
	# A line can hold several uses: compare lines, not reports.
	actual=$(spatch_report "$cocci" "$test" | cut -d: -f2 | sort -u)
	missing=$(comm -23 <(echo "$expected") <(echo "$actual"))
	unexpected=$(comm -13 <(echo "$expected") <(echo "$actual"))
	for line in $missing; do
		echo "$name:$line: missing report"
		ret=1
	done
	for line in $unexpected; do
		echo "$name:$line: unexpected report"
		ret=1
	done
done

for cocci in "$dir"/*.cocci; do
	out=$(spatch_report "$cocci" "${tree_args[@]}")
	if [ -n "$out" ]; then
		echo "$out"
		ret=1
	fi
done

# spatch skips a function it can't parse without a word, and no rule checks it.
# Every map delete that grep finds must also be found by spatch.
cat >"$tmp/delete_sites.cocci" <<'EOF'
virtual report

@r@
symbol bpf_map_delete_elem;
expression M, K;
position p;
@@
 bpf_map_delete_elem@p(M, K)

@script:python depends on report@
p << r.p;
@@
print("%s:%s" % (p[0].file, p[0].line))
EOF
seen=$(spatch_report "$tmp/delete_sites.cocci" "${tree_args[@]}" | sort -u)
skip=()
for path in "${ignored[@]}"; do
	skip+=(-e "^$path")
done
found=$(cd "$root" && { grep -rnE --include='*.[ch]' \
	'(^|[^A-Za-z0-9_])bpf_map_delete_elem *\(' bpf || true; } |
	{ grep -v "${skip[@]}" || true; } | cut -d: -f1,2 | sort -u)
for site in $(comm -23 <(echo "$found") <(echo "$seen")); do
	echo "$site: spatch doesn't see this bpf_map_delete_elem call: its function" \
		"can't be parsed (see scripts/coccinelle/macros.h), or the call is in a" \
		"comment or a string"
	ret=1
done

if [ $ret -ne 0 ]; then
	echo "Coccinelle checks failed, see the scripts/coccinelle/*.cocci files for details."
fi
exit $ret
