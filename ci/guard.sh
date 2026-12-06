#!/usr/bin/env bash
# Deterministic checks of the repository rules.
# It reads git objects only. It does not check out and does not run code from <head>.
# Use: ci/guard.sh <base> <head>        Example: ci/guard.sh origin/main HEAD
set -euo pipefail
export LC_ALL=C # The result must not depend on the locale of the computer.

MAX_DOC_LINES=200  # each document
MAX_SRC_LINES=2000 # the program: all Rust source in src/, without the tests of each file
# A change to a protected path changes the rules. It must be alone in its pull request.
PROTECTED='^(SPEC\.md|CLAUDE\.md|LICENSE|Cargo\.toml|Cargo\.lock|rust-toolchain\.toml|\.cargo/|\.github/|ci/)|(^|/)(\.gitattributes|\.gitmodules|\.?clippy\.toml|\.?rustfmt\.toml)$'

base="$(git merge-base "$1" "$2")"
head="$(git rev-parse --verify "$2^{commit}")"
fail=0
bad() { echo "FAIL: $*"; fail=1; }
lines() { echo $(($(git cat-file blob "$head:$1" | wc -l))); }
# The lines of the program in one source file: the lines before its tests. The tests of a file
# are one module at its end: `#[cfg(test)]`, then `mod tests {`, then lines that are empty or
# start with a space, then `}` as the last line. Rust compiles that module only for a test.
# Each other form gives `bad`: thus no line of the program can be after the start of the tests.
program_lines() {
  git cat-file blob "$head:$1" | awk '
    !start && $0 == "#[cfg(test)]" { start = NR; next }
    !start { next }
    NR == start + 1 { if ($0 != "mod tests {") wrong = 1; next }
    $0 == "" { next }
    closed || ($0 !~ /^ / && $0 != "}") { wrong = 1 }
    $0 == "}" { closed = 1 }
    END { if (start && (wrong || !closed)) print "bad"; else print (start ? start - 1 : NR) }'
}
tests() { { git grep -c -F '#[test]' "$1" -- '*.rs' || true; } | awk -F: '{n += $NF} END {print n + 0}'; }

# 1. Path names are plain. Thus the checks below can read one path on each line.
# 2. Each document is short. 3. The source stays in its budget.
src=0
while IFS= read -r -d '' path; do
  [[ "$path" =~ ^[A-Za-z0-9._/-]+$ ]] || bad "A path name has a character that is not permitted: $(printf '%q' "$path")"
  case "$path" in
    *.md | *.txt)
      n="$(lines "$path")"
      [ "$n" -le "$MAX_DOC_LINES" ] || bad "$path has $n lines. The limit is $MAX_DOC_LINES."
      ;;
    src/*.rs)
      n="$(program_lines "$path")"
      [ "$n" != bad ] || bad "$path: the tests of a source file are one module at its end: \`#[cfg(test)]\`, \`mod tests {\`, the tests, and \`}\`."
      [ "$n" = bad ] || src=$((src + n))
      ;;
  esac
done < <(git ls-tree -r -z --name-only "$head")
[ "$src" -le "$MAX_SRC_LINES" ] || bad "src/ has $src lines with no tests. The limit is $MAX_SRC_LINES."

# 4. No symbolic link and no submodule: each path is a file with its own content.
if git ls-tree -r "$head" | grep -E '^(120000|160000) '; then
  bad "A symbolic link or a submodule is in the tree."
fi

# 5. Tests are append-only: the number does not go down, and no test is ignored.
was="$(tests "$base")"
now="$(tests "$head")"
[ "$now" -ge "$was" ] || bad "The number of tests went down: $was to $now."
if git grep -n -F '#[ignore' "$head" -- '*.rs'; then
  bad "A test is ignored."
fi

# 6. A change of the rules is alone. Thus a rule change cannot hide in a code change.
changed="$(git diff --name-only --no-renames "$base" "$head")"
protected="$(grep -E "$PROTECTED" <<<"$changed" || true)"
other="$(grep -Ev "$PROTECTED" <<<"$changed" || true)"
if [ -n "$protected" ]; then
  echo "PROTECTED paths in this change. The owner must read each one:"
  sed 's/^/  /' <<<"$protected"
  [ -z "$other" ] || bad "Protected paths and other paths are in one change. Divide it."
fi

if [ "$fail" -ne 0 ]; then
  echo "guard: FAIL"
  exit 1
fi
echo "guard: PASS ($src of $MAX_SRC_LINES source lines, $now tests)"
