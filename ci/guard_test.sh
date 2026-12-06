#!/usr/bin/env bash
# Tests of ci/guard.sh. Each case is one commit in a temporary repository.
# Use: ci/guard_test.sh
set -euo pipefail

guard="$(cd "$(dirname "$0")" && pwd)/guard.sh"
repo="$(mktemp -d)"
trap 'rm -rf "$repo" "$repo.out"' EXIT
cd "$repo"
commit() { git add -A && git -c user.name=test -c user.email=test@example.invalid commit -q -m "$1"; }

git init -q -b main
mkdir src tests
echo 'fn main() {}' > src/main.rs
printf '#[test]\nfn a() {}\n' > tests/a.rs
echo 'The rules.' > SPEC.md
commit base

failures=0
# Use: expect <PASS|FAIL> <name of the case> <commands that change the tree>
expect() {
  git checkout -q -B case main
  eval "$3"
  commit "$2"
  if bash "$guard" main case > "$repo.out" 2>&1; then got=PASS; else got=FAIL; fi
  if [ "$got" = "$1" ]; then
    echo "ok: $2 gives $got"
  else
    echo "WRONG: $2 gives $got, not $1"
    sed 's/^/    /' "$repo.out"
    failures=$((failures + 1))
  fi
}

expect PASS "a code change" 'echo "// more" >> src/main.rs'
expect PASS "a new test" 'printf "#[test]\nfn b() {}\n" > tests/b.rs'
expect PASS "a rule change that is alone" 'echo "More rules." >> SPEC.md'
expect FAIL "a rule change in a code change" 'echo "More rules." >> SPEC.md; echo "// more" >> src/main.rs'
expect FAIL "a new workflow in a code change" 'mkdir -p .github/workflows; echo "on: push" > .github/workflows/x.yml; echo "// more" >> src/main.rs'
expect FAIL "a document that is too long" 'seq 201 > NOTES.md'
expect FAIL "a deleted test" 'git rm -q tests/a.rs'
expect FAIL "an ignored test" 'printf "#[test]\n#[ignore]\nfn b() {}\n" > tests/b.rs'
expect FAIL "a symbolic link" 'ln -s main.rs src/link.rs'
expect FAIL "a path name with a space" 'echo "// x" > "src/a b.rs"'
expect FAIL "a path name that is not ASCII" 'echo "// x" > "src/$(printf "\303\251").rs"'
expect FAIL "comments and empty lines are in the budget" 'seq 1200 | sed "s/.*/    \/\/\/ why/" > src/big.rs; seq 1200 | sed "s/.*//" >> src/big.rs'
expect PASS "source that is at the limit" 'seq 1999 | sed "s/.*/const _: u8 = 0; \/\/ why/" > src/big.rs'
expect FAIL "source that is over the budget" 'seq 2001 | sed "s/^/\/\/ /" > src/big.rs'
# The tests of a source file are one module at its end. The budget is for the program only.
tests_module() { printf '#[cfg(test)]\nmod tests {\n'; seq "$1" | sed 's/.*/    \/\/ a test/'; printf '\n}\n'; }
program() { seq "$1" | sed 's/.*/const _: u8 = 0;/'; }
expect PASS "tests in a source file are not in the budget" '{ program 1998; tests_module 900; } > src/big.rs'
expect FAIL "a program that is over the budget before its tests" '{ program 2001; tests_module 5; } > src/big.rs'
expect FAIL "a program line after the tests" '{ program 5; tests_module 5; echo "fn hidden() {}"; } > src/big.rs'
expect FAIL "a program line with spaces after the tests" '{ program 5; tests_module 5; echo "    fn hidden() {}"; } > src/big.rs'
expect FAIL "a program line in the tests, at the start of a line" '{ program 5; tests_module 5 | sed "4s/.*/fn hidden() {}/"; } > src/big.rs'
expect FAIL "a test line that does not start the module of the tests" '{ program 5; printf "#[cfg(test)]\nfn only_for_a_test() {}\n"; program 2100; } > src/big.rs'
expect FAIL "tests with no end" '{ program 5; tests_module 5 | sed "\$d"; } > src/big.rs'

[ "$failures" -eq 0 ] || exit 1
echo "guard_test: PASS"
