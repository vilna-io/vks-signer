# shellcheck shell=bash
# Sourced by the two suite tasks (`test`, `test:cover`); not a task itself.
#
# suite_packages prints every package of the ordinary suite: all of them except
# the large-test subtree internal/qualification_test, which `test:qualification`
# runs. It fails rather than shrinks the suite: a package `go list` cannot load
# fails the selection with go list's own error, and a selection that comes out
# empty is refused, so a broken package can never vanish from a green run.
suite_packages() {
  local all selected
  all=$(go list ./...) || return 1
  selected=$(printf '%s\n' "$all" | grep -Ev '/internal/qualification_test(/|$)' || true)
  if [ -z "$selected" ]; then
    echo "suite_packages: no package left to test" >&2
    return 1
  fi
  printf '%s\n' "$selected"
}
