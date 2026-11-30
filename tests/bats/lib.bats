#!/usr/bin/env bats
# Unit tests for the safety primitives in scripts/lib.sh.
# These lock in CIDR math, env-loading-as-data, and name sanitization.
# Address ranges used here are documentation or generic private prefixes,
# not a deployment's authorized scope.

setup() {
  REPO_ROOT="$(cd "$BATS_TEST_DIRNAME/../.." && pwd)"
  # shellcheck source=/dev/null
  source "$REPO_ROOT/scripts/lib.sh"
}

# --- CIDR math (network isolation preflight) ---

@test "cidr_overlap: supernet overlaps subnet" {
  run cidr_overlap 10.0.0.0/8 10.1.2.0/24
  [ "$status" -eq 0 ]
}

@test "cidr_overlap: disjoint ranges do not overlap" {
  run cidr_overlap 10.0.0.0/8 192.168.0.0/16
  [ "$status" -eq 1 ]
}

@test "cidr_overlap: IPv4 and IPv6 never overlap" {
  run cidr_overlap 10.0.0.0/8 fd00::/8
  [ "$status" -eq 1 ]
}

@test "cidr_overlap: default route 0.0.0.0/0 overlaps a documentation prefix" {
  run cidr_overlap 0.0.0.0/0 192.0.2.0/24
  [ "$status" -eq 0 ]
}

@test "cidr_overlap: invalid input returns 2" {
  run cidr_overlap not-a-cidr 10.0.0.0/8
  [ "$status" -eq 2 ]
}

@test "cidr_contains: a /16 contains an in-range address" {
  run cidr_contains 10.0.0.0/16 10.0.5.1
  [ "$status" -eq 0 ]
}

@test "cidr_contains: a /16 excludes an out-of-range address" {
  run cidr_contains 10.0.0.0/16 10.1.0.1
  [ "$status" -eq 1 ]
}

@test "cidr_list_overlaps: detects overlap with any list member" {
  run cidr_list_overlaps "10.0.0.0/8,192.0.2.0/24" 192.0.2.0/28
  [ "$status" -eq 0 ]
}

@test "cidr_list_overlaps: no overlap when disjoint from all members" {
  run cidr_list_overlaps "10.0.0.0/8,192.168.0.0/16" 192.0.2.0/24
  [ "$status" -eq 1 ]
}

# --- Environment loading as data, never as code ---

@test "load_env: sets a well-formed EU_ value" {
  tmp="$(mktemp)"; chmod 600 "$tmp"
  printf 'EU_SAFE=hello-world_1.2\n' > "$tmp"
  run bash -c "source '$REPO_ROOT/scripts/lib.sh'; load_env '$tmp'; printf 'val=%s' \"\${EU_SAFE:-UNSET}\""
  rm -f "$tmp"
  [ "$status" -eq 0 ]
  [[ "$output" == *"val=hello-world_1.2"* ]]
}

@test "load_env: a value with shell metacharacters is rejected, not executed" {
  tmp="$(mktemp)"; chmod 600 "$tmp"
  canary="$(mktemp)"; rm -f "$canary"
  printf 'EU_EVIL=$(touch %s)\n' "$canary" > "$tmp"
  run bash -c "source '$REPO_ROOT/scripts/lib.sh'; load_env '$tmp'; printf 'val=%s' \"\${EU_EVIL:-UNSET}\""
  rm -f "$tmp"
  [ ! -e "$canary" ]          # command substitution must never have run
  [[ "$output" == *"val=UNSET"* ]]  # the metachar line must be ignored
}

@test "load_env: refuses a world-readable env file" {
  tmp="$(mktemp)"; chmod 644 "$tmp"
  printf 'EU_SAFE=x\n' > "$tmp"
  run bash -c "source '$REPO_ROOT/scripts/lib.sh'; load_env '$tmp'"
  rm -f "$tmp"
  [ "$status" -ne 0 ]
}

# --- Name/host sanitization (report-path safety) ---

@test "sanitize_name: strips path traversal" {
  run sanitize_name "../../etc/passwd"
  [ "$status" -eq 0 ]
  [[ "$output" != *".."* ]]
  [[ "$output" != *"/"* ]]
}
