#!/usr/bin/env bash

set -euo pipefail

SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
RUNNER="$SCRIPT_DIR/run-turbodb-postgres-live.sh"
TEST_ROOT=$(mktemp -d)
trap 'rm -rf -- "$TEST_ROOT"' EXIT HUP INT TERM

FAKE_BIN="$TEST_ROOT/bin"
BUILD_DIR="$TEST_ROOT/build"
DOCKER_LOG="$TEST_ROOT/docker.log"
SLATE_LOG="$TEST_ROOT/slate.log"
mkdir -p -- "$FAKE_BIN" "$BUILD_DIR"
: > "$DOCKER_LOG"
: > "$SLATE_LOG"

cat > "$FAKE_BIN/docker" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
printf '%s\n' "$*" >> "$FLOWIE_TEST_DOCKER_LOG"
case "${1:-}" in
  run)
    for argument in "$@"; do
      if [[ "$argument" == '--rm' && -n "${FLOWIE_TEST_AUTO_REMOVE_FILE:-}" ]]; then
        : > "$FLOWIE_TEST_AUTO_REMOVE_FILE"
      fi
    done
    printf '%s\n' flowie-postgres-container-id
    ;;
  inspect)
    printf '%s\n' "${FLOWIE_TEST_DOCKER_HEALTH:-healthy}"
    ;;
  port)
    printf '%s\n' '127.0.0.1:35432'
    ;;
  logs)
    if [[ "${FLOWIE_TEST_DOCKER_HEALTH:-healthy}" == unhealthy ]]; then
      if [[ -n "${FLOWIE_TEST_AUTO_REMOVE_FILE:-}" && -f "$FLOWIE_TEST_AUTO_REMOVE_FILE" ]]; then
        printf 'Error: No such container\n' >&2
        exit 1
      fi
      printf '%s\n' 'database crashed before readiness'
    else
      printf '%s\n' 'database system is ready to accept connections'
    fi
    ;;
  rm)
    exit "${FLOWIE_TEST_DOCKER_RM_STATUS:-0}"
    ;;
  *)
    printf 'unexpected docker command: %s\n' "${1:-}" >&2
    exit 64
    ;;
esac
EOF

cat > "$FAKE_BIN/slate" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
printf 'FLOWIE_TURBODB_TEST_CONNINFO=%s\n' "${FLOWIE_TURBODB_TEST_CONNINFO:-}" \
  >> "$FLOWIE_TEST_SLATE_LOG"
printf '%s\n' "$*" >> "$FLOWIE_TEST_SLATE_LOG"
previous=
for argument in "$@"; do
  if [[ "$previous" == '--junit' ]]; then
    printf '<testsuites><testsuite name="test"/></testsuites>\n' > "$argument"
  fi
  previous=$argument
done
exit "${FLOWIE_TEST_SLATE_STATUS:-0}"
EOF

cat > "$FAKE_BIN/od" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
[[ "$*" == '-An -N24 -tx1 /dev/urandom' ]]
if [[ "${FLOWIE_TEST_RANDOM_SHORT:-0}" == 1 ]]; then
  printf ' 01 23\n'
  exit 0
fi
printf '%s\n' ' 01 23 45 67 89 ab cd ef 01 23 45 67 89 ab cd ef' ' 01 23 45 67 89 ab cd ef'
EOF

chmod +x "$FAKE_BIN/docker" "$FAKE_BIN/slate" "$FAKE_BIN/od"

export FLOWIE_TEST_DOCKER_LOG="$DOCKER_LOG"
export FLOWIE_TEST_SLATE_LOG="$SLATE_LOG"
export PATH="$FAKE_BIN:$PATH"

SUCCESS_ARTIFACTS="$TEST_ROOT/success-artifacts"
bash "$RUNNER" \
  --build-dir "$BUILD_DIR" \
  --artifacts "$SUCCESS_ARTIFACTS" \
  --image postgres:test \
  --health-attempts 2

grep -Fq -- '--publish 127.0.0.1::5432' "$DOCKER_LOG"
grep -Fq -- '--tmpfs /var/lib/postgresql/data:rw,noexec,nosuid,size=256m' "$DOCKER_LOG"
grep -Fq -- '--env POSTGRES_PASSWORD_FILE=/run/secrets/postgres-password' "$DOCKER_LOG"
grep -Fq -- 'postgres:test' "$DOCKER_LOG"
if grep -F '0123456789abcdef0123456789abcdef0123456789abcdef' "$DOCKER_LOG"; then
  printf 'runner exposed the PostgreSQL password in Docker arguments\n' >&2
  exit 1
fi
grep -Fq \
  'FLOWIE_TURBODB_TEST_CONNINFO=host=127.0.0.1 port=35432 dbname=flowie_test user=flowie_test password=0123456789abcdef0123456789abcdef0123456789abcdef sslmode=disable' \
  "$SLATE_LOG"
grep -Fq -- '--preset postgres-live' "$SLATE_LOG"
grep -Fq -- '--target test_flowie_protocol_repository_turbodb_live' \
  "$SLATE_LOG"
test -f "$SUCCESS_ARTIFACTS/turbodb-postgres-live.xml"
test -f "$SUCCESS_ARTIFACTS/postgres.log"
grep -Fq -- 'rm -f' "$DOCKER_LOG"

FAILURE_ARTIFACTS="$TEST_ROOT/failure-artifacts"
set +e
FLOWIE_TEST_SLATE_STATUS=7 bash "$RUNNER" \
  --build-dir "$BUILD_DIR" \
  --artifacts "$FAILURE_ARTIFACTS" \
  --image postgres:test \
  --health-attempts 2
STATUS=$?
set -e
if ((STATUS != 7)); then
  printf 'runner did not preserve the Slate failure status: %d\n' "$STATUS" >&2
  exit 1
fi
test -f "$FAILURE_ARTIFACTS/postgres.log"
test "$(grep -c '^rm -f ' "$DOCKER_LOG")" = 2

CLEANUP_FAILURE_ARTIFACTS="$TEST_ROOT/cleanup-failure-artifacts"
CLEANUP_FAILURE_OUTPUT="$TEST_ROOT/cleanup-failure-output.log"
set +e
FLOWIE_TEST_DOCKER_RM_STATUS=9 bash "$RUNNER" \
  --build-dir "$BUILD_DIR" \
  --artifacts "$CLEANUP_FAILURE_ARTIFACTS" \
  --image postgres:test \
  --health-attempts 2 > "$CLEANUP_FAILURE_OUTPUT" 2>&1
STATUS=$?
set -e
if ((STATUS == 0)); then
  printf 'runner ignored the Docker cleanup failure\n' >&2
  exit 1
fi
if grep -Fq 'TurboDB PostgreSQL live gate: PASS' "$CLEANUP_FAILURE_OUTPUT"; then
  printf 'runner printed PASS before Docker cleanup completed\n' >&2
  exit 1
fi

CRASH_ARTIFACTS="$TEST_ROOT/crash-artifacts"
AUTO_REMOVE_FILE="$TEST_ROOT/auto-remove"
set +e
FLOWIE_TEST_AUTO_REMOVE_FILE="$AUTO_REMOVE_FILE" \
FLOWIE_TEST_DOCKER_HEALTH=unhealthy \
bash "$RUNNER" \
  --build-dir "$BUILD_DIR" \
  --artifacts "$CRASH_ARTIFACTS" \
  --image postgres:test \
  --health-attempts 2 >/dev/null 2>&1
STATUS=$?
set -e
if ((STATUS == 0)); then
  printf 'runner accepted an unhealthy PostgreSQL container\n' >&2
  exit 1
fi
grep -Fq 'database crashed before readiness' "$CRASH_ARTIFACTS/postgres.log"

# A short random read must fail before starting Docker or invoking Slate.
: > "$DOCKER_LOG"
: > "$SLATE_LOG"
if FLOWIE_TEST_RANDOM_SHORT=1 bash "$RUNNER" \
  --build-dir "$BUILD_DIR" --artifacts "$TEST_ROOT/short-random-artifacts" \
  > "$TEST_ROOT/short-random.log" 2>&1; then
  printf 'runner accepted a short random read\n' >&2
  exit 1
fi
test ! -s "$DOCKER_LOG"
test ! -s "$SLATE_LOG"
grep -Fq 'OS random source returned an invalid password' "$TEST_ROOT/short-random.log"

printf 'TurboDB PostgreSQL live runner contract: PASS\n'
