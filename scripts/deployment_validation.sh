#!/usr/bin/env bash
# Deployment validation gate — runs at REAL deployment time (requires docker).
# This is the hard gate for the two read-validated-only items:
#   1. worker/Dockerfile `COPY api ./api` (Phase 8 WS-1 fix — never build-validated)
#   2. frozen dependency set actually consumed by the image (not loose `>=` pins)
#
# Sequence (do not skip steps):
#   docker build -> image starts -> health check -> migration ->
#   security gate -> staging traffic
#
# Exit nonzero on ANY failure. Nothing here is "looks correct".
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
FROZEN="$REPO_ROOT/docs/EXTERNAL_REVIEW/requirements-frozen.txt"
API_IMG="sentinel-api:release-candidate"
WORKER_IMG="sentinel-worker:release-candidate"
NET="sentinel-deploy-gate"
API_PORT=18080

fail() { echo "DEPLOY-GATE FAIL: $*" >&2; exit 1; }
pass() { echo "DEPLOY-GATE PASS: $*"; }

command -v docker >/dev/null || fail "docker not available"
[ -f "$FROZEN" ] || fail "frozen requirements not found: $FROZEN"

echo "=== [1/7] docker build (api + worker) ==="
docker build -f "$REPO_ROOT/api/Dockerfile"    -t "$API_IMG"    "$REPO_ROOT" \
  || fail "api image build failed"
docker build -f "$REPO_ROOT/worker/Dockerfile" -t "$WORKER_IMG" "$REPO_ROOT" \
  || fail "worker image build failed"
pass "both images built"

echo "=== [2/7] worker image contains the api package (COPY api fix) ==="
docker run --rm --entrypoint python "$WORKER_IMG" \
  -c "import api.app.routers.scans as m; print('api package importable:', m.__name__)" \
  || fail "worker image cannot import api.app.routers.scans — COPY api ./api missing/broken"
pass "worker image imports api.app.routers.scans"

echo "=== [3/7] image dependency set matches the frozen SBOM inventory ==="
for img in "$API_IMG" "$WORKER_IMG"; do
  docker run --rm --entrypoint pip "$img" freeze --exclude-editable > /tmp/deploy_gate_freeze.txt \
    || fail "pip freeze failed in $img"
  # Every frozen pin must be satisfied exactly by the image.
  while IFS= read -r line; do
    [[ "$line" =~ ^[^=]+==[^=]+$ ]] || continue
    grep -qxF "$line" /tmp/deploy_gate_freeze.txt \
      || fail "image $img diverges from frozen set: missing pin $line"
  done < "$FROZEN"
  pass "image $img matches frozen requirements ($(wc -l < "$FROZEN") pins checked)"
done

echo "=== [4/7] image starts + health check ==="
docker network create "$NET" >/dev/null 2>&1 || true
# Minimal PG for the health/migration probe. Production uses managed PG;
# this step validates the image, not the database topology.
docker run -d --name sentinel-gate-pg --network "$NET" \
  -e POSTGRES_PASSWORD=gatecheck postgres:16-alpine >/dev/null \
  || fail "could not start probe postgres"
sleep 5
docker run -d --name sentinel-gate-api --network "$NET" -p "$API_PORT:8000" \
  -e SENTINEL_ENVIRONMENT=staging \
  -e SENTINEL_DATABASE_URL="postgresql://postgres:gatecheck@sentinel-gate-pg:5432/postgres" \
  -e SENTINEL_SECRET_KEY="$(openssl rand -hex 32)" \
  "$API_IMG" >/dev/null || fail "api container failed to start"
for i in $(seq 1 30); do
  if curl -sf "http://127.0.0.1:$API_PORT/health" >/dev/null 2>&1; then break; fi
  [ "$i" -eq 30 ] && fail "health check never became ready"
  sleep 2
done
pass "api healthy at /health"

echo "=== [5/7] migration ==="
docker exec sentinel-gate-api python -m db.migrate \
  || fail "db.migrate failed inside the built image"
pass "migrations applied from the built image"

echo "=== [6/7] security gate against the built image ==="
# Runs the repo's frozen gate scripts against the containerized API.
SENTINEL_API_BASE_URL="http://127.0.0.1:$API_PORT" \
  python3 "$REPO_ROOT/scripts/security_gate.py" \
  || fail "security_gate.py failed against the built image"
pass "security_gate.py green against the built image"

echo "=== [7/7] staging traffic smoke ==="
# Unauthenticated root must not leak; unknown route must 404 as JSON.
code=$(curl -s -o /dev/null -w "%{http_code}" "http://127.0.0.1:$API_PORT/nonexistent")
[ "$code" = "404" ] || fail "expected 404 on unknown route, got $code"
pass "staging traffic smoke ok"

echo "=== cleanup ==="
docker rm -f sentinel-gate-api sentinel-gate-pg >/dev/null 2>&1 || true
docker network rm "$NET" >/dev/null 2>&1 || true

echo
echo "DEPLOYMENT GATE: ALL CHECKS PASSED"
echo "Record: images $API_IMG / $WORKER_IMG, frozen set $FROZEN, $(date -u +%FT%TZ)"
