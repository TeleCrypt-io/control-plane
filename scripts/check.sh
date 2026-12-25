#!/usr/bin/env bash
set -euo pipefail
cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.."
: "${TEST_DATABASE_URL:?Set TEST_DATABASE_URL to a disposable PostgreSQL 17 test database}"
GO_VERSION="$(awk '$1 == "go" { print $2; exit }' go.mod)"
export GO_VERSION SYNAPSE_IMAGE="${SYNAPSE_IMAGE:-ghcr.io/element-hq/synapse:v1.166.0@sha256:a307142714681c1e136c100273019f7e9cbf51068e243674b955f2718b3e1b26}"
engine="${CONTAINER_ENGINE:-docker}"
[[ "$(go env GOVERSION)" == "go$GO_VERSION" ]]
go test -race ./...
go vet ./...

# Static Plan Web checks (TypeScript, unit tests, static build).
(
  cd plan-web
  npm ci --ignore-scripts
  npm test
  npm run build
)

# Verify standalone Synapse policy tier constants match the canonical internal/team/plans.json catalog.
python3 - <<'PY'
import ast, json, pathlib
catalog = json.loads(pathlib.Path("internal/team/plans.json").read_text(encoding="utf-8"))
source = pathlib.Path("synapse-policy/__init__.py").read_text(encoding="utf-8")
tree = ast.parse(source)
ns = {"GB": 1_000_000_000, "TB": 1_000_000_000_000, "PlanTier": lambda k, s, b: (k, s, b)}
tiers = None
for node in tree.body:
    if isinstance(node, ast.AnnAssign) and getattr(node.target, "id", None) == "PAID_TIERS":
        tiers = eval(compile(ast.Expression(node.value), "<policy>", "eval"), {"__builtins__": {}}, ns)
        break
assert tiers is not None, "PAID_TIERS not found in synapse-policy/__init__.py"
expected = {p["key"]: (p["key"], p["seatLimit"], p["storageBytes"]) for p in catalog}
assert tiers == expected, f"Policy tiers mismatch plans.json: {tiers} != {expected}"
PY

# Load the same standalone module Salt deploys, with no packaging or installation.
if ! "$engine" image inspect "$SYNAPSE_IMAGE" >/dev/null 2>&1; then
  timeout --signal=TERM --kill-after=5s 120s "$engine" pull "$SYNAPSE_IMAGE"
fi
for database_url in '' "$TEST_DATABASE_URL"; do
  timeout --signal=TERM --kill-after=5s 120s "$engine" run --rm --network host \
    --env "TEST_DATABASE_URL=$database_url" \
    --mount "type=bind,src=$PWD/synapse-policy,dst=/work,readonly" \
    --entrypoint python "$SYNAPSE_IMAGE" /work/test_tc_controller.py
done

# Release asset names match Salt's existing module URL and checksum contract.
mkdir -p dist/tc-controller
cp synapse-policy/__init__.py dist/tc-controller/__init__.py
(cd dist/tc-controller && sha256sum __init__.py > __init__.py.sha256 && sha256sum --strict --check __init__.py.sha256)
