#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
unset PYTHONPATH UV_NO_SYNC SKIP_TESTCONTAINERS
sync_options=()
run_options=()
export_options=()
fixture_wheels=()
case "${1:-}" in
  '') uv lock --check ;;
  --fixtures)
    fixture_paths=$(python3 scripts/verify_dependency_fixtures.py "$PWD")
    mapfile -t fixture_wheels <<< "$fixture_paths"
    run_options=(--no-sync)
    sync_options+=(--no-install-package controlplane-core)
    export_options+=(--no-emit-package controlplane-core)
    sync_options+=(--no-install-package controlplane-api)
    export_options+=(--no-emit-package controlplane-api)
    sync_options+=(--no-install-package controlplane-tenancy)
    export_options+=(--no-emit-package controlplane-tenancy)
    sync_options+=(--no-install-package controlplane-identity)
    export_options+=(--no-emit-package controlplane-identity)
    sync_options+=(--no-install-package controlplane-db)
    export_options+=(--no-emit-package controlplane-db)
    sync_options+=(--no-install-package controlplane-events)
    export_options+=(--no-emit-package controlplane-events)
    sync_options+=(--no-install-package operator-ban-store)
    export_options+=(--no-emit-package operator-ban-store)
    ;;
  *) echo 'Usage: bash scripts/check-package.sh [--fixtures]' >&2; exit 2 ;;
esac
if (( $# > 1 )); then echo 'Unexpected arguments' >&2; exit 2; fi
sync_environment() {
  uv sync --frozen --python 3.13 "${sync_options[@]}"
  if (( ${#fixture_wheels[@]} )); then
    uv pip install --no-config --python "${UV_PROJECT_ENVIRONMENT:-$PWD/.venv}/bin/python" --no-deps --reinstall "${fixture_wheels[@]}"
  fi
  "${UV_PROJECT_ENVIRONMENT:-$PWD/.venv}/bin/python" scripts/verify_preparation_environment.py
}
sync_environment
identity_paths=$(python3 scripts/verify_identity_owner_fixture.py)
mapfile -t identity_wheels <<< "$identity_paths"
uv pip install --python "${UV_PROJECT_ENVIRONMENT:-$PWD/.venv}/bin/python" --no-deps "${identity_wheels[@]}"
scratch=$(mktemp -d)
trap 'rm -rf "$scratch"' EXIT
docker info >/dev/null
uv run --frozen "${run_options[@]}" pytest --junitxml="$scratch/source.xml"
uv build --out-dir "$scratch/dist"
uv run --frozen "${run_options[@]}" python scripts/verify_wheel.py "$scratch/dist"
uv run --frozen "${run_options[@]}" pytest -q tests_tools
source_wheels=("$scratch"/dist/*.whl)
python3 scripts/inspect_release_wheel.py < "${source_wheels[0]}" > "$scratch/first-wheel.json"
# Development builds export their own artifact contract. Historical candidate
# manifests describe different bytes and remain unchanged; exact candidate
# verification is an explicit release operation, not a development prerequisite.

uv export --frozen "${export_options[@]}" --no-emit-project --format requirements-txt --output-file "$scratch/requirements.txt" >/dev/null
(
  set -o noclobber
  python3 scripts/export_selected_overrides.py < "$scratch/requirements.txt" > "$scratch/overrides.txt"
)
# Frozen overrides already include the selected Git commits. Do not merge
# the project's tag-based uv overrides into those same requirements again.
install_options=(--no-config --constraint "$scratch/requirements.txt")
if [[ -s "$scratch/overrides.txt" ]]; then
  install_options+=(--overrides "$scratch/overrides.txt")
fi
uv venv --python 3.13 "$scratch/venv"
uv pip sync --python "$scratch/venv/bin/python" "$scratch/requirements.txt"
if (( ${#fixture_wheels[@]} )); then
  bash scripts/install-qualified.sh "$scratch/venv/bin/python" "$scratch"/dist/*.whl
else
uv pip uninstall --python "$scratch/venv/bin/python" controlplane-core controlplane-api controlplane-tenancy controlplane-identity controlplane-db controlplane-events operator-ban-store
uv pip install --python "$scratch/venv/bin/python" "${install_options[@]}" "$scratch"/dist/*.whl
fi
uv pip install --python "$scratch/venv/bin/python" --no-deps "${identity_wheels[@]}"
cp -R tests "$scratch/"
(cd "$scratch" && "$scratch/venv/bin/python" -I -m pytest -c /dev/null -o asyncio_mode=auto -o asyncio_default_fixture_loop_scope=function tests --junitxml="$scratch/wheel.xml")
# Rebuild from the sdist; a checkout must not supply omitted package files.
uv run --frozen "${run_options[@]}" python - "$scratch" <<'PY'
import pathlib, sys, tarfile
root = pathlib.Path(sys.argv[1])
with tarfile.open(next((root / 'dist').glob('*.tar.gz'))) as archive:
    prefix = pathlib.PurePosixPath(archive.getnames()[0]).parts[0]
    for source in pathlib.Path('.github/workflows/third-party-notices').rglob('*'):
        if source.is_file():
            packaged = archive.extractfile(f'{prefix}/{source.as_posix()}')
            assert packaged is not None and packaged.read() == source.read_bytes(), source
    archive.extractall(root / 'sdist', filter='data')
PY
uv build --wheel "$scratch"/sdist/* --out-dir "$scratch/rebuilt"
uv run --frozen "${run_options[@]}" python scripts/verify_wheel.py "$scratch/rebuilt"
rebuilt_wheels=("$scratch"/rebuilt/*.whl)
python3 scripts/inspect_release_wheel.py < "${rebuilt_wheels[0]}" > "$scratch/rebuilt-wheel.json"
cmp "$scratch/first-wheel.json" "$scratch/rebuilt-wheel.json"
if (( ${#fixture_wheels[@]} )); then
  uv pip install --no-config --python "$scratch/venv/bin/python" --no-deps --reinstall "$scratch"/rebuilt/*.whl
else
  uv pip install --python "$scratch/venv/bin/python" "${install_options[@]}" --reinstall-package auth-service "$scratch"/rebuilt/*.whl
fi
(cd "$scratch" && "$scratch/venv/bin/python" -I -m pytest -c /dev/null -o asyncio_mode=auto -o asyncio_default_fixture_loop_scope=function tests --junitxml="$scratch/sdist.xml")
python3 scripts/verify-test-results.py "$scratch/source.xml" "$scratch/wheel.xml" "$scratch/sdist.xml"
if [[ -n "${TEST_EVIDENCE_DIR:-}" ]]; then
  mkdir -p "$TEST_EVIDENCE_DIR"
  cp "$scratch"/*.xml "$TEST_EVIDENCE_DIR/"
fi

# Retain the exact validated bytes for the release channel; never rebuild them.
if [[ -n "${RELEASE_ARTIFACT_DIR:-}" ]]; then
  mkdir -p "$RELEASE_ARTIFACT_DIR"
  cp "$scratch/dist"/* "$RELEASE_ARTIFACT_DIR/"
fi
