"""Exercise stable tag retries against synthetic GitHub qualification attempts."""
import json
import os
from pathlib import Path
import subprocess
import sys


import pytest


@pytest.mark.parametrize('publish_step', [
    'Publish qualified current main to latest',
    'Publish qualified current main to moving TEST',
])
def test_rerun_cannot_replace_the_published_stable_image(tmp_path, publish_step):
    sha = "1" * 40
    original = "sha256:" + "a" * 64
    replacement = "sha256:" + "b" * 64
    repository = "hyperme-sh/auth-service"
    run = {"head_sha": sha, "event": "push", "head_branch": "main", "path": ".github/workflows/package.yml",
           "id": 10, "head_repository": {"full_name": repository}, "repository": {"full_name": repository}}
    steps = [{"name": name, "conclusion": "success"} for name in ["Record the qualified Auth wheel", publish_step]]
    jobs = [{"name": "package", "id": attempt, "run_attempt": attempt, "conclusion": "success", "steps": steps}
            for attempt in (1, 2)]
    gh = tmp_path / "gh"
    gh.write_text("""#!/bin/sh
case "$*" in
  *commits/refs/tags/v1.2.3*) echo "$SHA" ;;
  *contents/*pyproject.toml*) printf '[project]\\nversion="1.2.3"\\n' ;;
  *workflows/package.yml/runs*) echo "$RUNS" ;;
  *jobs?filter=all*) echo "$JOBS" ;;
  *attempts/*) echo success ;;
  *jobs/1/logs*) printf 'time sha-%s-10-1: digest: %s size: 12\\n' "$SHA" "$ORIGINAL"; echo "time qualified-auth-wheel 1.2.3 $WHEEL_SHA" ;;
  *jobs/2/logs*) printf 'time sha-%s-10-2: digest: %s size: 12\\n' "$SHA" "$REPLACEMENT"; echo "time qualified-auth-wheel 1.2.3 $WHEEL_SHA" ;;
  *--help*) echo help ;;
  *) exit 2 ;;
esac
""")
    gh.chmod(0o700)
    python = tmp_path / "python3"
    python.write_text(f"""#!/bin/sh
case "$2" in *stable_images*) echo "$ORIGINAL";; *) exec "{sys.executable}" "$@";; esac
""")
    python.chmod(0o700)
    root = Path(__file__).resolve().parents[1]
    env = {**os.environ, "PATH": str(tmp_path) + os.pathsep + os.environ["PATH"],
           "GITHUB_REPOSITORY": repository, "SHA": sha, "ORIGINAL": original, "REPLACEMENT": replacement,
           "RUNS": json.dumps([{"workflow_runs": [run]}]), "JOBS": json.dumps({"jobs": jobs}),
           "WHEEL_SHA": "c" * 64}
    result = subprocess.run(["bash", "scripts/qualified-tag.sh", "v1.2.3"], cwd=root, env=env,
                            capture_output=True, text=True, check=True)
    assert result.stdout.split() == [sha, f"sha-{sha}-10-1", original]


def test_azure_registry_is_required():
    workflow = (Path(__file__).resolve().parents[1] / ".github/workflows/publish-azure-runtime.yml").read_text()
    assert 'ACR_NAME: ${{ vars.ACR_NAME }}' in workflow
    assert ': "${ACR_NAME:?}"' in workflow


def test_publisher_only_receives_the_run_artifact():
    workflows = Path(__file__).resolve().parents[1] / ".github/workflows"
    build, publish = (workflows / "package.yml").read_text().split("\n  publish:\n")
    assert "id-token: write" not in build
    assert "packages: write" not in build
    assert "docker image save" in build
    assert "uses: ./.github/workflows/publish-azure-runtime.yml" in publish
    assert "outputs.artifact" in publish
