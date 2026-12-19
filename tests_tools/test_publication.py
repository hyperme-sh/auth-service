import importlib.util
import json
from pathlib import Path
from types import SimpleNamespace

import pytest

spec = importlib.util.spec_from_file_location('publication', Path(__file__).resolve().parents[1] / 'scripts/publish_container.py')
publication = importlib.util.module_from_spec(spec)
spec.loader.exec_module(publication)
REVISION = 'a' * 40
IMAGE = 'sha256:' + 'b' * 64


def test_latest_is_a_moving_channel():
    plan = publication.publication_plan(REVISION, IMAGE, 'latest')
    assert plan['targets'] == ['ghcr.io/hyperme-sh/auth-service/runtime:latest']


def test_latest_with_explicit_version_tag():
    plan = publication.publication_plan(REVISION, IMAGE, 'latest', version='v0.3.2')
    assert plan['targets'] == [
        'ghcr.io/hyperme-sh/auth-service/runtime:v0.3.2',
        'ghcr.io/hyperme-sh/auth-service/runtime:latest',
    ]


def test_package_version_tag_matches_pyproject():
    root = Path(__file__).resolve().parents[1]
    assert publication.package_version_tag(root / 'pyproject.toml') == 'v0.3.1'


def test_qualified_tag_script_accepts_historical_and_current_publication_steps():
    script = (Path(__file__).resolve().parents[1] / 'scripts/qualified-tag.sh').read_text()
    assert 'Publish qualified current main to latest' in script
    assert 'Publish qualified current main to moving TEST' in script


@pytest.mark.parametrize('channel,version', [
    ('test', '0.1.0'), ('test', None), ('prod', None),
    ('release', None), ('release', '0.24.0'), ('release', '../escape'),
    ('release', '$(command)'), ('release', 'main'), ('latest', '0.1.0')])
def test_unsafe_or_unauthorized_tag_forms_fail(channel, version):
    with pytest.raises(ValueError):
        publication.publication_plan(REVISION, IMAGE, channel, version)


@pytest.mark.parametrize('change', [None, 'id', 'revision', 'push', 'remote'])
def test_publish_checks_identity_and_cleans_local_tag(change):
    calls = []
    def run(args, **kwargs):
        calls.append(args)
        if args[1:3] == ['image', 'inspect']:
            return SimpleNamespace(stdout=json.dumps([{'Id': IMAGE if change != 'id' and not (change == 'remote' and args[-1] != IMAGE) else 'wrong',
                'Config': {'Labels': {'org.opencontainers.image.revision': REVISION if change != 'revision' else 'wrong'}}}]))
        if args[1] == 'push' and change == 'push': raise RuntimeError('push refused')
    plan = publication.publication_plan(REVISION, IMAGE, 'latest')
    if change:
        with pytest.raises((ValueError, RuntimeError)): publication.publish(plan, run)
    else: publication.publish(plan, run)
    if change in ('id', 'revision'):
        assert len(calls) == 1
    else:
        assert calls[1] == ['docker', 'tag', IMAGE, plan['targets'][0]]
        assert calls[-1] == ['docker', 'image', 'rm', plan['targets'][0]]


def test_active_publication_is_main_only_and_latest_only():
    root = Path(__file__).resolve().parents[1]
    workflow = (root / '.github/workflows/package.yml').read_text()
    triggers = workflow.split('\non:\n', 1)[1].split('\npermissions:', 1)[0]
    assert triggers == '  push:\n    branches: [main]'
    assert "github.ref == 'refs/heads/main'" in workflow
    assert '--channel latest' in workflow and '--publish' in workflow
    assert '--package-version-tag' in workflow
    assert 'GH_TOKEN:' in workflow
    assert '--next-release-tag' not in workflow
    assert ':test' not in workflow
    assert ':prod' not in workflow
    assert '--channel test' not in workflow
    assert '--channel release' not in workflow
    assert "|| 'ubuntu-24.04'" in workflow
    assert 'cancel-in-progress: false' in workflow
    assert workflow.index('python scripts/check-container.py') < workflow.index('docker login')
    assert 'upload-artifact' not in workflow


def test_stale_main_lookup_uses_scoped_authentication():
    root = Path(__file__).resolve().parents[1]
    workflow = (root / '.github/workflows/package.yml').read_text()
    assert 'git ls-remote' not in workflow
    assert 'https://api.github.com/repos/hyperme-sh/auth-service/git/ref/heads/main' in workflow
    assert "'Authorization': 'Bearer ' + os.environ['GHCR_TOKEN']" in workflow
    assert 'build_opener(NoRedirects())' in workflow
    assert '"$current" != "$GITHUB_SHA"' in workflow


def test_qualification_retains_the_exact_run_tag():
    revision = "a" * 40
    tag = f"sha-{revision}-12-2"
    plan = publication.publication_plan(revision, "sha256:" + "b" * 64, "latest",
                                        version='v0.3.1', qualified_tag=tag)
    assert plan["targets"] == [f"ghcr.io/hyperme-sh/auth-service/runtime:{tag}",
                               "ghcr.io/hyperme-sh/auth-service/runtime:v0.3.1",
                               "ghcr.io/hyperme-sh/auth-service/runtime:latest"]