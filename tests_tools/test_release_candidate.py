import importlib.util
from pathlib import Path

import pytest

spec = importlib.util.spec_from_file_location(
    'verify_release_candidate', Path(__file__).resolve().parents[1] / 'scripts/verify_release_candidate.py',
)
verifier = importlib.util.module_from_spec(spec)
spec.loader.exec_module(verifier)


@pytest.fixture
def release():
    digest = 'a' * 64
    return {
        'schema_version': 1,
        'line': '0.2',
        'components': {
            'auth-service': {
                'version': '0.2.6',
                'artifact': {'kind': 'package', 'sha256': digest, 'uri': 'urn:sha256:' + digest},
            },
        },
    }


def test_accepts_exact_whole_wheel_identity(release):
    assert verifier.declared_wheel(release, '0.2.6') == 'a' * 64


@pytest.mark.parametrize('change', ['version', 'artifact', 'owner', 'line', 'uri', 'extra'])
def test_rejects_mismatched_candidate(release, change):
    candidate = release['components']['auth-service']
    if change == 'version':
        candidate['version'] = '0.2.7'
    elif change == 'artifact':
        candidate['artifact']['sha256'] = 'b' * 64
    elif change == 'owner':
        release['components']['other'] = release['components'].pop('auth-service')
    elif change == 'line':
        release['line'] = '0.3'
    elif change == 'uri':
        candidate['artifact']['uri'] = 'https://example.invalid/unverified'
    else:
        candidate['contract'] = 'unexpected'
    with pytest.raises(ValueError):
        verifier.declared_wheel(release, '0.2.6')
