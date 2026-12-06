import hashlib
import importlib.util
import json
from pathlib import Path
import subprocess
import sys
import zipfile
import pytest

spec = importlib.util.spec_from_file_location('inspect_release_wheel', Path(__file__).resolve().parents[1]/'scripts/inspect_release_wheel.py')
exporter = importlib.util.module_from_spec(spec);spec.loader.exec_module(exporter)


def wheel(tmp_path, version='0.2.0', change=None):
    files = {'auth_service/__init__.py': b'__all__ = ["Model"]\n', 'auth_service/model.py': b'class Model: pass\n',
             f'auth_service-{version}.dist-info/METADATA': f'Name: auth-service\nVersion: {version}\n'.encode()}
    if change: change(files)
    path = tmp_path/'test.whl'
    with zipfile.ZipFile(path,'w') as z:
        for name,data in files.items():z.writestr(name,data)
    return path


def test_digest_covers_entire_wheel(tmp_path):
    raw = wheel(tmp_path, '0.2.6').read_bytes()
    assert exporter.snapshot(raw) == {
        'version': '0.2.6',
        'wheel_sha256': hashlib.sha256(raw).hexdigest(),
    }


def test_runtime_change_is_detected_without_execution(tmp_path):
    first = exporter.snapshot(wheel(tmp_path).read_bytes())

    def change(files):
        files['auth_service/model.py'] = b'raise RuntimeError("do not import")\n'

    second = exporter.snapshot(wheel(tmp_path, change=change).read_bytes())
    assert first['wheel_sha256'] != second['wheel_sha256']


@pytest.mark.parametrize('change',[
    lambda f:f.pop('auth_service/__init__.py'),
    lambda f:f.update({'other.py':b'unknown surface'}),
    lambda f:f.update({'auth_service/../escape.py':b'escape'}),
    lambda f:f.update({'auth_service-0.2.0.dist-info/METADATA':b'Name: other\nVersion: 0.2.0\n'}),
])
def test_invalid_inventory_or_identity_rejected(tmp_path,change):
    with pytest.raises(ValueError):exporter.snapshot(wheel(tmp_path,change=change).read_bytes())


def test_wheel_inspection_reports_only_version_and_digest(tmp_path):
    raw = wheel(tmp_path).read_bytes()
    result = subprocess.check_output([sys.executable, spec.origin], input=raw)
    assert json.loads(result) == exporter.snapshot(raw)


def test_runtime_comparison_passes_wheel_to_isolated_container(tmp_path, monkeypatch):
    raw = wheel(tmp_path).read_bytes()
    calls = []

    def run(command, **kwargs):
        calls.append((command, kwargs))

    monkeypatch.setattr(exporter.subprocess, 'run', run)
    image = 'auth-service:wheel-check-1234-1'
    assert exporter.verify_installation(image, raw) == exporter.snapshot(raw)
    [(command, kwargs)] = calls
    assert command[:9] == ['docker', 'run', '--pull=never', '--rm', '-i', '--network', 'none',
                           '--read-only', '--cap-drop']
    assert command[command.index('--entrypoint') + 2:][:2] == ['--', image]
    assert kwargs == {'input': raw, 'check': True, 'timeout': 60}



@pytest.mark.parametrize('image', ['--privileged', '-v/host', 'unknown:tag', 'auth-service:wheel-check-0-0'])
def test_unknown_image_or_option_is_refused(image):
    with pytest.raises(ValueError, match='CI-owned Auth image tag'):
        exporter.verify_installation(image, b'')
