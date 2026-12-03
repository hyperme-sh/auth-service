import io
import json
from pathlib import Path
import subprocess
import sys
import tarfile

import pytest


SCRIPTS = Path(__file__).resolve().parents[1] / 'scripts'


def add_file(archive, name, data):
    member = tarfile.TarInfo(name)
    member.size = len(data)
    archive.addfile(member, io.BytesIO(data))


@pytest.fixture
def saved_image(tmp_path):
    def create(layer_path):
        layer = io.BytesIO()
        with tarfile.open(fileobj=layer, mode='w') as archive:
            add_file(archive, layer_path, b'fixture content')
        image = tmp_path / 'image.tar'
        with tarfile.open(image, mode='w') as archive:
            add_file(archive, 'manifest.json', b'[{"Config":"config.json","Layers":["layer.tar"]}]')
            add_file(archive, 'config.json', b'{"config":{"User":"65532:65532"}}')
            add_file(archive, 'layer.tar', layer.getvalue())
        return image

    return create


def test_archive_checks_read_saved_image_from_standard_input(saved_image, tmp_path):
    image = saved_image('usr/share/doc/auth-service/NOTICE')
    with image.open('rb') as stream:
        subprocess.run([sys.executable, str(SCRIPTS / 'assert-no-source-bundles.py')], stdin=stream, check=True)
    with image.open('rb') as stream:
        result = subprocess.run(
            [sys.executable, str(SCRIPTS / 'container_audit.py'), 'image'], cwd=tmp_path,
            stdin=stream, capture_output=True, text=True, check=True,
        )
    assert json.loads(result.stdout) == {'layers': 1, 'user': '65532:65532'}
    assert (tmp_path / 'layers/0/usr/share/doc/auth-service/NOTICE').read_bytes() == b'fixture content'


def test_source_bundle_is_refused_in_saved_image(saved_image):
    image = saved_image('usr/share/doc/auth-service/sources/file')
    with image.open('rb') as stream:
        result = subprocess.run(
            [sys.executable, str(SCRIPTS / 'assert-no-source-bundles.py')], stdin=stream,
            capture_output=True, text=True,
        )
    assert result.returncode != 0
    assert 'Source bundle remains in image layer' in result.stderr
