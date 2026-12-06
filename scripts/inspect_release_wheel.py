"""Validate the Auth wheel identity and record its whole-file digest."""
import argparse
import email.parser
import hashlib
import io
import json
import subprocess
from pathlib import PurePosixPath
import re
import sys
import zipfile


def snapshot(raw):
    with zipfile.ZipFile(io.BytesIO(raw)) as archive:
        names = archive.namelist()
        if len(names) != len(set(names)) or any('..' in PurePosixPath(n).parts or n.startswith('/') for n in names):
            raise ValueError('Duplicate or unsafe wheel paths')
        metadata_files = [n for n in names if re.fullmatch(r'auth_service-[^/]+\.dist-info/METADATA', n)]
        if len(metadata_files) != 1:
            raise ValueError('Expected one authentication distribution')
        prefix = metadata_files[0].removesuffix('METADATA')
        runtime = [n for n in names if not n.startswith(prefix)]
        if not runtime or any(not n.startswith('auth_service/') for n in runtime):
            raise ValueError('Unexpected distribution contents')
        metadata = email.parser.BytesParser().parsebytes(archive.read(metadata_files[0]))
        versions = metadata.get_all('Version', [])
        if metadata.get_all('Name') != ['auth-service'] or len(versions) != 1:
            raise ValueError('Wrong or ambiguous distribution identity')
        ver = versions[0]
        if not re.fullmatch(r'(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)', ver) or prefix != f'auth_service-{ver}.dist-info/':
            raise ValueError('Invalid package version')
        if 'auth_service/__init__.py' not in runtime:
            raise ValueError('Missing authentication package exports')
    return {
        'version': ver,
        'wheel_sha256': hashlib.sha256(raw).hexdigest(),
    }


def verify_installation(image, raw):
    if not re.fullmatch(
        r'(?:ghcr\.io/hyperme-sh/auth-service/runtime:preparation|auth-service:wheel-check)-[1-9][0-9]*-[1-9][0-9]*',
        image,
    ):
        raise ValueError('Expected the exact CI-owned Auth image tag')
    # Compare bytes in an isolated container and keep only the whole-wheel digest.
    code = """
import importlib.metadata
import io
from pathlib import Path
import sys
import zipfile

distribution = importlib.metadata.distribution("auth-service")
with zipfile.ZipFile(io.BytesIO(sys.stdin.buffer.read())) as wheel:
    version = sys.argv[1]
    if distribution.version != version:
        raise SystemExit("Installed Auth version differs from the qualified wheel")
    expected = {name for name in wheel.namelist() if name.startswith("auth_service/")}
    installed = {
        str(path) for path in distribution.files
        if path.parts[0] == "auth_service" and path.suffix != ".pyc"
    }
    if installed != expected or any(
        Path(distribution.locate_file(name)).read_bytes() != wheel.read(name) for name in expected
    ):
        raise SystemExit("Installed Auth package differs from the qualified wheel")
"""
    details = snapshot(raw)
    subprocess.run([
        'docker', 'run', '--pull=never', '--rm', '-i', '--network', 'none', '--read-only',
        '--cap-drop', 'ALL', '--security-opt', 'no-new-privileges', '--entrypoint',
        '/app/.venv/bin/python', '--', image, '-I', '-B', '-c', code, details['version'],
    ], input=raw, check=True, timeout=60)
    return details


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--image')
    args = parser.parse_args()
    raw = sys.stdin.buffer.read()
    details = verify_installation(args.image, raw) if args.image else snapshot(raw)
    print(json.dumps(details, sort_keys=True))
