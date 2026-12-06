"""Check a release declaration against one qualified Auth wheel."""
import argparse
import json
from pathlib import Path
import re


def declared_wheel(manifest, version, owner='auth-service'):
    bundle = json.loads(Path(manifest).read_text())
    if (
        bundle.get('schema_version') != 1
        or set(bundle.get('components', {})) != {owner}
        or not re.fullmatch(r'(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)', version)
        or bundle.get('line') != version.rsplit('.', 1)[0]
    ):
        raise ValueError('Invalid Auth release component or line')
    candidate = bundle['components'][owner]
    if set(candidate) != {'version', 'artifact'} or candidate['version'] != version:
        raise ValueError('Candidate must contain the exact version and whole-wheel identity')
    artifact = candidate['artifact']
    digest = artifact.get('sha256', '')
    if not re.fullmatch(r'[a-f0-9]{64}', digest) or artifact != {
        'kind': 'package', 'sha256': digest, 'uri': 'urn:sha256:' + digest,
    }:
        raise ValueError('Candidate artifact must identify one exact wheel by digest')
    return digest


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('manifest', type=Path)
    parser.add_argument('version')
    parser.add_argument('--wheel', type=Path)
    args = parser.parse_args()
    digest = declared_wheel(args.manifest, args.version)
    if args.wheel:
        from inspect_release_wheel import snapshot

        if snapshot(args.wheel.read_bytes()) != {'version': args.version, 'wheel_sha256': digest}:
            raise SystemExit('Qualified wheel differs from the declared release')
    print(digest)
