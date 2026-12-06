"""Check a release declaration against one qualified Auth wheel."""
import argparse
import json
import re
import sys


def declared_wheel(bundle, version):
    owner = 'auth-service'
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
    parser.add_argument('version')
    args = parser.parse_args()
    print(declared_wheel(json.load(sys.stdin), args.version))
