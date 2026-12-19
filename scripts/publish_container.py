"""Publish a previously qualified image; authentication is supplied only by CI."""
import argparse
import json
import re
import subprocess
import sys

REGISTRY_IMAGE = 'ghcr.io/hyperme-sh/auth-service/runtime'
VERSION_TAG = re.compile(r'v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)')
MOVING_TAGS = frozenset({REGISTRY_IMAGE + ':latest'})


def next_release_tag(tags):
    versions = []
    for tag in tags:
        match = VERSION_TAG.fullmatch(tag)
        if match:
            versions.append(tuple(map(int, match.groups())))
    if not versions:
        return 'v0.0.1'
    major, minor, patch = max(versions)
    return f'v{major}.{minor}.{patch + 1}'


def publication_plan(revision, image_id, channel, version=None, *, qualified_tag=None):
    if not re.fullmatch(r'[0-9a-f]{40}', revision):
        raise ValueError('Expected full qualified source revision')
    if not re.fullmatch(r'sha256:[0-9a-f]{64}', image_id):
        raise ValueError('Expected qualified local image ID')
    if channel != 'latest':
        raise ValueError('Only latest main publication is authorized')
    if version is not None and not VERSION_TAG.fullmatch(version):
        raise ValueError('Expected an explicit stable version tag')
    tags = []
    if version is not None:
        tags.append(version)
    tags.append('latest')
    if qualified_tag is not None:
        if not re.fullmatch(rf'sha-{revision}-[1-9][0-9]*-[1-9][0-9]*', qualified_tag):
            raise ValueError('Expected a qualified tag for this source and run attempt')
        tags.insert(0, qualified_tag)
    return {'image_id': image_id, 'revision': revision,
            'targets': [REGISTRY_IMAGE + ':' + tag for tag in tags]}


def publish(plan, run=subprocess.run):
    result = run(['docker', 'image', 'inspect', plan['image_id']],
                 check=True, capture_output=True, text=True)
    inspected, = json.loads(result.stdout)
    if (inspected['Id'] != plan['image_id'] or
            inspected['Config'].get('Labels', {}).get('org.opencontainers.image.revision') != plan['revision']):
        raise ValueError('Qualified image identity or revision changed')
    for target in plan['targets']:
        if target not in MOVING_TAGS:
            lookup = run(['docker', 'manifest', 'inspect', target], capture_output=True, text=True)
            if lookup.returncode == 0:
                raise ValueError('Qualified tag already exists')
            if lookup.stderr.strip() not in (f'no such manifest: {target}', 'manifest unknown'):
                raise ValueError('Could not establish that the qualified tag is absent')
        try:
            run(['docker', 'tag', plan['image_id'], target], check=True)
            run(['docker', 'push', target], check=True)
            # Fetch the registry tag without running it, then compare qualified bytes.
            run(['docker', 'pull', target], check=True)
            remote = run(['docker', 'image', 'inspect', target],
                         check=True, capture_output=True, text=True)
            published, = json.loads(remote.stdout)
            if published['Id'] != plan['image_id']:
                raise ValueError('Published tag differs from qualified image')
            print(json.dumps({'published': target, 'image_id': published['Id'],
                              'registry_digests': published.get('RepoDigests', []),
                              'revision': plan['revision']}))
        finally:
            run(['docker', 'image', 'rm', target], check=False)


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('--revision', required=False)
    parser.add_argument('--image-id', required=False)
    parser.add_argument('--channel', choices=['latest'])
    parser.add_argument('--version')
    parser.add_argument('--qualified-tag')
    parser.add_argument('--next-release-tag', action='store_true',
                        help='Print the next vX.Y.Z tag from remaining positional tag names')
    parser.add_argument('--publish', action='store_true')
    args, extras = parser.parse_known_args()
    if args.next_release_tag:
        print(next_release_tag(extras))
        sys.exit(0)
    if not args.revision or not args.image_id or not args.channel:
        parser.error('--revision, --image-id, and --channel are required unless --next-release-tag is set')
    plan = publication_plan(args.revision, args.image_id, args.channel, args.version,
                            qualified_tag=args.qualified_tag)
    print(json.dumps(plan, indent=2))
    if args.publish:
        publish(plan)