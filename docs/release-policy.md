# Release compatibility

The owner stable runtime workflow binds an existing authorized version tag to its
source revision, the whole-wheel SHA-256, a successful tag version check, and
successful main-image qualification at that revision. Main qualification checks
that the installed Auth package matches the tested wheel. Stable publication
checks that the digest from that exact run matches the version declaration.

When a previous stable OCI tag exists in the same major and minor version
line, the owner checks OpenAPI compatibility and confirms the previous manifest
and source revision. The first release in each minor line establishes that
line's OpenAPI baseline. Auth v0.3.0 retired the 0.2 API.
An existing stable version can only be retried with the same qualified image.

Consumers admit published version tags in their own release workflows.

The publisher selects the retained image by the qualification run's tag,
verifies its recorded manifest digest, and promotes the verified snapshot.

See [Releasing](releasing.md) for deployment channels and publication authority.

The [historical qualification archive](https://github.com/hyperme-sh/auth-service/tree/32e83e070d61d3d07958de1149cbc392b253d1c8/releases) preserves the mapping of previously qualified wheels, source revisions and CI runs.
