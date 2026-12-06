# Release compatibility

The owner stable runtime workflow binds an existing authorized version tag to its
source revision, the whole-wheel SHA-256, a successful tag version check, and
successful main-image qualification at that revision. Main qualification checks
that the installed Auth package matches the tested wheel. Stable publication
checks that the digest from that exact run matches the version declaration.

When a previous stable OCI tag exists on the same major line, the owner checks
OpenAPI compatibility and confirms the previous manifest and source revision.
An existing stable version can only be retried with the same qualified image.
Auth v0.3.0 retires the 0.2 API and establishes its own OpenAPI baseline.
Subsequent releases in the 0.3 line compare against that baseline.

Consumers admit published version tags in their own release workflows.

The publisher selects the retained image by the qualification run's tag,
verifies its recorded manifest digest, and promotes the verified snapshot.

See [Releasing](releasing.md) for deployment channels and publication authority.
