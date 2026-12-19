# Releasing

Releases for this service are container images tagged with immutable qualification tags, `vX.Y.Z`, or `latest`. There is no Python package, wheel, or prepared-snapshot distribution.

- Each merge to `main` that wins the stale-main race publishes the qualified image as `sha-<revision>-<run>-<attempt>`, the next `vX.Y.Z` Git tag, and `latest`.
- Production promotion uses an authorized `vX.Y.Z` tag. See [FyberLabs/infra `AGENTS.md`](https://github.com/FyberLabs/infra/blob/main/AGENTS.md) (R10–R16) for registry and promotion rules.

Manual stable republication of an already qualified digest remains available through `.github/workflows/publish-stable-runtime.yml` and `.github/workflows/publish-azure-runtime.yml`.