# Releasing

Releases for this service are container images tagged with immutable qualification tags, per-commit `sha-<revision>` aliases, `latest`, or explicit `vX.Y.Z` version tags. There is no Python package, wheel, or prepared-snapshot distribution.

- Each merge to `main` that wins the stale-main race publishes `sha-<revision>-<run>-<attempt>`, `sha-<revision>`, and `latest`. It does not create Git `vX.Y.Z` tags.
- `vX.Y.Z` container and Git tags are published when an authorized release tag is pushed, through `version-policy.yml` and the stable runtime workflows.
- Production promotion uses an authorized `vX.Y.Z` tag. See [FyberLabs/infra `AGENTS.md`](https://github.com/FyberLabs/infra/blob/main/AGENTS.md) (R10–R16) for registry and promotion rules.

Manual stable republication of an already qualified digest remains available through `.github/workflows/publish-stable-runtime.yml` and `.github/workflows/publish-azure-runtime.yml`.

## Azure registry configuration

Set `ACR_NAME` in the `auth-azure-release` GitHub environment
before publishing. Use the registry name alone, without `.azurecr.io` or an image
path. Publication stops if the name is missing or malformed.
