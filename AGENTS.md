# Standing rules and product context

Organization-wide engineering, deployment, tagging, and AI workflow rules live in [FyberLabs/infra `AGENTS.md`](https://github.com/FyberLabs/infra/blob/main/AGENTS.md). Public product design, architecture, and the feature roadmap live in [hyperme-sh/docs](https://github.com/hyperme-sh/docs). Do not restate those rules here.

# Auth service development

Read [README.md](README.md). Preserve tenant/issuer/subject binding, nonce lifetime and replay checks, MFA behavior, and fail-closed authentication.

## Build and test

- `uv sync --frozen` — Python 3.13 and uv 0.11.26 (see README for git dependency access).
- `uv run pytest` — unit tests under `tests/` only.
- `bash scripts/check-package.sh` — full package and container qualification; needs Docker. Uses anonymous read access to public pinned dependencies. Keep pins in distribution metadata and `uv.lock`.
- `.github/workflows/package.yml` qualifies on `main` and publishes the qualified runtime image with immutable `sha-<revision>-<run>-<attempt>`, `vX.Y.Z`, and `latest` tags (no `:test` or `:prod` aliases).

Original provider/deployment integration tests stay separate from standalone tests. No live identity provider or payment operation is part of checks.
