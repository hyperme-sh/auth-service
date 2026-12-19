# Auth runtime publication

The standalone package workflow on `main` qualifies the checkout, builds the owner image, and publishes it to GHCR when this commit is still the current `main` ref.

Published tags:

- `sha-<40-char-revision>-<workflow-run-id>-<run-attempt>` — immutable qualification record for stable admission
- `vX.Y.Z` — matches `project.version` in `pyproject.toml` on the winning `main` merge
- `latest` — moving alias for TEST consumers

Publication skips superseded commits when a newer `main` SHA exists.