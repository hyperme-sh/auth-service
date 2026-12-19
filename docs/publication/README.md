# Auth runtime publication

The standalone package workflow on `main` qualifies the checkout, builds the owner image, and publishes it to GHCR when this commit is still the current `main` ref.

Published tags on `main` (winning commit only):

- `sha-<40-char-revision>-<workflow-run-id>-<run-attempt>` — immutable qualification record for stable admission
- `sha-<40-char-revision>` — per-commit alias (same bytes as that qualification)
- `latest` — moving alias for TEST consumers

`vX.Y.Z` Git and container tags are not created on every `main` merge; they come from explicit release tag pushes.

Publication skips superseded commits when a newer `main` SHA exists.