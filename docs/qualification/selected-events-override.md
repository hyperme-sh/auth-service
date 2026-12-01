# Selected dependency qualification

`auth-service` pins private dependencies with explicit Git version tags in
`pyproject.toml` and `uv.lock`. Transitive packages resolve to the same tags, so
qualification no longer carries a separate `[tool.uv].override-dependencies`
list.

The isolated fixture in `tests_tools/test_selected_overrides.py` still
exercises uv `--overrides` for wheel and rebuilt-sdist installs when a project
does declare explicit override lines. It removes only its temporary files after
success or failure. Run `python3 tests_tools/test_selected_overrides.py`
before the full native `bash scripts/check-package.sh` matrix. No live provider
or identity is used.