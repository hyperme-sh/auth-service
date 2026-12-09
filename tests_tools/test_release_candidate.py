import importlib.util
from pathlib import Path

import pytest

spec = importlib.util.spec_from_file_location(
    'verify_release_candidate', Path(__file__).resolve().parents[1] / 'scripts/verify_release_candidate.py',
)
verifier = importlib.util.module_from_spec(spec)
spec.loader.exec_module(verifier)


def test_qualified_package_identity():
    digest = "a" * 64
    record = f"2026-01-01T00:00:00Z qualified-auth-wheel 1.2.3 {digest}"
    assert verifier.qualified_wheel(["other output", record], "1.2.3") == digest


@pytest.mark.parametrize("records", [
    [], ["time qualified-auth-wheel 1.2.3 bad"],
    ["time qualified-auth-wheel 1.2.2 " + "a" * 64],
    ["time qualified-auth-wheel 1.2.3 " + "a" * 64, "time qualified-auth-wheel 1.2.3 " + "b" * 64],
])
def test_rejects_missing_or_conflicting_qualified_wheel(records):
    with pytest.raises(ValueError):
        verifier.qualified_wheel(records, "1.2.3")
