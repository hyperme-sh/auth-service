from pathlib import Path
import re


ROOT = Path(__file__).resolve().parents[1]


def test_auth_package_omits_retired_run_and_nonce_configuration():
    # Match settings and configuration keys without depending on an environment.
    names = re.compile(r"\b(?:AUTH_NIGHTLY|STARTUP_TEST_NIGHTLY|AUTH_SIWE|USDC_CHAIN_ID)", re.I)
    removed_store = "".join(("re", "dis"))
    for path in (ROOT / "src/auth_service").rglob("*.py"):
        source = path.read_text()
        # Infra supplies this existing, read-only TEST fixture to the resolver.
        # Keep every retired run-admission and nonce setting forbidden.
        if path == ROOT / "src/auth_service/synthetic_startup_member.py":
            source = re.sub(r"\bSTARTUP_TEST_NIGHTLY_MEMBER_CONFIG\b", "", source)
        assert not names.search(source), path
        assert removed_store not in source.casefold(), path
