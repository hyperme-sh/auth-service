"""Auth publishes through the owner outbox without a broker client."""

from pathlib import Path
import re
import tomllib


ROOT = Path(__file__).resolve().parents[1]


def test_image_has_no_service_bus_build_option_or_install():
    dockerfile = (ROOT / "Dockerfile").read_text(encoding="utf-8").lower()
    assert "controlplane_servicebus" not in dockerfile
    assert not re.search(r"azure[-_.]+servicebus", dockerfile)


def test_frozen_dependencies_omit_service_bus_client():
    with (ROOT / "uv.lock").open("rb") as source:
        packages = tomllib.load(source)["package"]
    names = {re.sub(r"[-_.]+", "-", package["name"].lower()) for package in packages}
    assert "azure-servicebus" not in names
