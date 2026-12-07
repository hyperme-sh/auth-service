import importlib.util
from pathlib import Path
import unittest


spec = importlib.util.spec_from_file_location(
    "runtime_baseline", Path(__file__).resolve().parents[1] / "scripts/runtime_baseline.py"
)
policy = importlib.util.module_from_spec(spec)
spec.loader.exec_module(policy)


class StableBaselineTest(unittest.TestCase):
    def test_retry_uses_prior_stable_release(self):
        older = {"tag_name": "v0.1.0"}
        newest = {"tag_name": "v0.1.1"}
        self.assertEqual(policy.prior_release([newest, older], "v0.1.1"), older)
        self.assertEqual(policy.prior_release([older, newest], "v0.1.2"), newest)

    def test_release_cannot_roll_back(self):
        with self.assertRaisesRegex(ValueError, "older than"):
            policy.prior_release([{"tag_name": "v0.2.0"}], "v0.1.9")

    def test_new_minor_lines_have_no_prior_api_contract(self):
        for previous, target in [
            ("v0.2.4", "v0.3.0"),
            ("v0.3.0", "v0.4.0"),
            ("v0.3.9", "v0.4.2"),
            ("v1.0.1", "v1.1.0"),
        ]:
            with self.subTest(previous=previous, target=target):
                self.assertIsNone(policy.prior_release([{"tag_name": previous}], target))

    def test_patch_compares_against_latest_release_in_its_minor_line(self):
        older_line = {"tag_name": "v0.2.9"}
        older_patch = {"tag_name": "v0.3.0"}
        latest_patch = {"tag_name": "v0.3.2"}
        self.assertEqual(
            policy.prior_release([latest_patch, older_line, older_patch], "v0.3.3"),
            latest_patch,
        )

    def test_oci_inventory_does_not_depend_on_github_releases(self):
        digest = "sha256:" + "a" * 64
        records = [{"name": digest, "metadata": {"container": {"tags": ["test", "v0.1.1"]}}}]
        self.assertEqual(policy.stable_images("hyperme-sh/component", lambda _: records),
                         {"v0.1.1": digest})

    def test_no_baseline_for_first_major_release(self):
        self.assertIsNone(policy.prior_release([{"tag_name": "v0.2.0"}], "v1.0.0"))


    def test_stable_publication_uses_the_verified_tag_snapshot(self):
        root = Path(__file__).resolve().parents[1]
        workflow = (root / ".github/workflows/publish-stable-runtime.yml").read_text()
        assert 'snapshot_image "$repository:$qualified_tag" "$digest" "$qualified_snapshot"' in workflow
        assert '"dir:$qualified_snapshot" "docker://$target"' in workflow
        assert 'sha256sum --check --status' in workflow
        assert '$repository@$' not in workflow

if __name__ == "__main__":
    unittest.main()


def test_patch_rejects_changed_existing_auth_operation(monkeypatch):
    from copy import deepcopy

    root = Path(__file__).resolve().parents[1]
    monkeypatch.syspath_prepend(str(root / "scripts"))
    spec = importlib.util.spec_from_file_location(
        "runtime_compatibility", root / "scripts/check-runtime-compatibility.py",
    )
    compatibility = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(compatibility)
    previous = {"openapi": "3.1.0", "info": {"version": "0.2.4"},
                "paths": {"/auth/switch-tenant": {"post": {"operationId": "switchTenant"}}}}
    candidate = deepcopy(previous)
    candidate["info"]["version"] = "0.2.6"
    compatibility.compare(deepcopy(previous), deepcopy(candidate), patch=True)
    candidate["paths"]["/auth/switch-tenant"]["post"]["operationId"] = "changed"
    with unittest.TestCase().assertRaisesRegex(ValueError, "existing OpenAPI operation"):
        compatibility.compare(previous, candidate, patch=True)
