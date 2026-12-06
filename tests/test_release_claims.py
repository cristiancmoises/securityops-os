# CodeMark v1 project=4c63e0fe-589c-4944-8449-97e211a38b72 file=1960ac2705b655ddab1c961e835884cd owner="Cristian Cezar Mois\u00e9s"
"""Truthfulness checks for release and reproducibility documentation."""

from pathlib import Path
import unittest


ROOT = Path(__file__).resolve().parents[1]
PUBLIC_DOCS = ("README.md", "README.pt-BR.md", "docs/BUILDING.md")


def _flat(text: str) -> str:
    return " ".join(text.split())


class ReleaseClaimDocumentationTests(unittest.TestCase):
    def test_docs_do_not_treat_pinning_as_reproducibility_proof(self) -> None:
        for name in PUBLIC_DOCS:
            text = (ROOT / name).read_text(encoding="utf-8")
            with self.subTest(document=name):
                self.assertNotIn("fully reproducible", text.lower())
                self.assertNotIn("release-ready split parts", text.lower())
                self.assertNotIn("*Reproducible. Hardened.", text)
        building = _flat((ROOT / "docs/BUILDING.md").read_text(encoding="utf-8"))
        self.assertIn("two independent clean full ISO builds", building)
        self.assertIn("Reproducibility for this candidate is **BLOCKED**", building)
        readme = _flat((ROOT / "README.md").read_text(encoding="utf-8"))
        self.assertIn("it is not proof of reproducibility", readme)

    def test_bundle_is_described_as_transport_not_release_qualification(self) -> None:
        building = _flat((ROOT / "docs/BUILDING.md").read_text(encoding="utf-8"))
        self.assertIn("checksum-addressed split transport parts", building)
        self.assertIn("packaging evidence, not release readiness", building)


if __name__ == "__main__":
    unittest.main()
