from datetime import date
import unittest
from unittest.mock import patch

from utils.lifecycle import (
    build_fortigate_lifecycle_card,
    build_paloalto_lifecycle_card,
    clear_lifecycle_cache,
    derive_fortigate_model_from_serial,
    evaluate_fortigate_lifecycle,
    evaluate_paloalto_lifecycle,
    normalize_fortigate_model,
)


class LifecycleTests(unittest.TestCase):
    def setUp(self) -> None:
        clear_lifecycle_cache()

    def tearDown(self) -> None:
        clear_lifecycle_cache()

    def test_model_normalization_and_serial_derivation(self):
        self.assertEqual(normalize_fortigate_model("FGT60F"), "FG-60F")
        self.assertEqual(normalize_fortigate_model("FG100E"), "FG-100E")
        self.assertEqual(normalize_fortigate_model("FortiGate-60E-POE"), "FG-60E-POE")
        self.assertEqual(normalize_fortigate_model("FGVM64"), "FG-VM")
        self.assertEqual(derive_fortigate_model_from_serial("FGT60FTK21012345"), "FGT60F")

    def test_fortigate_offline_snapshot_evaluation(self):
        res = evaluate_fortigate_lifecycle(
            "FGT60F",
            "7.4.1",
            allow_online=False,
            today=date(2026, 6, 1),
        )
        self.assertEqual(res["model_canonical"], "FG-60F")
        self.assertEqual(res["hw_status"], "active")
        self.assertEqual(res["firmware_branch"], "7.4")
        self.assertEqual(res["branch_status"], "supported")
        self.assertEqual(res["patch_status"], "update_available")
        self.assertEqual(res["badge_variant"], "warn")
        card = build_fortigate_lifecycle_card(res)
        self.assertEqual(card["vendor"], "fortigate")
        self.assertTrue(len(card["rows"]) >= 6)

    def test_fortigate_hardware_eos_and_variant_fallback(self):
        res = evaluate_fortigate_lifecycle(
            "FG100D-WIFI",
            "6.2.16",
            allow_online=False,
            today=date(2026, 6, 1),
        )
        self.assertEqual(res["hw_status"], "eos")
        self.assertEqual(res["badge_text"], "Hardware EOS")
        self.assertEqual(res["badge_variant"], "deny")

    def test_fortigate_live_merge_prefers_newer_patch(self):
        fake_eol = {
            "7.4": {
                "release_date": "2023-05-11",
                "eoes": "2027-05-11",
                "eos": "2028-11-11",
                "latest": "7.4.14",
            }
        }
        fake_rss = {"7.4": "7.4.15"}
        with (
            patch("utils.lifecycle._fetch_endoflife_branches", return_value=fake_eol),
            patch("utils.lifecycle._fetch_fortinet_rss_latest", return_value=fake_rss),
        ):
            res = evaluate_fortigate_lifecycle(
                "FGT60F",
                "7.4.15",
                allow_online=True,
                cache_only=False,
                today=date(2026, 6, 1),
            )
        self.assertEqual(res["latest_in_branch"], "7.4.15")
        self.assertEqual(res["patch_status"], "up_to_date")
        self.assertEqual(res["badge_text"], "Lifecycle OK · Up to Date")
        self.assertEqual(res["badge_variant"], "allow")

    def test_paloalto_hotfix_and_schema_version_handling(self):
        res = evaluate_paloalto_lifecycle(
            "11.1.4-h1",
            is_exact_version=True,
            allow_online=False,
            today=date(2026, 6, 1),
        )
        self.assertEqual(res["panos_branch"], "11.1")
        self.assertEqual(res["branch_status"], "supported")
        self.assertEqual(res["patch_status"], "update_available")
        self.assertEqual(res["badge_variant"], "warn")

        schema_only = evaluate_paloalto_lifecycle(
            "10.2.0",
            is_exact_version=False,
            allow_online=False,
            today=date(2026, 6, 1),
        )
        self.assertEqual(schema_only["branch_status"], "eos")
        card = build_paloalto_lifecycle_card(schema_only)
        self.assertIn("XML schema version", card["rows"][0]["value"])


if __name__ == "__main__":
    unittest.main()
