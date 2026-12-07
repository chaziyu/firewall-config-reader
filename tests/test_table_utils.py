import hashlib
from pathlib import Path
import unittest
from unittest.mock import patch

import pandas as pd
from pandas.io.formats.style import Styler
from streamlit.testing.v1 import AppTest

from views.table_utils import _table_fingerprint
from views.ui_theme import render_dataframe

APP_PATH = str(Path(__file__).resolve().parents[1] / "app.py")


class TableUtilsFingerprintTest(unittest.TestCase):
    def test_list_fingerprint_is_deterministic_across_instances(self) -> None:
        rows_a = [{"Name": "port1", "IP": "10.0.0.1"}, {"Name": "port2", "IP": "10.0.0.2"}]
        rows_b = [{"Name": "port1", "IP": "10.0.0.1"}, {"Name": "port2", "IP": "10.0.0.2"}]
        self.assertIsNot(rows_a[0], rows_b[0])
        self.assertEqual(_table_fingerprint(rows_a), _table_fingerprint(rows_b))

        rows_c = [{"Name": "port1", "IP": "10.0.0.1"}, {"Name": "port3", "IP": "10.0.0.3"}]
        self.assertNotEqual(_table_fingerprint(rows_a), _table_fingerprint(rows_c))

    def test_dataframe_fingerprint_is_deterministic_across_instances(self) -> None:
        df_a = pd.DataFrame([{"Name": "port1", "IP": "10.0.0.1"}, {"Name": "port2", "IP": "10.0.0.2"}])
        df_b = pd.DataFrame([{"Name": "port1", "IP": "10.0.0.1"}, {"Name": "port2", "IP": "10.0.0.2"}])
        self.assertIsNot(df_a, df_b)
        self.assertEqual(_table_fingerprint(df_a), _table_fingerprint(df_b))

        df_c = pd.DataFrame([{"Name": "port1", "IP": "10.0.0.9"}, {"Name": "port2", "IP": "10.0.0.2"}])
        self.assertNotEqual(_table_fingerprint(df_a), _table_fingerprint(df_c))

    def test_render_dataframe_applies_dark_styler_when_overriding_light_native(self) -> None:
        captured = {}

        def _fake_df(obj, **kwargs):
            captured["obj"] = obj
            captured["kwargs"] = kwargs

        with (
            patch("views.ui_theme.get_theme_mode", return_value="dark"),
            patch("views.ui_theme.get_native_theme_mode", return_value="light"),
            patch("views.ui_theme.st.dataframe", side_effect=_fake_df),
        ):
            styled_used = render_dataframe([{"Metric": "CPU", "Value": "10%"}])

        self.assertTrue(styled_used)
        self.assertIsInstance(captured["obj"], Styler)
        html_out = captured["obj"].to_html()
        self.assertIn("#181822", html_out)
        self.assertIn("#f3f1ff", html_out)

    def test_large_table_paginates_above_1000_rows_in_apptest(self) -> None:
        blocks = "\n".join(
            f'    edit {i}\n'
            f'        set name "rule-{i}"\n'
            f'        set srcintf "wan1"\n'
            f'        set dstintf "lan"\n'
            f'        set srcaddr "all"\n'
            f'        set dstaddr "all"\n'
            f'        set action accept\n'
            f'        set schedule "always"\n'
            f'        set service "ALL"\n'
            f'    next'
            for i in range(1, 1251)
        )
        raw = (
            "#config-version=FG2H0G-7.4.13-FW-build2795-250101\n"
            "config firewall policy\n"
            f"{blocks}\n"
            "end\n"
        ).encode("utf-8")

        at = AppTest.from_file(APP_PATH, default_timeout=20)
        at.session_state["parsed_data"] = True
        at.session_state["vendor"] = "FortiGate"
        at.session_state["filename"] = "large_fw.conf"
        at.session_state["raw_content"] = raw
        at.session_state["content_hash"] = hashlib.sha256(raw).hexdigest()
        at.session_state["active_section"] = "Policies"
        at.session_state["theme_override"] = "dark"
        at.run()
        self.assertFalse(at.exception, f"Large policy table render failed: {at.exception}")
        self.assertEqual(len(at.dataframe[0].value), 1000)

        at.number_input(key="fg_fw_policies__page").set_value(2).run()
        self.assertFalse(at.exception, f"Page 2 render failed: {at.exception}")
        self.assertEqual(len(at.dataframe[0].value), 250)
