import re
import unittest
from pathlib import Path

from views.ui_theme import (
    _load_static_css,
    build_app_css,
    build_bar_chart,
    build_raw_compare_iframe_css,
)

REPO_ROOT = Path(__file__).resolve().parents[1]


class UiThemeTest(unittest.TestCase):
    def test_static_css_loads_and_has_valid_braces(self) -> None:
        css = _load_static_css()
        self.assertIn(".fw-card", css)
        self.assertIn(".tsf-header", css)
        self.assertEqual(css.count("{"), css.count("}"))
        self.assertNotIn("{{", css)
        self.assertNotIn("}}", css)
        self.assertFalse(re.search(r"\{[a-zA-Z_]+\}", css))
        self.assertNotIn("{p[", css)

    def test_build_app_css_emits_tokens_and_rules_for_both_modes(self) -> None:
        light = build_app_css("light")
        dark = build_app_css("dark")
        for css in (light, dark):
            self.assertTrue(css.startswith("<style>"))
            self.assertTrue(css.endswith("</style>"))
            self.assertIn(":root {", css)
            self.assertIn("--fw-accent:", css)
            self.assertIn(".fw-card {", css)
        self.assertNotEqual(light, dark)

    def test_build_raw_compare_iframe_css_respects_theme(self) -> None:
        light = build_raw_compare_iframe_css("light")
        dark = build_raw_compare_iframe_css("dark")
        self.assertIn("<style>", light)
        self.assertIn("</style>", light)
        self.assertIn("#ffffff", light)
        self.assertIn("#181822", dark)
        self.assertNotEqual(light, dark)

    def test_active_views_have_no_inline_style_blocks_or_unsafe_html(self) -> None:
        excluded = {"ui_theme.py", "paloalto_app.py"}
        targets = [REPO_ROOT / "app.py"] + sorted((REPO_ROOT / "views").glob("*.py"))
        for path in targets:
            if path.name in excluded:
                continue
            text = path.read_text(encoding="utf-8")
            self.assertNotIn(
                "<style",
                text,
                f"{path.name} should not embed <style> blocks directly",
            )
            self.assertNotIn(
                "unsafe_allow_html",
                text,
                f"{path.name} should use views.ui_theme helpers instead of unsafe_allow_html",
            )
            if path.name != "health_exports.py":
                self.assertNotIn(
                    'style="',
                    text,
                    f"{path.name} should not embed inline HTML style attributes",
                )
            self.assertNotIn(
                "st.bar_chart(",
                text,
                f"{path.name} should use render_bar_chart() from views.ui_theme",
            )
            if path.name not in {"policy_view.py", "csv_export.py"}:
                self.assertNotIn(
                    "st.dataframe(",
                    text,
                    f"{path.name} should use render_dataframe() or st_table() instead of raw st.dataframe()",
                )

    def test_build_bar_chart_respects_theme_and_disables_scroll_zoom_by_default(self) -> None:
        data = {"Metric": ["Disk /", "Disk /var"], "Percent": [40.0, 65.0]}
        dark_spec = build_bar_chart(data, x="Metric", y="Percent", mode="dark").to_dict()
        light_spec = build_bar_chart(data, x="Metric", y="Percent", mode="light").to_dict()
        zoom_spec = build_bar_chart(
            data, x="Metric", y="Percent", mode="dark", interactive=True
        ).to_dict()

        self.assertEqual(dark_spec["background"], "#181822")
        self.assertEqual(light_spec["background"], "#ffffff")
        self.assertNotIn("params", dark_spec)
        self.assertIn("params", zoom_spec)
