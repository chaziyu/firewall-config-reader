import math
import unittest

from views.ui_theme import get_interface_category_colors, get_palette


def _hex_to_rgb(value: str) -> tuple[int, int, int]:
    hex_str = value.lstrip("#")
    return tuple(int(hex_str[i : i + 2], 16) for i in (0, 2, 4))  # type: ignore[return-value]


def _relative_luminance(value: str) -> float:
    def _linear(channel: int) -> float:
        c = channel / 255.0
        return c / 12.92 if c <= 0.03928 else ((c + 0.055) / 1.055) ** 2.4

    r, g, b = (_linear(c) for c in _hex_to_rgb(value))
    return 0.2126 * r + 0.7152 * g + 0.0722 * b


def _contrast_ratio(c1: str, c2: str) -> float:
    l1, l2 = _relative_luminance(c1), _relative_luminance(c2)
    return (max(l1, l2) + 0.05) / (min(l1, l2) + 0.05)


def _rgb_distance(c1: str, c2: str) -> float:
    return math.sqrt(sum((a - b) ** 2 for a, b in zip(_hex_to_rgb(c1), _hex_to_rgb(c2))))


class InterfaceCategoryColorsTest(unittest.TestCase):
    EXPECTED_KEYS = {"zone", "aggregate", "subinterface", "disabled", "ha"}

    def test_wcag_aa_contrast_in_both_modes(self):
        for mode in ("dark", "light"):
            colors = get_interface_category_colors(mode)
            self.assertEqual(set(colors.keys()), self.EXPECTED_KEYS)
            for key, (bg, fg) in colors.items():
                ratio = _contrast_ratio(bg, fg)
                self.assertGreaterEqual(
                    ratio,
                    4.5,
                    f"{mode} {key} ({bg}/{fg}) contrast {ratio:.2f} < 4.5",
                )

    def test_dark_mode_categories_are_distinct(self):
        colors = get_interface_category_colors("dark")
        pal = get_palette("dark")
        backgrounds = {
            "default": pal["surface"],
            "zone": colors["zone"][0],
            "aggregate": colors["aggregate"][0],
            "subinterface": colors["subinterface"][0],
            "disabled": colors["disabled"][0],
        }
        names = list(backgrounds.keys())
        for i, left in enumerate(names):
            for right in names[i + 1 :]:
                dist = _rgb_distance(backgrounds[left], backgrounds[right])
                self.assertGreaterEqual(
                    dist,
                    40.0,
                    f"dark backgrounds {left} and {right} too close (RGB distance {dist:.1f})",
                )
