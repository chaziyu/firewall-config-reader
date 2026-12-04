"""Palo Alto Dashboard view — delegates to unified overview_view."""

from views.overview_view import render_pa_overview


def render_pa_dashboard(
    parser,
    device_parser=None,
    network_parser=None,
):
    render_pa_overview(
        parser,
        device_parser=device_parser,
        network_parser=network_parser,
    )
