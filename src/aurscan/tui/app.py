"""Thin optional Textual UI; all data acquisition remains in application services."""

from __future__ import annotations


def run_tui() -> None:
    from textual.app import App, ComposeResult
    from textual.widgets import Footer, Header, Static

    class AurscanApp(App[None]):
        TITLE = "aurscan"
        SUB_TITLE = "Static AUR supply-chain review"

        def compose(self) -> ComposeResult:
            yield Header()
            yield Static(
                "Installed-package dashboard\n\nUse the CLI for scan selection in v0.1.0. No install, build, shell, or host mutation actions are exposed."
            )
            yield Footer()

    AurscanApp().run()
