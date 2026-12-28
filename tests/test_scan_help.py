"""Regression tests ensuring every `safeai scan` CLI argument has help text."""

from __future__ import annotations

import argparse

from safeai.cmd.cli import _build_parser


def _get_scan_subparser() -> argparse.ArgumentParser:
    parser = _build_parser()
    for action in parser._actions:
        if isinstance(action, argparse._SubParsersAction):
            return action.choices["scan"]
    raise AssertionError("scan subparser not found")


def test_every_scan_argument_has_help_text():
    scan_parser = _get_scan_subparser()
    missing = [
        "/".join(action.option_strings) or action.dest
        for action in scan_parser._actions
        if not isinstance(action.help, str)
        or not action.help.strip()
        or action.help == argparse.SUPPRESS
    ]
    assert not missing, f"scan arguments missing help text: {missing}"


def test_scan_help_text_mentions_core_options_and_defaults():
    help_output = _get_scan_subparser().format_help()
    for token in (
        "directory",
        "--sarif",
        "report.sarif",
        "--json",
        "--html",
        "--rules",
        "--fail-on",
        "critical",
        "--verbose",
    ):
        assert token in help_output


def test_scan_option_defaults_unchanged():
    args = _build_parser().parse_args(["scan", "."])
    assert args.directory == "."
    assert args.sarif == "report.sarif"
    assert args.json_path is None
    assert args.html_path is None
    assert args.rules is None
    assert args.fail_on == "critical"
    assert args.verbose is False
