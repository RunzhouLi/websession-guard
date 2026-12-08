from __future__ import annotations

import pytest

from websession_guard import serialize_form_entries


def _entries(body: str) -> list[tuple[str, str]] | None:
    return serialize_form_entries(f'<form id="demo">{body}</form>', "demo")


def test_missing_and_empty_forms() -> None:
    assert serialize_form_entries("<html><body>no form</body></html>", "demo") is None
    assert serialize_form_entries("", "demo") is None
    assert (
        serialize_form_entries('<form id="other"><input name="a" value="1"></form>', "demo") is None
    )
    assert serialize_form_entries('<form id="demo"></form>', "demo") == []


def test_inputs_checkboxes_radios_and_disabled_controls() -> None:
    html = (
        '<input type="hidden" name="token" value="t1">'
        '<input name="plain" value="hello">'
        '<input name="empty_val">'
        '<input name="off" value="ignored" disabled>'
        '<input value="unnamed">'
        '<input type="checkbox" name="c1" value="1">'
        '<input type="CHECKBOX" name="c2" value="2" checked>'
        '<input type="checkbox" name="c3" value="" checked>'
        '<input type="checkbox" name="c4" checked="checked">'
        '<input type="radio" name="r" value="x">'
        '<input type="radio" name="r" value="y" checked>'
        '<input type="checkbox" name="c5" value="5" checked disabled>'
    )
    assert _entries(html) == [
        ("token", "t1"),
        ("plain", "hello"),
        ("empty_val", ""),
        ("c2", "2"),
        ("c3", ""),
        ("c4", "on"),
        ("r", "y"),
    ]


def test_select_controls_follow_browser_rules() -> None:
    html = (
        '<select name="first"><option value="1">One</option><option value="2">Two</option></select>'
        '<select name="chosen"><option value="1">One</option>'
        '<option value="2" selected>Two</option></select>'
        '<select name="skip_disabled"><option value="1" disabled>One</option>'
        '<option value="2">Two</option></select>'
        '<select name="text_only"><option selected>  hello   world \n</option></select>'
        '<select name="grouped"><optgroup label="g"><option value="1">A'
        '<option value="2" selected>B</optgroup></select>'
        '<select name="empty"></select>'
        '<select name="multi_none[]" multiple><option value="1">A</option></select>'
        '<select name="multi[]" multiple><option value="1" selected>A</option>'
        '<option value="2" selected>B</option></select>'
        '<select name="selected_disabled"><option value="1" selected disabled>A</option></select>'
        '<select name="disabled_select" disabled><option value="1" selected>A</option></select>'
    )
    assert _entries(html) == [
        ("first", "1"),
        ("chosen", "2"),
        ("skip_disabled", "2"),
        ("text_only", "hello world"),
        ("grouped", "2"),
        ("multi[]", "1"),
        ("multi[]", "2"),
    ]


def test_textarea_normalizes_line_breaks_and_preserves_inner_markup() -> None:
    html = (
        "<textarea name='notes'>\n\nline 1\r\nline 2\rline 3\n</textarea>"
        "<textarea name='raw'>a &amp; b &lt;x&gt; <em>tag</em></textarea>"
        "<textarea name='off' disabled>skip</textarea>"
        "<textarea>unnamed</textarea>"
    )
    assert _entries(html) == [
        ("notes", "\r\nline 1\r\nline 2\r\nline 3\r\n"),
        ("raw", "a & b <x> <em>tag</em>"),
    ]


def test_repeated_names_preserve_document_order() -> None:
    html = (
        '<input type="hidden" name="items[]" value="1">'
        '<input type="checkbox" name="flags[]" value="A" checked>'
        '<input type="hidden" name="items[]" value="2">'
        '<input type="checkbox" name="flags[]" value="B">'
        '<input type="checkbox" name="flags[]" value="C" checked>'
    )
    assert _entries(html) == [
        ("items[]", "1"),
        ("flags[]", "A"),
        ("items[]", "2"),
        ("flags[]", "C"),
    ]


@pytest.mark.parametrize("kind", ["submit", "button", "image", "reset", "file"])
def test_unsubmitted_input_types_are_omitted(kind: str) -> None:
    assert _entries(f'<input type="{kind}" name="a" value="1"><button name="b">Go</button>') == []


def test_truncated_html_still_flushes_open_controls() -> None:
    assert serialize_form_entries(
        '<form id="f"><input name="a" value="1"><textarea name="t">hello', "f"
    ) == [("a", "1"), ("t", "hello")]
    assert serialize_form_entries(
        '<form id="f"><select name="s"><option value="1">One', "f"
    ) == [("s", "1")]
