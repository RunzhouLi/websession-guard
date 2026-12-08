"""Serialize an HTML page's form the way a browser submits it."""

from __future__ import annotations

from dataclasses import dataclass, field
from html.parser import HTMLParser

# What a browser never submits without a click on that very control.
UNSUBMITTED_INPUT_TYPES = frozenset({"submit", "button", "image", "reset", "file"})


def serialize_form_entries(html: str, form_id: str) -> list[tuple[str, str]] | None:
    """Return a form's successful controls in document order, or None when absent.

    Follows the HTML rules for constructing a form's entry list, which jQuery's
    ``serialize()`` shares: disabled and unnamed controls are omitted, checkboxes and
    radio buttons are included only when checked, selects emit their selected options
    (or the first enabled option for single-selects), and textarea line breaks are
    normalized to CRLF. Controls added dynamically by client-side scripts are not visible.
    """

    parser = _FormParser(form_id)
    parser.feed(html)
    parser.close()
    return parser.entries if parser.found else None


class _FormParser(HTMLParser):
    def __init__(self, form_id: str) -> None:
        super().__init__(convert_charrefs=True)
        self._form_id = form_id
        self.found = False
        self.entries: list[tuple[str, str]] = []
        self._inside = False
        self._select: _Select | None = None
        self._option: _Option | None = None
        self._textarea: tuple[str | None, list[str]] | None = None

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if self._textarea is not None:
            # A textarea holds text only; Python 3.12's HTMLParser still parses markup inside it.
            self._textarea[1].append(self.get_starttag_text() or "")
            return
        values = dict(attrs)
        if tag == "form":
            if not self.found and values.get("id") == self._form_id:
                self.found = self._inside = True
            return
        if not self._inside:
            return
        name = None if "disabled" in values else values.get("name") or None
        if tag == "input":
            self._input(name, values)
        elif tag == "textarea":
            self._textarea = (name, [])
        elif tag == "select":
            self._select = _Select(name, "multiple" in values)
        elif tag == "option" and self._select is not None:
            self._close_option()
            self._option = _Option(values.get("value"), "selected" in values, "disabled" in values)

    def handle_endtag(self, tag: str) -> None:
        if self._textarea is not None:
            if tag == "textarea":
                self._close_textarea()
            else:
                self._textarea[1].append(f"</{tag}>")
        elif tag in {"option", "optgroup"}:
            self._close_option()
        elif tag == "select":
            self._close_select()
        elif tag == "form" and self._inside:
            self._close_select()
            self._inside = False

    def handle_data(self, data: str) -> None:
        if self._textarea is not None:
            self._textarea[1].append(data)
        elif self._option is not None:
            self._option.text.append(data)

    def close(self) -> None:
        super().close()
        # A page cut off inside a control still yields what the browser would have built.
        self._close_textarea()
        self._close_select()

    def _input(self, name: str | None, values: dict[str, str | None]) -> None:
        kind = (values.get("type") or "text").lower()
        if name is None or kind in UNSUBMITTED_INPUT_TYPES:
            return
        if kind in {"checkbox", "radio"}:
            if "checked" in values:
                value = values.get("value")
                # A checked box without a value attribute submits "on".
                self.entries.append((name, "on" if value is None else value))
            return
        self.entries.append((name, values.get("value") or ""))

    def _close_textarea(self) -> None:
        if self._textarea is None:
            return
        name, parts = self._textarea
        self._textarea = None
        if name is None:
            return
        text = "".join(parts).replace("\r\n", "\n").replace("\r", "\n")
        # HTML parsers strip a single leading newline directly after the opening tag.
        self.entries.append((name, text.removeprefix("\n").replace("\n", "\r\n")))

    def _close_option(self) -> None:
        if self._option is not None and self._select is not None:
            self._select.options.append(self._option)
        self._option = None

    def _close_select(self) -> None:
        self._close_option()
        select, self._select = self._select, None
        if select is None or select.name is None:
            return
        chosen = [option for option in select.options if option.selected]
        if not select.multiple:
            # A drop-down submits its last selected option, or else its first enabled one.
            enabled = [option for option in select.options if not option.disabled]
            chosen = chosen[-1:] or enabled[:1]
        self.entries += [
            (select.name, option.submitted) for option in chosen if not option.disabled
        ]


@dataclass
class _Option:
    value: str | None
    selected: bool
    disabled: bool
    text: list[str] = field(default_factory=list)

    @property
    def submitted(self) -> str:
        # Without a value attribute an option submits its text with whitespace collapsed.
        return " ".join("".join(self.text).split()) if self.value is None else self.value


@dataclass
class _Select:
    name: str | None
    multiple: bool
    options: list[_Option] = field(default_factory=list)
