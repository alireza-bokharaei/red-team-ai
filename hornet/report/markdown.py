"""A small, safe Markdown→HTML renderer for analyst prose.

Deliberately minimal (no dependency, no raw HTML passthrough) so LLM output
cannot inject script into the report. Supports headings, bold/italic/code,
bullet & ordered lists, tables, links and paragraphs.
"""
from __future__ import annotations

import html
import re
from typing import List


INLINE_CODE = re.compile(r"`([^`]+)`")
BOLD = re.compile(r"\*\*(.+?)\*\*")
ITALIC = re.compile(r"(?<!\*)\*([^*\n]+)\*(?!\*)")
LINK = re.compile(r"\[([^\]]+)\]\((https?://[^\s)]+)\)")
HEADING = re.compile(r"^(#{1,6})\s+(.*)$")
UL_ITEM = re.compile(r"^\s*[-*+]\s+(.*)$")
OL_ITEM = re.compile(r"^\s*\d+[.)]\s+(.*)$")
TABLE_ROW = re.compile(r"^\s*\|(.+)\|\s*$")


def _inline(text: str) -> str:
    escaped = html.escape(text, quote=False)
    escaped = INLINE_CODE.sub(lambda m: f"<code>{m.group(1)}</code>", escaped)
    escaped = BOLD.sub(r"<strong>\1</strong>", escaped)
    escaped = ITALIC.sub(r"<em>\1</em>", escaped)
    escaped = LINK.sub(
        lambda m: f'<a href="{html.escape(m.group(2), quote=True)}" target="_blank" '
                  f'rel="noopener">{m.group(1)}</a>',
        escaped,
    )
    return escaped


def to_html(text: str) -> str:
    if not text:
        return ""
    lines = text.replace("\r\n", "\n").split("\n")
    out: List[str] = []
    list_stack: List[str] = []
    in_table = False
    table_rows: List[List[str]] = []
    paragraph: List[str] = []

    def flush_paragraph() -> None:
        if paragraph:
            out.append(f"<p>{_inline(' '.join(paragraph))}</p>")
            paragraph.clear()

    def close_lists() -> None:
        while list_stack:
            out.append(f"</{list_stack.pop()}>")

    def flush_table() -> None:
        nonlocal in_table, table_rows
        if not table_rows:
            in_table = False
            return
        header, *body = table_rows
        rows = ["<table><thead><tr>"]
        rows += [f"<th>{_inline(cell)}</th>" for cell in header]
        rows.append("</tr></thead><tbody>")
        for row in body:
            rows.append("<tr>" + "".join(f"<td>{_inline(c)}</td>" for c in row) + "</tr>")
        rows.append("</tbody></table>")
        out.append("".join(rows))
        table_rows = []
        in_table = False

    for raw_line in lines:
        line = raw_line.rstrip()
        stripped = line.strip()

        if TABLE_ROW.match(line):
            flush_paragraph()
            close_lists()
            cells = [c.strip() for c in TABLE_ROW.match(line).group(1).split("|")]
            if all(re.fullmatch(r":?-{2,}:?", c) for c in cells if c):
                in_table = True
                continue
            table_rows.append(cells)
            continue
        if in_table:
            flush_table()

        if not stripped:
            flush_paragraph()
            close_lists()
            continue

        heading = HEADING.match(stripped)
        if heading:
            flush_paragraph()
            close_lists()
            level = min(len(heading.group(1)) + 2, 6)
            out.append(f"<h{level}>{_inline(heading.group(2))}</h{level}>")
            continue

        if UL_ITEM.match(line):
            flush_paragraph()
            if not list_stack or list_stack[-1] != "ul":
                close_lists()
                out.append("<ul>")
                list_stack.append("ul")
            out.append(f"<li>{_inline(UL_ITEM.match(line).group(1))}</li>")
            continue

        if OL_ITEM.match(line):
            flush_paragraph()
            if not list_stack or list_stack[-1] != "ol":
                close_lists()
                out.append("<ol>")
                list_stack.append("ol")
            out.append(f"<li>{_inline(OL_ITEM.match(line).group(1))}</li>")
            continue

        close_lists()
        paragraph.append(stripped)

    flush_paragraph()
    close_lists()
    if in_table:
        flush_table()
    return "\n".join(out)
