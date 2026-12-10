"""Convert the agent's Markdown replies into Telegram's HTML subset.

Telegram does not render Markdown by itself: a message is plain text unless it is sent
with a parse_mode. HTML is used here because its escaping rules are far more forgiving
than MarkdownV2. The converter only ever emits balanced tags; if Telegram still rejects
a message, the caller falls back to plain text.
"""

from __future__ import annotations

import html
import re

_FENCE_RE = re.compile(r"```([^\n`]*)\n(.*?)(?:\n```|\Z)", re.S)
_INLINE_CODE_RE = re.compile(r"`([^`\n]+)`")
_LINK_RE = re.compile(r"\[([^\]\n]+)\]\((https?://[^\s)]+)\)")
_HEADING_RE = re.compile(r"^[ \t]{0,3}#{1,6}[ \t]+(.+?)[ \t]*#*[ \t]*$", re.M)
_BULLET_RE = re.compile(r"^([ \t]*)[*\-+][ \t]+", re.M)
_RULE_RE = re.compile(r"^[ \t]*([-*_])(?:[ \t]*\1){2,}[ \t]*$", re.M)
_BOLD_RE = re.compile(r"\*\*(?=\S)(.+?)(?<=\S)\*\*|__(?=\S)(.+?)(?<=\S)__")
_ITALIC_STAR_RE = re.compile(r"(?<![*\w])\*(?=[^\s*])([^*\n]+?)(?<=[^\s*])\*(?![*\w])")
_ITALIC_UNDER_RE = re.compile(r"(?<![_\w])_(?=[^\s_])([^_\n]+?)(?<=[^\s_])_(?![_\w])")
_STRIKE_RE = re.compile(r"~~(?=\S)(.+?)(?<=\S)~~")
_QUOTE_LINE_RE = re.compile(r"^[ \t]*&gt;[ \t]?(.*)$")


def _esc(text: str) -> str:
    return html.escape(text, quote=False)


def md_to_html(text: str) -> str:
    """Render Markdown as Telegram HTML. Unknown syntax is left as literal text."""
    stash: list[str] = []

    def keep(fragment: str) -> str:
        stash.append(fragment)
        return f"\x00{len(stash) - 1}\x00"

    def fence(m: re.Match[str]) -> str:
        lang = re.sub(r"[^\w+\-#.]", "", m.group(1).strip())
        code = _esc(m.group(2))
        if lang:
            return keep(f'<pre><code class="language-{lang}">{code}</code></pre>')
        return keep(f"<pre>{code}</pre>")

    text = text.replace("\x00", "")
    text = _FENCE_RE.sub(fence, text)

    # Tables cannot be rendered; keep them monospaced so the columns still line up.
    out: list[str] = []
    table: list[str] = []

    def end_table() -> None:
        if len(table) >= 2:
            out.append(keep("<pre>" + _esc("\n".join(table)) + "</pre>"))
        else:
            out.extend(table)
        table.clear()

    for line in text.split("\n"):
        if line.lstrip().startswith("|"):
            table.append(line)
        else:
            end_table()
            out.append(line)
    end_table()
    text = "\n".join(out)

    text = _INLINE_CODE_RE.sub(lambda m: keep(f"<code>{_esc(m.group(1))}</code>"), text)
    text = _LINK_RE.sub(
        lambda m: keep(
            '<a href="{}">{}</a>'.format(
                _esc(m.group(2)).replace('"', "&quot;"), _esc(m.group(1))
            )
        ),
        text,
    )

    text = _esc(text)
    text = _RULE_RE.sub("———", text)
    text = _HEADING_RE.sub(lambda m: "<b>" + m.group(1).replace("**", "") + "</b>", text)
    text = _BULLET_RE.sub(lambda m: m.group(1) + "• ", text)
    text = _BOLD_RE.sub(lambda m: f"<b>{m.group(1) or m.group(2)}</b>", text)
    text = _ITALIC_STAR_RE.sub(r"<i>\1</i>", text)
    text = _ITALIC_UNDER_RE.sub(r"<i>\1</i>", text)
    text = _STRIKE_RE.sub(r"<s>\1</s>", text)

    out = []
    quote: list[str] = []

    def end_quote() -> None:
        if quote:
            out.append("<blockquote>" + "\n".join(quote) + "</blockquote>")
            quote.clear()

    for line in text.split("\n"):
        m = _QUOTE_LINE_RE.match(line)
        if m:
            quote.append(m.group(1))
        else:
            end_quote()
            out.append(line)
    end_quote()
    text = "\n".join(out)

    return re.sub(r"\x00(\d+)\x00", lambda m: stash[int(m.group(1))], text)


def split_markdown(text: str, limit: int) -> list[str]:
    """Split on line boundaries into chunks of at most `limit` chars, keeping code fences balanced."""
    chunks: list[str] = []
    current: list[str] = []
    size = 0
    open_fence = ""  # the opening ``` line of the fence we are inside, if any

    def flush() -> None:
        nonlocal current, size
        if not current:
            return
        body = "\n".join(current)
        if open_fence:
            body += "\n```"
        chunks.append(body)
        current = [open_fence] if open_fence else []
        size = len(open_fence) + 1 if open_fence else 0

    for raw_line in text.split("\n"):
        pieces = [raw_line[i : i + limit - 16] for i in range(0, len(raw_line), limit - 16)] or [""]
        for line in pieces:
            if size + len(line) + 1 > limit - 8 and size > (len(open_fence) + 1 if open_fence else 0):
                flush()
            current.append(line)
            size += len(line) + 1
            if line.lstrip().startswith("```"):
                open_fence = "" if open_fence else line.strip()
    open_fence_at_end = open_fence
    open_fence = ""
    if current and not (open_fence_at_end and current == [open_fence_at_end]):
        chunks.append("\n".join(current))
    return [c for c in chunks if c.strip()] or [text[:limit]]
