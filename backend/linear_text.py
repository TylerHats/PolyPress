"""Linear-time text scanners for the template engine and HTML-to-text.

These replace regular expressions that backtracked polynomially on crafted
input (many repeated openers with no matching closer). Every function here
reproduces the exact matching semantics of the regular expression it
replaced, but each input character is examined a bounded number of times:

* the next occurrence of a delimiter is found once and remembered, so a
  failed start position never forces a rescan of the same text;
* a start position that cannot match proves that every later start position
  with the same missing closer cannot match either, so scanning stops early.
"""
import re
from typing import Callable, List, Optional, Tuple

_WS = re.compile(r"\s*")


def _ws_end(text: str, i: int) -> int:
    return _WS.match(text, i).end()


class _NextStr:
    """Memoised ``str.find`` for a fixed needle (cheap for ascending queries)."""

    __slots__ = ("_text", "_needle", "_from", "_hit", "_set")

    def __init__(self, text: str, needle: str):
        self._text = text
        self._needle = needle
        self._from = 0
        self._hit = -1
        self._set = False

    def find(self, pos: int) -> int:
        if self._set and pos >= self._from and (self._hit == -1 or pos <= self._hit):
            return self._hit
        self._hit = self._text.find(self._needle, pos)
        self._from = pos
        self._set = True
        return self._hit


class _NextRe:
    """Memoised ``pattern.search`` (cheap for ascending queries)."""

    __slots__ = ("_text", "_pat", "_from", "_hit", "_set")

    def __init__(self, text: str, pat: "re.Pattern[str]"):
        self._text = text
        self._pat = pat
        self._from = 0
        self._hit: Optional["re.Match[str]"] = None
        self._set = False

    def search(self, pos: int) -> Optional["re.Match[str]"]:
        if self._set and pos >= self._from and (self._hit is None or pos <= self._hit.start()):
            return self._hit
        self._hit = self._pat.search(self._text, pos)
        self._from = pos
        self._set = True
        return self._hit


def _is_word_char(ch: str) -> bool:
    return ch.isalnum() or ch == "_"


# ---------------------------------------------------------------------------
# html_to_text building blocks
# ---------------------------------------------------------------------------
_STYLE_SCRIPT_OPEN = re.compile(r"<(style|script)", re.IGNORECASE)
_BLOCK_TAG_OPEN = re.compile(r"<(?:p|div|h\d|br|tr|li)", re.IGNORECASE)


def strip_style_script_blocks(text: str) -> str:
    """Remove ``<style ...>...</style>`` and ``<script ...>...</script>`` blocks."""
    n = len(text)
    gt = _NextStr(text, ">")
    closers = {}
    no_closer_from = {}
    out: List[str] = []
    pos = 0
    scan = 0
    while True:
        m = _STYLE_SCRIPT_OPEN.search(text, scan)
        if m is None:
            break
        start, name_end = m.start(), m.end()
        if name_end < n and _is_word_char(text[name_end]):
            scan = start + 1  # no word boundary after the tag name
            continue
        open_end = gt.find(name_end)
        if open_end == -1:
            break  # no '>' anywhere after: no later opening tag can complete
        name = m.group(1)
        if no_closer_from.get(name, n + 1) <= open_end + 1:
            scan = start + 1
            continue
        closer = closers.get(name)
        if closer is None:
            closer = re.compile(re.escape("</" + name + ">"), re.IGNORECASE)
            if len(closers) < 32:
                closers[name] = closer
        cm = closer.search(text, open_end + 1)
        if cm is None:
            no_closer_from[name] = open_end + 1
            scan = start + 1
            continue
        out.append(text[pos:start])
        pos = scan = cm.end()
    out.append(text[pos:])
    return "".join(out)


def strip_html_comments(text: str) -> str:
    """Remove ``<!-- ... -->`` comments (the closer may be anywhere later)."""
    out: List[str] = []
    pos = 0
    while True:
        start = text.find("<!--", pos)
        if start == -1:
            break
        end = text.find("-->", start + 4)
        if end == -1:
            break
        out.append(text[pos:start])
        pos = end + 3
    out.append(text[pos:])
    return "".join(out)


def block_tags_to_newlines(text: str) -> str:
    """Replace ``<p ...>``, ``<div ...>``, ``<h1 ...>``, ``<br ...>``, ``<tr ...>``
    and ``<li ...>`` opening tags with a newline."""
    gt = _NextStr(text, ">")
    out: List[str] = []
    pos = 0
    scan = 0
    while True:
        m = _BLOCK_TAG_OPEN.search(text, scan)
        if m is None:
            break
        close = gt.find(m.end())
        if close == -1:
            break
        out.append(text[pos:m.start()])
        out.append("\n")
        pos = scan = close + 1
    out.append(text[pos:])
    return "".join(out)


def strip_all_tags(text: str) -> str:
    """Remove every remaining ``<...>`` span (at least one character inside)."""
    n = len(text)
    gt = _NextStr(text, ">")
    out: List[str] = []
    pos = 0
    scan = 0
    while True:
        start = text.find("<", scan)
        if start == -1 or start + 1 >= n:
            break
        if text[start + 1] == ">":
            scan = start + 1
            continue
        close = gt.find(start + 1)
        if close == -1:
            break
        out.append(text[pos:start])
        pos = scan = close + 1
    out.append(text[pos:])
    return "".join(out)


# ---------------------------------------------------------------------------
# Campaign template engine
# ---------------------------------------------------------------------------
_START_CONDITIONAL = re.compile(r"start_conditional", re.IGNORECASE)
_PREVIEW_VISIBLE = re.compile(r'preview_visible="true"', re.IGNORECASE)
_IF_WORD = re.compile(r"if", re.IGNORECASE)


def bypass_preview_conditions(text: str) -> str:
    """Rewrite the condition of blocks marked ``preview_visible="true"``.

    ``<!-- start_conditional ... preview_visible="true" ... -->{% if X %}``
    becomes ``<!-- ... -->{% if show_in_preview %}`` (comment kept verbatim).
    The comment header has to sit on one line, as ``.`` does not match a
    newline; whitespace between pieces may span lines.
    """
    n = len(text)
    nl = _NextStr(text, "\n")
    arrow = _NextStr(text, "-->")
    pct = _NextStr(text, "%}")
    preview = _NextRe(text, _PREVIEW_VISIBLE)
    frontier = 0  # every '-->' before this index is known not to be followed by a valid tail
    ws_before_cache = [-1, -1]  # [z, start of whitespace run ending at z]

    def ws_run_start(z: int) -> int:
        if ws_before_cache[0] == z:
            return ws_before_cache[1]
        w = z
        while w > 0 and text[w - 1].isspace():
            w -= 1
        ws_before_cache[0], ws_before_cache[1] = z, w
        return w

    def tail(q: int) -> Optional[Tuple[int, int]]:
        """Match ``-->\\s*{%\\s*if\\s+(.*?)\\s*%}`` at q; return (group1 end, match end)."""
        e1 = _ws_end(text, q + 3)
        if not text.startswith("{%", e1):
            return None
        f = _ws_end(text, e1 + 2)
        m = _IF_WORD.match(text, f)
        if m is None:
            return None
        g0 = m.end()
        g = _ws_end(text, g0)
        if g == g0:
            return None
        z = pct.find(g)
        if z == -1:
            return None
        newline = nl.find(g)
        lower = max(ws_run_start(z), g)
        if newline != -1 and lower > newline:
            return None
        return e1, z + 2

    out: List[str] = []
    pos = 0
    scan = 0
    while True:
        s = text.find("<!--", scan)
        if s == -1:
            break
        a1 = _ws_end(text, s + 4)
        sc = _START_CONDITIONAL.match(text, a1)
        if sc is None:
            scan = s + 1
            continue
        b = sc.end()
        c = _ws_end(text, b)
        if c == b:
            scan = s + 1
            continue
        line_end = nl.find(c)
        if line_end == -1:
            line_end = n
        pv = preview.search(c)
        if pv is None:
            break  # no later start can find one either
        if pv.start() >= line_end:
            scan = s + 1
            continue
        d = pv.end()
        line_end2 = nl.find(d)
        if line_end2 == -1:
            line_end2 = n
        found = None
        qpos = max(d, frontier)
        while True:
            q = arrow.find(qpos)
            if q == -1 or q >= line_end2:
                break
            found = tail(q)
            if found is not None:
                break
            frontier = qpos = q + 1
        if found is None:
            scan = s + 1
            continue
        e1, end = found
        out.append(text[pos:s])
        out.append(text[s:e1])
        out.append("{% if show_in_preview %}")
        pos = scan = end
    out.append(text[pos:])
    return "".join(out)


_IF_HEADER = re.compile(r"\{%\s*if\s+", re.IGNORECASE)
_ENDIF = re.compile(r"\{%\s*endif\s*%\}", re.IGNORECASE)


def resolve_conditionals(text: str, condition_holds: Callable[[str], bool]) -> str:
    """Resolve ``{% if COND %}BODY{% endif %}`` blocks, nested to any depth.

    Each ``{% endif %}`` closes the nearest still-open ``{% if %}`` (a stack),
    so inner blocks always pair with their own ``endif``. A block whose
    condition does not hold is removed together with everything inside it;
    ``condition_holds(cond)`` is called with the stripped condition text, and
    only for blocks that are not already inside a removed block.

    Unbalanced tags never raise: an ``{% if %}`` that is never closed and an
    ``{% endif %}`` with nothing to close are left in the output unchanged
    (``strip_unresolved_tags`` removes them afterwards), and the content around
    them stays visible. Balanced blocks elsewhere in the text still resolve.

    The text is tokenised once and each tag is looked at a bounded number of
    times, so the running time is linear in the size of the input (a tag
    header with no ``%}`` after it ends the search for further headers).
    """
    if "{%" not in text:
        return text

    # Tokens: (start, end, condition) for an if, (start, end, None) for an endif.
    # An if header runs to the first '%}' and cannot contain another '{%'.
    tokens: List[Tuple[int, int, Optional[str]]] = []
    pct = _NextStr(text, "%}")
    headers_possible = True
    i = text.find("{%")
    while i != -1:
        em = _ENDIF.match(text, i)
        if em is not None:
            tokens.append((i, em.end(), None))
            i = text.find("{%", em.end())
            continue
        if headers_possible:
            hm = _IF_HEADER.match(text, i)
            if hm is not None:
                z = pct.find(hm.end())
                if z == -1:
                    headers_possible = False  # no '%}' remains for any later header
                else:
                    nxt = text.find("{%", hm.end())
                    if nxt == -1 or nxt > z:
                        tokens.append((i, z + 2, text[hm.end():z].strip()))
                        i = nxt if nxt == -1 else text.find("{%", z + 2)
                        continue
        i = text.find("{%", i + 2)

    # Pair every endif with the nearest open if.
    matched = [False] * len(tokens)
    open_ifs: List[int] = []
    for idx, (_, _, cond) in enumerate(tokens):
        if cond is not None:
            open_ifs.append(idx)
        elif open_ifs:
            matched[open_ifs.pop()] = True
            matched[idx] = True
    if not any(matched):
        return text

    out: List[str] = []
    pos = 0
    hidden = 0  # number of enclosing blocks that are being removed
    stack: List[int] = []  # per open block: 1 if it started hiding content
    for idx, (start, end, cond) in enumerate(tokens):
        if not matched[idx]:
            continue
        if hidden == 0:
            out.append(text[pos:start])
        pos = end
        if cond is not None:
            if hidden == 0 and condition_holds(cond):
                stack.append(0)
            else:
                hidden += 1
                stack.append(1)
        else:
            hidden -= stack.pop()
    out.append(text[pos:])
    return "".join(out)


def strip_unresolved_tags(text: str) -> str:
    """Remove leftover ``{% ... %}`` tags that sit on a single line."""
    pct = _NextStr(text, "%}")
    nl = _NextStr(text, "\n")
    out: List[str] = []
    pos = 0
    scan = 0
    while True:
        s = text.find("{%", scan)
        if s == -1:
            break
        z = pct.find(s + 2)
        if z == -1:
            break
        newline = nl.find(s + 2)
        if newline != -1 and newline < z:
            scan = s + 1
            continue
        out.append(text[pos:s])
        pos = scan = z + 2
    out.append(text[pos:])
    return "".join(out)
