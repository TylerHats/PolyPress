"""Regression tests for the linear-time template / HTML-to-text scanners.

The REFERENCE_* functions are the regular expressions these scanners
replaced. The differential tests assert identical output on many random
inputs; the pathological tests assert the scanners stay fast on inputs
that made the regular expressions backtrack polynomially.
"""
import os
import random
import re
import sys
import time
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import linear_text  # noqa: E402


# --------------------------------------------------------------------------
# Reference implementations (the original regular expressions)
# --------------------------------------------------------------------------
def reference_html_to_text_pre_unescape(html):
    text = re.sub(r'<(style|script)\b[^>]*>.*?</\1>', '', html, flags=re.IGNORECASE | re.DOTALL)
    text = re.sub(r'<!--.*?-->', '', text, flags=re.DOTALL)
    text = re.sub(r'<(?:p|div|h\d|br|tr|li)[^>]*>', '\n', text, flags=re.IGNORECASE)
    text = re.sub(r'<[^>]+>', '', text)
    return text


def linear_html_to_text_pre_unescape(html):
    text = linear_text.strip_style_script_blocks(html)
    text = linear_text.strip_html_comments(text)
    text = linear_text.block_tags_to_newlines(text)
    return linear_text.strip_all_tags(text)


def reference_bypass_preview(text):
    return re.sub(
        r'(<!--\s*start_conditional\s+.*?preview_visible="true".*?-->\s*){%\s*if\s+(.*?)\s*%}',
        r'\1{% if show_in_preview %}',
        text,
        flags=re.IGNORECASE,
    )


_INNERMOST_IF = re.compile(
    r'\{%\s*if\s+(.*?)\s*%\}((?:(?!\{%\s*if\b).)*?)\{%\s*endif\s*%\}',
    flags=re.DOTALL | re.IGNORECASE,
)


def legacy_resolve(text, holds):
    """The pre-fix engine: innermost-first regex passes, capped at 10 levels.

    Only trustworthy for templates without nested or unbalanced blocks (see
    NestedConditionalTests for what it did wrong otherwise).
    """
    def evaluate(cond, body):
        return body if holds(cond.strip()) else ""

    for _ in range(10):
        text, count = _INNERMOST_IF.subn(lambda m: evaluate(m.group(1), m.group(2)), text)
        if count == 0:
            break
    return text


_TAG = re.compile(r'\{%\s*(?:if\s+((?:(?!\{%).)*?)\s*|endif\s*)%\}', flags=re.DOTALL | re.IGNORECASE)


def oracle_resolve(text, holds):
    """Independent, deliberately simple reference: tokenise with a regex, pair
    tags with a stack, then render the tree recursively."""
    tags = [(m.start(), m.end(), None if m.group(1) is None else m.group(1).strip())
            for m in _TAG.finditer(text)]
    pair = {}
    stack = []
    for k, (_, _, cond) in enumerate(tags):
        if cond is not None:
            stack.append(k)
        elif stack:
            pair[stack.pop()] = k

    def body(lo, hi, k_from, k_to):
        out, pos, k = [], lo, k_from
        while k < k_to:
            start, end, cond = tags[k]
            if k in pair:
                out.append(text[pos:start])
                if holds(cond):
                    out.append(body(end, tags[pair[k]][0], k + 1, pair[k]))
                pos = tags[pair[k]][1]
                k = pair[k] + 1
            else:
                k += 1  # unmatched tag: left in the text
        out.append(text[pos:hi])
        return "".join(out)

    return body(0, len(text), 0, len(tags))


def holds_yes(cond):
    return cond.strip().lower().startswith("y")


def reference_strip_unresolved(text):
    return re.sub(r'\{%.*?%\}', '', text)


# --------------------------------------------------------------------------
# Fuzz alphabets
# --------------------------------------------------------------------------
HTML_TOKENS = [
    "<", ">", "</", "<style", "<STYLE>", "</style>", "<script", "<script>", "</SCRIPT>", "<scripts>",
    "<!--", "-->", "<p>", "<p", "<div class='a'>", "<h1>", "<h", "<hx>", "<br/>", "<tr>", "<li>", "<link>",
    "<pre>", "<b>", "</b>", "text", " ", "\n", "&amp;", "x", "<<", ">>", "<>", "\u00e9", "\u0663",
]
TEMPLATE_TOKENS = [
    "{%", "%}", "{% if x %}", "{% IF tag contains \"VIP\" %}", "{%if y%}", "{% endif %}", "{%endif%}",
    "{% ENDIF %}", "{% if", "{% iffy %}", "{% if(x) %}", "if", " ", "  ", "\n", "\t", "a", "b",
    "<!--", "-->", "<!-- start_conditional ", "<!--start_conditional\n", "preview_visible=\"true\"",
    "PREVIEW_VISIBLE=\"true\"", "{", "}", "%", "{{x}}", "text ", "\r",
]


def random_text(rng, tokens, max_tokens):
    return "".join(rng.choice(tokens) for _ in range(rng.randint(0, max_tokens)))


class DifferentialTests(unittest.TestCase):
    def test_html_to_text_matches_regex_reference(self):
        rng = random.Random(1234)
        for _ in range(6000):
            s = random_text(rng, HTML_TOKENS, 14)
            self.assertEqual(linear_html_to_text_pre_unescape(s), reference_html_to_text_pre_unescape(s), repr(s))

    def test_bypass_preview_matches_regex_reference(self):
        rng = random.Random(99)
        for _ in range(8000):
            s = random_text(rng, TEMPLATE_TOKENS, 16)
            self.assertEqual(linear_text.bypass_preview_conditions(s), reference_bypass_preview(s), repr(s))

    def test_bypass_preview_matches_on_structured_inputs(self):
        rng = random.Random(7)
        head = ['<!-- start_conditional preview_visible="true" -->', '<!--\nstart_conditional  x preview_visible="true" y -->',
                '<!-- start_conditional preview_visible="true"\n-->', "<!-- start_conditional -->"]
        mid = ["", " ", "\n", "{% if a %}", "{%if b%}", "{% if\n c \n%}", "{% if c", "x", "-->", "<!--"]
        for _ in range(6000):
            s = "".join(rng.choice(head + mid) for _ in range(rng.randint(1, 7)))
            self.assertEqual(linear_text.bypass_preview_conditions(s), reference_bypass_preview(s), repr(s))

    def test_resolve_conditionals_matches_oracle(self):
        """Arbitrary (including malformed and nested) input agrees with the simple reference."""
        rng = random.Random(2024)
        for _ in range(10000):
            s = random_text(rng, TEMPLATE_TOKENS, 14)
            self.assertEqual(
                linear_text.resolve_conditionals(s, holds_yes),
                oracle_resolve(s, holds_yes),
                repr(s),
            )

    def test_resolve_conditionals_matches_oracle_on_nested_structures(self):
        rng = random.Random(31337)
        toks = ["{% if yes %}", "{% if no %}", "{%IF  Yes\n%}", "{% endif %}", "{%endif%}", "A", "B", "\n", "{% else %}", "{% if"]
        for _ in range(10000):
            s = "".join(rng.choice(toks) for _ in range(rng.randint(0, 18)))
            self.assertEqual(linear_text.resolve_conditionals(s, holds_yes), oracle_resolve(s, holds_yes), repr(s))

    def test_flat_templates_match_the_pre_fix_engine(self):
        """Templates without nesting or unbalanced tags render exactly as before the fix."""
        rng = random.Random(4242)
        conds = ["yes", "no", "tag contains \"VIP\"", "  YES  ", "a\nb", ""]
        texts = ["", "x", " ", "\n", "<p>hi</p>", "{{name}}", "<!-- c -->", "{ %", "% }"]
        for _ in range(8000):
            parts = []
            for _ in range(rng.randint(0, 6)):
                parts.append(rng.choice(texts))
                if rng.random() < 0.6:
                    open_tag = rng.choice(["{% if ", "{%if ", "{%  IF  "]) + rng.choice(conds) + rng.choice([" %}", "%}", "\n%}"])
                    parts.append(open_tag + rng.choice(texts) + rng.choice(["{% endif %}", "{%endif%}", "{% ENDIF %}"]))
            s = "".join(parts)
            self.assertEqual(linear_text.resolve_conditionals(s, holds_yes), legacy_resolve(s, holds_yes), repr(s))

    def test_strip_unresolved_matches_regex_reference(self):
        rng = random.Random(55)
        for _ in range(8000):
            s = random_text(rng, TEMPLATE_TOKENS, 14)
            self.assertEqual(linear_text.strip_unresolved_tags(s), reference_strip_unresolved(s), repr(s))


class GoldenOutputTests(unittest.TestCase):
    def test_html_to_text_golden(self):
        html = (
            "<html><head><style>.a{color:red}</style><SCRIPT type='x'>bad()</SCRIPT></head>"
            "<body><!-- note --><h1>Title</h1><p class='x'>Hello &amp; <b>welcome</b></p>"
            "<ul><li>One</li><li>Two</li></ul><br/>Bye</body></html>"
        )
        self.assertEqual(
            linear_html_to_text_pre_unescape(html),
            "\nTitle\nHello &amp; welcome\nOne\nTwo\nBye",
        )
        self.assertEqual(linear_html_to_text_pre_unescape(html), reference_html_to_text_pre_unescape(html))

    def test_preview_bypass_golden(self):
        tpl = '<!-- start_conditional preview_visible="true" -->{% if tag contains "VIP" %}<p>VIP</p>{% endif %}'
        self.assertEqual(
            linear_text.bypass_preview_conditions(tpl),
            '<!-- start_conditional preview_visible="true" -->{% if show_in_preview %}<p>VIP</p>{% endif %}',
        )
        plain = '<!-- start_conditional -->{% if tag contains "VIP" %}x{% endif %}'
        self.assertEqual(linear_text.bypass_preview_conditions(plain), plain)

    def test_conditionals_golden(self):
        seen = []

        def holds(cond):
            seen.append(cond)
            return cond == "yes"

        out = linear_text.resolve_conditionals(
            "A{% if yes %}B{% endif %}C{% if no %}D{% endif %}E\n{% IF  yes  %}\nF\n{%ENDIF%}", holds
        )
        self.assertEqual(out, "ABCE\n\nF\n")
        self.assertEqual(seen, ["yes", "no", "yes"])

    def test_unresolved_tags_golden(self):
        self.assertEqual(linear_text.strip_unresolved_tags("a{% x %}b{%\ny%}c{% z"), "ab{%\ny%}c{% z")


def resolve(text, truthy=("yes",)):
    """Resolve with a fixed set of true conditions."""
    return linear_text.resolve_conditionals(text, lambda cond: cond in truthy)


class NestedConditionalTests(unittest.TestCase):
    """Nested {% if %} blocks pair each endif with the nearest open if.

    Before the fix the innermost-first regex let the outer ``{% if %}`` swallow
    ``... %}OUTER BODY{% if inner`` as its own condition, so the outer block was
    evaluated against garbage and (almost always) deleted along with its content.
    """

    def test_old_engine_mangled_nested_blocks(self):
        # Documents the bug the new engine fixes (kept so a regression is obvious).
        text = "{% if yes %}X{% if yes %}Y{% endif %}Z{% endif %}"
        self.assertNotEqual(legacy_resolve(text, holds_yes), "XYZ")
        self.assertEqual(resolve(text), "XYZ")

    def test_depth_one(self):
        self.assertEqual(resolve("a{% if yes %}b{% endif %}c"), "abc")
        self.assertEqual(resolve("a{% if no %}b{% endif %}c"), "ac")

    def test_depth_two_all_combinations(self):
        t = "<{% if {o} %}O1{% if {i} %}I{% endif %}O2{% endif %}>"
        for o, i, expected in (
            ("yes", "yes", "<O1IO2>"),
            ("yes", "no", "<O1O2>"),
            ("no", "yes", "<>"),
            ("no", "no", "<>"),
        ):
            self.assertEqual(resolve(t.replace("{o}", o).replace("{i}", i)), expected, (o, i))

    def test_depth_three_all_combinations(self):
        t = "[{% if {a} %}A1{% if {b} %}B1{% if {c} %}C{% endif %}B2{% endif %}A2{% endif %}]"
        for a in ("yes", "no"):
            for b in ("yes", "no"):
                for c in ("yes", "no"):
                    expected = "["
                    if a == "yes":
                        expected += "A1"
                        if b == "yes":
                            expected += "B1" + ("C" if c == "yes" else "") + "B2"
                        expected += "A2"
                    expected += "]"
                    got = resolve(t.replace("{a}", a).replace("{b}", b).replace("{c}", c))
                    self.assertEqual(got, expected, (a, b, c))

    def test_deep_nesting_beyond_the_old_ten_level_limit(self):
        for depth in (4, 10, 11, 25, 200):
            text = "{% if yes %}" * depth + "core" + "{% endif %}" * depth
            self.assertEqual(resolve(text), "core", depth)
            text = "{% if yes %}" * (depth - 1) + "{% if no %}core{% endif %}" + "{% endif %}" * (depth - 1)
            self.assertEqual(resolve(text), "", depth)

    def test_siblings(self):
        text = "{% if yes %}a{% endif %}-{% if no %}b{% endif %}-{% if yes %}c{% endif %}"
        self.assertEqual(resolve(text), "a--c")

    def test_siblings_inside_a_parent_and_nested_siblings(self):
        text = "{% if yes %}[{% if yes %}a{% endif %}|{% if no %}b{% endif %}|{% if yes %}c{% if yes %}d{% endif %}{% endif %}]{% endif %}"
        self.assertEqual(resolve(text), "[a||cd]")

    def test_nested_inside_a_false_parent_is_removed_whole(self):
        calls = []

        def holds(cond):
            calls.append(cond)
            return cond == "yes"

        out = linear_text.resolve_conditionals("x{% if no %}{% if yes %}in{% endif %}{% endif %}y", holds)
        self.assertEqual(out, "xy")
        self.assertEqual(calls, ["no"])  # blocks inside a removed block are never evaluated

    def test_blocks_after_a_nested_block_still_resolve(self):
        text = "{% if yes %}{% if yes %}1{% endif %}{% endif %}M{% if no %}{% if yes %}2{% endif %}{% endif %}N{% if yes %}3{% endif %}"
        self.assertEqual(resolve(text), "1MN3")

    def test_else_is_not_a_supported_tag(self):
        # There is no {% else %}/{% elif %}: they are plain text here and are
        # removed afterwards by strip_unresolved_tags.
        text = "{% if no %}a{% else %}b{% endif %}"
        self.assertEqual(resolve(text), "")
        self.assertEqual(resolve("{% if yes %}a{% else %}b{% endif %}"), "a{% else %}b")
        self.assertEqual(linear_text.strip_unresolved_tags(resolve("{% if yes %}a{% else %}b{% endif %}")), "ab")

    def test_nested_in_the_other_branch_idiom(self):
        # The supported way to write if/else is two blocks with opposite conditions.
        text = (
            "{% if tag contains \"vip\" %}{% if tag not contains \"new\" %}VIP{% endif %}{% endif %}"
            "{% if tag not contains \"vip\" %}{% if tag contains \"new\" %}NEW{% endif %}{% if tag not contains \"new\" %}REG{% endif %}{% endif %}"
        )
        truth = {
            ("vip",): "VIP",
            ("vip", "new"): "",
            ("new",): "NEW",
            (): "REG",
        }
        for tags, expected in truth.items():
            def holds(cond, tags=tags):
                kind, _, rest = cond.partition('"')
                word = rest.rstrip('"')
                return (word in tags) if kind.strip() == "tag contains" else (word not in tags)
            self.assertEqual(linear_text.resolve_conditionals(text, holds), expected, tags)

    def test_case_whitespace_and_multiline_conditions_when_nested(self):
        text = "{%IF yes%}a{%  If\n yes \n%}b{%ENDIF%}c{%   endif   %}"
        self.assertEqual(resolve(text), "abc")


class UnbalancedConditionalTests(unittest.TestCase):
    """Malformed input never raises or hangs; stray tags stay for strip_unresolved_tags."""

    def render(self, text):
        return linear_text.strip_unresolved_tags(resolve(text))

    def test_missing_endif_keeps_the_text_and_drops_the_tag(self):
        self.assertEqual(self.render("a{% if yes %}b"), "ab")
        self.assertEqual(self.render("a{% if no %}b"), "ab")

    def test_extra_endif_is_dropped(self):
        self.assertEqual(self.render("a{% endif %}b"), "ab")
        self.assertEqual(self.render("{% if yes %}a{% endif %}{% endif %}b"), "ab")
        self.assertEqual(self.render("{% endif %}{% if no %}a{% endif %}b"), "b")

    def test_endif_before_if(self):
        self.assertEqual(self.render("{% endif %}x{% if yes %}y"), "xy")

    def test_unclosed_outer_with_balanced_inner(self):
        # The outer block has no endif, so only the inner (balanced) block is conditional.
        self.assertEqual(self.render("{% if yes %}a{% if no %}b{% endif %}c"), "ac")

    def test_unclosed_inner_closes_with_the_only_endif(self):
        # One endif for two ifs: it closes the nearest (inner) if; the outer is unclosed.
        self.assertEqual(self.render("{% if no %}a{% if yes %}b{% endif %}c"), "abc")
        self.assertEqual(self.render("{% if yes %}a{% if no %}b{% endif %}c"), "ac")

    def test_if_without_closing_percent_brace(self):
        for text in ("{% if yes", "a{% if yes %", "{% if yes {% endif %}", "{% if {% endif %}x"):
            self.assertEqual(resolve(text), text)

    def test_empty_and_tag_free_input(self):
        self.assertEqual(resolve(""), "")
        self.assertEqual(resolve("no tags here"), "no tags here")
        self.assertEqual(resolve("{% if %}x{% endif %}"), "")

    def test_condition_cannot_swallow_other_tags(self):
        # An if header with another '{%' before its '%}' is not a valid header.
        self.assertEqual(resolve("{% if yes {% endif %}a"), "{% if yes {% endif %}a")
        self.assertEqual(self.render("{% if yes {% endif %}a"), "a")


class PathologicalInputTests(unittest.TestCase):
    """Inputs that make the original regexes take quadratic time."""

    N = 60000
    LIMIT = 2.0  # seconds; linear scans finish in a few milliseconds

    def assert_fast(self, fn, payload):
        started = time.perf_counter()
        fn(payload)
        elapsed = time.perf_counter() - started
        self.assertLess(elapsed, self.LIMIT, f"{fn.__name__} took {elapsed:.2f}s")

    def test_html_scanners(self):
        n = self.N
        for payload in (
            "<!--" * n,
            "<script>" * n,
            "<style " * n,
            "<p" * n,
            "<" * n,
            "<<" * n,
            "<>" * n,
            "<div " * n + "x",
            "<a" * n,
        ):
            self.assert_fast(linear_html_to_text_pre_unescape, payload)

    def test_template_scanners(self):
        n = self.N
        for payload in (
            "{%" * n,
            "{% if " * n,
            "{% if x %}" * n,
            "{% if x %}{% endif %}" * (n // 4) + "{% if",
            "{% if x %}" + "a" * n,
            "{%" + " " * n,
            "{% if" + " " * n + "x",
            "{% if x %}" * (n // 2) + "{% endif %}",
            "{% if yes %}" * (n // 2) + "{% endif %}" * (n // 2),
            "{% if yes %}" * (n // 2) + "x" + "{% endif %}" * (n // 2 + 5),
            "{% endif %}" * n,
            "{% if yes {% if yes " * (n // 4),
            "{% if yes %}{% if no %}" * (n // 4) + "{% endif %}" * (n // 4),
        ):
            self.assert_fast(lambda p: linear_text.resolve_conditionals(p, holds_yes), payload)
            self.assert_fast(linear_text.strip_unresolved_tags, payload)
            self.assert_fast(linear_text.bypass_preview_conditions, payload)

    def test_preview_bypass_scanner(self):
        n = self.N
        header = '<!-- start_conditional preview_visible="true" '
        for payload in (
            header * n,
            header + "--> " * n,
            (header + "--> {% if ") * (n // 8),
            '<!-- start_conditional ' * n,
            "<!-- start_conditional " + 'preview_visible="true" ' * n,
            header + "-->{% if " + " " * n + "x",
            (header + "--> {% if x\n") * (n // 8),
        ):
            self.assert_fast(linear_text.bypass_preview_conditions, payload)


if __name__ == "__main__":
    unittest.main()
