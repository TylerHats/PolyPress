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


def reference_resolve_once(text, evaluate):
    return _INNERMOST_IF.subn(lambda m: evaluate(m.group(1), m.group(2)), text)


def reference_strip_unresolved(text):
    return re.sub(r'\{%.*?%\}', '', text)


def tagged_evaluate(cond, body):
    """Deterministic evaluate() that exposes both captured groups."""
    return "[" + cond.strip() + "|" + body + "]"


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

    def test_resolve_conditionals_matches_regex_reference(self):
        rng = random.Random(2024)
        for _ in range(10000):
            s = random_text(rng, TEMPLATE_TOKENS, 14)
            self.assertEqual(
                linear_text.resolve_conditionals_once(s, tagged_evaluate),
                reference_resolve_once(s, tagged_evaluate),
                repr(s),
            )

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

        def evaluate(cond, body):
            seen.append((cond.strip(), body))
            return body if cond.strip() == "yes" else ""

        out, count = linear_text.resolve_conditionals_once(
            "A{% if yes %}B{% endif %}C{% if no %}D{% endif %}E\n{% IF  yes  %}\nF\n{%ENDIF%}", evaluate
        )
        self.assertEqual(out, "ABCE\n\nF\n")
        self.assertEqual(count, 3)
        self.assertEqual(seen, [("yes", "B"), ("no", "D"), ("yes", "\nF\n")])

    def test_nested_conditionals_keep_existing_behaviour(self):
        text = "{% if a %}X{% if b %}Y{% endif %}Z{% endif %}"
        self.assertEqual(
            linear_text.resolve_conditionals_once(text, tagged_evaluate),
            reference_resolve_once(text, tagged_evaluate),
        )

    def test_unresolved_tags_golden(self):
        self.assertEqual(linear_text.strip_unresolved_tags("a{% x %}b{%\ny%}c{% z"), "ab{%\ny%}c{% z")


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
        ):
            self.assert_fast(lambda p: linear_text.resolve_conditionals_once(p, tagged_evaluate), payload)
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
