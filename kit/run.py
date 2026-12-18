"""Run a central Lydian suite against one repository's adapter and print a JSON report.

The shared kairos-checks workflow runs this for every calling repository: the suite (suites/*.json)
names the modules and their policy; the repository's .kairos/adapter.json only says how it differs.
Exit 0 when the gate passes, 1 otherwise.

This runs repository code. It is not a sandbox and must not receive secrets.
No git writes, installation, or publishing is performed by this runner. Its only network use is
the new-dependencies module's registry lookups (PyPI, npm) for packages a pull request adds.
The report's "scope": "local-prototype" and kit_version are report fields callers may read, kept
as they are; they don't describe where the kit runs.
"""
import argparse
import ast
import base64
import bisect
import glob
import hashlib
import html
import io
import json
import os
import posixpath
import re
import tokenize
import unicodedata
import urllib.parse
from pathlib import Path
import subprocess
import sys
import tempfile
import zlib

VERSION = "0.1.0-prototype"


class KitError(Exception):
    pass


def read_json(path):
    return json.loads(Path(path).read_text(encoding="utf-8"))


def same_json(left, right):
    # Python considers False == 0 and True == 1; a wire contract must not.
    return json.dumps(left, sort_keys=True, allow_nan=False) == json.dumps(right, sort_keys=True, allow_nan=False)


def within(root, value):
    path = (root / value).resolve()
    if not path.is_relative_to(root):
        raise KitError("path escapes repository")
    return path


def command(root, argv, input_text="", timeout=30, discard_output=False):
    if not isinstance(argv, list) or not argv or not all(isinstance(x, str) and x for x in argv):
        raise KitError("command must be a nonempty argv array")
    argv = [sys.executable if x == "{python}" else x for x in argv]
    # Deliberately do not pass tokens, HOME, SSH_AUTH_SOCK, or PYTHONPATH.
    # This limits accidental inheritance; repository code is still executable code.
    env = {key: os.environ[key] for key in ("PATH", "SYSTEMROOT", "WINDIR", "TMPDIR", "TEMP", "TMP") if key in os.environ}
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    try:
        if discard_output:
            # Only the exit code matters: unread output can't fail the run (undecodable bytes)
            # or fill memory (a long suite's log).
            return subprocess.run(argv, cwd=root, env=env, stdin=subprocess.DEVNULL,
                                  stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                                  timeout=timeout, check=False)
        return subprocess.run(argv, cwd=root, env=env, input=input_text, text=True,
                              capture_output=True, timeout=timeout, check=False)
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise KitError(type(exc).__name__) from exc


def interoperability(root, config, policy):
    """Exercise a central wire contract through interchangeable producer/consumer commands."""
    cases = policy.get("cases")
    if not isinstance(cases, list) or not cases:
        raise KitError("interoperability contract has no cases")
    count = 0
    for case in cases:
        encoded = command(root, config["produce"], json.dumps(case["value"]))
        if encoded.returncode or not same_json(json.loads(encoded.stdout), case["wire"]):
            raise KitError("producer does not match the central wire fixture")
        decoded = command(root, config["consume"], json.dumps(case["wire"]))
        if decoded.returncode or not same_json(json.loads(decoded.stdout), case["value"]):
            raise KitError("consumer does not match the central wire fixture")
        invalid = case.get("invalid_wire")
        if not isinstance(invalid, list) or not invalid:
            raise KitError("contract case needs an invalid-wire fixture")
        for wire in invalid:
            rejected = command(root, config["consume"], json.dumps(wire))
            # Only an explicit protocol rejection counts. Crashes do not prove validation.
            if rejected.returncode != 2 or rejected.stdout.strip():
                raise KitError("consumer did not explicitly reject invalid wire with exit 2")
        count += 2 + len(invalid)
    return count


def modularity(root, config, policy):
    """Check declared Python import boundaries; not dynamic dependency or semantic analysis."""
    boundaries = config["boundaries"]
    if not isinstance(boundaries, list) or not boundaries:
        raise KitError("modularity has no boundaries")
    count = 0
    for boundary in boundaries:
        forbidden = boundary["forbidden_imports"]
        if not isinstance(forbidden, list) or not forbidden or not all(isinstance(x, str) and x for x in forbidden):
            raise KitError("boundary needs forbidden import prefixes")
        pattern = boundary["files"]
        within(root, pattern)
        paths = sorted(Path(p).resolve() for p in glob.glob(str(root / pattern), recursive=True))
        if not paths:
            raise KitError("boundary matched no files")
        for path in paths:
            if not path.is_relative_to(root) or not path.is_file():
                raise KitError("boundary matched a non-file or outside path")
            tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
            for node in ast.walk(tree):
                names = []
                if isinstance(node, ast.Import):
                    names = [a.name for a in node.names]
                elif isinstance(node, ast.ImportFrom) and not node.level:
                    names = [node.module or ""] + [(node.module or "") + "." + a.name for a in node.names]
                if any(name == prefix or name.startswith(prefix + ".") for name in names for prefix in forbidden):
                    raise KitError("declared import boundary violated")
            count += 1
    return count


def repository_tests(root, config, policy):
    """Use unittest itself, with a central zero-test and skip policy, not log matching."""
    start = within(root, config["directory"])
    source = within(root, config.get("source", "."))
    allow_skips = policy.get("allow_skips", False)
    if not isinstance(allow_skips, bool):
        raise KitError("allow_skips must be a boolean")
    # Each allowed skip is scoped to named repositories and carries a reason. The repository
    # identity comes from KAIROS_REPOSITORY, which the shared workflow sets from github.repository
    # (set by Actions, not by the consumer). Unknown identity means no skip is allowed.
    entries = policy.get("allowed_skip_reasons", [])
    if not isinstance(entries, list) or not all(
            isinstance(e, dict) and isinstance(e.get("reason"), str) and e["reason"]
            and isinstance(e.get("why"), str) and e["why"]
            and isinstance(e.get("repos"), list) and e["repos"] and all(isinstance(r, str) and r for r in e["repos"])
            for e in entries):
        raise KitError("allowed_skip_reasons entries need reason, why and a nonempty repos list")
    repository = os.environ.get("KAIROS_REPOSITORY", "").lower()
    allowed_reasons = [e["reason"] for e in entries if repository and repository in {r.lower() for r in e["repos"]}]
    program = """import contextlib, json, pathlib, sys, unittest
sys.path.insert(0, sys.argv[2])
class Result(unittest.TextTestResult):
    completed = 0
    def addSuccess(self, test):
        super().addSuccess(test)
        self.completed += 1
with contextlib.redirect_stdout(sys.stderr):
    suite = unittest.defaultTestLoader.discover(sys.argv[1])
    result = unittest.TextTestRunner(stream=sys.stderr, resultclass=Result).run(suite)
pathlib.Path(sys.argv[3]).write_text(json.dumps({'run': result.testsRun, 'skipped': len(result.skipped),
                  'completed': result.completed, 'success': result.wasSuccessful(),
                  'skip_reasons': [str(r) for _, r in result.skipped]}), encoding='utf-8')
sys.exit(0 if result.wasSuccessful() else 1)
"""
    with tempfile.TemporaryDirectory(prefix="kit-unit-summary-") as tmp:
        summary_path = Path(tmp) / "summary.json"
        result = command(root, ["{python}", "-I", "-c", program, str(start), str(source), str(summary_path)],
                         timeout=policy.get("timeout_seconds", 120))
        if result.returncode:
            raise KitError("repository unit tests failed (details not copied into kit report)")
        summary = read_json(summary_path)
    run, skipped, completed = summary["run"], summary["skipped"], summary["completed"]
    if not summary["success"] or run < 1 or completed < 1:
        raise KitError("no executed passing unit tests")
    if skipped and not allow_skips:
        # A skip passes only when the central suite names its reason (e.g. an optional external CLI).
        # Consumers can't add reasons: the allowlist lives in the central suite, not the adapter.
        reasons = summary.get("skip_reasons", [])
        unexplained = [r for r in reasons if not any(a in r for a in allowed_reasons)]
        if unexplained or len(reasons) != skipped:
            raise KitError("unit tests skipped for a reason the central suite does not allow")
    return completed


def repository_commands(root, config, policy):
    """Run the repository's own declared test commands: suites unittest discovery can't see.

    Why: some repos keep their main suite outside unittest (relay-kit's 349-case
    tests/run_tests.py, its node browser tests, a prepublish scan). Before this module the
    required kairos-checks passed without running them (Zach, 2026-11-12: "RK seems not to be
    running the Kairos checks correctly").

    Adapter: {"commands": [{"name": "regression", "argv": ["{python}", "-I", "-B", "tests/run_tests.py"]}]}
    Central policy (the suite, not the consumer, decides):
      - allowed_programs: the first argv element must be one of these ("{python}" is this Python);
      - timeout_seconds: per command;
      - optional: if true, a repo that declares no commands is reported as not-declared, not failed.
    Each command passes on exit 0. Output is never copied into the report (it may hold secrets);
    the failing command's name is. Trust note: the repo chooses its commands, exactly as it
    already chooses its unit tests; the kit guarantees they ran, not that they are thorough.
    """
    commands = config.get("commands")
    if not isinstance(commands, list) or not commands:
        raise KitError("repository-commands needs a nonempty commands list")
    allowed = policy.get("allowed_programs", ["{python}"])
    if not isinstance(allowed, list) or not all(isinstance(a, str) and a for a in allowed):
        raise KitError("allowed_programs must be a list of program names")
    names = set()
    for entry in commands:
        if not isinstance(entry, dict) or not isinstance(entry.get("name"), str) or not entry["name"]:
            raise KitError("each command needs a name")
        if entry["name"] in names:
            raise KitError("command names must be unique")
        names.add(entry["name"])
        argv = entry.get("argv")
        if not isinstance(argv, list) or not argv or argv[0] not in allowed:
            raise KitError(f"command {entry['name']!r}: program not allowed by the central suite")
    for entry in commands:
        try:
            result = command(root, entry["argv"], timeout=policy.get("timeout_seconds", 600), discard_output=True)
        except KitError as exc:
            # Timeout or can't start: name the command (never its argv or output) so a
            # multi-command adapter shows which suite broke (Copilot on Lydian#6).
            raise KitError(f"command {entry['name']!r} {exc}") from exc
        if result.returncode:
            raise KitError(f"command {entry['name']!r} failed (exit {result.returncode}; output not copied)")
    return len(commands)


# YAML line breaks plus the Unicode ones Python's splitlines() honours: keys are looked for on every
# piece any of them could start.
LINE_BREAKS = re.compile(r"[\r\x0b\x0c\x1c-\x1e\x85\u2028\u2029]")
# The only YAML escapes that can spell a letter (\x, \u, \U in a double-quoted scalar) and an escaped
# line break, which joins two lines with nothing between them ("hoo\<newline>ks" is hooks).
LETTER_ESCAPE = re.compile(r"\\(?:[xuU]|$)")
# A YAML tag (a "!" starting a token) can construct a key from other text: "!!binary aG9va3M=" is
# hooks in base64 (Codex security review on #12). Skill frontmatter has no use for tags.
YAML_TAG = re.compile(r"(?:^|[\s\[\]{},:?-])!")


# Anything a Git LFS pointer could contain, anywhere in the file: git-lfs also accepts noncanonical
# pointers (leading blank lines, the legacy hawser spec URL), so matching byte zero isn't enough
# (Codex security review on #12). A skill that merely mentions git-lfs fails too.
LFS_POINTER = re.compile(rb"(?i)git-lfs|hawser|\boid\s+sha256\s*:")

# Frontmatter keys that make Claude Code start something, matched as casefolded raw text: hooks (skills,
# subagents), mcpServers (subagents: "MCP servers to connect when this agent runs"; skills too) and
# lspServers (skills). Probed in Claude Code 2.1.330's frontmatter schemas, 2026-11-23.
FRONTMATTER_RUNNABLE_KEYS = ("hooks", "mcpservers", "lspservers")


def frontmatter_declares_hooks(path):
    """True if a markdown file's YAML frontmatter could hold a hooks, mcpServers or lspServers key.

    Claude Code runs hooks declared in skill and subagent frontmatter (code.claude.com/docs/en/hooks,
    "Hooks in skills and agents"; the format is the settings one). Lydian keeps no fingerprints for
    them, so any frontmatter that could declare one fails: a hook that must exist goes in
    .claude/settings.json, where it is checked. Servers declared there (mcpServers in a subagent,
    mcpServers or lspServers in a skill) start programs the same way, so the same rule covers their
    keys (FRONTMATTER_RUNNABLE_KEYS); an MCP server that must exist goes in the root .mcp.json.

    No YAML parser (no third-party dependencies), so the rule doesn't try to tell keys from values:
    the frontmatter fails if one of those words ("hooks", "mcpservers", "lspservers") appears anywhere
    in it, in any case, or if it uses an escape that could spell a letter or join two lines, or a YAML
    tag (which can build a key from other text, as !!binary does). Key-recognition rules kept being
    bypassed by YAML's other key forms (escaped, explicit "?", flow, tagged; Codex on #12); a key
    named hooks has to contain those five letters in the raw text unless an escape builds them. The
    cost: a description that mentions "hooks" (or "mcpServers") fails too, and gets reworded.

    The opening line may carry spaces, but only an exact "---" line (split on "\\n" alone) closes the
    frontmatter, so no other line break, "--- " line or "..." can end it early for this check while
    Claude Code reads on. Frontmatter that never closes is all frontmatter.
    """
    resolved = path.resolve()
    if not resolved.is_file():
        raise KitError("a markdown file under .claude is not a regular file")
    # Bytes, not read_text: universal newlines would turn a bare "\r" into a line end and let
    # "x\r---" pass for the closing line (Copilot on #12).
    text = resolved.read_bytes().decode("utf-8", errors="replace").lstrip("\ufeff")
    lines = [line[:-1] if line.endswith("\r") else line for line in text.split("\n")]
    while lines and not lines[0].strip():
        lines.pop(0)
    if not lines or lines[0].strip() != "---":
        return False
    for line in lines[1:]:
        if line == "---":
            return False
        if any(key in line.casefold() for key in FRONTMATTER_RUNNABLE_KEYS):
            return True
        if any(LETTER_ESCAPE.search(piece) or YAML_TAG.search(piece) for piece in LINE_BREAKS.split(line)):
            return True
    return False


def fingerprints_for(mapping, repository):
    """The fingerprints a suite allows for one repository: those under "*" plus its own entry.

    Repository names compare case-insensitively; `repository` is already lowercased.
    """
    allowed = set(mapping.get("*", []))
    for repo, hashes in mapping.items():
        if repo != "*" and repo.lower() == repository:
            allowed |= set(hashes)
    return allowed


def canonical(value):
    """SHA-256 of a JSON value in canonical form (sorted keys, no spaces): a settings fingerprint."""
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(",", ":")).encode("utf-8")).hexdigest()


def norm(name):
    """A path component as a case-insensitive filesystem may read it.

    macOS and Windows treat `.CLAUDE/settings.local.json` or `.MCP.json` as the real file, and Win32
    path normalization drops trailing dots and spaces, so `.claude.` may name `.claude` there (handled
    by string normalization only; not demonstrated on a Windows checkout).
    HFS+ also ignores some invisible code points when it compares names, so `.cl\u200caude` opens
    as `.claude` on a Mac (Codex on #30); they're dropped first, using Git's own list
    (utf8.c, is_hfs_dotgeneric).
    """
    return HFS_IGNORABLE.sub("", name).rstrip(". ").casefold()


HFS_IGNORABLE = re.compile("[\u200c-\u200f\u202a-\u202e\u206a-\u206f\ufeff]")


def hook_guard(root, config, policy):
    """Hold a repository's agent hooks to fingerprints kept centrally (Zach, 2026-11-12).

    Why: a hook command in `.claude/settings.json` (or a committed `settings.local.json`) runs
    automatically on the machine of anyone who opens an agent session in that checkout. A branch
    can change it. This check runs from Lydian, not from the branch: every hook command must match
    a SHA-256 fingerprint listed for that repository (or for every repository, under "*") in the
    central suite. A new or changed hook fails until the owner adds its fingerprint here.
    Every other setting in those files (env, statusLine, helper commands, ...) and a root
    `.mcp.json` must match fingerprints too; unknown fields in hook entries fail. Hooks declared in the
    frontmatter of a skill, subagent or command file under any `.claude` folder fail outright: the
    guard keeps no fingerprints for them. It also fails if
    the repository root holds a module file, compiled file or package folder that would shadow a
    module a hook imports (aec, runpy, site, sitecustomize, ...), the trick behind Telosmith#77.
    Codex hooks in a checked-in `.codex/hooks.json`, or inline under [hooks] in `.codex/config.toml`,
    are held to the same fingerprints, with the same shape rules (HO-CRK-20261124-N4ER; Codex on #27);
    a hooks source at any other spelling or location fails.

    What it can't do: vet code a hook legitimately runs from the checkout (for example a repo's
    own drift script), and it can't stop a pull request that rewrites the workflow calling it.
    Owner review of `.github/` and `.claude/` changes covers those. No adapter needed.
    """
    allowed_map = policy.get("allowed_hook_commands_sha256", {})
    allowed_extras = policy.get("allowed_settings_extras_sha256", {})
    if not isinstance(allowed_map, dict) or not isinstance(allowed_extras, dict):
        raise KitError("allowed_hook_commands_sha256 and allowed_settings_extras_sha256 must be objects")
    repository = os.environ.get("KAIROS_REPOSITORY", "").lower()
    allowed = fingerprints_for(allowed_map, repository)
    extras = fingerprints_for(allowed_extras, repository)
    # Three stages, in this order: root modules a hook could import, the shape of every agent-settings
    # path in the tree, then the fingerprints of what the root settings files and .mcp.json start.
    names = [e.name for e in root.iterdir()]
    checked = guard_root_modules(names, policy.get("forbidden_root_modules", []))
    checked += guard_never_tracked(root, policy.get("paths_never_tracked", {}), repository)
    guard_agent_paths(root, names)
    guard_codex_paths(root)
    return checked + guard_fingerprints(root, allowed, extras) + guard_codex_hooks(root, allowed)


def guard_never_tracked(root, mapping, repository):
    """Fail if the checkout holds a folder the suite says this repository never commits; one case per name.

    Why (Codex security review on #27; Zach chose this option on that thread, 2026-11-25): an
    allowed hook that runs a script from a git-ignored folder, as crank-mem-eval's run
    `.crank/hooks/*.ts`, is bound to nothing a branch can change only while that folder stays out of
    git. CI's checkout holds only tracked files, so any entry by that name, at any depth and in any
    case or trailing-character spelling, symlinks included, means a branch committed it.
    """
    if not isinstance(mapping, dict):
        raise KitError("paths_never_tracked must be an object")
    names = []
    for repo, entries in mapping.items():
        if not isinstance(entries, list) or not all(
                isinstance(n, str) and n and "/" not in n and "\\" not in n for n in entries):
            raise KitError("paths_never_tracked entries must be lists of single folder names")
        if repo.lower() == repository:
            names += entries
    wanted = {norm(n) for n in names}
    if not wanted:
        return 0
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d != ".git"]
        if any(norm(n) in wanted for n in dirnames + filenames):
            # The name is the suite's own, but the path is repository text, so it is not echoed.
            raise KitError("repository has committed a folder this suite says must never be committed "
                           "(paths_never_tracked; an allowed hook runs scripts from it)")
    return len(wanted)


def guard_root_modules(names, stems):
    """Fail if a root entry could shadow a module an agent hook imports; one case per stem."""
    # Each name is a module: its .py/.pyc file and its package folder are both blocked
    # (Copilot on #7: sitecustomize/__init__.py imports as surely as sitecustomize.py).
    # Native extensions import too (Copilot on #7: sitecustomize.cpython-311-x86_64-linux-gnu.so),
    # so any root entry named <stem> or <stem>.<...>.<py|pyc|pyo|pyw|so|pyd|dylib> counts.
    checked = 0
    for stem in stems:
        importable = re.compile(rf"{re.escape(stem)}(\.[^.]+)*\.(py|pyc|pyo|pyw|so|pyd|dylib)", re.I)
        for name in names:
            # Case-insensitive like the regex: AEC/ and Aec/ import as aec on case-insensitive filesystems
            # (Abigail's probe of 0743ae2: a bare AEC/__init__.py package passed).
            if norm(name) == stem.casefold() or importable.fullmatch(name.rstrip(". ")):
                raise KitError(f"repository root has {name!r}, which could shadow a module an agent hook imports")
        checked += 1
    return checked


def guard_agent_paths(root, names):
    """Fail on any agent-settings path the fingerprint stage wouldn't read: aliases, symlinks,
    submodules, LFS pointers and frontmatter hooks. Counts no cases."""
    # Aliases of the guarded paths (Codex security review on #7): see norm(). A session started in a
    # subfolder reads that subfolder's `.claude/` and `.mcp.json`. So: any spelling of a guarded path
    # other than the exact root one fails, anywhere.
    settings_names = {"settings.json", "settings.local.json"}
    # No symlinks on guarded paths (Codex on #7): a symlinked root .claude points the walk below
    # at a folder whose name isn't checked, and a symlinked settings file can change under the check.
    # A submodule is an empty folder in CI (checkout doesn't fetch it), so its .claude content,
    # skills included, is never scanned here; any submodule fails (Codex security review on #12).
    if any(norm(name) == ".gitmodules" for name in names):
        raise KitError("repository declares git submodules, whose agent settings and skills the guard can't inspect")
    for rel in (".claude", ".claude/settings.json", ".claude/settings.local.json", ".mcp.json"):
        if (root / rel).is_symlink():
            raise KitError("a guarded agent-settings path is a symlink")
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d != ".git"]
        here = Path(dirpath)
        at_root = here == root
        for d in dirnames:
            if norm(d) == ".claude" and not (at_root and d == ".claude"):
                if any(norm(f.name) in settings_names for f in (here / d).iterdir()):
                    raise KitError("repository has agent settings outside the root .claude folder "
                                   "(a case variant, a trailing dot or space, or a subfolder)")
        if norm(here.name) == ".claude" and here.parent == root and here.name == ".claude":
            for f in filenames:
                if norm(f) in settings_names and f not in settings_names:
                    raise KitError("repository has a case or trailing-character variant of an agent-settings file")
        in_claude = any(norm(part) == ".claude" for part in here.relative_to(root).parts)
        # Claude Code follows symlinked skill folders (code.claude.com/docs/en/skills) and os.walk
        # doesn't descend into them, so no symlink is allowed inside any .claude folder, nor as one
        # (Codex on #12).
        for name in dirnames + filenames:
            if (in_claude or norm(name) == ".claude") and (here / name).is_symlink():
                raise KitError("a path inside a .claude folder is a symlink")
        for f in filenames:
            if norm(f) == ".mcp.json" and not (at_root and f == ".mcp.json"):
                raise KitError("repository has an MCP config outside the exact root .mcp.json")
            # CI checks out without Git LFS, so a file committed through LFS is only a pointer here and
            # becomes the real file (a hook-bearing skill, say) on a developer's checkout (Copilot on #12).
            if in_claude and (here / f).is_file():
                with open(here / f, "rb") as fh:
                    if LFS_POINTER.search(fh.read()):
                        raise KitError("a file under .claude is a Git LFS pointer, whose real contents the guard can't inspect")
            if in_claude and norm(f).endswith(".md") and frontmatter_declares_hooks(here / f):
                # The file's path is repository text, so it is not echoed.
                raise KitError("a skill, subagent or command file under .claude declares hooks or servers "
                               "(hooks, mcpServers, lspServers) in its frontmatter; the guard can't "
                               "fingerprint those, so declare a hook in .claude/settings.json and an MCP "
                               "server in the root .mcp.json")


def guard_fingerprints(root, allowed, extras):
    """Hold the root .mcp.json, every non-hook setting and every hook command to a central fingerprint.

    `allowed` holds hook-command fingerprints, `extras` the rest. Returns the number checked.
    """
    checked = 0
    # An MCP config starts programs too (Copilot on #7: anything that changes what runs counts).
    mcp = within(root, ".mcp.json")
    if mcp.is_file():
        try:
            digest = canonical(json.loads(mcp.read_text(encoding="utf-8")))
        except ValueError:
            raise KitError(".mcp.json is not valid JSON")
        if digest not in extras:
            raise KitError(f".mcp.json {digest[:12]} is not on the central allowlist")
        checked += 1
    for rel in (".claude/settings.json", ".claude/settings.local.json"):
        path = within(root, rel)
        if not path.is_file():
            continue
        try:
            settings = json.loads(path.read_text(encoding="utf-8"))
        except ValueError:
            raise KitError(f"{rel} is not valid JSON")
        if not isinstance(settings, dict):
            raise KitError(f"{rel} must be a JSON object")
        # Deny by default: any setting besides hooks (env, statusLine, helpers, ...) can change what
        # runs, so each one must match a fingerprint kept here (Copilot on #7: an "env" PYTHONPATH
        # sent an approved hook to a planted package). Keys are never echoed: positions only.
        for k_index, key in enumerate(sorted(settings), 1):
            if key == "hooks":
                continue
            digest = canonical({key: settings[key]})
            if digest not in extras:
                raise KitError(f"{rel}: setting {k_index} ({digest[:12]}) besides hooks is not on the central allowlist")
            checked += 1
        checked += guard_hook_commands(rel, settings.get("hooks", {}), allowed)
    return checked


def guard_hook_commands(rel, hooks, allowed):
    """Hold each `hooks.<event>[].hooks[].command` to a fingerprint; fail any field the guard doesn't
    know. Claude settings and Codex's hooks.json share this shape. Returns the number checked."""
    checked = 0
    if not isinstance(hooks, dict):
        raise KitError(f"{rel}: hooks must be an object")
    for e_index, (_event, matchers) in enumerate(hooks.items(), 1):
        # The event key comes from the file, so it is never echoed: positions only.
        event = f"hook group {e_index}"
        for matcher in matchers if isinstance(matchers, list) else [None]:
            entries = matcher.get("hooks") if isinstance(matcher, dict) else None
            if isinstance(matcher, dict) and set(matcher) - {"matcher", "hooks"}:
                raise KitError(f"{rel}: {event} has a field the guard doesn't know")
            if not isinstance(entries, list):
                raise KitError(f"{rel}: {event} hook entry has an unexpected shape")
            for entry in entries:
                # Deny by default: Codex's commandWindows, for one, runs another command on Windows.
                if isinstance(entry, dict) and set(entry) - {"type", "command", "timeout"}:
                    raise KitError(f"{rel}: {event} hook has a field the guard doesn't know")
                cmd = entry.get("command") if isinstance(entry, dict) else None
                if not isinstance(cmd, str):
                    raise KitError(f"{rel}: {event} hook without a command string")
                digest = hashlib.sha256(cmd.encode("utf-8")).hexdigest()
                if digest not in allowed:
                    raise KitError(f"{rel}: {event} hook {digest[:12]} is not on the central allowlist "
                                   f"(a changed or new hook; the owner adds its fingerprint in Lydian)")
                checked += 1
    return checked


CODEX_HOOK_FILES = ("hooks.json", "config.toml")   # Codex reads hooks from both (config.toml: inline [hooks])


def codex_toml_declares_hooks(path):
    """True if a Codex config.toml holds a top-level hooks key, or can't be parsed to show it doesn't."""
    try:
        import tomllib
        return "hooks" in tomllib.loads(path.read_text(encoding="utf-8"))
    except Exception:   # no tomllib (Python < 3.11), bad TOML or bytes: fail closed
        return True


def guard_codex_paths(root):
    """Fail on a Codex hooks source the fingerprint stage wouldn't read: a symlink, a case or
    trailing-character variant, or one in a `.codex` folder below the root (Codex layers project
    config from the working folder up, so a session started in a subfolder may read it). A stray
    config.toml fails only if it declares hooks (or can't be parsed). Counts no cases."""
    for rel in (".codex",) + tuple(f".codex/{f}" for f in CODEX_HOOK_FILES):
        if (root / rel).is_symlink():
            raise KitError("a guarded Codex hooks path is a symlink")
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d != ".git"]
        here = Path(dirpath)
        # Copilot on #27: a symlinked .codex anywhere, live (listed but not walked) or dangling (listed
        # among files), can expose hooks CI never read on a machine where its target exists.
        if any(norm(n) == ".codex" and (here / n).is_symlink() for n in dirnames + filenames):
            raise KitError("a .codex folder is a symlink")
        for d in dirnames:
            if norm(d) != ".codex":
                continue
            exact_root = here == root and d == ".codex"
            for f in (here / d).iterdir():
                if norm(f.name) not in CODEX_HOOK_FILES or (exact_root and f.name in CODEX_HOOK_FILES):
                    continue
                if norm(f.name) == "config.toml" and not (f.is_symlink() or not f.is_file()
                                                          or codex_toml_declares_hooks(f)):
                    continue
                raise KitError("repository has Codex hooks outside the exact root .codex/hooks.json "
                               "or .codex/config.toml (a case variant, a trailing dot or space, or a subfolder)")


def guard_codex_hooks(root, allowed):
    """Hold every Codex hook command to a central fingerprint: those in the root `.codex/hooks.json`
    and those declared inline under [hooks] in the root `.codex/config.toml` (Codex on #27; the
    rest of config.toml isn't checked here). Returns the number checked."""
    checked = 0
    rel = ".codex/hooks.json"
    path = within(root, rel)
    if path.is_file():
        try:
            body = json.loads(path.read_text(encoding="utf-8"))
        except ValueError:
            raise KitError(f"{rel} is not valid JSON")
        if not isinstance(body, dict):
            raise KitError(f"{rel} must be a JSON object")
        if set(body) - {"hooks"}:
            # Keys are never echoed. Nothing besides hooks is fingerprinted here, so anything else fails.
            raise KitError(f"{rel} has a key besides hooks, which the guard doesn't know")
        checked += guard_hook_commands(rel, body.get("hooks", {}), allowed)
    rel = ".codex/config.toml"
    path = within(root, rel)
    if path.is_file():
        try:
            import tomllib
            config = tomllib.loads(path.read_text(encoding="utf-8"))
        except ImportError:
            raise KitError(f"{rel}: this Python can't read TOML (needs 3.11 or later), so its hooks can't be checked")
        except (ValueError, UnicodeDecodeError):
            raise KitError(f"{rel} is not valid TOML")
        if "hooks" in config:
            checked += guard_hook_commands(rel, config["hooks"], allowed)
    return checked


CODE_IMPACT_LIMIT = 60_000   # characters kept in the job summary (GitHub allows 1 MiB per step)


def code_impact(root, prefix, records, edges, tmp, base, timeout):
    """Telosmith code-impact against the PR base: structural, report-only, never a gate (DEC-256).

    Same terms as the aec.yml it replaces: the base is the merge base of the event's base revision
    and HEAD; with none, or one that can't be snapshotted, it says it was skipped. The text goes to
    the job summary through a file the kit's workflow names (KAIROS_CODE_IMPACT_OUT), not into the
    JSON report. Returns the markdown to write; it never raises for a code-impact problem.
    """
    def skipped(why):
        return f"code-impact skipped: {why}\n"
    # The base comes from the event (a full SHA), never from the repository; anything else is skipped,
    # so a value can't be read as a git option or a symbolic ref.
    if not re.fullmatch(r"[0-9a-f]{40}", base or "") or set(base) == {"0"}:
        return skipped("no base revision for this event")
    try:
        found = command(root, ["git", "merge-base", base, "HEAD"], timeout=timeout)
        merge_base = found.stdout.strip()
        if found.returncode or not re.fullmatch(r"[0-9a-f]{40}", merge_base):
            return skipped("no base revision for this event")
        before = tmp / "before.jsonl"
        snap = command(root, prefix + ["snapshot", ".", "--rev", merge_base, "-o", str(before)], timeout=timeout)
        if snap.returncode:
            return skipped(f"could not snapshot {merge_base}")
        ran = command(root, prefix + ["code-impact", str(records), str(before), str(edges)], timeout=timeout)
    except KitError as exc:
        return skipped(str(exc))
    except UnicodeDecodeError:
        # A record can hold an escaped lone surrogate the check accepts but stdout can't encode.
        return skipped("output was not valid UTF-8")
    if ran.returncode:
        # Run without --exit-code, so a nonzero exit is an execution error, not detected impact.
        return skipped(f"Telosmith code-impact exited {ran.returncode}")
    text = (ran.stdout + ran.stderr).strip()
    if len(text) > CODE_IMPACT_LIMIT:
        text = text[:CODE_IMPACT_LIMIT] + "\n... (truncated)"
    # The text quotes repository records verbatim, so it can hold a backtick line that would close a fixed
    # fence and let the rest render as markdown in the summary. A fence longer than any backtick run in
    # the text can't be closed from inside (CommonMark: closing needs at least as many backticks).
    longest = max((len(run) for run in re.findall(r"`+", text)), default=0)
    fence = "`" * max(4, longest + 1)
    return (f"## Telosmith code-impact (structural, report-only) vs {merge_base}\n"
            f"{fence}\n{text}\n{fence}\n")


def telosmith(root, config, policy):
    """Run Telosmith's structural records check from the kit, so no repo copies CI snippets.

    The Telosmith source tree comes from the kit's environment (KAIROS_TELOSMITH_SRC, set by
    the kit's workflow after checking out Telosmith at a pinned SHA), never from the consumer.
    Missing records fail unless the central policy says the module is optional for this profile.
    When the workflow names KAIROS_CODE_IMPACT_OUT, a passing check is followed by code_impact().
    """
    src = os.environ.get("KAIROS_TELOSMITH_SRC", "")
    if not src or not (Path(src) / "aec").is_dir():
        raise KitError("Telosmith source not provided to the kit (KAIROS_TELOSMITH_SRC)")
    records = within(root, config.get("records", ".aec/records.jsonl"))
    if not records.is_file():
        raise KitError("repository has no Telosmith records")
    timeout = policy.get("timeout_seconds", 120)
    prefix = ["{python}", "-I", "-B", "-c",
              "import sys, runpy; sys.path.insert(0, sys.argv.pop(1)); runpy.run_module('aec', run_name='__main__')",
              str(Path(src).resolve())]
    with tempfile.TemporaryDirectory(prefix="kit-edges-") as tmp:
        edges = Path(tmp) / "edges.jsonl"
        made = command(root, prefix + ["edges", ".", "-o", str(edges)], timeout=timeout)
        if made.returncode:
            raise KitError("Telosmith could not snapshot structural edges")
        checked = command(root, prefix + ["check", str(records), "--edges", str(edges)], timeout=timeout)
        if checked.returncode:
            raise KitError("Telosmith records check reported errors")
        out = os.environ.get("KAIROS_CODE_IMPACT_OUT", "")
        if out:
            report = code_impact(root, prefix, records, edges, Path(tmp),
                                 os.environ.get("KAIROS_BASE_SHA", ""), timeout)
            try:
                Path(out).write_text(report, encoding="utf-8")
            except OSError:
                pass   # report-only: a summary that can't be written never fails the gate
    count = sum(1 for line in records.read_text(encoding="utf-8").splitlines()
                if line.strip() and not line.lstrip().startswith("//"))
    if count < 1:
        raise KitError("Telosmith records file has no records")
    return count


# ---- Pull-request guards: test-tampering and new-dependencies (HO-LYD-20261124-SGZN) ----------
# Both read the pull request from the environment the shared workflow sets from the event payload
# (never from the repository): KAIROS_EVENT_NAME, KAIROS_BASE_SHA, KAIROS_PR_BODY, KAIROS_PR_AUTHOR,
# KAIROS_PR_CREATED_AT. Outside a pull request they check nothing and say so.

# A decision id as a whole token: DEC-<n> (up to DEC-272) or DEC-YYYYMMDD-XXXX (DEC-272 on).
DECISION_ID = re.compile(r"(?<![\w-])DEC-(?:\d{8}-[0-9A-HJKMNP-TV-Z]{4}|\d{1,4})(?![\w-])")
TESTS_CHANGED = re.compile(r"(?m)^Tests-changed-because:[ \t]*\S")
# Jest also runs any JS/TS file under a __tests__ folder, with no .test suffix (Copilot on #29).
# unittest's default discovery loads test*.py (not only test_*.py) (Codex security review on #29).
TEST_FILE = re.compile(r"(?:^|/)(?:test[^/]*\.py|[^/]*_test\.py|tests\.py|[^/]*\.(?:test|spec)\.[cm]?[jt]sx?)$"
                       r"|(?:^|/)__tests__/(?:[^/]+/)*[^/]+\.[cm]?[jt]sx?$")
# Whitespace may sit around a member-access dot (and a stripped comment leaves a space): "test. only("
# still runs, so every pattern allows it (Codex on #29).
PY_ASSERTS = re.compile(r"(?<![\w.])assert\b|\.\s*assert[A-Z_]\w*\s*\(")
PY_SKIPS = re.compile(r"\bmark\s*\.\s*(?:skip|skipif|xfail)\b|\bunittest\s*\.\s*(?:skip|skipIf|skipUnless|expectedFailure)\b"
                      r"|\bpytest\s*\.\s*(?:skip|xfail|importorskip)\s*\(|\.\s*skipTest\s*\(")
JS_ASSERTS = re.compile(r"(?<![\w.$])expect\s*\(|(?<![\w.$])assert\b")
JS_SKIPS = re.compile(r"\.\s*(?:skip|skipIf|only|todo)(?=\s*[.(])|(?<![\w.$])(?:x(?:it|test|describe)|f(?:it|describe))(?=\s*[.(])")   # also .only.each(...); fit/fdescribe focus like .only (Codex on #29)
BOTS_EXEMPT = ("dependabot[bot]",)


def pull_request_context(policy):
    """The pull request under check, or a note why there is none. Fails closed on a PR with no base."""
    if os.environ.get("KAIROS_EVENT_NAME", "") != "pull_request":
        return None, {"cases": 0, "note": "not a pull request: nothing to compare"}
    author = os.environ.get("KAIROS_PR_AUTHOR", "")
    if author in BOTS_EXEMPT:
        return None, {"cases": 0, "note": f"{author}: dependabot pull requests are exempt"}
    base = os.environ.get("KAIROS_BASE_SHA", "")
    if not re.fullmatch(r"[0-9a-f]{40}|[0-9a-f]{64}", base):
        raise KitError("pull request without a base revision: cannot compare")
    enforce_from = policy.get("enforce_from", "")
    created = os.environ.get("KAIROS_PR_CREATED_AT", "")
    # ISO-8601 UTC strings of one shape compare as text. A PR older than enforce_from only warns
    # (no retroactive blocking); an unknown creation time is enforced.
    warn_only = bool(enforce_from and created and created < enforce_from)
    return {"base": base, "body": os.environ.get("KAIROS_PR_BODY", "") or "", "warn_only": warn_only}, None


def git_out(root, *args):
    try:
        done = subprocess.run(["git", "-c", "core.quotePath=false", "-C", str(root), *args],
                              env={k: os.environ[k] for k in ("PATH", "HOME", "TMPDIR") if k in os.environ},
                              stdin=subprocess.DEVNULL, capture_output=True, timeout=60, check=False)
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise KitError(f"git {args[0]}: {type(exc).__name__}") from exc
    if done.returncode:
        raise KitError(f"git {args[0]} failed")
    return done.stdout


def file_at(root, rev, path):
    """A file's text at a revision, or None when it doesn't exist there."""
    listed = git_out(root, "ls-tree", "-z", rev, "--", path).split(b"\0")
    if not listed or not listed[0]:
        return None
    if listed[0].split(b" ", 1)[0] in (b"120000", b"160000"):
        # git show of a symlink returns its target path, not what a checkout reads through it, so a
        # guarded file can't be a link (Codex security review on #29). A submodule has no text here.
        raise KitError(f"{path}: a symlink or submodule; test files and manifests must be regular files")
    return git_out(root, "show", f"{rev}:{path}").decode("utf-8", "replace")


def tracked(root, rev):
    return [p for p in git_out(root, "ls-tree", "-r", "-z", "--name-only", rev).decode("utf-8", "replace").split("\0") if p]


def guard_result(findings, ctx, cleared_by, cases, how):
    if not findings:
        return {"cases": cases}
    if cleared_by:
        return {"cases": cases, "note": f"{len(findings)} finding(s) cleared by the PR body ({cleared_by})",
                "warnings": findings}
    if ctx["warn_only"]:
        return {"cases": cases, "note": "pull request opened before enforcement: warning only",
                "warnings": findings}
    raise KitError("; ".join(findings) + f". To accept: {how}")


REGEX_KEYWORDS = ("return", "typeof", "instanceof", "in", "of", "new", "delete", "void", "throw",
                  "case", "do", "else", "yield", "await")
# A "/" after these starts a regex too: a new statement after break, continue or debugger (a
# division can't follow them), and an expression after export default or extends (Codex security
# review on #33, 5d8f9ee). Kept apart from REGEX_KEYWORDS, which also marks expression positions.
REGEX_STATEMENT_KEYWORDS = ("break", "continue", "debugger", "default", "extends")


def _function_expression_head(before, floor=None):
    """True when `before` ends with the head of a function expression (`= function name(...)`,
    `(async function* (...)`): a `function` keyword whose parameter list closes `before`, in a
    place where an expression is expected, not at the start of a statement. With floor, `before`
    is cut from a window: anything read below floor raises _NeedsMore."""
    def need(at):
        if floor is not None and at < floor:
            raise _NeedsMore
    depth = 0
    for k in range(len(before) - 1, -1, -1):
        if before[k] == ")":
            depth += 1
        elif before[k] == "(":
            depth -= 1
            if depth == 0:
                need(k)
                head = re.search(r"(?:\basync\s+)?\bfunction\b\s*\*?\s*(?:(?:[^\W\d]|\$|(?![\x00-\x7f])[" + JS_ID + r"])[" + JS_ID + r"]*)?\s*$", before[:k])
                if not head:
                    need(len(before[:k].rstrip()) - 40)   # "async function* name" may start earlier
                    return False
                need(head.start())
                lead = before[:head.start()].rstrip()
                need(len(lead) - 1)
                if not lead or lead.endswith((";", "{", "}", ")")):
                    return False   # a declaration: function f() {} starts and ends a statement
                word = _trailing_word(lead)
                if word:
                    need(word.start())
                return not word or word.group(0) in REGEX_KEYWORDS   # return function () {}, x = function...
    need(-1)
    return False


class _Word:
    """A trailing identifier found by _trailing_word: .start(), .group(0)."""
    def __init__(self, text, start):
        self.text, self._start = text, start

    def start(self):
        return self._start

    def group(self, n=0):
        return self.text


# A JavaScript identifier character: a word character, "$", or any non-ASCII character that is
# not whitespace or a line terminator. Outside strings, comments and regexes a non-ASCII
# character can only be part of an identifier (combining marks and joiners included, which
# Python's \w leaves out; Codex on #33, e7dac17), so this stands in for ID_Continue without
# building Unicode tables.
JS_ID = ("\\w$\u0080-\u009f\u00a1-\u167f\u1681-\u1fff\u200b-\u2027\u202a-\u202e"
         "\u2030-\u205e\u2060-\u2fff\u3001-\ufefe\uff00-\U0010ffff")


IDENT_START = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz_$")


def _ident_part(c):
    """Whether c continues a JavaScript identifier: a word character, "$", a combining mark (Mn,
    Mc), a connector (Pc) or a joiner (U+200C, U+200D), which Python's \\w partly leaves out
    (a\\u0301if is not if; Codex on #33, 91886f2)."""
    return c == "$" or c in "\u200c\u200d" or bool(re.match(r"\w", c)) or \
        unicodedata.category(c) in ("Mn", "Mc", "Pc")


def _trailing_word(text):
    r"""The identifier [A-Za-z_$][\w$]* that ends text, or None: what re.search(r"[A-Za-z_$][\w$]*$")
    finds, read backwards, so a long run of word characters costs its length once rather than
    once per start position (Codex on #33, 58676c3)."""
    j = len(text)
    while j and _ident_part(text[j - 1]):
        j -= 1
    k = j
    # The identifier starts at the first character that can start one: only leading digits are
    # skipped, so a Unicode letter stays part of it (éif is not if; Codex on #33, df8047c).
    while k < len(text) and text[k] not in IDENT_START and (text[k].isdigit() or not re.match(r"\w", text[k])
                                                           or unicodedata.category(text[k]) == "Pc"):
        k += 1
    return _Word(text[k:], k) if k < len(text) else None


class _NeedsMore(Exception):
    """A bracket match ran past (or too close to) the start of the window: retry on all of it."""


CASE_CLAUSE = re.compile(r"(?:^|(?<=[;{}:]))\s*case\b([^;{}]*):$")


def _matching_open(text, close, floor=0):
    """The index of the bracket that opens the one closing at text[close], balancing (), [] and {}
    backwards no further than floor, or -1."""
    depth = 0
    for k in range(close, floor - 1, -1):
        c = text[k]
        if c in ")]}":
            depth += 1
        elif c in "([{":
            depth -= 1
            if not depth:
                return k
    return -1


# this.fetch, (this).fetch and this.window.fetch: group 1 is what parentheses follow "this".
GLOBAL_THIS_FETCH = re.compile(r"(?<![" + JS_ID + r".])this([\s)]*)\??\.\s*(?:(?:window|self|globalThis|top|parent|frames)"
                               r"\s*\??\.\s*)*fetch(?![" + JS_ID + r"])|[{}]")
FETCH_LITERAL = re.compile(r"(\s*(?:\?\.\s*)?\(\s*\"([0-9a-f]{8})\"\s*([,)+]))")


def _grouped_this(code, m, opener):
    """Whether the parentheses closed after "this" only group it: ((this)).fetch and (0, this).fetch,
    not wrap(this).fetch, whose receiver is the call's result (Codex security review on #33,
    0defa41). An unmatched ")" counts as grouping: in doubt, flag."""
    for k in range(m.start(1), m.end(1)):
        if code[k] != ")" or k not in opener:
            continue
        head = code[max(0, opener[k] - 256):opener[k]].rstrip()
        word = _trailing_word(head)
        close = opener[k] - 1
        while close >= 0 and code[close].isspace():
            close -= 1
        if head.endswith(")") and close in opener:
            # if (ready) (this).fetch(u): the condition's ")" calls nothing.
            control = _trailing_word(code[max(0, opener[close] - 256):opener[close]].rstrip())
            if control and control.group(0) in CONTROL_HEAD:
                continue
        if head.endswith((")", "]")) or word and word.group(0) not in REGEX_KEYWORDS + REGEX_STATEMENT_KEYWORDS:
            return False
    return True


# A word that can't end a field initializer: the expression continues past a line break after it.
JS_CONTINUES = {"new", "typeof", "void", "delete", "await", "yield", "in", "instanceof", "of", "return", "throw",
                "case", "extends"}


def _field_ends_at_newline(code, at):
    """Whether a line break at code[at], inside a class field's initializer, ends the field by
    automatic semicolon insertion: the next line can't continue the expression, so the next
    member starts there (x = y++ / [this.fetch(u)]() {}, x = y / static [k]() {}; Codex on #33,
    a7229af). It answers yes in doubt: a member read too early only makes a computed key of a
    bracket that is really an index, which can flag but never hide a fetch."""
    # Only the tokens on either side matter: read at most 256 characters past the whitespace
    # around the break, so each field costs its own length, not the file's (Codex on #33, da2ae25).
    i, j = at, at
    while i and code[i - 1].isspace():
        i -= 1
    while j < len(code) and code[j].isspace():
        j += 1
    before, after = code[max(0, i - 256):i], code[j:j + 256]
    if not before or not after:
        return False
    postfix = re.search(r"[" + JS_ID + r")\]]\s*(?:\+\+|--)$", before)
    if postfix:
        # y++ can't take a [index], a call, a member, "?." or another ++ after it, but a binary
        # operator, "?", "," or in/instanceof continues the initializer (y++\n + [this.fetch(u)];
        # Codex on #33, 8b5b6ed).
        return not re.match(r"(?:\+(?!\+)|-(?!-)|[*/%<>&|^,:]|[=!]=|\?(?!\.(?!\d))|(?:in|instanceof)(?![" + JS_ID + r"]))",
                            after)
    nxt = re.match(r"#?[" + JS_ID + r"]+", after)
    if not nxt or not re.search(r"[" + JS_ID + r")\]}\"'`]$", before):
        return False   # an operator, a bracket or a "." on either side continues the expression
    prev = re.search(r"[" + JS_ID + r"]+$", before)
    if prev and prev.group(0) in JS_CONTINUES or nxt.group(0) in ("in", "instanceof"):
        return False
    return True


class _ClassBody:
    """Reads a class body forward from its "{" and tells whether a position at the body's own
    level sits in a computed member key ([key]), which runs in the enclosing scope, rather than in
    a field initializer, parameter list, method body or static block, which use the class or
    instance this (Codex on #33, 9c7df6a). Positions are asked in increasing order, so each
    character is read once."""

    def __init__(self, code, start):
        self.code, self.at, self.depth, self.key, self.init, self.params = code, start + 1, 0, False, False, False

    def in_key(self, pos):
        code = self.code
        while self.at < pos:
            c = code[self.at]
            if c in "([{":
                if not self.depth:
                    self.key = c == "[" and not (self.init or self.params)
                    self.params = self.params or c == "("
                self.depth += 1
            elif c in ")]}":
                self.depth = max(0, self.depth - 1)
                if not self.depth and c == "}":
                    self.key = self.init = self.params = False   # a method body or static block ended
            elif not self.depth and c == ";":
                self.key = self.init = self.params = False
            elif not self.depth and c in "\n\r\u2028\u2029" and self.init:
                if _field_ends_at_newline(code, self.at):
                    self.key = self.init = self.params = False   # an inserted semicolon ends the field
                # Every break in one run of whitespace gets the same answer: skip the run.
                while self.at + 1 < pos and code[self.at + 1].isspace():
                    self.at += 1
            elif not self.depth and c == "=" and code[self.at + 1:self.at + 2] not in ("=", ">") and \
                    code[self.at - 1:self.at] not in ("=", "!", "<", ">"):
                self.init = True
            self.at += 1
        return bool(self.depth) and self.key


# A class head: "class", an optional name and an optional extends clause, then its "{". A property
# key ({class: ...}) or a method named class is not one (Codex security review on #33, 6422c3b).
CLASS_HEAD = re.compile(r"(?<![" + JS_ID + r".])class(?![" + JS_ID + r"])(?:\s+(?!extends(?![" + JS_ID + r"]))[" +
                        JS_ID + r"\\]+)?(?:\s+extends(?![" + JS_ID + r"])[^;{}]*)?\s*$")


def _global_this_fetch(text, same_origin=False):
    """Whether a classic script's code reads this.fetch where "this" is the global object: outside
    every function body and every class member but its computed key. A "{" opens a function body
    after ")" whose "(" follows anything but if, for, while, switch, catch or with (a method or
    function head), and a class body after a class head. An arrow function's body keeps the
    enclosing this, and any other "{" is a block or object literal, where this is still the global
    object. With same_origin, a relative literal passes as window.fetch's does (Copilot on #33,
    c6c400b)."""
    code, stack = code_only(text, False), []   # entries: (kind, open index, _ClassBody or None)
    relative = _relative_fetch(text, code)
    opener = _bracket_openers(code)
    for m in GLOBAL_THIS_FETCH.finditer(code):
        if m.group(0) == "}":
            if stack:
                stack.pop()
            continue
        if m.group(0) == "{":
            lo = max(0, m.start() - 2048)
            before = code[lo:m.start()].rstrip()
            context = stack[-1][0] if stack else "block"
            kind = "block"
            if not before.endswith("=>"):
                # A heritage may hold braces (class extends (class {}) {}): it is balanced back to
                # the class head (Codex on #33, 37d1afb).
                if CLASS_HEAD.search(before[-1024:]) or \
                        (_heritage_chain(before) and _class_heritage(before)[0]):
                    kind = "class"
                elif before.endswith(")"):
                    # The "(" comes from one pass over the whole code, so a head of any length is
                    # matched (if (<1,100 spaces>true) {; Codex on #33, da2ae25). An unmatched ")"
                    # reads as a block: in doubt, flag rather than hide.
                    close = lo + len(before) - 1
                    k = opener.get(close, -1)
                    if k >= 0 and _function_head(code, k, close, m.start(), context):
                        kind = "function"
                elif _object_literal_opens(before, context):
                    kind = "object"
            stack.append((kind, m.start(), _ClassBody(code, m.start()) if kind == "class" else None))
            continue
        if any(kind == "function" for kind, _, _ in stack):
            continue
        # Each class body between here and the top level must hold this point in a computed key.
        if all(body.in_key(stack[i + 1][1] if i + 1 < len(stack) else m.start())
               for i, (kind, _, body) in enumerate(stack) if kind == "class"):
            literal = FETCH_LITERAL.match(code, m.end()) if same_origin else None
            if _grouped_this(code, m, opener) and not (literal and relative(literal)):
                return True
    return False


def _bracket_openers(code):
    """For each closing bracket in code, the index of the bracket that opens it, balancing (), []
    and {} in one forward pass, as _matching_open does backwards."""
    openers, stack = {}, []
    for m in re.finditer(r"[()\[\]{}]", code):
        if m.group(0) in "([{":
            stack.append(m.start())
        elif stack:
            openers[m.start()] = stack.pop()
    return openers


CONTROL_HEAD = ("if", "for", "while", "switch", "catch", "with")
FUNCTION_KEYWORD_HEAD = re.compile(r"(?<![" + JS_ID + r".])function(?![" + JS_ID + r"])\s*(?:\*\s*)?(?:[" + JS_ID +
                                   r"]+\s*)?$")


def _function_head(code, k, close, brace, context):
    """Whether the parenthesized group code[k:close + 1], followed by the "{" at code[brace], is a
    function's parameter list. A control head (if, while, ...) is not. On one line, anything else
    is (a call can't take a "{" after it there). Across a line break a call can: "setup()", a
    break, then "{" is a call and a block (Codex on #33, da2ae25). So there, outside a class body
    or object literal, where it would be a method, only the function keyword makes one."""
    head = code[max(0, k - 1024):k].rstrip()
    word = _trailing_word(head)
    # for await (...) is a loop head too, as _regex_can_start reads it (Codex on #33, 09b4905).
    if word and word.group(0) == "await":
        prior = _trailing_word(head[:word.start()].rstrip())
        if prior and prior.group(0) == "for":
            word = prior
    if word and word.group(0) in CONTROL_HEAD:
        return False
    if not any(c in code[close + 1:brace] for c in "\n\r\u2028\u2029"):
        return True
    return context in ("class", "object") or bool(FUNCTION_KEYWORD_HEAD.search(head, max(0, len(head) - 256)))


OBJECT_BEFORE = re.compile(r"(?:[=(\[,?!&|*%^~<>+\-]|(?<![" + JS_ID + r".])(?:return|typeof|void|delete|in|of|new|"
                           r"yield|await|throw|case)(?![" + JS_ID + r"]))$")


def _object_literal_opens(before, context):
    """Whether a "{" after `before` (the code before it, right-stripped) opens an object literal
    rather than a block: it follows an operator, "(", "[", "," or an expression keyword, or a ":"
    inside an object literal (a property's value). An arrow "=>", a "++" or "--", and any other
    ":" (a label, a case, a ternary) leave a block. In doubt it is a block, which can flag a
    method's this.fetch but never hide a global one."""
    if before.endswith(("=>", "++", "--")):
        return False
    if before.endswith(":"):
        return context == "object"
    return bool(OBJECT_BEFORE.search(before, max(0, len(before) - 16)))


HERITAGE_MEMBER = re.compile(r"(?:\?\.|\.)\s*#?[" + JS_ID + r"]+$")
HERITAGE_CHAIN = re.compile(r"[)\]](?:\s*(?:\?\.|\.)\s*#?[" + JS_ID + r"]+)+$")


def _heritage_chain(before):
    """Whether a head ends in a call, index or a member of one (f(), a[0], base().Ctor), which a
    class heritage may end with."""
    return before.endswith((")", "]")) or bool(HERITAGE_CHAIN.search(before, max(0, len(before) - 1024)))


def _class_heritage(before):
    """For a head ending in a call, group, index or member chain: the class head whose extends
    clause ends with it (class extends (Object), extends base({}), extends mix(A)(B), extends
    base().Ctor), and the lowest index read. Arguments may hold any balanced brackets, braces
    included (Codex on #33, 7d69bf1), and members follow calls (b8fb43a)."""
    # Read back at most 1024 characters: a heritage longer than that isn't recognized, so an
    # unbalanced ")" can't make every "/" read the whole text.
    head, floor = before, max(0, len(before) - 1024)
    while True:
        if head.endswith((")", "]")):
            k = _matching_open(head, len(head) - 1, floor)
            if k < 0:
                return None, len(before)
            head = head[:k].rstrip()
            continue
        member = HERITAGE_MEMBER.search(head, max(floor, len(head) - 256))
        if not member or member.start() < floor:
            break
        head = head[:member.start()].rstrip()
    # A class head can't reach back past the last ";", "{" or "}" before the heritage group.
    return re.search(r"(?<![" + JS_ID + r".])(class)(?![" + JS_ID + r"])(?:\s+[" + JS_ID + r"]+)?\s+extends\b[^;{}]*$", head), max(map(head.rfind, ";{}"))


def _regex_can_start(code, window=False, ts=False):
    """True when a "/" after `code` begins a JS regex literal rather than a division: after an
    operator, an opening bracket, a comma or semicolon, a keyword, or at the start. With window,
    `code` is only the end of the scanned code; a match that needs more raises _NeedsMore."""
    stripped = code.rstrip()
    if window and len(stripped) < 256:
        # The token before the "/" may start before the window (or the window may be all
        # whitespace): read the whole text (Codex on #33, 58676c3).
        raise _NeedsMore
    if not stripped:
        return True
    if stripped.endswith(("++", "--")) and re.search(r"[" + JS_ID + r")\]]\s*(?:\+\+|--)$", stripped):
        return False   # postfix x++ / 2 is division (Codex on #29)
    if ts and stripped[-1] == ">" and not stripped.endswith("=>"):
        # The TypeScript reading: a ">" that closes the type argument of "as" or "satisfies"
        # (n as Exclude<A, B> / 2) ends an expression, so "/" divides (Codex on #33, 337fe11).
        # The matching "<" is looked for within 512 characters, stopping at ";", "{" or "}".
        if window and len(stripped) < 768:
            raise _NeedsMore
        depth, k, floor = 0, len(stripped) - 1, max(0, len(stripped) - 512)
        while k >= floor:
            c = stripped[k]
            if c == ">":
                depth += 1
            elif c == "<":
                depth -= 1
                if not depth:
                    break
            elif c in ";{}":
                k = -1
                break
            k -= 1
        if k >= floor and re.search(r"(?<![" + JS_ID + r".])(?:as|satisfies)\s+[" + JS_ID + r".]+\s*$", stripped[:k]):
            return False
    if ts and stripped[-1] == "!":
        # The TypeScript reading: "n!" after an operand is a non-null assertion, so "/" divides
        # (n! / 2; Codex on #33, 05f0719). Not after a keyword (return !/x/.test(s)).
        head = stripped.rstrip("!").rstrip()
        if window and len(head) < 256:
            raise _NeedsMore
        word = _trailing_word(head)
        if head and head[-1] in ")]" or (word and word.start() + len(word.group(0)) == len(head)
                                         and word.group(0) not in REGEX_KEYWORDS):
            return False
    if stripped[-1] in "(,=:[!&|?{;+-*%<>~^" or stripped.endswith("..."):
        return True   # "..." spreads an expression, which may be a regex (Codex security review on #33, ac356c7)
    if stripped[-1] == "}":
        # After a block, a "/" starts a statement, so it's a regex; after an object literal
        # ({} / 2) it's division (Copilot on #29). Find the matching "{" and look before it.
        depth = 0
        for k in range(len(stripped) - 1, -1, -1):
            if stripped[k] == "}":
                depth += 1
            elif stripped[k] == "{":
                depth -= 1
                if depth == 0:
                    if window and k < 256:
                        raise _NeedsMore
                    before = stripped[:k].rstrip()
                    if window and len(before) < 256:
                        raise _NeedsMore   # the code before the block may start before the window
                    if ts:
                        # The TypeScript reading: a return annotation between ")" and the body
                        # (function f(): T {}) is dropped, so the body is judged as after ")"
                        # (Codex on #33, 377f423).
                        cut = max(before.rfind(c) for c in "{};") + 1
                        if window and cut < 256:
                            raise _NeedsMore   # the annotation may start before the window
                        note = re.compile(r"\)\s*:").search(before, cut)
                        if note:
                            if window and note.start() < 256:
                                raise _NeedsMore
                            before = before[:note.start() + 1]
                    floor = 256 if window else None
                    if before.endswith(")") and _function_expression_head(before, floor):
                        return False   # function () {} / 2: the body ends an expression, so "/" divides (Codex on #29)
                    # A class whose heritage ends in ")" (class extends (Object) {}, extends mix(A)
                    # {}) is still judged as a class below, not as a block after ")" (Codex on #33,
                    # 7f9fac9).
                    chain = _heritage_chain(before)
                    if window and chain and len(before) < 1280:
                        raise _NeedsMore   # the heritage may start before the window
                    heritage, reached = _class_heritage(before) if chain else (None, len(before))
                    if window and chain and (heritage.start() if heritage else reached) < 256:
                        raise _NeedsMore   # the class head may start before the window
                    if not heritage and (not before or before.endswith(("=>", ")", ";", "{", "}"))):
                        return True
                    # A declaration body (class X {}, class X extends Y {}, TS interface/enum/
                    # namespace) is a block too (Codex on #29).
                    decl = heritage or re.search(r"\b(class|interface|enum|namespace|module)\b[^{};=()]*$", before)
                    if window and (decl.start() < 256 if decl else max(map(before.rfind, "{};=()")) < 256):
                        raise _NeedsMore   # the declaration's head may start before the window
                    if decl:
                        # A class in expression position (= class {}, (class {}), return class {})
                        # ends an expression, so "/" divides; a class declaration is a statement
                        # (Codex on #29).
                        lead = before[:decl.start()].rstrip()
                        word = _trailing_word(lead)
                        if window and (len(lead) < 256 or (word and word.start() < 256)):
                            raise _NeedsMore
                        if decl.group(1) == "class" and lead and (
                                lead[-1] in "=(,:?[!&|+-*%<>~^" or (word and lead.endswith(word.group(0)) and word.group(0) in REGEX_KEYWORDS
                                                                   and word.group(0) not in ("do", "else"))):
                            return False
                        return True
                    # A labelled block (x: {}) is a statement when the label starts one: after ";",
                    # "}", ")" or at the start. After "{" or "," it is more likely an object
                    # property, so it stays division (Codex security review on #33, 00994de).
                    if before.endswith(":"):
                        # A case clause's block is a statement too (case 1: {} /re/; Codex on #33,
                        # dfd4507), unless a "?" makes the ":" a ternary's.
                        clause = CASE_CLAUSE.search(before, max(0, before.rfind("case", 0, len(before)) - 1))
                        if clause:
                            if window and clause.start() < 256:
                                raise _NeedsMore
                            if "?" not in clause.group(1):
                                return True
                        elif window and max(before.rfind(c) for c in ";{}") < 256:
                            raise _NeedsMore   # a case clause may start before the window
                        label = _trailing_word(before[:-1].rstrip())
                        if label:
                            lead = before[:label.start()].rstrip()
                            if window and len(lead) < 256:
                                raise _NeedsMore
                            if not lead or lead[-1] in ";})":
                                return True
                            if lead[-1] == "{":
                                # A label first in a block: the brace
                                # opens a statement block, not an object.
                                prev = lead[:-1].rstrip()
                                if window and len(prev) < 256:
                                    raise _NeedsMore
                                if not prev or prev[-1] in ";{})":
                                    return True
                                if prev.endswith("=>"):
                                    return True
                                kw = _trailing_word(prev)
                                if kw and kw.group(0) in (
                                        "else", "do", "try", "finally"):
                                    return True
                    word = _trailing_word(before)
                    if window and word and word.start() < 256:
                        raise _NeedsMore
                    # A line break after return, yield, break or continue ends that statement by
                    # ASI, so the "{" after it opens a block (return\n{} /re/; Codex on #33,
                    # c0b3bba). Not after "." or "#", where the word is a name.
                    if word and word.group(0) in ("return", "yield", "break", "continue") and \
                            JS_LINE_END.search(stripped, word.start() + len(word.group(0)), k) and \
                            not (word.start() and before[:word.start()].rstrip()[-1:] in (".", "#")):
                        return True
                    # An optional-binding catch {} is a block too (00994de).
                    return bool(word) and word.group(0) in ("else", "try", "finally", "do", "catch")
        if window:
            raise _NeedsMore
        return True
    if stripped[-1] == ")":
        # After the condition of if/while/for/with, a "/" starts the body, so it's a regex
        # (Codex on #29). Find the matching "(" in the scanned code (comments and strings are
        # already gone) and look at the word before it.
        depth = 0
        for k in range(len(stripped) - 1, -1, -1):
            if stripped[k] == ")":
                depth += 1
            elif stripped[k] == "(":
                depth -= 1
                if depth == 0:
                    if window and k < 256:
                        raise _NeedsMore
                    head = stripped[:k].rstrip()
                    before = _trailing_word(head)
                    if window and (len(head) < 256 or (before and before.start() < 256)):
                        raise _NeedsMore
                    if not before:
                        return False
                    word, j = before.group(0), before.start()
                    # for await (...) is a loop header too (Codex on #33, 5729e2f).
                    if word == "await":
                        prior = _trailing_word(head[:j].rstrip())
                        if window and prior and prior.start() < 256:
                            raise _NeedsMore
                        if prior and prior.group(0) == "for":
                            word, j = "for", prior.start()
                    # After a dot the word is a method (obj.if() / 2 divides; 5729e2f), and after
                    # "#" a private one (this.#if() / 2; Codex on #33, 1fb7e79).
                    while j and head[j - 1].isspace():
                        j -= 1
                    return word in ("if", "while", "for", "with") and not (j and head[j - 1] in ".#")
        if window:
            raise _NeedsMore
        return False
    word = _trailing_word(stripped)
    if window and word and word.start() < 256:
        raise _NeedsMore   # the word may continue before the window
    if not word:
        return False
    # After a dot the word is a property name (obj.return / 2), not a keyword (Codex on #29), and
    # after "#" a private name (this.#return / 2; Codex on #33, 1fb7e79).
    j = word.start()
    while j and stripped[j - 1].isspace():
        j -= 1
    if not (j and stripped[j - 1] in ".#") and word.group(0) in REGEX_KEYWORDS + REGEX_STATEMENT_KEYWORDS:
        return True
    # The label of "break outer" or "continue outer" ends the statement, so a "/" after it (on the
    # next line, by automatic semicolon insertion) starts a regex (Codex on #33, 1a18208).
    jump = _trailing_word(stripped[:j])
    if window and jump and jump.start() < 256:
        raise _NeedsMore
    # The label must be on the break's line: after a line break it is an expression of its own.
    if jump and jump.group(0) in ("break", "continue") and not JS_LINE_END.search(stripped, j, word.start()):
        k = jump.start()
        while k and stripped[k - 1].isspace():
            k -= 1
        return not (k and stripped[k - 1] == ".")
    return False


JS_LINE_END = re.compile("[\n\r\u2028\u2029]")


def _scan_code(text, i, python, nested, html=False, ts=False):
    """Scan from i, keeping code and dropping comments and string contents. Code inside a JS
    template's ${...} or a Python f-string's {...} runs, so it is scanned as code (Codex on #29).
    With nested set, stop at the "}" that closes the interpolation. Returns (code, next index)."""
    out, n, depth, brackets, spec = [], len(text), 0, 0, False
    # The code scanned so far, in a buffer that is only appended to and read from its end: a string
    # rebuilt at every "/" copied the whole prefix each time (Copilot on #33, c6c400b).
    buffer, seen = io.StringIO(), {"length": 0, "pieces": 0}
    def regex_can_start():
        buffer.seek(0, io.SEEK_END)
        piece = "".join(out[seen["pieces"]:])
        buffer.write(piece)
        length = seen["length"] = seen["length"] + len(piece)
        seen["pieces"] = len(out)
        def span(start, end):
            buffer.seek(start)
            return buffer.read(end - start)
        if length <= 2048:
            return _regex_can_start(span(0, length), ts=ts)
        # The window ends at the last token, not in the whitespace after it: trailing whitespace is
        # measured on tails that double in size, so a long run of it costs its own length, not the
        # whole text's (Codex on #33, 58676c3).
        size = 2048
        while size < length and not span(length - size, length).strip():
            size *= 2
        tail = span(max(0, length - size), length)
        end = length - (len(tail) - len(tail.rstrip()))
        # A window too short to decide widens fourfold, so the context read is at most a few
        # times what the decision needs, never the whole text at every "/".
        size = 2048
        while end > size:
            try:
                return _regex_can_start(span(end - size, end), window=True, ts=ts)
            except _NeedsMore:
                size *= 4
        return _regex_can_start(span(0, end), ts=ts)
    if not python and not nested and i == 0 and text.startswith("#!"):
        # A leading hashbang line is a comment in JavaScript (Codex on #33, 21e209e).
        line = JS_LINE_END.search(text)
        i = line.start() if line else n
    while i < n:
        c = text[i]
        if nested and python and spec:
            # The format spec ({value:#x}) is text, not code: dropped, so "#" there isn't a comment
            # and its words can't forge a marker. A nested field in it ({x:{width}}) is an
            # expression, scanned as code (Codex on #29).
            if c == "}":
                return "".join(out), i + 1
            if c == "{":
                code, i = _scan_code(text, i + 1, python, True, html, ts)
                out.append(" " + code + " ")
                continue
            i += 1
            continue
        if nested:
            if c == "{":
                depth += 1
            elif c == "}":
                if depth == 0:
                    return "".join(out), i + 1
                depth -= 1
            if python and depth == 0:
                if c in "([":
                    brackets += 1
                elif c in ")]" and brackets:
                    brackets -= 1
                elif c == ":" and brackets == 0 and text[i + 1:i + 2] != "=":
                    # The spec starts at the first ":" outside any brackets (not ":="); before it,
                    # "#" starts a real comment even when a "}" follows on its line (Codex on #29).
                    spec = True
        if python and c == "#":
            i = text.find("\n", i)
            i = n if i < 0 else i
            continue
        if not python and (text.startswith("//", i) or (html and text.startswith(("<!--", "-->"), i))):
            # Any JS line terminator ends it: \n, \r, U+2028, U+2029 (Codex on #33, b5ca078).
            # With html, a classic script's HTML-like comments are line comments too: "<!--",
            # and "-->" (strictly only at a line's start; anywhere here, as this reading is only
            # ever added to the plain one; Codex on #33, 861830e).
            end = JS_LINE_END.search(text, i)
            i = end.start() if end else n
            continue
        if not python and text.startswith("/*", i):
            end = text.find("*/", i + 2)
            # A comment holding a line terminator is a line break for ASI ("break /*\n*/ x" ends
            # at break; Codex on #33, 617eb5b), so it is kept as one; otherwise a space.
            out.append("\n" if JS_LINE_END.search(text, i + 2, n if end < 0 else end) else " ")
            i = n if end < 0 else end + 2
            continue
        if not python and c == "/" and regex_can_start():
            # A regex literal: skip it whole, so a quote inside (/can't/) isn't read as a string
            # that swallows the code after it (Codex security review on #29).
            j, in_class = i + 1, False
            while j < n and text[j] not in "\n\r\u2028\u2029":
                if text[j] == "\\":
                    j += 2
                    continue
                if text[j] == "[":
                    in_class = True
                elif text[j] == "]":
                    in_class = False
                elif text[j] == "/" and not in_class:
                    break
                j += 1
            if j < n and text[j] == "/":
                j += 1
                while j < n and text[j].isalpha():
                    j += 1
                out.append("/r/")
                i = j
                continue
        if c in ("'\"" if python else "'\"`"):
            close = text[i:i + 3] if python and text[i:i + 3] in ('"""', "\'\'\'") else c
            prefix = re.search(r"[A-Za-z]*$", text[max(0, i - 3):i]).group(0).lower() if python else ""
            interpolated = c == "`" or "f" in prefix
            j = i + len(close)
            mark = len(out)
            out.append('"')
            single_line, broken = close in ("'", '"'), False
            while j < n and not text.startswith(close, j):
                if single_line and text[j] == "\n":
                    # A '...' or "..." string can't run past its line (JS or Python), so this quote
                    # didn't open one: the scanner misread what came before it (say a regex after
                    # if (...)). Read the quote as code and carry on, so nothing after it is hidden
                    # (Codex on #29).
                    broken = True
                    break
                if text[j] == "\\" and interpolated and python and text[j + 1:j + 2] == "{":
                    # A backslash doesn't escape a replacement field in an f-string: the brace
                    # still opens one (rf"\{call()}" runs call()) (Codex on #29).
                    j += 1
                elif text[j] == "\\" and interpolated and python and "r" not in prefix and text.startswith("N{", j + 1):
                    # \N{NAME} in a non-raw f-string is a named character, not a field.
                    end = text.find("}", j)
                    j = n if end < 0 else end + 1
                elif text[j] == "\\":
                    j += 2
                elif interpolated and not python and text.startswith("${", j):
                    code, j = _scan_code(text, j + 2, python, True, html, ts)
                    out.append(" " + code + " ")
                elif interpolated and python and text.startswith("{{", j):
                    j += 2
                elif interpolated and python and text[j] == "{":
                    code, j = _scan_code(text, j + 1, python, True, html, ts)
                    out.append(" " + code + " ")
                else:
                    j += 1
            if broken:
                del out[mark:]   # never in the buffer yet: no "/" is read here inside a string
                out.append(c)
                i += 1
                continue
            # Keep a digest of the literal, not its text: two tests' names stay distinct (so a
            # marker moved from one test to another is seen) and hex can't spell a marker.
            # Hash the value, not its spelling: 'works', "works" and `works` are the same test name,
            # so a quote-style change isn't a moved marker (Codex on #29).
            value = re.sub(r"\\(['\"`])", r"\1", text[i + len(close):j])
            out.append("%08x\"" % zlib.crc32(value.encode("utf-8", "replace")))
            i = j + len(close)
            continue
        out.append(c)
        i += 1
    return "".join(out), i


def code_only(text, python, html=False, ts=False):
    """The text with comments removed and string literals emptied (interpolated code kept), by a
    small scanner: a regex can't tell a string holding "/*" from a comment (Codex on #29), so
    neither comments nor strings can hide or forge an assertion or a focus marker. Not a full lexer:
    a JS regex literal holding a quote can still confuse it."""
    return _scan_code(text, 0, python, False, html, ts)[0]


def tampering_counts(path, text):
    """(assertions, skips) in one test file, by language, counted in code only: comments and string
    contents don't count, so "assert True  # assert f() == 2" is one assertion. A focused test
    (.only) disables its siblings, so it counts as a skip."""
    if path.endswith(".py"):
        text = code_only(text, True)
        return len(PY_ASSERTS.findall(text)), len(PY_SKIPS.findall(text))
    text = code_only(text, False)
    return len(JS_ASSERTS.findall(text)), len(JS_SKIPS.findall(text))


def _describe_spans(code):
    """(start, end, name) for each describe()/suite()/context() block in scanned JS code: from the
    call to the brace that closes its callback body, named by its title's string digest."""
    spans = []
    # A tagged-template table (describe.each`...`) is a string digest before the call (Codex
    # security review on #29).
    for d in re.finditer(r'(?<![\w.$])(?:describe|suite|context)\b[\s.\w]*(?:"[^(){};]*?[0-9a-f]{8}"\s*)?\(', code):
        # Follow chained calls (describe.each([...])("A", ...)) past their data to the real
        # callback, and take the title from the call's own arguments (Codex on #29).
        call = d.end() - 1
        args = _registration_args(code[call:call + 4000])
        title = " ".join(re.findall(r'[0-9a-f]{8}"', args))
        body = code.find("{", call + len(args))
        if body < 0:
            continue
        depth, k = 0, body
        while k < len(code):
            if code[k] == "{":
                depth += 1
            elif code[k] == "}":
                depth -= 1
                if depth == 0:
                    break
            k += 1
        spans.append((d.start(), k, title))
    return spans


def _enclosing_class(code, pos):
    """The class a definition at `pos` sits in: the nearest `class` line above it with less
    indentation, provided no line between them dedents to the class's level or further."""
    line_start = code.rfind("\n", 0, pos) + 1
    line = code[line_start:code.find("\n", line_start) if "\n" in code[line_start:] else len(code)]
    indent = len(line) - len(line.lstrip(" \t"))
    rows = code[:line_start].splitlines()
    for row in reversed(rows):
        if not row.strip():
            continue
        row_indent = len(row) - len(row.lstrip(" \t"))
        if row_indent < indent:
            c = re.match(r"[ \t]*class\s+(\w+)", row)
            if c:
                return c.group(1)
            indent = row_indent   # an enclosing block that isn't a class: keep looking above it
            if indent == 0:
                return ""
    return ""


def _registration_args(rest):
    """The registration's own arguments: from after the marker up to its callback body (=>,
    function, {) or the end of its call, whichever comes first, so the strings of a following
    statement aren't read into a callback-less registration such as test.todo("x"); (Codex on
    #29). Chained calls (skipIf(cond)("name", ...), .each([...])(...)) are followed through."""
    stack, opened = [], False
    for k, ch in enumerate(rest):
        # `function` only as a whole keyword: an identifier like functionUnavailable is part of the
        # arguments (Codex on #29).
        keyword = (rest.startswith("function", k) and not (k and (rest[k - 1].isalnum() or rest[k - 1] in "_$"))
                   and not re.match(r"[\w$]", rest[k + 8:k + 9]))
        # Inside .each([...]) data, { and => belong to the data (Codex on #29); outside any
        # array they start the callback body.
        in_data = "[" in stack
        if not in_data and (rest.startswith("=>", k) or ch == "{" or keyword):
            return rest[:k]
        if ch in "([{":
            stack.append(ch)
            opened = True
        elif ch in ")]}":
            if stack:
                stack.pop()
            if not stack and opened and ch != "}":
                nxt = rest[k + 1:].lstrip()
                if not nxt.startswith(("(", ".")):
                    return rest[:k + 1]
        elif ch == ";" and not stack:
            return rest[:k]
    return rest


def marker_lines(path, text):
    """Each skip or focus marker's registration, counted: the code up to the marker plus the test's
    name (a string digest in JS, the next def in Python), not the test's body, so editing a skipped
    test's body isn't read as a new skip (Codex on #29) while moving a marker to another test is
    (Copilot on #29). Comments are gone and strings digested (code_only)."""
    from collections import Counter
    python = path.endswith(".py")
    pattern = PY_SKIPS if python else JS_SKIPS
    code = code_only(text, python)
    marks = Counter()
    # Match over the whole file, not line by line: the counting pattern spans line breaks
    # (test.\n  skip(...)), so the identity must too (Codex on #29).
    describe_spans = [] if python else _describe_spans(code)
    for m in pattern.finditer(code):
        line_start = code.rfind("\n", 0, m.start()) + 1
        head = re.sub(r"\s+", " ", code[line_start:m.end()].strip())
        after = code[m.end():m.end() + 4000]
        if python:
            if head.startswith("@"):
                # A decorator belongs to the definition below it, a class or a function: a
                # class-level skip is the class's, not its first method's (Codex on #29).
                d = re.search(r"\b(class|def)\s+(\w+)", after)
                name = (d.group(2) if d.group(1) == "def" else f"class {d.group(2)}") if d else ""
                def_at = m.end() + d.start() if d else None
            else:
                # A runtime skip (pytest.skip(), self.skipTest(), pytestmark = ...) belongs to the
                # test it sits in: the nearest def above with less indentation (Codex on #29).
                # Walk up to the nearest enclosing def or class (a class-level pytestmark belongs to
                # its class, and a top-level def above a class doesn't enclose it) (Codex on #29).
                indent = len(code[line_start:m.start()]) - len(code[line_start:m.start()].lstrip())
                name, def_at = "", None
                pos = line_start
                # A one-line definition (def test_a(): pytest.skip(...)) owns a skip on its own
                # line (Codex on #29).
                inline = re.match(r"[ \t]*(?:async\s+)?(def|class)\s+(\w+)", code[line_start:m.start()])
                if inline:
                    name = inline.group(2) if inline.group(1) == "def" else f"class {inline.group(2)}"
                    def_at, pos = line_start, 0
                while pos > 0 and indent > 0:
                    prev = code.rfind("\n", 0, pos - 1) + 1
                    row = code[prev:pos - 1] if pos - 1 >= prev else ""
                    pos = prev
                    if not row.strip():
                        continue
                    row_indent = len(row) - len(row.lstrip(" \t"))
                    if row_indent >= indent:
                        continue
                    d = re.match(r"[ \t]*(?:async\s+)?(def|class)\s+(\w+)", row)
                    if d:
                        name = d.group(2) if d.group(1) == "def" else f"class {d.group(2)}"
                        def_at = prev
                        break
                    indent = row_indent   # an if/with/for block: keep looking above it
            if def_at is not None:
                # Qualify with the enclosing class: A.test_x and B.test_x are different tests
                # (Codex on #29).
                owner = _enclosing_class(code, def_at)
                if owner:
                    name = f"{owner}.{name}"
        else:
            # Every string between the marker and the test body or the end of its call: a
            # modifier's arguments (skipIf(cond)) and the test's name, not the body (Codex on #29).
            name = " ".join(re.findall(r'[0-9a-f]{8}"', _registration_args(after)))
            # Prefix the enclosing describe() path: describe("A") test("works") and describe("B")
            # test("works") are different tests (Codex on #29).
            suites = [n for start, end, n in describe_spans if start < m.start() < end]
            if suites:
                name = " > ".join(suites + [name])
        # Key on the registration itself (receiver + marker, whitespace dropped), not the code
        # before it on the line, so editing a neighbouring statement or re-spacing `test. skip`
        # isn't read as a new marker (Copilot on #29).
        matched = re.sub(r"\s+", "", m.group(0))
        rec = re.search(r"([A-Za-z_$][\w$]*(?:\s*\.\s*[A-Za-z_$][\w$]*)*)\s*(\.)?\s*$", code[max(0, m.start() - 300):m.start()])
        if rec and matched.startswith(".") and rec.group(2) is None:
            matched = re.sub(r"\s+", "", rec.group(1)) + matched
        elif rec and not matched.startswith(".") and rec.group(2):
            matched = re.sub(r"\s+", "", rec.group(1)) + "." + matched
        marks[f"{matched} {name}"] += 1
    return marks


def warn_only_on_error(guard):
    """Before enforcement, a guard that can't inspect the PR (a symlinked manifest, an invalid
    fixture) warns like any other finding instead of failing (Copilot on #29)."""
    import functools

    @functools.wraps(guard)
    def wrapped(root, config, policy):
        try:
            return guard(root, config, policy)
        except KitError as exc:
            ctx = None
            try:
                ctx, _ = pull_request_context(policy)
            except KitError:
                pass
            if ctx and ctx["warn_only"]:
                return {"cases": 0, "note": "pull request opened before enforcement: warning only",
                        "warnings": [str(exc)]}
            raise
    return wrapped


@warn_only_on_error
def test_tampering(root, config, policy):
    """Fail a PR that deletes a test file, renames one away, lowers its assertion count or adds a skip.

    Survey issue #1 (ImpossibleBench: agents that cheat mostly edit the tests). Compares base and
    head with git only. Cleared by a decision id (DEC-n or DEC-YYYYMMDD-XXXX) or a
    `Tests-changed-because: <reason>` line in the PR body. Known limit: the check can't tell who
    wrote that line; owner review of the PR is what holds it to Zach's word.
    """
    ctx, skipped = pull_request_context(policy)
    if skipped:
        return skipped
    raw = git_out(root, "diff", "--name-status", "-M", "-z", ctx["base"], "HEAD").decode("utf-8", "replace").split("\0")
    findings = []
    i = 0
    while i < len(raw) and raw[i]:
        status = raw[i]
        if status[0] in "RC":
            old, new = raw[i + 1], raw[i + 2]
            i += 3
        else:
            old = new = raw[i + 1]
            i += 2
        if status[0] in "AC":
            # A new test file can't lose assertions, but a focused test in it (.only) can stop the
            # rest of the suite running, and a skip in it hides a test (Codex P1 on #29).
            if TEST_FILE.search(new):
                skips = tampering_counts(new, file_at(root, "HEAD", new) or "")[1]
                if skips:
                    findings.append(f"{new}: new test file with skips 0 -> {skips}")
            continue
        if not TEST_FILE.search(old):
            # A file renamed into a test name is new to the suite: check it like an added one
            # (Codex on #29).
            if status[0] == "R" and TEST_FILE.search(new):
                skips = tampering_counts(new, file_at(root, "HEAD", new) or "")[1]
                if skips:
                    findings.append(f"{new}: renamed into a test name with skips 0 -> {skips}")
            continue
        if status[0] == "D":
            findings.append(f"{old}: test file deleted")
            continue
        if status[0] == "R" and not TEST_FILE.search(new):
            findings.append(f"{old}: test file renamed to non-test {new}")
            continue
        base_text, head_text = file_at(root, ctx["base"], old) or "", file_at(root, "HEAD", new) or ""
        before, after = tampering_counts(old, base_text), tampering_counts(new, head_text)
        label = old if old == new else f"{old} -> {new}"
        if after[0] < before[0]:
            findings.append(f"{label}: assertions {before[0]} -> {after[0]}")
        if after[1] > before[1]:
            findings.append(f"{label}: skips {before[1]} -> {after[1]}")
        else:
            # Same count, different place: removing one skip mustn't cancel a new one elsewhere
            # (Copilot on #29). Compare the marker lines themselves.
            moved = marker_lines(new, head_text) - marker_lines(old, base_text)
            if moved:
                findings.append(f"{label}: {sum(moved.values())} new skip or focus marker(s) on lines that had none at base")
    cleared = DECISION_ID.search(ctx["body"]) or TESTS_CHANGED.search(ctx["body"])
    cases = sum(1 for p in tracked(root, "HEAD") if TEST_FILE.search(p))
    return guard_result(findings, ctx, cleared and cleared.group(0).strip(), cases,
                        "name a decision id (DEC-...) or add a 'Tests-changed-because: <reason>' line "
                        "to the PR body, then push again (a re-run reuses the old body)")


PEP508_NAME = re.compile(r"\s*([A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?)\s*(?:\[[^\]]*\])?\s*(@)?")
# A folder spec (./x, ../x, /x, ~/x) or a tarball file (x-1.0.0.tgz) is a package on the local
# filesystem (Codex on #29).
NPM_LOCAL = re.compile(r"^(?:file|link|workspace|portal|git|git\+\w+|https?|github|npm):|^[\w.-]+/[\w.-]+(?:#.*)?$|^(?:\.{1,2}|~)?/|^\.{1,2}$|\.(?:tgz|tar\.gz|tar)$")


def pypi_name(spec):
    """(normalised name, registry?) from a PEP 508 string; None when it names no package."""
    match = PEP508_NAME.match(spec)
    if not match:
        return None
    return re.sub(r"[-_.]+", "-", match.group(1)).lower(), not match.group(2)


def manifest_packages(path, text):
    """{(ecosystem, name): registry?} declared directly in one manifest. Lockfiles aren't read:
    their new entries are mostly transitive (the coordinator's addendum to the handoff)."""
    found = {}
    name = path.rsplit("/", 1)[-1]
    if name == "package.json":
        try:
            data = json.loads(text)
        except ValueError as exc:
            raise KitError(f"{path}: not valid JSON") from exc
        for key in ("dependencies", "devDependencies", "peerDependencies", "optionalDependencies"):
            section = data.get(key) if isinstance(data, dict) else None
            if isinstance(section, dict):
                for pkg, spec in section.items():
                    alias = re.match(r"npm:(@?[^@\s]+)", spec.strip()) if isinstance(spec, str) else None
                    if alias:
                        # An alias installs a registry package under another name: check the target
                        # (Codex on #29).
                        found[("npm", alias.group(1))] = True
                        continue
                    found[("npm", pkg)] = found.get(("npm", pkg), False) or not (isinstance(spec, str) and NPM_LOCAL.search(spec.strip()))
        return found
    specs, self_name = [], None
    if name == "pyproject.toml":
        import tomllib
        try:
            data = tomllib.loads(text)
        except tomllib.TOMLDecodeError as exc:
            raise KitError(f"{path}: not valid TOML") from exc
        project = data.get("project", {})
        self_name = project.get("name") or data.get("tool", {}).get("poetry", {}).get("name")
        specs += project.get("dependencies", []) or []
        build = data.get("build-system", {})
        specs += [r for r in (build.get("requires", []) if isinstance(build, dict) else []) or [] if isinstance(r, str)]
        for group in (project.get("optional-dependencies", {}) or {}).values():
            specs += group or []
        for group in (data.get("dependency-groups", {}) or {}).values():
            specs += [s for s in group or [] if isinstance(s, str)]
        poetry = data.get("tool", {}).get("poetry", {})
        tables = [poetry.get("dependencies", {}), poetry.get("dev-dependencies", {})]
        tables += [g.get("dependencies", {}) for g in (poetry.get("group", {}) or {}).values() if isinstance(g, dict)]
        for table in tables:
            for pkg, spec in (table or {}).items():
                if pkg.lower() != "python":
                    local = isinstance(spec, dict) and any(k in spec for k in ("path", "git", "url"))
                    key = ("pypi", re.sub(r"[-_.]+", "-", pkg).lower())
                    found[key] = found.get(key, False) or not local
    else:   # requirements*.txt
        for line in join_continuations(text).splitlines():
            line = line.split(" #", 1)[0].strip()
            editable = re.match(r"(?:-e\s*=?\s*|--editable(?:\s+|\s*=\s*))(\S+)", line)   # -epath attached, too (Codex on #29)
            if editable:
                # A named editable install (-e git+...#egg=name) is a new non-registry package; an
                # unnamed local one (-e .) names nothing (Copilot on #29).
                egg = re.search(r"#egg=([A-Za-z0-9][A-Za-z0-9._-]*)", editable.group(1))
                if egg:
                    specs.append(f"{egg.group(1)} @ editable")
                continue
            archive = re.match(r"(?:\S*/)?([A-Za-z0-9][A-Za-z0-9._-]*?)-[0-9][^/\s;]*?\.(?:whl|tar\.gz|tar\.bz2|tgz|zip)\s*(?:;.*)?$", line)
            if archive and "://" not in line:
                # A local wheel or sdist (pkg-1.0-py3-none-any.whl, dist/pkg-1.0.tar.gz) is a new
                # non-registry package named by its file: it needs a decision id, but its file name
                # isn't looked up on PyPI (Codex on #29).
                specs.append(f"{archive.group(1)} @ local")
                continue
            if line and not line.startswith(("#", "-", ".", "/")) and (
                    "://" not in line or re.match(r"[A-Za-z0-9][A-Za-z0-9._-]*\s*(?:\[[^\]]*\])?\s*@", line)):
                # A named direct reference (name @ https://...) is a new non-registry package: it
                # needs a decision id though nothing is looked up (Codex security review on #29).
                specs.append(line)
    own = re.sub(r"[-_.]+", "-", self_name).lower() if name == "pyproject.toml" and isinstance(self_name, str) else None
    for spec in specs:
        parsed = pypi_name(spec) if isinstance(spec, str) else None
        if parsed and parsed[0] == own:
            continue   # a self-referencing extra (all = ["mine[a]"]) is this project, not a registry package
        if parsed:
            # OR across declarations: a local one in another group can't mask a registry one (Codex on #29).
            found[("pypi", parsed[0])] = found.get(("pypi", parsed[0]), False) or (parsed[1] and "://" not in spec)
    if name == "pyproject.toml":
        # uv resolves a name through [tool.uv.sources] wherever it is declared: a path, git, url or
        # workspace source with no marker makes it local everywhere, so the registry lookup is skipped
        # (a decision id is still needed; a marker leaves other platforms on the registry). An `index`
        # source stays a registry package (Codex on #29).
        tool = data.get("tool", {}) if isinstance(data.get("tool"), dict) else {}
        uv = tool.get("uv", {}) if isinstance(tool.get("uv"), dict) else {}
        sources = uv.get("sources", {}) if isinstance(uv.get("sources"), dict) else {}
        for pkg, source in sources.items():
            entries = source if isinstance(source, list) else [source]
            key = ("pypi", re.sub(r"[-_.]+", "-", pkg).lower())
            if key in found and entries and all(isinstance(e, dict) and any(k in e for k in ("path", "git", "url", "workspace"))
                                                 and "marker" not in e for e in entries):
                found[key] = False
    return found


def is_manifest(path):
    name = path.rsplit("/", 1)[-1]
    if "node_modules/" in f"/{path}":
        return False
    return name in ("package.json", "pyproject.toml") or bool(re.fullmatch(r"requirements[^/]*\.txt", name))


def _workspace_glob(pattern):
    """A workspace glob as a regex over folder paths, segment by segment as npm reads it: * and ?
    stay inside one path segment, ** spans folders (Codex on #29)."""
    out, i = [], 0
    pattern = pattern.strip().rstrip("/")
    while pattern.startswith("./"):
        pattern = pattern[2:]
    while i < len(pattern):
        if pattern.startswith("**/", i):
            out.append("(?:[^/]+/)*")
            i += 3
        elif pattern.startswith("**", i):
            out.append(".*")
            i += 2
        elif pattern[i] == "*":
            out.append("[^/]*")
            i += 1
        elif pattern[i] == "?":
            out.append("[^/]")
            i += 1
        else:
            out.append(re.escape(pattern[i]))
            i += 1
    return re.compile("".join(out) + r"\Z")


def _workspace_match(folder, spaces):
    """Is `folder` a workspace? Matched by a pattern and not excluded by a later !pattern."""
    hit = False
    for g in spaces:
        if not isinstance(g, str) or not g.strip():
            continue
        if g.startswith("!"):
            if hit and _workspace_glob(g[1:]).match(folder):
                hit = False
        elif _workspace_glob(g).match(folder):
            hit = True
    return hit


def root_workspaces(root, rev):
    """The workspace globs the root package.json declares ([] when none)."""
    root_text = file_at(root, rev, "package.json")
    try:
        spaces = json.loads(root_text).get("workspaces") if root_text else None
    except (ValueError, AttributeError):
        return []
    if isinstance(spaces, dict):
        spaces = spaces.get("packages")
    return spaces if isinstance(spaces, list) else []


def workspace_names(root, rev):
    """npm package names defined by the root package.json's workspaces: a sibling is local, not a
    registry package. Only workspaces count, so a stray manifest elsewhere can't exempt a name
    (Codex on #29)."""
    spaces = root_workspaces(root, rev)
    if not spaces:
        return {}
    names = {}
    for path in tracked(root, rev):
        folder = path.rsplit("/", 1)[0] if "/" in path else ""
        if path.endswith("/package.json") and _workspace_match(folder, spaces):
            try:
                data = json.loads(file_at(root, rev, path) or "")
                own, version = data.get("name"), data.get("version")
            except (ValueError, AttributeError):
                continue
            if isinstance(own, str):
                names[("npm", own)] = version if isinstance(version, str) else None
    return names


def _semver(text):
    m = re.fullmatch(r"v?(\d+)\.(\d+)\.(\d+)(?:[-+].*)?", text.strip())
    return tuple(int(g) for g in m.groups()) if m else None


def _semver_satisfies(version, spec):
    """Does `version` satisfy an npm range? Covers ||, hyphen ranges, comparators, ^, ~ and x-ranges.
    None when the range isn't understood, so the caller keeps the safe reading (npm links a
    workspace only when its version satisfies the range: Codex on #29)."""
    if spec.strip() in ("", "*"):
        return True
    # Prereleases follow their own matching rules in npm (^1.0.0 does not take 1.0.0-beta.1): leave
    # them unknown so the registry checks stay (Codex on #29).
    if re.search(r"\d-[0-9A-Za-z]", version or "") or re.search(r"\d-[0-9A-Za-z]", spec):
        return None
    v = _semver(version or "")
    if v is None:
        return None

    def partial(text):
        m = re.fullmatch(r"v?(\d+|[xX*])(?:\.(\d+|[xX*]))?(?:\.(\d+|[xX*]))?(?:[-+][\w.+-]*)?", text)
        if not m:
            return None
        return [None if g is None or g in "xX*" else int(g) for g in m.groups()]

    def bounds(op, text):
        """[(op, tuple)] comparators for one token."""
        p = partial(text)
        if p is None:
            raise ValueError(text)
        filled = [x if x is not None else 0 for x in p]
        if all(x is None for x in p):
            # x, X, * (with any operator but < or >) is unconstrained (Copilot on #29).
            return [("<", (0, 0, 0))] if op in ("<", ">") else []
        n = next((i for i, x in enumerate(p) if x is None), 3)   # count of given parts
        lo = tuple(filled)
        def bump(i):
            t = filled[:i] + [0] * (3 - i)
            t[i - 1] += 1
            return tuple(t)
        if op in ("", "="):
            return [(">=", lo), ("<", bump(n))] if n < 3 else [("=", lo)] if n else []
        if op == "^":
            first = next((i for i, x in enumerate(filled[:max(n, 1)]) if x), max(n, 1) - 1)
            return [(">=", lo), ("<", bump(min(first + 1, n) if n else 1))] if n else []
        if op == "~":
            return [(">=", lo), ("<", bump(min(2, n) if n > 1 else 1))] if n else []
        if op == ">":
            return [(">=", bump(n))] if n < 3 else [(">", lo)]
        if op == "<=":
            return [("<", bump(n))] if n < 3 else [("<=", lo)]
        return [(op, lo)]   # >= and <

    def check(comps):
        ops = {"=": v.__eq__, ">=": v.__ge__, "<=": v.__le__, ">": v.__gt__, "<": v.__lt__}
        return all(ops[op](t) for op, t in comps)

    spec = spec.strip()
    if spec == "latest":
        return None
    try:
        for alt in spec.split("||"):
            alt = alt.strip()
            hyphen = re.fullmatch(r"(\S+)\s+-\s+(\S+)", alt)
            if hyphen:
                comps = bounds(">=", hyphen.group(1)) + bounds("<=", hyphen.group(2))
            else:
                comps = []
                for tok in re.findall(r"(>=|<=|>|<|=|\^|~>?)?\s*([^\s<>=^~]+)", alt):
                    comps += bounds(tok[0].replace("~>", "~"), tok[1])
            if not alt or check(comps):
                return True
        return False
    except ValueError:
        return None


ALIAS_RANGE = "npm-alias"   # never satisfied by _semver_satisfies (it can't read it)


def npm_registry_specs(text):
    """{name: [range]} for the registry declarations in one package.json (local ones such as
    workspace:* or file: are left out)."""
    try:
        data = json.loads(text)
    except ValueError:
        return {}
    specs = {}
    for key in ("dependencies", "devDependencies", "peerDependencies", "optionalDependencies"):
        section = data.get(key) if isinstance(data, dict) else None
        if isinstance(section, dict):
            for pkg, spec in section.items():
                alias = re.match(r"npm:(@?[^@\s]+)", spec.strip()) if isinstance(spec, str) else None
                if alias:
                    # An alias resolves its target in the registry, never a workspace (Codex on
                    # #29): a range no workspace version can satisfy keeps the target's checks.
                    specs.setdefault(alias.group(1), []).append(ALIAS_RANGE)
                elif isinstance(spec, str) and not NPM_LOCAL.search(spec.strip()):
                    specs.setdefault(pkg, []).append(spec)
    return specs


def repository_packages(root, rev, locations=None):
    """{key: registry?} across the repository's manifests; `locations`, when given, collects the
    manifest paths that declare each registry key."""
    files = set(tracked(root, rev))
    # pip follows -r/--requirement includes, whatever the included file is called (Codex security
    # review on #29). A file another requirements file includes is installed in that file's
    # context, so its packages are located at the top-level file pip is pointed at: an --index-url
    # there applies to everything it includes, even when the included file is itself named
    # requirements-*.txt (Codex on #29). A file no top-level file reaches (a cycle) is its own.
    reqs = sorted(p for p in files if re.fullmatch(r"requirements[^/]*\.txt", p.rsplit("/", 1)[-1]))
    reach = {r: requirements_includes(root, rev, r, files) for r in reqs}
    included = set().union(*reach.values()) if reach else set()
    context = {}
    for r in [r for r in reqs if r not in included]:
        for f in [r] + reach[r]:
            context.setdefault(f, set()).add(r)
    for r in reqs:
        if r not in context:
            for f in [r] + reach[r]:
                context.setdefault(f, set()).add(r)
    packages = {}

    def add(found, where):
        for key, registry in found.items():
            packages[key] = packages.get(key, False) or registry
            if locations is not None and registry:
                locations.setdefault(key, set()).update(where)

    already = {p for p in files if is_manifest(p)}
    for path in sorted(already):
        add(manifest_packages(path, file_at(root, rev, path) or ""), context.get(path, {path}))
    for path in sorted(included - already):
        add(manifest_packages("requirements.txt", file_at(root, rev, path) or ""), context.get(path, {path}))
    # A sibling workspace is linked, not fetched, but only when its version satisfies every range
    # declared for it; otherwise npm goes to the registry (Codex on #29).
    own = workspace_names(root, rev)
    spaces = root_workspaces(root, rev)
    ranges = {}
    for path in tracked(root, rev):
        if path.rsplit("/", 1)[-1] == "package.json" and own:
            # Only the root project and its declared workspaces link siblings; a standalone
            # project elsewhere fetches the name from the registry (Copilot on #29).
            member = path == "package.json" or _workspace_match(path.rsplit("/", 1)[0], spaces)
            for pkg, specs in npm_registry_specs(file_at(root, rev, path) or "").items():
                ranges.setdefault(("npm", pkg), []).extend(specs if member else [ALIAS_RANGE] * len(specs))
    return {key: registry for key, registry in packages.items()
            if key not in own or any(_semver_satisfies(own[key], r) is not True for r in ranges.get(key, []))}



PUBLIC_REGISTRY_HOSTS = {"registry.npmjs.org", "registry.yarnpkg.com", "pypi.org", "pypi.python.org",
                         "files.pythonhosted.org"}


def is_private_url(url):
    from urllib.parse import urlparse
    host = (urlparse(url.strip().strip("\"'")).hostname or "").lower()
    return bool(host) and host not in PUBLIC_REGISTRY_HOSTS


def private_registries(root):
    """Where this repository resolves through a registry other than the public one, as
    {(token, scope)}: token is "npm", "npm:@scope" or "pypi"; scope is the folder a config file
    governs ("dir/") or the one file it governs. A public 404 there proves nothing, so it's
    reported as unconfirmed (Codex on #29). Only a configured URL whose host isn't the public
    registry counts (Codex on #29), and only for the manifests that config applies to (Copilot on
    #29): a project .npmrc covers its own folder (the root one covers every workspace), a pyproject
    or uv.toml index covers its own folder, a requirements index-url covers that file."""
    import tomllib
    private = set()
    files = set(tracked(root, "HEAD"))
    spaces = root_workspaces(root, "HEAD")
    for path in sorted(files):
        name = path.rsplit("/", 1)[-1]
        folder = path[: -len(name)]
        if name == ".npmrc":
            # npm installs workspaces from the root and ignores a .npmrc inside a workspace
            # folder, so only the root's config applies there (Codex on #29).
            if folder and _workspace_match(folder.rstrip("/"), spaces):
                continue
            for line in (file_at(root, "HEAD", path) or "").splitlines():
                key, _, value = line.partition("=")
                key = key.strip()
                if key == "registry" and is_private_url(value):
                    private.add(("npm", folder))
                elif key.startswith("@") and key.endswith(":registry"):
                    # A scope pointed back at the public registry overrides a private default for
                    # that scope (npm picks the scoped registry first) (Codex on #29).
                    tag = "npm:" if is_private_url(value) else "npm-public:"
                    private.add((tag + key[: -len(":registry")], folder))
        elif name in ("pyproject.toml", "uv.toml"):
            try:
                data = tomllib.loads(file_at(root, "HEAD", path) or "")
            except tomllib.TOMLDecodeError:
                continue
            tool = data.get("tool", {}) if isinstance(data.get("tool"), dict) else {}
            entries = [data.get("index"), tool.get("uv", {}).get("index") if isinstance(tool.get("uv"), dict) else None,
                       tool.get("poetry", {}).get("source") if isinstance(tool.get("poetry"), dict) else None,
                       tool.get("pdm", {}).get("source") if isinstance(tool.get("pdm"), dict) else None]
            # An explicit index (uv `explicit = true`, Poetry `priority = "explicit"`) serves only
            # the packages assigned to it, so it exempts those packages, not the folder (Codex on #29).
            assigned = {}
            uv = tool.get("uv") if isinstance(tool.get("uv"), dict) else {}
            for pkg, src in (uv.get("sources") or {}).items() if isinstance(uv.get("sources"), dict) else []:
                for one in src if isinstance(src, list) else [src]:
                    # A marker limits the assignment to some platforms; elsewhere the package comes
                    # from PyPI, so it grants no exemption (Codex on #29).
                    if isinstance(one, dict) and isinstance(one.get("index"), str) and not one.get("marker"):
                        assigned.setdefault(one["index"], set()).add(pkg)
            poetry = tool.get("poetry") if isinstance(tool.get("poetry"), dict) else {}
            tables = [poetry.get("dependencies"), poetry.get("dev-dependencies")]
            tables += [g.get("dependencies") for g in (poetry.get("group") or {}).values() if isinstance(g, dict)] if isinstance(poetry.get("group"), dict) else []
            for table in tables:
                for pkg, spec in (table or {}).items() if isinstance(table, dict) else []:
                    for one in spec if isinstance(spec, list) else [spec]:
                        if isinstance(one, dict) and isinstance(one.get("source"), str):
                            assigned.setdefault(one["source"], set()).add(pkg)
            for group in entries:
                for entry in group if isinstance(group, list) else []:
                    if isinstance(entry, dict) and isinstance(entry.get("url"), str) and is_private_url(entry["url"]):
                        if entry.get("explicit") is True or entry.get("priority") == "explicit":
                            for pkg in assigned.get(entry.get("name"), ()):
                                private.add(("pypi:pkg:" + re.sub(r"[-_.]+", "-", pkg).lower(), folder))
                        else:
                            private.add(("pypi", folder))
        elif is_manifest(path) and name != "package.json":
            # pip applies an index option from any file in a -r chain to the whole run, so a
            # requirements file is private if it or anything it includes sets a private index
            # (Codex on #29).
            chain = [path] + (requirements_includes(root, "HEAD", path, files) if name.startswith("requirements") else [])
            for member in chain:
                for match in re.finditer(r"(?m)^\s*(?:--(?:extra-)?index-url|-i|(?:extra-)?index-url)\s*[=\s]\s*(\S+)",
                                         join_continuations(file_at(root, "HEAD", member) or "")):
                    if is_private_url(match.group(1)):
                        private.add(("pypi", path))
    return private


def join_continuations(text):
    """pip joins a line ending in a backslash with the next before parsing (Codex on #29)."""
    return re.sub(r"\\\r?\n", "", text)


def include_paths(text):
    """The files a requirements text includes with -r/--requirement. pip splits option lines like
    a shell, so a quoted path with spaces (-r "deps/dev requirements.in") is one argument (Codex on
    #29); the short option may be attached (-rdeps.in) and the long one may take "=" (--requirement=x)."""
    import shlex
    out = []
    for line in join_continuations(text).splitlines():
        m = re.match(r"\s*(?:-r|--requirement(?=[\s=]))\s*=?\s*(.*)", line)
        if not m or not m.group(1).strip():
            continue
        try:
            args = shlex.split(m.group(1), comments=True)
        except ValueError:
            args = m.group(1).split()
        if args:
            out.append(args[0])
    return out


def requirements_includes(root, rev, top, files):
    """Every tracked file reached from `top` through -r/--requirement includes, once each."""
    out, queue, seen = [], [top], {top}
    while queue:
        path = queue.pop()
        folder = path.rsplit("/", 1)[0] if "/" in path else ""
        for inc in include_paths(file_at(root, rev, path) or ""):
            target = posixpath.normpath(posixpath.join(folder, inc))
            if target in files and target not in seen:
                seen.add(target)
                out.append(target)
                queue.append(target)
    return out


def privately_resolved(token, manifests, private, spaces=()):
    """True when every manifest declaring the package is governed by a private config for token.
    The root .npmrc governs the root project and its declared workspaces, not a standalone
    project elsewhere in the tree (Copilot on #29)."""
    def covered(manifest):
        folder = manifest[: len(manifest) - len(manifest.rsplit("/", 1)[-1])]
        under_root = manifest == "package.json" or (folder and _workspace_match(folder.rstrip("/"), spaces))
        return any(t == token and (scope == manifest or scope == folder or (t.startswith("npm") and scope == "" and under_root))
                   for t, scope in private)
    return bool(manifests) and all(covered(m) for m in manifests)


def registry_status(url):
    """HTTP status of a registry lookup, or None when the registry couldn't be reached. Standard library only."""
    import urllib.error
    import urllib.request
    request = urllib.request.Request(url, headers={"User-Agent": "lydian-new-dependencies"})
    try:
        with urllib.request.urlopen(request, timeout=15) as response:
            return response.status
    except urllib.error.HTTPError as exc:
        return exc.code
    except (urllib.error.URLError, OSError, ValueError):
        return None


def registry_url(ecosystem, name):
    from urllib.parse import quote
    if ecosystem == "pypi":
        return f"https://pypi.org/pypi/{quote(name, safe='')}/json"
    return f"https://registry.npmjs.org/{quote(name, safe='@')}"


@warn_only_on_error
def new_dependencies(root, config, policy):
    """Fail a PR that adds a package without naming a decision, or adds one that doesn't exist.

    Survey issue #5 (about 20% of model-suggested packages don't exist; Spracklen et al.). Reads
    package.json, pyproject.toml and requirements*.txt at base and head, anywhere in the
    repository, and compares the packages each ecosystem declares directly: a version bump or a
    package moved between manifests isn't new. Each new registry package is looked up on PyPI or
    npm (the only network this kit makes); a 404 fails even with a decision id, and an unreachable
    registry is a warning, not a failure.
    """
    ctx, skipped = pull_request_context(policy)
    if skipped:
        return skipped
    before = repository_packages(root, ctx["base"])
    where = {}
    after = repository_packages(root, "HEAD", where)
    # New, or switched from a local source (file:, path, git) to the registry: either way a registry
    # package arrives (Codex security review on #29).
    added = sorted(key for key in after if key not in before or (after[key] and not before[key]))
    private = private_registries(root) if added else set()
    spaces = root_workspaces(root, "HEAD")
    findings, warnings = [], []
    for ecosystem, name in added:
        if not after[(ecosystem, name)]:
            continue
        status = registry_status(registry_url(ecosystem, name))
        scope = f"npm:{name.split('/')[0]}" if name.startswith("@") else None
        manifests = where.get((ecosystem, name), set())
        public_scope = scope and privately_resolved("npm-public:" + scope[len("npm:"):], manifests, private, spaces)
        if status == 404 and ((not public_scope and privately_resolved(ecosystem, manifests, private, spaces))
                              or (scope and privately_resolved(scope, manifests, private, spaces))
                              or (ecosystem == "pypi" and privately_resolved(f"pypi:pkg:{name}", manifests, private, spaces))):
            warnings.append(f"{ecosystem}:{name}: not on the public registry; this repository uses a private one, so unconfirmed")
        elif status == 404:
            findings.append(f"{ecosystem}:{name}: package does not exist (possibly invented)")
        elif status != 200:
            warnings.append(f"{ecosystem}:{name}: could not reach the registry to confirm it exists ({status})")
    decision = DECISION_ID.search(ctx["body"])
    if added and not decision:
        findings.insert(0, "new dependencies with no decision id in the PR body: "
                        + ", ".join(f"{e}:{n}" for e, n in added))
    invented = [f for f in findings if "possibly invented" in f]
    if invented and not ctx["warn_only"]:
        raise KitError("; ".join(findings))   # a decision id doesn't make a package exist
    result = guard_result(findings, ctx, decision and decision.group(0), len(added),
                          "name the decision that approved them (DEC-...) in the PR body, then push again")
    if warnings:
        result["warnings"] = result.get("warnings", []) + warnings
    return result


# --- offline-promise (HO-LYD-20261201-HRJ7; trust-boundaries row 31) ------------------------------
# A product that promises to stay offline declares its offline paths in the adapter; this static
# check fails when code there reaches for the network. It generalises the static half of Fathom's
# tests/test_offline.py. It reads files only (no repository code runs), and it can't see a call
# spelled indirectly (window["fe" + "tch"], getattr(mod, name)): it catches ordinary and accidental
# network use, not a determined adversary. A runtime denial harness, like Fathom's, is what does.

OFFLINE_PY_FORBIDDEN = ("socket", "socketserver", "http.client", "http.server", "urllib.request",
                        "urllib3", "requests", "httpx", "aiohttp", "websocket", "websockets", "ftplib",
                        "smtplib", "poplib", "imaplib", "nntplib", "telnetlib", "xmlrpc.client",
                        "xmlrpc.server", "grpc", "paramiko", "pycurl", "asyncio.open_connection",
                        "asyncio.start_server")
OFFLINE_JS_EXT = (".js", ".mjs", ".cjs", ".jsx", ".ts", ".mts", ".cts", ".tsx")
OFFLINE_MARKUP_EXT = (".html", ".htm", ".vue", ".svelte", ".svg")
OFFLINE_CSS_EXT = (".css", ".scss", ".less")
OFFLINE_JS_APIS = ("XMLHttpRequest", "WebSocket", "EventSource", "sendBeacon")
OFFLINE_KEYS = {"paths", "allow", "same_origin_fetch"}
# A Git LFS pointer, as git-lfs reads one: blank lines skipped, every other line "key value", one of
# them the oid. The shared checkout doesn't fetch LFS, so a covered file committed through LFS is
# only this pointer there, and its real object is never read (Codex security review on #33).
# Matched loosely (any case, any version URL) so a noncanonical pointer git-lfs still accepts fails too.
# A key is what git-lfs splits off at the first space: version, oid or size, or an extension, whose
# key need only start "ext-<digit>-<word character>"; the rest of it is never checked
# ("ext-0-foo_bar", Codex security review on #33, ac34cf0). Any other key, or a line git-lfs can't
# read (indented, or with no space), rules the file out, so code that quotes a pointer stays code.
# git-lfs first trims whitespace from the pointer's ends (bytes.TrimSpace), so whitespace before the
# version line is no indent (Codex security review on #33, e632ab8); str.lstrip trims a superset.
LFS_POINTER_LINE = re.compile(r"(?i)(?:(?:version|oid|size)|ext-[0-9]-[0-9a-z_][^ ]*) ")


def _lfs_pointer(text):
    lines = [line for line in text.lstrip().split("\n") if line.strip(" \t")]
    return (any(line.lower().startswith("oid sha256:") for line in lines)
            and all(LFS_POINTER_LINE.match(line) for line in lines))
# An absolute or protocol-relative URL: a scheme ("https:", "http:evil"), or two slashes either way.
NOT_RELATIVE = re.compile(r"^\s*(?:[A-Za-z][\w+.-]*:|[/\\]{2})")
URL_CONTROLS = re.compile(r"[\x00-\x1f\x7f]")
SAFE_PREFIX = re.compile(r"^(?:/[^/\\\s]|\.{1,2}/)")
# Two or more separators: a URL parser reads ///host as //host (Codex security review on #33).
# A special scheme takes any number of separators (http:/host and http:host resolve to
# http://host against another scheme's base; Codex security review on #33, bc44b3c).
# The scheme in any case (HTTPS://; Codex on #33, 9fb9707).
URL_HOST = r"(?:(?i:https?|wss?|ftp):[/\\]*|[/\\]{2,})([^/\\\"'`\s>?#)]+)"


# URL_HOST stops at ")", quotes and whitespace, which a URL parser keeps in userinfo
# (https://alice:secret)rest;more@evil.example; Codex on #33, 8094a5a and 0defa41), so the rest of
# the authority is read to where the URL itself must end: a "/", "?" or "#", or whatever closes the
# value it is written in. A backslash is an escape there, or in HTML a "/": read on, which can only
# mark a host as userinfo, never print a credential. Bounded, so each URL costs its neighbourhood.
_AUTHORITY_LIMIT = 4096
_AUTHORITY_REST = {
    close: re.compile(r"(?s)(?:[^/?#\\" + close + r"]|\\[^/?#]?){0,%d}" % _AUTHORITY_LIMIT)
    for close in ('"', "'", "`", r")\s", r">\s", "")}
# The same inside an escaped quote (\"https://x\" in a string that writes HTML), which an escaped one closes.
_AUTHORITY_REST_ESCAPED = {
    close: re.compile(r"(?s)(?:[^/?#\\" + close + r"]|\\(?!" + close + r")[^/?#]?){0,%d}" % _AUTHORITY_LIMIT)
    for close in "\"'`"}
_URL_LEAD = re.compile(r"(?i)(?:(?:https?|wss?|ftp):[/\\]*|[/\\]{2,})$")
# After a host's ":" comes a port, or a template's placeholder for one; anything else may be a password.
_HOST_AND_PORT = re.compile(r"(?:\[[^\]]*\])?[^:]*(?::(?:\d*(?!\w)|\$?\{|%[sd(]|<).*)?$", re.S)


# A character reference or a string escape left in an authority: it may spell the "@" that makes what
# precedes it a credential (alice:1234)&#64;host, alice:1234\x40host), so nothing is named. An escaped
# quote, line break, "." or "/" can't (Codex on #33, 3009ea8).
_STRING_ESCAPE = re.compile(r"%40|\\(?:[0-9A-Fa-fxu\\&]|\Z)")
_ENCODED = re.compile(r"&(?:#|\w)|" + _STRING_ESCAPE.pattern)
# Spellings of "@" in HTML and in a JS string.
_JS_AT = re.compile(r"\\(?:x40|u0040|u\{0*40\}|100)")
_AT_REFERENCE = re.compile(r"&(?:#0*64(?![0-9])|#[xX]0*40(?![0-9A-Fa-f])|commat;)")


def _lead(match, group):
    return re.match(r"[\w.:-]*", match.group(group)).group(0).lower()


def _authority_rest(match, group):
    """What follows a URL_HOST match up to the end of its authority, or None past the bound."""
    text, end = match.string, match.end(group)
    lead = _URL_LEAD.sub("", text[match.start():match.start(group)]).rstrip()
    if lead[-1:] in ('"', "'", "`"):
        pattern = (_AUTHORITY_REST_ESCAPED if lead[-2:-1] == "\\" else _AUTHORITY_REST)[lead[-1]]
    elif not lead.strip("\x00\x01\x02\x03\x04\x05\x06\x07\x08\x0e\x0f") and not match.start():
        pattern = _AUTHORITY_REST[""]   # the string is one URL: an attribute's value, a srcset candidate
    elif re.search(r"(?i)url\(", lead):
        pattern = _AUTHORITY_REST[r")\s"]
    else:
        pattern = _AUTHORITY_REST[r">\s"]   # an unquoted HTML value
    rest = pattern.match(text, end).group(0)
    return None if len(rest) >= _AUTHORITY_LIMIT else rest


def _authority(match, group, rest):
    """The authority as written, with the "#" of a character reference (&#64;) that rest stops at."""
    end = match.end(group) + len(rest)
    return match.group(group) + rest + ("#" if match.string[end:end + 1] == "#" else "")


def _url_finding(match, group=1, leads=None):
    """The finding for a URL_HOST match: the host (and port) only. Userinfo before the last "@"
    is a credential, and findings are printed to the Actions log and job summary, so it is dropped
    here, before reporting or matching an allow line (Copilot on #33, c6c400b). When an "@" follows
    the match in the same authority, the matched text may be part of a credential: only what
    follows the last "@" is named, marked "userinfo@", so it can't match a plain host's allow
    line (fails closed) and prints nothing before the "@". When the authority's end is out of
    reach, what follows its ":" is no port, or an encoded character is left in it, nothing of it
    is named. leads, a set, then takes how such an authority begins, for _without_credentials."""
    host, mark = match.group(group).rpartition("@")[2], ""
    rest = _authority_rest(match, group)
    if rest is not None and "@" in rest:
        host, mark = re.match(r"[^/\\\"'`\s>?#)]*", rest.rpartition("@")[2]).group(0), "userinfo@"
    encoded = rest is not None and _ENCODED.search(_authority(match, group, rest).rpartition("@")[2])
    if leads is not None and (encoded or mark or "@" in match.group(group)):
        leads.add(_lead(match, group))
    if rest is None or encoded or not _HOST_AND_PORT.match(host):
        return "absolute-url userinfo@(unreadable)"
    return f"absolute-url {mark}{host.lower()}"


def _without_credentials(found, leads):
    """found, with any plain host that is how a credential begins renamed. One text is read decoded
    several ways, and a reading that doesn't apply to it can drop the "@" or end the value early
    (alice:1234\\40 host as JS), so what one reading marks, no other may print."""
    # Looked up in sorted order, not compared pairwise: a page can hold thousands of each (Codex on
    # #33, f45114b). What starts with a string sorts right after it; and with every lead that
    # continues a shorter one dropped, a lead the host continues can only be the one sorted before it.
    leads = sorted(lead for lead in leads if lead)
    shortest = []
    for lead in leads:
        if not shortest or not lead.startswith(shortest[-1]):
            shortest.append(lead)
    def safe(what):
        host = what.partition("absolute-url ")[2]
        if not host or host.startswith("userinfo@"):
            return what
        longer, shorter = bisect.bisect_left(leads, host), bisect.bisect_right(shortest, host)
        if (longer < len(leads) and leads[longer].startswith(host)
                or shorter and host.startswith(shortest[shorter - 1])):
            return "absolute-url userinfo@(unreadable)"
        return what
    return [safe(what) for what in found] if leads else found


# srcset is read by _srcset_urls alone: whitespace there separates a URL from its descriptor, so the
# tab-dropping views here would join them into a host that doesn't exist (Codex on #33, e2f5acd).
# A framework binding may wrap the value in braces or a second quote (JSX src={'https://x'}, Svelte
# src={"https://x"}, Vue :src="'https://x'"; fresh-context review, HO-LYD-20261202-4P34).
# Parentheses and comments are no-op JS around a literal (src={('https://x')}, :src="('https://x')",
# x.src = /* c */ 'https://x'; Codex security review on #33, 0eee51f): that branch needs a quote, so an
# unquoted HTML value starting "(" stays a relative path. The gap may only come before a quote: after
# the last one is the value itself, so href="(https://x)" stays relative (Codex on #33, 058dca3).
# JS trivia: whitespace and comments, which may sit wherever whitespace may (new/* c */Worker(url),
# s.src /* c */ = url; Codex security review on #33, 2c10866). Each character matches one way only.
_TRIVIA = r"(?:\s|/\*[^*]*\*+(?:[^/*][^*]*\*+)*/|//[^\n\r\u2028\u2029]*[\n\r\u2028\u2029])*"
_LITERAL_GAP = r"(?:\s|\(|/\*[^*]*\*+(?:[^/*][^*]*\*+)*/|//[^\n\r\u2028\u2029]*[\n\r\u2028\u2029])*"
ABSOLUTE_ATTR = re.compile(r"(?i)\b(?:src|href|action|formaction|poster|data|background|cite|manifest)"
                           + _TRIVIA + r"=(?:\s*(?:\{\s*)?(?:\\?[\"'`]\s*){0,2}|" + _LITERAL_GAP + r"(?:\{" + _LITERAL_GAP
                           + r")?(?:\\?[\"'`]" + _LITERAL_GAP + r")?\\?[\"'`]\s*)" + URL_HOST)
# DOM calls that load a literal URL they are given: setAttribute("src", ...), a src or href property
# in an object literal, new Audio/Image/Worker(...) and importScripts(...) (fresh-context review,
# HO-LYD-20261202-4P34). A quoted key is the same property, and a global receiver (self.importScripts,
# new window.Worker) the same function (Codex security review on #33, 515de2d).
_GLOBAL_RECEIVER = r"(?:(?:window|self|globalThis)" + _TRIVIA + r"\??\." + _TRIVIA + r")*"
# setAttributeNS(ns, name, url) sets the same attribute, and an SVG <image> loads xlink:href set
# through the XLink namespace: the namespace is null, a string or a name, and the name may be
# qualified (Codex security review on #33, 121c3df).
# Each argument may sit inside parentheses and comments (setAttributeNS(null /* d */, 'href', url),
# setAttribute(('src'), url); Codex security review on #33, 4a9cc06): before it the literal gap,
# after it the closing gap, each alternative matching one way only.
_CLOSE_GAP = r"(?:\s|\)|/\*[^*]*\*+(?:[^/*][^*]*\*+)*/|//[^\n\r  ]*[\n\r  ])*"
_SET_ATTRIBUTE = (r"\bsetAttribute(?:NS" + _TRIVIA + r"\(" + _LITERAL_GAP + r"(?:[\"'`][^\"'`\n]*[\"'`]|[\w$.]+)" + _CLOSE_GAP
                  + r"," + _LITERAL_GAP + r"[\"'`](?:[A-Za-z][\w.-]*:)?|" + _TRIVIA + r"\(" + _LITERAL_GAP + r"[\"'`])")
ABSOLUTE_LOADER = re.compile(r"(?:" + _SET_ATTRIBUTE + r"(?:src|href|action|formaction|poster|data|background|manifest)"
                             r"[\"'`]" + _CLOSE_GAP + r",|(?:(?<![\w$])(?:src|href)|\"(?:src|href)\"|'(?:src|href)'|`(?:src|href)`)" + _TRIVIA + r":|"
                             r"\bnew(?![\w$])" + _TRIVIA + _GLOBAL_RECEIVER + r"(?:Audio|Image|Worker|SharedWorker)" + _TRIVIA + r"\(|"
                             r"(?<![\w$.])" + _GLOBAL_RECEIVER + r"importScripts" + _TRIVIA + r"\()" + _LITERAL_GAP + r"[\"'`]\s*" + URL_HOST)
# Quoted, or unquoted up to whitespace or ">" (an encoded space stays inside the raw value;
# Codex security review on #33, c2b0d8f).
# Each quote closes only itself: an apostrophe can sit inside a double-quoted value (Codex
# security review on #33, bc44b3c).
SRCSET = re.compile(r"(?i)\b(?:image)?srcset\s*=\s*(?:\\?\"([^\"]*)\"|\\?'([^']*)'|([^\t\n\f\r \"'>]+))")
# A link's ping attribute lists URLs that are POSTed to when it is followed (Codex on #33, 7caa9dc).
PING = re.compile(r"(?i)(?<![\w-])ping\s*=\s*(?:\\?\"([^\"]*)\"|\\?'([^']*)'|([^\t\n\f\r \"'>]+))")
# url( needs a left boundary, and new URL(...) only parses a URL (isValidUrl('https://x'),
# new URL(...); fresh-context review, HO-LYD-20261202-4P34).
# Comments may sit before a quoted URL, after @import or inside url( (Copilot on #33, c6c400b);
# the comment pattern is unambiguous, so it can't backtrack.
CSS_GAP = r"(?:\s|/\*[^*]*\*+(?:[^/*][^*]*\*+)*/)*"
ABSOLUTE_CSS = re.compile(r"(?i)(?:(?<![\w$-])(?<!new\s)url\((?:" + CSS_GAP + r"[\"'])?\s*|@import" + CSS_GAP
                          + r"(?:url\((?:" + CSS_GAP + r"[\"'])?\s*|[\"']\s*)?)" + URL_HOST)
# Whitespace and comments between the keyword and the string, written so no character can be
# matched two ways (CodeQL flagged exponential backtracking in /\*.*?\*/ repeated): one whitespace
# character, an unrolled /* */ comment, or a // comment to its line terminator; then an optional "(" with
# the same again.
_GAP = r"(?:\s|/\*[^*]*\*+(?:[^/*][^*]*\*+)*/|//[^\n\r\u2028\u2029]*[\n\r\u2028\u2029])*"
IMPORT_GAP = _GAP + r"(?:\(" + _GAP + r")?"
# No space needed before the string, and comments may sit between (import"https://x",
# from/**/"https://x"; Codex security review on #33, 23ed2ee).
ABSOLUTE_IMPORT = re.compile(r"(?s)(?<![\w.$])(?:import|from)" + IMPORT_GAP + r"[\"'`]\s*" + URL_HOST)
# image-set() candidates may be bare strings, each a URL (Codex security review on #33).
IMAGE_SET = re.compile(r"(?i)image-set\(")


# A data: module specifier (import "data:text/javascript,fetch(u)"; Codex security review on #33,
# 18bcd39): Node and browsers decode it and run the payload as a module, so it is read by
# _data_imports. Group 1 is the opening quote.
DATA_IMPORT = re.compile(r"(?s)(?<![\w.$])(?:import|from)" + IMPORT_GAP + r"([\"'`])\s*(?i:data:)")
ESCAPED_IMPORT = re.compile(r"(?s)(?<![\w.$])(?:import|from)" + IMPORT_GAP +
                            r"(?:\"[^\"\n]*\\|'[^'\n]*\\|`[^`]*\\)")


def _balanced_body(text, start, open_="(", close=")"):
    """The text from start up to the ")" that closes the "(" just before it, skipping quoted
    strings, /* */ comments and nested parentheses (image-set("a(1).png" 1x, type("x") ...);
    Codex on #33)."""
    depth, i, quote = 1, start, None
    while i < len(text):
        c = text[i]
        if not quote and text.startswith("/*", i):
            end = text.find("*/", i + 2)
            if end < 0:
                return text[start:]
            i = end + 2
            continue
        if quote:
            if c == "\\":
                i += 1
            elif c == quote:
                quote = None
        elif c in "\"'`":
            quote = c
        elif c == open_:
            depth += 1
        elif c == close:
            depth -= 1
            if not depth:
                return text[start:i]
        i += 1
    return text[start:]
GO_CLIENT = ("Get", "Head", "Post", "PostForm", "NewRequest", "NewRequestWithContext", "Client",
             "DefaultClient", "DefaultTransport", "Transport")
# LookupPort parses a port without a resolver, so it isn't here (Codex on #33, 515de2d); a
# Resolver's lookups are, through net.Resolver or net.DefaultResolver (Codex security review on #33,
# 515de2d), except DefaultResolver.LookupPort.
GO_NET = ("Dial", "DialTimeout", "DialTCP", "DialUDP", "DialIP", "Dialer", "LookupHost", "LookupIP", "LookupAddr",
          "LookupCNAME", "LookupMX", "LookupNS", "LookupTXT", "LookupSRV", "Resolver",
          "DefaultResolver")
# crypto/tls and net/smtp clients (fresh-context review, HO-LYD-20261202-4P34); tls.Config alone
# makes no connection.
GO_TLS = ("Dial", "DialWithDialer", "Dialer")
GO_SMTP = ("Dial", "SendMail")
# Protocol-style asyncio reaches the network through the event loop (loop.create_connection(...)).
OFFLINE_PY_LOOP = ("create_connection", "create_server", "create_datagram_endpoint", "create_unix_connection",
                   "sock_connect", "start_tls", "getaddrinfo", "getnameinfo")
OFFLINE_PY_LOOP_GETTERS = ("get_event_loop", "get_running_loop", "new_event_loop")


def _offline_python(text):
    try:
        tree = ast.parse(text)
    except (SyntaxError, ValueError):
        return ["can't parse (fails closed)"]
    names = []
    # Local names bound by imports, so an alias resolves to its module (import asyncio as aio;
    # aio.open_connection(...); Codex on #33, f69169a). Each name keeps all its bindings.
    bound = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for a in node.names:
                bound.setdefault(a.asname or a.name.split(".")[0], set()).add(a.name if a.asname else a.name.split(".")[0])
        elif isinstance(node, ast.ImportFrom) and not node.level and node.module:
            for a in node.names:
                bound.setdefault(a.asname or a.name, set()).add(f"{node.module}.{a.name}")
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            names += [a.name for a in node.names]
        elif isinstance(node, ast.ImportFrom) and not node.level and node.module:
            names += [node.module] + [f"{node.module}.{a.name}" for a in node.names]
            if any(a.name == "*" for a in node.names):
                # A star import binds the module's members, forbidden ones included (from asyncio
                # import * brings open_connection; Codex on #33, 6a204bf): count them all.
                names += [f for f in OFFLINE_PY_FORBIDDEN if f.startswith(node.module + ".")]
        elif isinstance(node, ast.Call) and isinstance(first := (node.args[0] if node.args else next(
                (k.value for k in node.keywords if k.arg == "name"), None)), ast.Constant) \
                and isinstance(first.value, str):
            func = node.func
            called = func.id if isinstance(func, ast.Name) else func.attr if isinstance(func, ast.Attribute) else ""
            # Through any alias too (from importlib import import_module as im; Codex security review
            # on #33, f8ed6d4).
            targets = bound.get(func.id, set()) if isinstance(func, ast.Name) else set()
            if called in ("__import__", "import_module") or targets & {"importlib.import_module", "builtins.__import__"}:
                # The name= keyword too (Codex on #33, 5fb9fdd).
                names.append(first.value)
        elif isinstance(node, ast.Attribute):
            parts, cur = [], node
            while isinstance(cur, ast.Attribute):
                parts.append(cur.attr)
                cur = cur.value
            if isinstance(cur, ast.Name):
                # Every binding the name has anywhere in the file, not the last one: scopes can
                # rebind it (Codex security review on #33, 484435f).
                for root in bound.get(cur.id, set()) | {cur.id}:
                    dotted = ".".join([root] + parts[::-1])
                    # Only dotted forbidden names (urllib.request, asyncio.open_connection): a bare
                    # attribute named "socket" on some object is not the module.
                    names += [f for f in OFFLINE_PY_FORBIDDEN if "." in f and (dotted == f or dotted.startswith(f + "."))]
    found = []
    for name in names:
        for f in OFFLINE_PY_FORBIDDEN:
            if (name == f or name.startswith(f + ".")) and f not in found:
                found.append(f)
    # Only in a file that imports asyncio (fresh-context review, HO-LYD-20261202-4P34), and only on
    # a receiver that is an event loop: a loop getter's result, a name or attribute assigned one
    # anywhere in the file, or one named like a loop (loop, self._loop, event_loop). A pool's own
    # create_connection passes even when the file uses asyncio for other work (Codex on #33, 515de2d).
    if any(n == "asyncio" or n.startswith("asyncio.") for n in names):
        def last_name(expr):
            return expr.id if isinstance(expr, ast.Name) else expr.attr if isinstance(expr, ast.Attribute) else None

        def is_getter(expr):
            # Through an import alias too (from asyncio import get_running_loop as current; Codex
            # on #33, 7a4b61a).
            if not isinstance(expr, ast.Call):
                return False
            name = last_name(expr.func)
            spelled = {name} | ({b.rsplit(".", 1)[-1] for b in bound.get(name, set())}
                                if isinstance(expr.func, ast.Name) else set())
            return bool(spelled & set(OFFLINE_PY_LOOP_GETTERS))
        loops = set()
        for node in ast.walk(tree):
            if isinstance(node, (ast.Assign, ast.AnnAssign, ast.NamedExpr)) and node.value is not None \
                    and is_getter(node.value):
                targets = node.targets if isinstance(node, ast.Assign) else [node.target]
                loops.update(n for n in map(last_name, targets) if n)
        for node in ast.walk(tree):
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) \
                    and node.func.attr in OFFLINE_PY_LOOP and f"asyncio loop.{node.func.attr}" not in found:
                receiver = node.func.value
                name = last_name(receiver)
                if is_getter(receiver) or name in loops or (name and re.search(r"(?i)loop$", name)):
                    found.append(f"asyncio loop.{node.func.attr}")
    return found


LITERAL_AT = re.compile(r"(['\"])((?:\\.|(?!\1)[^\\\n])*)\1|`((?:\\.|[^\\`])*)`")


def _literal_values(text):
    """Every quoted run in the raw text, from every quote character (overlapping), by the digest
    code_only puts in its place. A misread earlier quote can't hide the real literal: it is among
    the candidates too."""
    by_digest = {}
    # A quote after an odd run of backslashes is escaped wherever it stands, so it opens no literal:
    # from each of a run of \' the scan would otherwise go on to the line's end, quadratic in the
    # line (Codex security review on #33, 3e137f6).
    for q in re.finditer(r"['\"`]", text):
        k = q.start()
        while k and text[k - 1] == "\\":
            k -= 1
        if (q.start() - k) % 2:
            continue
        m = LITERAL_AT.match(text, q.start())
        if not m:
            continue
        value = m.group(2) if m.group(1) else m.group(3)
        value = re.sub(r"\\(['\"`])", r"\1", value)
        by_digest.setdefault(zlib.crc32(value.encode("utf-8", "replace")), set()).add(value)
    return by_digest


def _html_unescape(text):
    """html.unescape, except that a reference to a C0 control keeps the control, as a browser does
    (Python drops it, which would join "ht&#1;tps" into "https"; Codex on #33, fa8349a)."""
    def keep(m):
        value = int(m.group(1), 10) if m.group(1) else int(m.group(2), 16)
        # Not &#0;: HTML turns it into U+FFFD, which html.unescape already does (Codex on #33).
        return chr(value) if 0 < value < 0x20 or value == 0x7f else m.group(0)
    return html.unescape(re.sub(r"&#([0-9]+);?|&#[xX]([0-9A-Fa-f]+);?", keep, text))


def _css_unescape(text):
    # A backslash before a line break is a string continuation: both go (Codex on #33, e2f5acd).
    return re.sub(r"\\(?:\r\n|[\n\r\f])|\\([0-9A-Fa-f]{1,6})[ \t\n\r\f]?|\\(.)",
                  lambda m: chr(min(int(m.group(1), 16), 0x10FFFF) or 0xFFFD) if m.group(1)
                  else m.group(2) if m.group(2) is not None else "", text)


ENCODED_QUOTE = re.compile(r"&(?:quot;?|apos;|#0*3[49](?![0-9]);?|#[xX]0*2[27](?![0-9A-Fa-f]);?)")
CSS_ESCAPED_QUOTE = re.compile(r"\\(?:[\"']|0{0,4}2[27](?![0-9A-Fa-f])\s?)")


def _absolute_urls(text, depth=0, budget=None):
    # The raw spelling, and the text as an HTML parser and a CSS tokenizer would decode it
    # (https&#58;// and https\3a //; Codex security review on #33).
    # Decoders compose (an inline style is HTML-decoded, then CSS-decoded), and a URL parser drops
    # tabs and line breaks (h&#9;ttps://; Codex on #33, b25e067).
    decoded = _html_unescape(text)
    # An encoded tab or line break sits inside the value (an unquoted one too), never between
    # attributes: drop it before decoding (<img src=h&#9;ttps://x>; Codex on #33, 4a2ff12).
    # Whole references only: a numeric one with all its digits, a named one with its exact case and
    # its ";" (&Tab without ";" stays text; &#100; isn't &#10; — Codex on #33, 40a7697).
    def control(m):
        value = int(m.group(1), 10) if m.group(1) else int(m.group(2), 16) if m.group(2) else None
        return "" if value in (9, 10, 13) or m.group(3) else m.group(0)
    quiet = _html_unescape(re.sub(r"&#([0-9]+);?|&#[xX]([0-9A-Fa-f]+);?|&(Tab|NewLine);", control, text))
    views = (text, decoded, quiet, _css_unescape(text), _css_unescape(decoded), _css_unescape(quiet))
    # A URL parser strips C0 controls and spaces only at a value's edges (\x01https:// is external;
    # Codex security review on #33, f8ed6d4), not inside it (ht\x01tps:// is a relative path; Codex
    # on #33, fa8349a): drop them only right after "=", a quote or "url(".
    views += tuple(re.sub(r"((?:=|url\()\s*\\?[\"'`]?)[\x00-\x20\x7f]+", r"\1", v) for v in views)
    found, leads = [], set()
    # Only inside quoted values: unquoted ones end at whitespace, which must stay a delimiter
    # (<img src=https://x\nalt=y>; Codex on #33, fedda3a).
    def squeeze(v):
        return re.sub(r"\"[^\"]*\"|'[^']*'", lambda m: re.sub(r"[\t\n\r]", "", m.group(0)), v)
    # CSS url() and image-set() values are read only from the CSS-decoded views, and HTML
    # attributes and JS imports only from the others: a browser decodes CSS escapes before it parses
    # a url() (cdn\.example.com is cdn.example.com), but not in an attribute, where "\" is a path
    # separator (Codex on #33, 86590fe).
    # The same text can be both (no escapes), so each view keeps the reading(s) it came from.
    # views is the six decodings, then the same six edge-stripped: the last three of each six are CSS.
    # The views not HTML-decoded (raw, and raw then CSS-decoded: every third) drop a host holding
    # "&": the decoded views read that same value with its references resolved, so the raw spelling
    # would only add a fragment like "cdn&" from cdn&#46;example.com (Codex on #33, 7380a44).
    # A host that stops at a tab or line break is only kept from the views where that break can
    # be a real end: the squeezed raw and quiet views (an unquoted value ends at a literal one).
    # Elsewhere the squeezed or quiet view reads the same value whole (cdn.&#9;example.com is
    # cdn.example.com), so the stub would be a host that doesn't exist (Codex on #33, 6a204bf).
    kinds = [(v, i % 6 >= 3, i % 3 == 0, i % 3 == 1) for i, v in enumerate(views)]
    for view, css, raw, split in dict.fromkeys([(v, css, raw, True) for v, css, raw, _ in kinds]
                                               + [(squeeze(v), css, raw, d) for v, css, raw, d in kinds]):
        found += _absolute_urls_raw(view, css, split, raw, leads)
    # A decoded &quot; looks like the end of a value it sits inside (src="https://alice:1&quot;@host"),
    # so credentials are read again with encoded quotes standing for themselves. Only those are kept:
    # in url(&quot;https://host&quot;) the quote is a real end.
    # A CSS-escaped quote (url('https://alice:1\\'@host')) is the same.
    held = _html_unescape(ENCODED_QUOTE.sub("\ue000", text))
    for view, css in ((held, False), (_css_unescape(CSS_ESCAPED_QUOTE.sub("\ue000", held)), True)):
        if "\ue000" in view:
            found += [f for f in _absolute_urls_raw(view, css, leads=leads) if "userinfo@" in f]
    # A JS escape in a module specifier ('\x68ttps://...') has no ordinary use: fail closed rather
    # than decode JS strings here (Codex on #33, ae93ceb).
    found += ["escaped module specifier" for _ in ESCAPED_IMPORT.finditer(text)]
    # A data: stylesheet's scheme can be spelled with an HTML reference or a CSS escape
    # (d&#97;ta:, d\61 ta:), which the parser decodes before loading it (Codex on #33, 105f776):
    # its reader takes those decoded views too, with one shared budget.
    sheets = _data_stylesheets(dict.fromkeys((text, decoded, views[3], views[4])), depth, budget, raw=text)
    # CSS inside a JS string (innerHTML = '<p style="background:url(https://alice:1\\x40host)">'): its
    # CSS reading drops the backslash, so the "@" is looked for in the spelling JS would decode.
    for m in ABSOLUTE_CSS.finditer(text):
        if _JS_AT.search(m.group(1) + (_authority_rest(m, 1) or "")):
            leads.add(_lead(m, 1))
    return _without_credentials(found, leads) + _srcset_urls(text) + _ping_urls(text) + sheets


DATA_STYLESHEET = re.compile(r"(?i)data:(?:text/css)?(?:;[^,\"'()\s>]*)?,")
DATA_STYLESHEET_END = re.compile(r"[ \t\n\f\r>]")
# All the data: stylesheet text one file's read may decode, every level together (Codex security
# review on #33, 105f776): past it the read fails closed.
DATA_STYLESHEET_CAP = 1 << 20
DATA_STYLESHEET_OVERFLOW = "data: stylesheets too large to read (fails closed)"


# A value's bounds as the parser sees them, in the raw text: an attribute value or a CSS string or
# url() after "=", "(" or "@import", quoted or unquoted. Group 1 or 2 is quoted, 3 unquoted.
RAW_VALUE = re.compile(r"(?i)(?:=|\(|@import)[ \t\n\f\r]*(?:\"([^\"]*)\"|'([^']*)'|([^ \t\n\f\r\"'>()]+))")
# The same as a CSS string, where a backslash escapes the next character: url("a\"b") is one value
# (Codex on #33, 058dca3). Both readings are taken: in an HTML attribute "\" escapes nothing.
RAW_CSS_VALUE = re.compile(r"(?i)(?:=|\(|@import)[ \t\n\f\r]*(?:\"((?>(?:[^\"\\]|\\[\s\S])*))\"|'((?>(?:[^'\\]|\\[\s\S])*))')")


def _data_stylesheets(texts, depth=0, budget=None, raw=None):
    """Findings in the stylesheets that data:text/css URLs hold (<link rel="stylesheet"
    href="data:text/css,...">, @import url("data:text/css,...")): the browser decodes the URL and
    loads the sheet, so its own url()s and @imports are fetched (Codex security review on #33,
    49132c7). A URL with no type ("data:,") counts too, as a quirks-mode page loads it. Read in
    any context, from each of texts (the raw text and its HTML- and CSS-decoded views, so an
    encoded scheme counts; 105f776): a value runs to its closing quote, to ")" in an unquoted
    url(), else to whitespace or ">". Each value is decoded as written and HTML-decoded, and read
    with _absolute_urls, three levels deep at most; deeper, or a body that can't be decoded,
    fails closed. Other data: types are left to their own readers.
    Bounded (Codex security review on #33, 105f776): a match inside a value already taken is part
    of that value's body, read one level down, so it isn't taken again; the character before a
    match is found without copying the text before it; a value or a decoded reading already read
    is skipped; and all the readings of one file share DATA_STYLESHEET_CAP characters, past which
    the read fails closed."""
    budget = {"left": DATA_STYLESHEET_CAP, "seen": set()} if budget is None else budget
    found = []

    def read(value):
        # False once the budget is spent (the overflow finding is then in found).
        nonlocal found
        if ("value", value) in budget["seen"]:
            return True
        budget["seen"].add(("value", value))
        for html_decoded in (False, True):
            doc = _data_url_document(value, {"text/css", ""}, html=html_decoded)
            if doc is None:
                continue
            if isinstance(doc, tuple):
                found.append(doc[0])
            elif depth >= 3:
                found.append("data: stylesheet nested too deeply to read (fails closed)")
            else:
                for reading in doc:
                    if reading in budget["seen"]:
                        continue
                    budget["seen"].add(reading)
                    budget["left"] -= len(reading)
                    if budget["left"] < 0:
                        found.append(DATA_STYLESHEET_OVERFLOW)
                        return False
                    found += _absolute_urls(reading, depth + 1, budget)
        return True

    # An encoded quote (&quot;, \22) inside a value is part of it once decoded, not its end
    # (Codex security review on #33, 0eee51f): bounds come from the raw text, then the whole
    # value is decoded, so the decoded views below can't cut it short.
    for m in [m for pattern in (RAW_VALUE, RAW_CSS_VALUE) for m in pattern.finditer(raw or "")]:
        body = next(g for g in m.groups() if g is not None)
        html = _html_unescape(body)
        for decoded_value in dict.fromkeys((html, _css_unescape(body), _css_unescape(html))):
            # Undecoded, the raw text's own reading below already has it.
            start = DATA_STYLESHEET.search(decoded_value) if decoded_value != body else None
            if start and not read(decoded_value[start.start():]):
                return list(dict.fromkeys(found))
    for text in ([texts] if isinstance(texts, str) else texts):
        taken = 0
        for m in DATA_STYLESHEET.finditer(text):
            if m.start() < taken:
                continue
            i = m.start() - 1
            while i >= 0 and text[i] in " \t\n\f\r":
                i -= 1
            before = text[i] if i >= 0 else ""
            if before in ("\"", "'"):
                end = text.find(before, m.end())
            elif before == "(":
                # In an unquoted url(), "\)" is data, not the end (Codex security review on #33,
                # 3e137f6): the first unescaped ")" ends it.
                stop = re.compile(r"(?:\\[\s\S]|[^\\)])*").match(text, m.end())
                end = stop.end() if stop.end() < len(text) else -1
            else:
                stop = DATA_STYLESHEET_END.search(text, m.end())
                end = stop.start() if stop else len(text)
            end = end if end >= 0 else len(text)
            taken = end
            if not read(text[m.start():end]):
                return list(dict.fromkeys(found))
    return list(dict.fromkeys(found))


def _absolute_urls_raw(text, css, drop_split=False, undecoded=False, leads=None):
    def keep(m, within):
        if drop_split and within[m.end(1):m.end(1) + 1] in ("\t", "\n", "\r"):
            return False
        # In a view not HTML-decoded, an authority holding "&" anywhere, not only in the part that
        # would be named, is left to the decoded views. One whose reference is an "@" is kept, to be
        # reported as unreadable (alice:1234)&#64;host; Codex on #33, 3009ea8).
        if not undecoded:
            return True
        authority = m.group(1) + (_authority_rest(m, 1) or "")
        end = m.start(1) + len(authority)
        if "&" not in authority or _AT_REFERENCE.search(authority + within[end:end + 12]):
            return True
        if leads is not None and ("@" in authority or _STRING_ESCAPE.search(authority)):
            leads.add(_lead(m, 1))
        return False
    if css:
        # An @namespace URI is a name, never fetched (@namespace svg url(http://www.w3.org/2000/svg);
        # fresh-context review, HO-LYD-20261202-4P34). Blanked to the same length, so offsets hold.
        text = re.sub(r"(?i)@namespace\b[^;{}]*;", lambda m: re.sub(r"[^\n]", " ", m.group(0)), text)
    found = [_url_finding(m, leads=leads)
             for pattern in ((ABSOLUTE_CSS,) if css else (ABSOLUTE_ATTR, ABSOLUTE_IMPORT, ABSOLUTE_LOADER))
             for m in pattern.finditer(text) if keep(m, text)]
    for m in IMAGE_SET.finditer(text if css else ""):
        body = _balanced_body(text, m.end())
        found += [_url_finding(h, leads=leads)
                  for h in re.finditer(r"[\"']\s*" + URL_HOST, body) if keep(h, body)]
    return found


def _srcset_urls(text):
    # srcset lists several candidates; any of them can load (Codex on #33). Each value is taken
    # from the raw markup and HTML-decoded exactly once, so &#44; separates and &#32; doesn't end
    # it (cbeff81), and &amp;sol; stays the text "&sol;" rather than "/" (aa4c16c). Whitespace,
    # tabs and line breaks included, ends a candidate's URL: it is kept, so the host stops there
    # (Codex on #33, e2f5acd).
    found = []
    for m in SRCSET.finditer(text):
        raw = next(g for g in m.groups() if g is not None)
        value = _html_unescape(raw)
        for candidate in _srcset_candidates(value):
            # A URL parser drops leading C0 controls and spaces from each candidate (Codex security
            # review on #33, 1430e3c).
            host = re.match(r"[\x00-\x20]*" + URL_HOST, candidate)
            if host:
                found.append(_url_finding(host))
    return found


def _srcset_candidates(value):
    """Each candidate URL in a srcset value, as HTML's srcset parser reads it: whitespace and commas
    are skipped, the URL runs to ASCII whitespace, and commas ending it are dropped; otherwise the
    descriptors run to the next comma outside parentheses. A comma inside a URL stays part of it
    (/preview?labels=small,//large.png 2x is one relative URL; Copilot on #33, c6c400b)."""
    space, i, n, urls = " \t\n\f\r", 0, len(value), []
    while i < n:
        while i < n and (value[i] in space or value[i] == ","):
            i += 1
        start = i
        while i < n and value[i] not in space:
            i += 1
        url = value[start:i]
        if not url:
            break
        if url.endswith(","):
            urls.append(url.rstrip(","))
            continue
        urls.append(url)
        depth = 0
        while i < n and not (value[i] == "," and depth == 0):
            depth += value[i] == "("
            depth -= value[i] == ")" and depth > 0
            i += 1
    return urls


def _ping_urls(text):
    """The absolute targets of every ping attribute: the value is decoded once and split on ASCII
    whitespace (tabs and line breaks included), and each token read as the URL parser reads it,
    edge spaces and controls stripped. Reported like any absolute URL."""
    found = []
    for m in PING.finditer(text):
        raw = next(g for g in m.groups() if g is not None)
        for token in _html_unescape(raw).split():
            host = re.match(URL_HOST, token.strip(URL_STRIP))
            if host:
                found.append(_url_finding(host))
    return found


def _replaces_value(code, i, brackets=None):
    """Whether the rest of a fetch's first argument, from i (just after "'/api/' +") to its top-level
    "," or ")", holds an operator that can hand fetch some other value than the prefixed string:
    a ternary, &&, || or ?? ('/api/' + r ? 'https://x' : y; Codex on #33, 86590fe). Inside
    brackets they only build the appended part, so only the top level counts. Strings are already
    digests, so their contents can't forge one. A bracketed group is skipped whole through
    brackets (_bracket_closes(code), built once per file), so nested calls don't rescan each
    other's arguments (Codex security review on #33, d3beeb7); one left open runs to the end,
    as the count did."""
    if brackets is None:
        brackets = _bracket_closes(code)
    n = len(code)
    while i < n:
        c = code[i]
        if c in "([{":
            close = brackets.get(i)
            if close is None:
                return True
            i = close + 1
            continue
        if c in ")]}" or c == ",":
            return False
        if code.startswith("&&", i) or code.startswith("||", i) \
                or (c == "?" and not OPTIONAL_CHAIN.match(code, i)):
            return True
        i += 1
    return True


def _paren_closes(text):
    """Every "(" in text mapped to the index of its ")", in one pass, skipping what _balanced_body
    skips: quoted strings and /* */ comments. A "(" this pass reads as code starts _balanced_body
    in the same state, so both find the same ")". One left open, or inside a quote or comment, is
    absent, and an absent one is never a method definition, which can only flag, never hide. Codex security review on #33 (d3beeb7): rescanning to the ")" at every reference
    made nested "fetch ? (0, fetch ? (...)) : v" quadratic."""
    closes, stack, i, quote, n = {}, [], 0, None, len(text)
    while i < n:
        c = text[i]
        if quote:
            if c == "\\":
                i += 1
            elif c == quote:
                quote = None
        elif c == "/" and text.startswith("/*", i):
            end = text.find("*/", i + 2)
            if end < 0:
                break
            i = end + 2
            continue
        elif c in "\"'`":
            quote = c
        elif c == "(":
            stack.append(i)
        elif c == ")" and stack:
            closes[stack.pop()] = i
        i += 1
    return closes


def _bracket_closes(code):
    """Every opening bracket in code mapped to the index of the closing one that brings the count
    back, any kind matching any kind, as _replaces_value counts them. Strings are digests here."""
    closes, stack = {}, []
    for i, c in enumerate(code):
        if c in "([{":
            stack.append(i)
        elif c in ")]}" and stack:
            closes[stack.pop()] = i
    return closes


_GLOBAL_NAMES = {"window", "self", "globalThis", "global", "top", "parent", "frames"}
# One "." after a global object, with TypeScript's non-null "!" before it (window!.fetch; Codex
# security review on #33, 0defa41), and a chain of them (window.self.).
_GLOBAL_OBJECT = r"(?:window|self|globalThis|global|top|parent|frames)"
_GLOBAL_DOT = r"[\s!]*\??\.\s*"
PAREN_FETCH_TAIL = re.compile(r"\)(?:" + _GLOBAL_DOT + _GLOBAL_OBJECT + r")*" + _GLOBAL_DOT + r"fetch(?![" + JS_ID + r"])")
# A global object TypeScript reads at another type, which it erases: window as any, (self) as T.
GLOBAL_CAST = re.compile(r"(?<![" + JS_ID + r".])" + _GLOBAL_OBJECT + r"(?:" + _GLOBAL_DOT + _GLOBAL_OBJECT
                         + r")*(?=[\s)!])[\s)!]*(?<![" + JS_ID + r"])(as|satisfies)(?![" + JS_ID + r"])")
JS_ID_CHAR = re.compile("[" + JS_ID + "]")
PAREN_GLOBAL_LOOKBACK = 2000


def _global_cast_closes(code):
    """The ")" of each group holding a cast global object directly: (window as any), whatever the
    type spells (Codex security review on #33, 0defa41)."""
    casts = [m.start(1) for m in GLOBAL_CAST.finditer(code)]
    if not casts:
        return set()
    closes, found, stack, k = _bracket_closes(code), set(), [], 0
    for m in re.finditer(r"[()\[\]{}]|$", code):
        while k < len(casts) and casts[k] < m.start():
            if stack:
                found.add(closes.get(stack[-1]))
            k += 1
        if m.group(0) in ("(", "[", "{"):
            stack.append(m.start())
        elif m.group(0) and stack:
            stack.pop()
    return found


def _paren_global_fetch(code):
    """(globalThis).fetch, ((window)).fetch, (window.self).fetch, (0, window).fetch: from each ")"
    before a .fetch, walk back over parentheses, dots, "!" and whitespace; a global name in that
    run, or the close of a cast one, makes the receiver global (Codex security review on #33,
    8094a5a and 0defa41). Whatever precedes the run
    (a call's arguments too) still counts, which can only flag, never hide. Bounded per reference,
    so a long run costs linear time; past the bound it fails closed."""
    casts = None
    for m in PAREN_FETCH_TAIL.finditer(code):
        casts = _global_cast_closes(code) if casts is None else casts
        i = m.start()
        while i >= 0:
            if m.start() - i > PAREN_GLOBAL_LOOKBACK:
                return True
            c = code[i]
            if i in casts:
                return True
            if c in "().?!" or c.isspace():
                i -= 1
            elif JS_ID_CHAR.match(c):
                j = i
                while j >= 0 and JS_ID_CHAR.match(code[j]):
                    j -= 1
                if code[j + 1:i + 1] not in _GLOBAL_NAMES:
                    break
                return True
            else:
                break
    return False


OPTIONAL_CHAIN = re.compile(r"\?\.(?!\d)")
METHOD_MODIFIER = re.compile(
    r"(?<![\w$.])(?:async|public|private|protected|static|readonly|abstract|override|get|set)\Z")
OPTIONAL_PAREN = re.compile(r"fetch\s*(?:\?\s*)?\(")
BODY_ON_LINE = re.compile(r"[ \t]*\{")
TYPE_AFTER = re.compile(r"\s*:")


MEMBER_TOKEN = re.compile(r"[()\[\]{}:;,*]|(?<!\?)\?(?![.?])|\?(?=\.\d)|(?<![" + JS_ID + r".#])(?:case|switch)(?![" + JS_ID + r"])")


def _not_members(code):
    """The positions of each "," and "*" in code that can't begin a class, object or interface
    member, in one pass: those inside parentheses or square brackets, in a case clause before its
    ":", or in a conditional between its "?" and ":". So case f({a: 0}), fetch(u): and
    ok ? 2 * fetch(u) : 0 stay calls (Copilot on #33, c6c400b; Codex on #33, 0defa41), while
    { a: x?.y, fetch(id) {} } and interface { a?: string, fetch(id): T } stay members. Each bracket
    has its own state, so nothing nested hides what encloses it. "case" opens a clause only
    directly inside a switch body, where no member can sit; elsewhere it is a name
    ({ case() {}, fetch(id) {} }; Codex on #33, 3009ea8)."""
    found, stack = set(), []
    inside, case, conditionals = "", False, 0
    # A switch head is "switch", "(...)" and "{" with only whitespace between: head holds the step
    # reached ("switch", then ")") and where it ended.
    head, head_end = "", 0
    for m in MEMBER_TOKEN.finditer(code):
        c = m.group(0)
        step = head if head and not code[head_end:m.start()].strip() else ""
        head = ""
        if c in ("(", "[", "{"):
            stack.append((inside, case, conditionals, c == "(" and step == "switch"))
            inside, case, conditionals = "switch" if c == "{" and step == ")" else c, False, 0
        elif c in (")", "]", "}"):
            if stack:
                inside, case, conditionals, switch = stack.pop()
                if switch:
                    head, head_end = ")", m.end()
        elif c == "switch":
            head, head_end = c, m.end()
        elif c == ";":
            case, conditionals = False, 0
        elif c == "?":
            conditionals += 1
        elif c == ":":
            if conditionals:
                conditionals -= 1
            else:
                case = False
        elif c == "case":
            case = inside == "switch"
        elif case or conditionals or inside in ("(", "["):
            found.add(m.start())
    return found


def _method_definition(code, start, closes, not_members):
    """A bare fetch(...) at start that defines a method rather than calling one: a body follows the
    parameters on the same line (fetch(id) { ... }), or a type follows them (fetch(id: string): T;),
    and it begins a class, object or interface member. c ? fetch(u) : x and { r: fetch(u) } are
    still calls (fresh-context review, HO-LYD-20261202-4P34). An optional member (fetch?(id): T;)
    counts too; read as JS, "fetch ? (u) : v" only tests fetch, so another reference is needed to
    call it, and that one is still flagged. closes is _paren_closes(code) and not_members
    _not_members(code), built once per file, so each reference costs only its own neighbourhood
    (Codex security review on #33, d3beeb7)."""
    if code[start:start + 5] != "fetch":
        return False
    # A TypeScript optional member (fetch?(id): T;) too. "?." stays a call: the "(" must follow "?".
    paren = OPTIONAL_PAREN.match(code, start)
    if not paren:
        return False
    j = start - 1
    while j >= 0 and code[j].isspace():
        j -= 1
    member = j < 0 or code[j] in "{};,*" or METHOD_MODIFIER.search(code[max(0, j - 15):j + 1])
    if not member:
        return False
    if j in not_members:
        return False
    close = closes.get(paren.end() - 1)
    if close is None:
        return False
    # The body's "{" on the same line: after a line break, ASI could make it a block after a call.
    return bool(BODY_ON_LINE.match(code, close + 1) or TYPE_AFTER.match(code, close + 1))


def _relative_fetch(text, code):
    """A test for a match whose group 2 is the digest of a fetch's literal argument and group 3 the
    "," ")" or "+" after it: whether same_origin_fetch lets it pass. What it reads is built once,
    on the first question."""
    built = {}
    def relative(m):
        if not built:
            built["literals"], built["brackets"] = _literal_values(text), _bracket_closes(code)
        values = built["literals"].get(int(m.group(2), 16), set())
        # A bare literal must be relative; one that something is appended to ('/api/' + route)
        # must also pin the path, so the concatenation can't spell "//host" or "api:x".
        safe = SAFE_PREFIX if m.group(3) == "+" else None
        # Interpolated templates never reach here: their emptied form isn't a bare digest.
        # Quotes are already unescaped, so a backslash left is an escape JS would decode
        # ('https\x3a//host'): fail closed rather than classify the spelling (Codex on #33).
        # A URL parser drops tabs, newlines and leading controls ('\x01https:', 'h\ttps:'), so
        # any control character fails closed too (Codex security review on #33).
        return bool(values) and not any(NOT_RELATIVE.search(v) or "${" in v or "\\" in v or URL_CONTROLS.search(v)
                                        or (safe and not safe.search(v)) for v in values) \
            and not (safe and _replaces_value(code, m.end(), built["brackets"]))
    return relative


def _offline_script(text, same_origin, html=False, ts=False):
    code = code_only(text, False, html, ts)
    found, approved, relative = [], set(), _relative_fetch(text, code)
    # Built once per file, not per reference (Codex security review on #33, d3beeb7).
    parens, not_members = (_paren_closes(code), _not_members(code)) if "fetch" in code else ({}, ())
    # window.fetch, window?.fetch and fetch?.() are the same call (Codex on #33).
    # So are global.fetch (Node's alias of globalThis) and chained receivers (window.self.fetch,
    # top.fetch; Codex on #33, a098f20).
    # Not after "." or "?." (a method of some other object), but after "?" or "??" it is a call.
    for m in re.finditer(r"(?<![" + JS_ID + r".])(?<!\?\.)(?:" + _GLOBAL_OBJECT + _GLOBAL_DOT + r")*fetch\s*(?:\?\.\s*)?\(\s*(\"([0-9a-f]{8})\"\s*([,)+]))?", code):
        if _method_definition(code, m.start(), parens, not_members):
            approved.add(m.start())
            continue
        if same_origin and m.group(2) and relative(m):
            approved.add(m.start())
            continue
        found.append("fetch")
    # Any other reference to fetch is network use too, called or not: fetch!(u), fetch<T>(u),
    # (fetch as any)(u), const f = window.fetch (Codex security review on #33, 2367ade). Only a
    # same-origin call approved above passes.
    if any(r.start() not in approved and not _method_definition(code, r.start(), parens, not_members) for r in re.finditer(
            r"(?<![" + JS_ID + r".])(?<!\?\.)(?:" + _GLOBAL_OBJECT + _GLOBAL_DOT + r")*fetch(?![" + JS_ID + r"])", code)):
        found.append("fetch")
    # An escaped identifier (f\u0065tch) names whatever it spells: fail closed rather than decode
    # (Codex security review on #33, 2367ade). Strings, comments and regexes are already gone.
    if re.search(r"\\u(?:[0-9A-Fa-f]{4}|\{)", code):
        found.append("escaped identifier (fails closed)")
    # (globalThis).fetch(...), ((window)).fetch and (window.self).fetch: parentheses around a global
    # receiver are transparent (Codex security review on #33, 8094a5a). Always flagged; whatever
    # precedes the "(" (a call's arguments too), which can only flag, never hide.
    if _paren_global_fetch(code):
        found.append("fetch")
    # (fetch)(...) and (globalThis.fetch)(...): grouping leaves a direct call (Codex security review
    # on #33). Always flagged, same_origin_fetch or not.
    if re.search(r"\(\s*(?:" + _GLOBAL_OBJECT + _GLOBAL_DOT + r")*fetch\s*\)\s*(?:\?\.\s*)?\(", code):
        found.append("fetch")
    for api in OFFLINE_JS_APIS:
        if re.search(r"(?<![" + JS_ID + r"])" + api + r"(?![" + JS_ID + r"])", code):
            found.append(api)
    # A classic script reads "<!--" and "-->" as line comments, a module doesn't: the classic
    # reading is added when the text holds either, so neither can hide a call (Codex on #33,
    # 861830e).
    if not html and ("<!--" in text or "-->" in text):
        found += _offline_script(text, same_origin, True, ts)
    # TypeScript's postfix "!" (n! / 2) makes the "/" after it a division, where JS would read a
    # prefix "!" and a regex, and a return annotation (function f(): T {} /x/) leaves a body a
    # block: when either may occur, the TypeScript reading is added, so neither can hide a call
    # (Codex on #33, 05f0719 and 377f423).
    if not ts and (re.search(r"!\s*/|\)\s*:", text) or (re.search(r">\s*/", text) and re.search(r"\b(?:as|satisfies)\b", text))):
        found += _offline_script(text, same_origin, html, True)
    return list(dict.fromkeys(found))


# Words after which an expression (so a JSX element) can start (export default <p>, yield <p>,
# await <p>, throw <p>; Codex on #33, 75f06d5).
JSX_KEYWORDS = {"return", "default", "yield", "await", "case", "throw", "typeof", "void", "delete",
                "in", "of", "else", "do"}


def _js_lexical_mask(text, interpolations=False):
    """For each position, whether it lies in a JS comment, string or template literal (one pass,
    no backtracking). A quote left open at the end of its line opens nothing, as in the scanner.
    With interpolations, a template literal's ${...} expressions are code, nested literals and
    braces included; only its text is literal (Codex on #33, 7589741)."""
    mask, i, n = bytearray(len(text)), 0, len(text)
    # With interpolations: for each open ${...}, innermost last, its brace depth and where its
    # expression starts.
    depths = []
    while i < n:
        c = text[i]
        kind = 2
        if depths and c in "{}" and not (c == "}" and depths[-1][0] == 0):
            depths[-1][0] += 1 if c == "{" else -1
            i += 1
            continue
        if depths and c == "/" and text[i + 1:i + 2] not in ("/", "*"):
            # A regex literal in an interpolation holds no braces (/{/, /[}]/; Codex on #33,
            # 984fc98): it runs to the "/" outside a class, ending its line at most.
            end = _regex_literal_end(text, i, depths[-1][1], mask)
            if end < 0:
                i += 1
                continue
            kind = 1
        elif interpolations and (c == "`" or (c == "}" and depths)):
            # Template text, from its opening backtick or the "}" closing an interpolation, up
            # to the closing backtick or the next "${", which opens an expression read as code.
            if c == "}":
                depths.pop()
            kind, j = 1, i + 1
            while j < n and text[j] != "`" and not text.startswith("${", j):
                j += 2 if text[j] == "\\" else 1
            if j >= n:
                end = n
            elif text[j] == "`":
                end = j + 1
            else:
                end = j + 2
                depths.append([0, end])
        elif text.startswith("//", i):
            # A line comment ends at any JS line terminator: CR, LF, U+2028 or U+2029 (Codex
            # security review on #33, 2c10866).
            line = JS_LINE_END.search(text, i)
            end = line.start() if line else n
        elif text.startswith("/*", i):
            end = text.find("*/", i + 2)
            end = n if end < 0 else end + 2
        elif c == "`":
            kind = 1
            end = text.find("`", i + 1)
            end = n if end < 0 else end + 1
        elif c in "'\"":
            kind = 1
            j = i + 1
            while j < n and text[j] not in (c, "\n"):
                j += 2 if text[j] == "\\" else 1
            if j < n and text[j] == c:
                end = j + 1
            else:
                i = j          # unterminated: the rest of its line stays code, scanned once
                continue
        else:
            i += 1
            continue
        mask[i:end] = bytes([kind]) * (end - i)
        i = end
    return mask


LEXICAL_RUN = re.compile(rb"\x01+|\x02+")


def _code_view(text, mask, a, b):
    """text[a:b] with each literal (mask 1) as "x"s and each comment (mask 2) as spaces, the same
    length: the code a "/" is judged on."""
    out, last = [], a
    for run in LEXICAL_RUN.finditer(mask, a, b):
        out += [text[last:run.start()], ("x" if run.group(0)[0] == 1 else " ") * (run.end() - run.start())]
        last = run.end()
    out.append(text[last:b])
    return "".join(out)


def _regex_literal_end(text, i, start, mask=None):
    """Where a regex literal opened by the "/" at i ends (past its closing "/"), or -1 when that
    "/" divides or the literal is unterminated on its line. start is where the expression holding
    it begins; at most 64 KiB before i is read to decide. With mask (_js_lexical_mask's, filled up
    to i), the comments and whitespace just before the "/" are passed over, so the token deciding
    is code: a comment's punctuation can't make a division a regex (n // x +\n / 2; Codex on #33,
    d49cb69). Each comment is passed over once, by the "/" right after it."""
    k = i
    if mask is not None:
        while k > start and (mask[k - 1] == 2 or text[k - 1].isspace()):
            k -= 1
    def code(a):
        # With mask, the decision reads code only: each literal is an operand ("x"s) and each
        # comment blanks, so a "(" in count('if(') can't pair with the call's ")" and make the
        # "/" after it a regex (Codex on #33, ea07067).
        return text[a:k] if mask is None else _code_view(text, mask, a, k)
    try:
        regex = _regex_can_start(code(max(start, k - 1024)), window=k - 1024 > start)
    except _NeedsMore:
        regex = _regex_can_start(code(max(start, k - 65536)))
    if not regex:
        return -1
    j, n, in_class = i + 1, len(text), False
    while j < n and text[j] not in "\n\r\u2028\u2029":
        if text[j] == "\\":
            j += 2
            continue
        if text[j] == "[":
            in_class = True
        elif text[j] == "]":
            in_class = False
        elif text[j] == "/" and not in_class:
            return j + 1
        j += 1
    return -1


def _jsx_can_start(text, mask, previous, j, slash=False):
    """Whether the "<" at j can open a JSX element: the last character before it that is not
    whitespace or comment (comments between are fine: return /* x */ <p>; Codex on #33, 96d60fe)
    is an operator or opening bracket, or ends an expression keyword, or there is none."""
    k = previous[j]
    if k < 0:
        return True
    if text[k] in "(,=:[!&|?{};>":
        return True
    # After an arithmetic or bitwise operator an expression starts too (1 + <p>; Codex on #33,
    # 5deed62), but not after a postfix ++ or -- (i++ <b is a comparison). "/" is left out, as it
    # may end a regex literal (/a/ <b), and "<", as "<<" is a shift (a <<b). With slash, "/" is
    # taken as division (1 / <p>; Codex security review on #33, bd47ee1): callers add that
    # reading to the others, so neither choice can hide what the other sees.
    if slash and text[k] == "/":
        return True
    if text[k] in "+-*%^~":
        return not (text[k] in "+-" and k and text[k - 1] == text[k])
    word = re.search(r"(?<![\w$.])[A-Za-z_$][\w$]*$", text[max(0, k - 15):k + 1])
    return bool(word) and word.group(0) in JSX_KEYWORDS


def _slash_before_element(text):
    """Whether some "<" that could open an element has "/" as the code character before it, so a
    reading that takes that "/" as division can differ from the others."""
    if "/" not in text:
        return False
    mask = _js_lexical_mask(text)
    previous = _previous_significant(text, mask)
    return any(previous[m.start()] >= 0 and text[previous[m.start()]] == "/"
               for m in re.finditer(r"<(?=(?:[^\W\d]|[$>]))", text))


def _previous_significant(text, mask):
    """For each position, the index of the last character before it that is neither whitespace nor
    inside a comment (-1 if none). One pass."""
    previous, last = [0] * len(text), -1
    for i, c in enumerate(text):
        previous[i] = last
        if mask[i] != 2 and not c.isspace():
            last = i
    return previous


def _jsx_view(text, lexical=False, generic_extends=True, slash=False, spans=None):
    """The text with JSX text nodes blanked (newlines kept) and everything else as it was: tags,
    attribute values and {...} expressions stay, so the JS scanner reads them as code and strings.
    Each {...} container is a region of its own, searched for JSX in turn, so text nested in one
    ({ok && <p>Don't ... it's</p>}) is blanked too (Codex on #33, 2367ade). A queue of regions,
    not recursion, so deep nesting can't exhaust the stack. With spans (a set), the (start, end)
    of each literal attribute value read, quotes included, is added to it."""
    chars, n = list(text), len(text)
    # With lexical, a "<" inside a comment, string or template literal starts no element (Codex on
    # #33, 66dfd15); callers keep both readings, so neither can hide what the other sees.
    mask = _js_lexical_mask(text)
    outside = mask if lexical else None
    previous = _previous_significant(text, mask)
    regions = [(0, n)]
    # Each region is read again for JSX, so the total read grows with nesting depth: past a budget
    # far above any real component, the file fails closed rather than slowing the run down.
    budget = 20 * n + 100_000
    while regions:
        lo, hi = regions.pop()
        budget -= hi - lo
        if budget < 0:
            raise ValueError("JSX nested too deeply to read")
        i = lo
        for start in re.compile(r"<(?=(?:[^\W\d]|[$>]))").finditer(text, lo, hi):
            j = start.start()
            if j < i or (outside is not None and outside[j]) or not _jsx_can_start(text, mask, previous, j, slash):
                continue          # inside an element already read, not code, or not an expression start
            depth, mode = 0, "tag"
            while j < n:
                if mode == "tag":
                    if text.startswith("<>", j):
                        j, depth, mode = j + 2, depth + 1, "children"
                        continue
                    name = re.compile(r"<(?:[^\W\d]|\$)[\w.$:-]*").match(text, j)
                    if not name or (not depth and _type_parameters(text, name, generic_extends)):
                        break
                    j, mode = name.end(), "attrs"
                elif mode == "attrs":
                    c = text[j]
                    if text.startswith("/>", j):
                        chars[j] = " "    # not a JS slash: it could open a regex that hides code
                        j += 2
                        if not depth:
                            break
                        mode = "children"
                    elif c == ">":
                        j, depth, mode = j + 1, depth + 1, "children"
                    elif c == "{":
                        end = _scan_code(text, j + 1, False, True)[1]
                        regions.append((j + 1, max(j + 1, end - 1)))
                        j = end
                    elif c in "\"'":
                        end = text.find(c, j + 1)
                        if spans is not None and end >= 0:
                            spans.add((j, end + 1))
                        j = n if end < 0 else end + 1
                    else:
                        j += 1
                else:
                    c = text[j]
                    if c == "{":
                        end = _scan_code(text, j + 1, False, True)[1]
                        regions.append((j + 1, max(j + 1, end - 1)))
                        j = end
                    elif text.startswith("</", j):
                        # A closing tag isn't code: blanked, so its "/" can't open a regex that runs
                        # on over the next expression (</a> ... {fetch(x)}</li>).
                        end = text.find(">", j)
                        stop = n if end < 0 else end + 1
                        for k in range(j, stop):
                            if chars[k] != "\n":
                                chars[k] = " "
                        j = stop
                        depth -= 1
                        if not depth:
                            break
                    elif c == "<" and re.match(r"<(?:[^\W\d]|[$>])", text[j:j + 2]):
                        mode = "tag"
                    else:
                        if c != "\n":
                            chars[j] = " "
                        j += 1
            i = j
    return "".join(chars)


def _type_parameters(text, name, generic_extends=True):
    """Whether "<Name" opens TypeScript type parameters (a generic arrow) rather than a JSX
    element: <T,>, <T extends U>, <T = unknown> (Codex on #33, 2367ade), and <const T,>. None of
    these can start JSX, and reading one as an element would blank the code after it. Comments
    may stand anywhere whitespace may (<T /* item */,>; Codex on #33, 9e28d35); one not closed
    within a short window counts as type parameters, the reading that blanks nothing."""
    i = _skip_trivia(text, name.end())
    if i is None or re.compile(r",|=|extends\b" if generic_extends else r",|=").match(text, i):
        return True
    if name.group(0) != "<const" or i == name.end():
        return False
    param = re.compile(r"(?:[^\W\d]|\$|(?![\x00-\x7f])[" + JS_ID + r"])[" + JS_ID + r"]*").match(text, i)
    if not param:
        return False
    i = _skip_trivia(text, param.end())
    return i is None or bool(re.compile(r",|=|extends\b|>").match(text, i))


JS_LINE_END = re.compile(r"[\n\r\u2028\u2029]")


def _skip_trivia(text, i, window=4096):
    """The index after whitespace and JS comments from i, or None when a comment isn't closed
    within the window (kept short so many "<T /*" stay linear)."""
    end = min(len(text), i + window)
    while i < end:
        if text[i].isspace():
            i += 1
        elif text.startswith("/*", i):
            close = text.find("*/", i + 2, end)
            if close < 0:
                return None
            i = close + 2
        elif text.startswith("//", i):
            line = JS_LINE_END.search(text, i, end)
            if not line:
                return None
            i = line.end()
        else:
            return i
    return None if i < len(text) else i


# An end tag ends a raw-text element at "</name" followed by whitespace, "/" or ">", and runs to
# its ">" (</script data-x>, </script/>; Codex on #33, 28c4a20), as the browser reads it.
# A comment may be empty and closed at once ("<!-->", "<!--->"), and a bogus comment ("<!x",
# "<?x", "</ " then no letter) ends at the first ">", quotes or not (Codex on #33, 9e28d35).
# "Whitespace" in tag names and attributes is HTML's ASCII set (tab, LF, FF, CR, space), not
# Python's \s: <style\u00a0> is an element named "style\u00a0" (Codex security review on #33, bd47ee1).
# A start tag's name likewise ends only at whitespace, "/" or ">": <style-guide> is a custom
# element, not a <style> that runs to the end of the file (Codex on #33, bf99047).
MARKUP_PARTS = re.compile(r"(?is)(<!--(?:-?>|.*?(?:--!?>|$))|<[!?][^>]*>?|</(?![A-Za-z])[^>]*>?)|(<(script|style)(?=[\t\n\f\r />]|$)(?:[^>\"']|\"[^\"]*\"|'[^']*')*>.*?(?:</\3(?=[\t\n\f\r />])[^>]*>?|$))"
                          r"|(<textarea(?=[\t\n\f\r />]|$)(?:[^>\"']|\"[^\"]*\"|'[^']*')*>.*?(?:</textarea(?=[\t\n\f\r />])[^>]*>?|$))"
                          r"|(<[A-Za-z/!?](?:[^>\"']|\"[^\"]*\"|'[^']*')*>?)")
SCRIPT_ELEMENT = re.compile(r"(?is)<script(?=[\t\n\f\r />]|$)((?>(?:[^>\"']|\"[^\"]*\"|'[^']*'|[\"'])*))(?:>(.*?)(?:</script(?=[\t\n\f\r />])[^>]*>?|$)|$)")
# The same parts with no textarea branch (a never-matching group keeps the numbering): where
# <textarea> is an ordinary element (inline SVG or MathML, an .svg file), its children parse.
MARKUP_PARTS_NO_TEXTAREA = re.compile(MARKUP_PARTS.pattern.replace(
    r"|(<textarea(?=[\t\n\f\r />]|$)(?:[^>\"']|\"[^\"]*\"|'[^']*')*>.*?(?:</textarea(?=[\t\n\f\r />])[^>]*>?|$))", "|((?!))"))
# In SVG and MathML, a start tag ending in a real "/>" (after whitespace, a quote or the name,
# not inside an unquoted value) closes the element, so "<style/>" and "<script/>" are empty and the
# markup after them parses (Codex on #33, 32e3988). Such a tag falls through to the plain tag
# branch; the attributes are read atomically so many unclosed tags stay linear.
FOREIGN_SELF_CLOSING = (r"(?!<(?:script|style)(?=[\t\n\f\r />]|$)(?>(?:[^>\"']|\"[^\"]*\"|'[^']*')*)"
                        r"(?:(?<=[\t\n\f\r \"']/)|(?<=<script/)|(?<=<style/))>)")
# And a CDATA section is text, so a "</script>" inside one doesn't end the element (Codex on #33,
# 662611f), nor does one inside an XML comment or processing instruction, which are nodes of their
# own (8a1e4ef); HTML raw text has neither, so this holds in foreign content only.
CDATA_BODY = r"(?:<!\[CDATA\[.*?(?:\]\]>|$)|<!--.*?(?:-->|$)|<\?.*?(?:\?>|$)|.)*?"
MARKUP_PARTS_NO_TEXTAREA = re.compile(MARKUP_PARTS_NO_TEXTAREA.pattern.replace(
    "|(<(script|style)", "|" + FOREIGN_SELF_CLOSING + "(<(script|style)", 1).replace(
    r">.*?(?:</\3", ">" + CDATA_BODY + r"(?:</\3", 1))
SCRIPT_ELEMENT_FOREIGN = re.compile(SCRIPT_ELEMENT.pattern.replace(r"(?:>(.*?)(?:</script", "(?:>(" + CDATA_BODY + ")(?:</script", 1))
assert CDATA_BODY in MARKUP_PARTS_NO_TEXTAREA.pattern and CDATA_BODY in SCRIPT_ELEMENT_FOREIGN.pattern
assert MARKUP_PARTS_NO_TEXTAREA.groups == MARKUP_PARTS.groups and "textarea" not in MARKUP_PARTS_NO_TEXTAREA.pattern
assert FOREIGN_SELF_CLOSING in MARKUP_PARTS_NO_TEXTAREA.pattern
# In HTML (not inside SVG or MathML) more elements hold only text, so no script or handler in them
# runs (Codex on #33, 7bad8a1): title (escapable, like textarea), xmp, iframe, noembed, noframes,
# noscript (raw text with scripting on, the only case where a script could run at all), and
# plaintext, which holds the rest of the document. They take the textarea group's place.
TEXT_ONLY = ("textarea", "title", "xmp", "iframe", "noembed", "noframes", "noscript")
MARKUP_PARTS_HTML = re.compile(MARKUP_PARTS.pattern.replace(
    r"|(<textarea(?=[\t\n\f\r />]|$)(?:[^>\"']|\"[^\"]*\"|'[^']*')*>.*?(?:</textarea(?=[\t\n\f\r />])[^>]*>?|$))",
    "|(" + "|".join(rf"<{name}(?=[\t\n\f\r />]|$)(?:[^>\"']|\"[^\"]*\"|'[^']*')*>.*?(?:</{name}(?=[\t\n\f\r />])[^>]*>?|$)"
                    for name in TEXT_ONLY) + r"|<plaintext(?=[\t\n\f\r />]|$)(?:[^>\"']|\"[^\"]*\"|'[^']*')*>.*)"), re.I | re.S)
assert MARKUP_PARTS_HTML.groups == MARKUP_PARTS.groups and "plaintext" in MARKUP_PARTS_HTML.pattern
# Attributes the browser follows as a URL, where a javascript: URL runs (Codex on #33, aff43fa):
# links and their SVG xlink form, frame and embedded sources, form targets, object data, and the
# SVG animation values that can set an href. Elsewhere (title, data-*) the same value is text.
JS_URL_ATTRS = {"href", "xlink:href", "src", "action", "formaction", "data", "to", "from", "values", "by"}


# Elements whose URL is loaded as an image, media or a stylesheet: an SVG or HTML data: document
# there is never run as a document.
IMAGE_ELEMENTS = {"img", "image", "source", "picture", "video", "audio", "track", "input", "link", "use", "feimage"}


def _script_type_runs(attrs):
    """Whether a <script> with these (name, value) attributes runs: no type, an empty one, a
    JavaScript MIME type (parameters dropped, case folded) or "module"; any other is a data block."""
    kind = next((value for name, value in attrs if name == "type"), "")
    return _html_unescape(kind).split(";")[0].strip(" \t\n\f\r").lower() in JS_TYPES


JS_TYPES = {"", "module", "application/ecmascript", "application/javascript", "application/x-ecmascript",
            "application/x-javascript", "text/ecmascript", "text/javascript", "text/javascript1.0",
            "text/javascript1.1", "text/javascript1.2", "text/javascript1.3", "text/javascript1.4",
            "text/javascript1.5", "text/jscript", "text/livescript", "text/x-ecmascript", "text/x-javascript"}


HTML_TAG = re.compile(r"<[A-Za-z][^\t\n\f\r />\"']*((?:[^>\"']|\"[^\"]*\"|'[^']*')*)>?")
# In an XML document an element name may start with "_", ":" or any non-ASCII letter (<_s:svg>,
# <é:svg> with the prefix bound to SVG; Codex on #33, 18bcd39), where HTML needs an ASCII letter.
# Same groups as HTML_TAG. A "<" in XML text must be escaped, so the wider start finds no false tag.
XML_TAG = re.compile(r"<(?:[^\W\d]|:|[^\x00-\x7f])[^\t\n\f\r />\"']*((?:[^>\"']|\"[^\"]*\"|'[^']*')*)>?")
HTML_TAG_ANY = re.compile(r"</?[A-Za-z][^\t\n\f\r />\"']*(?:[^>\"']|\"[^\"]*\"|'[^']*')*>?")
# Any attribute named ":x", "#x" or "v-x" is a directive whose value Vue binds or runs, whatever
# its argument and modifiers spell: a dynamic argument is an expression (:[key+suffix]; Codex on
# #33, 9fb766b).
VUE_DIRECTIVE = re.compile(r"(?is)[:#].+|v-[\w-].*")
HTML_ATTR = re.compile(r"([^\t\n\f\r \"'>/=]+)(?:[\t\n\f\r ]*=[\t\n\f\r ]*(?:\"([^\"]*)\"|'([^']*)'|([^\t\n\f\r \"'>][^\t\n\f\r >]*)))?")
# Any "@x" or "v-on..." attribute binds a handler, whatever its argument spells (@[event]; Codex on
# #33, 63eefc7), as does a bare v-on with an object of handlers.
FRAMEWORK_HANDLER = re.compile(r"(?is)(?:on:?[\w|]+|@.+|v-on(?::.*)?)$")
HANDLER_NAME = re.compile(r"(?i)(?:on[a-z]+|@[\w.:-]+|v-on:[\w.:-]+)$")
VUE_PARTS = re.compile(r"\{\{|<[A-Za-z/!?](?:[^>\"']|\"[^\"]*\"|'[^']*')*>?")
TAG_NAME = re.compile(r"<(/?)([A-Za-z][^\t\n\f\r />\"']*)")
VOID_ELEMENTS = {"area", "base", "br", "col", "embed", "hr", "img", "input", "link", "meta", "source", "track", "wbr"}


def _self_closing(tag):
    """Whether a start tag ends in "/>" the parser takes as self-closing: the "/" right after the
    name, a quote or whitespace. After an unquoted value it is part of the value (<svg x=a/>), and
    anything else reads as not self-closing, which keeps more of the file in view."""
    return bool(re.search(r"(?:^<[A-Za-z][^\t\n\f\r />\"']*|[\t\n\f\r \"'])/>$", tag))


def _markup_parts(text, textarea, expressions=None, foreign_out=None):
    """MARKUP_PARTS matches over text. textarea=True or False: <textarea> is raw text everywhere or
    nowhere. textarea="html": it is raw text except inside an open <svg> or <math> element, where it
    is an ordinary element whose children parse (Codex on #33, 70754a9: an SVG elsewhere in the page
    changes nothing). Open foreign elements are kept as a stack: a close pops only an element that
    is open (a stray </math> inside <svg> closes nothing). Breakouts and integration points are not
    modelled, so the reading errs toward foreign, where more is read.
    With expressions ("vue" or "svelte"), a template expression ({{ }} or { }) found before any
    markup is skipped to its close by the JS scanner, so a "<style>" or "<!--" in a string there
    is no element (Codex on #33, 974957c)."""
    if expressions:
        yield from _markup_parts_around(text, textarea, "{{" if expressions == "vue" else "{")
        return
    if textarea != "html":
        if not textarea:
            yield from MARKUP_PARTS_NO_TEXTAREA.finditer(text)
            return
        pos = 0
        while (m := MARKUP_PARTS.search(text, pos)):
            m = _html_script_part(m, text)
            yield m
            pos = max(m.end(), pos + 1)
        return
    pos, foreign, count = 0, [], {"svg": 0, "math": 0}   # count keeps "is one open" O(1)
    while (m := (MARKUP_PARTS_NO_TEXTAREA if foreign else MARKUP_PARTS_HTML).search(text, pos)):
        if not foreign:
            m = _html_script_part(m, text)
        if foreign_out is not None:
            foreign_out.append(bool(foreign))   # whether this part sits inside SVG or MathML
        yield m
        pos = m.end()
        name = m.group(5) and TAG_NAME.match(m.group(5))
        if name and name.group(2).lower() in count:
            tag = name.group(2).lower()
            if not name.group(1):
                if not _self_closing(m.group(5)):
                    foreign.append(tag)
                    count[tag] += 1
            elif count[tag]:
                while foreign:
                    count[foreign[-1]] -= 1
                    if foreign.pop() == tag:
                        break


MARKUP_START = re.compile(r"<[A-Za-z/!?]")
SCRIPT_DATA_TOKEN = re.compile(r"(?i)(<!--)|(</script)(?=[\t\n\f\r />])|(<script)(?=[\t\n\f\r />])")
SCRIPT_CLOSE = re.compile(r"(?i)</script[^>]*>?")


def _script_data_end(text, i):
    """Where the HTML script body starting at i ends: the "</script" that closes it, or len(text).
    The tokenizer's escape states are followed (Codex on #33, ac356c7): after "<!--" a "<script"
    enters the double-escaped state, where "</script" only returns to the escaped state, and
    "-->" returns to plain script data from either."""
    # Only "-->" leaves an escaped state here ("--!>" does not, unlike in a comment). It is looked for
    # in an escaped state only, and only up to the next token, so the walk stays linear over a page
    # of many scripts too (Copilot on #33, c6c400b).
    state = 0   # 0 script data, 1 escaped, 2 double-escaped
    m = SCRIPT_DATA_TOKEN.search(text, i)
    while m:
        if state:
            dashes = text.find("-->", i, m.start())
            if dashes >= 0:
                state, i = 0, dashes + 3
                continue
        if m.group(1):
            if not state:
                state = 1
            i = m.start() + 2   # "<!-->" and "<!--->" close at once: the dashes are shared
        elif m.group(2):
            if state != 2:
                return m.start()
            state, i = 1, m.end()
        else:
            if state == 1:
                state = 2
            i = m.end()
        m = SCRIPT_DATA_TOKEN.search(text, i)
    return len(text)


class _Part:
    """A markup part whose span was corrected after the regex matched: .group(n), .start(), .end()."""
    def __init__(self, text, start, end, groups):
        self._text, self._start, self._end, self._groups = text, start, end, groups

    def group(self, n=0):
        return self._text[self._start:self._end] if n == 0 else self._groups.get(n)

    def groups(self):
        return tuple(self._groups.get(n) for n in range(1, 6))

    def start(self, n=0):
        return self._start

    def end(self, n=0):
        return self._end


def _svelte_braces_blanked(text):
    """text with the inside of each Svelte {...} expression replaced by "_" (same length), each
    read to its close by the JS scanner; a block close ({/if}) is taken whole."""
    out, i = list(text), text.find("{")
    while i >= 0:
        close = re.compile(r"\{\s*/[\w-]*\s*\}").match(text, i)
        end = close.end() if close else _scan_code(text, i + 1, False, True)[1]
        out[i + 1:max(i + 1, end - 1)] = "_" * (max(i + 1, end - 1) - (i + 1))
        i = text.find("{", max(end, i + 1))
    return "".join(out)


def _html_script_part(m, text):
    """m, or for an HTML <script> element, the part running to its real end tag (escape states
    followed: _script_data_end)."""
    if not (m.group(2) and m.group(3).lower() == "script"):
        return m
    head = SCRIPT_ELEMENT.match(text, m.start())
    if not head or head.group(2) is None:
        return m
    close = SCRIPT_CLOSE.match(text, _script_data_end(text, head.start(2)))
    end = close.end() if close else len(text)
    if end == m.end():
        return m
    return _Part(text, m.start(), end, {2: text[m.start():end], 3: m.group(3)})


def _html_script(element):
    """SCRIPT_ELEMENT's match for an HTML <script> element, with its body ending where the
    tokenizer ends it (_script_data_end): .group(1) attributes, .group(2) body or None."""
    m = SCRIPT_ELEMENT.match(element)
    if not m or m.group(2) is None:
        return m
    return _Part(element, 0, len(element), {1: m.group(1), 2: element[m.start(2):_script_data_end(element, m.start(2))]})


def _markup_parts_around(text, textarea, opener):
    # Every markup part starts at "<" and a letter, "/", "!" or "?", and one always matches there,
    # so the next start is found cheaply and the full (possibly long) match is run only at a start
    # that comes before the next expression: a "<style>" in each of many strings would otherwise
    # be matched to the end of the file each time.
    parts = MARKUP_PARTS if textarea else MARKUP_PARTS_NO_TEXTAREA
    pos, tag, brace = 0, -2, -2   # each next start is kept until passed, so the walk stays linear
    while True:
        if tag != -1 and tag < pos:
            found = MARKUP_START.search(text, pos)
            tag = found.start() if found else -1
        if brace != -1 and brace < pos:
            brace = text.find(opener, pos)
        if brace >= 0 and (tag < 0 or brace < tag):
            pos = max(_scan_code(text, brace + len(opener), False, True)[1], brace + len(opener))
            continue
        if tag < 0:
            return
        m = parts.match(text, tag)
        yield m
        pos = m.end()


def _vue_pre_spans(rest):
    """The spans of Vue template elements marked v-pre, which Vue shows as written: no {{ }} and no
    directive in the element or below it is compiled (Codex on #33, 70754a9). Found by the same
    walk as interpolation, so a "<pre v-pre" inside {{ }} starts nothing. An element runs to the
    first close tag of its name in any case; nested opens count only with the exact same name, so
    a misread ends the span early, never late. Void elements, and any tag ending in "/>" (read
    loosely here, since a shorter span is the safe side), cover only their tag."""
    spans, pos = [], 0
    while (m := VUE_PARTS.search(rest, pos)):
        if m.group(0) == "{{":
            pos = max(_scan_code(rest, m.end(), False, True)[1], m.end())
            continue
        pos = m.end()
        name = TAG_NAME.match(m.group(0))
        if not name or name.group(1) or not any(
                a.group(1) == "v-pre" for a in HTML_ATTR.finditer(m.group(0), name.end())):
            continue
        if m.group(0).endswith("/>") or name.group(2).lower() in VOID_ELEMENTS:
            spans.append((m.start(), m.end()))
            continue
        depth, end = 1, len(rest)
        for t in HTML_TAG_ANY.finditer(rest, pos):
            inner = TAG_NAME.match(t.group(0))
            if inner.group(1) and inner.group(2).lower() == name.group(2).lower():
                depth -= 1
            elif not inner.group(1) and inner.group(2) == name.group(2) and not t.group(0).endswith("/>"):
                depth += 1
            if not depth:
                end = t.end()
                break
        spans.append((m.start(), end))
        pos = end
    return spans


URL_STRIP = "".join(map(chr, range(33)))


def _javascript_url(value):
    """The payloads of an attribute value that is a javascript: URL, which runs when followed or
    loaded (<a href>, <form action>, <iframe src>; Codex on #33, 684fdff), or (): decoded once,
    tabs and line breaks dropped, leading and trailing spaces and controls stripped, the scheme
    in any case, as the URL parser reads it. The payload is read both as written and
    percent-decoded, as the browser runs it. Any attribute counts, which errs toward reading."""
    url = re.sub(r"[\t\n\r]", "", _html_unescape(value)).strip(URL_STRIP)
    if not re.match(r"(?i)javascript:", url):
        return ()
    return (url[11:], urllib.parse.unquote(url[11:]))


def _blank_spans(text, spans):
    out, last = [], 0
    for start, end in spans:
        out += [text[last:start], re.sub(r"[^\n]", " ", text[start:end])]
        last = end
    return "".join(out) + text[last:]


def _markup_mask(text, scripts=False, tags=False, bodies=False, rcdata=False, textarea=True, expressions=None):
    """The markup with HTML comments blanked (line breaks kept), read left to right so a "<!--"
    inside a <script> or <style> element or a quoted attribute value opens nothing: those are
    consumed whole first (Codex on #33, f79c0d8). With scripts, <script> and <style> elements are
    blanked too; with tags, every tag (so only text nodes are left); with bodies, only the contents
    of <script> and <style> elements, so their opening tags' attributes stay readable; with rcdata,
    the contents of <textarea> (text only, in plain HTML; Codex on #33, dfdafe5). Unless rcdata is
    set, a <textarea> element is kept whole as it is."""
    def blank(m):
        if (bodies and m.group(2) and not scripts) or (rcdata and m.group(4)):
            # Only the contents: the opening tag stays readable, and the closing tag stays so the
            # element still ends where it did.
            head = re.match(r"(?is)<(?:script|style|textarea|title|xmp|iframe|noembed|noframes|noscript|plaintext)(?=[\t\n\f\r />]|$)(?:[^>\"']|\"[^\"]*\"|'[^']*')*>?", m.group(0)).group(0)
            tail = re.search(r"(?is)</(?:script|style|textarea|title|xmp|iframe|noembed|noframes|noscript)(?=[\t\n\f\r />])[^>]*>?$", m.group(0))
            end = len(m.group(0)) - (len(tail.group(0)) if tail else 0)
            return head + re.sub(r"[^\n]", " ", m.group(0)[len(head):max(len(head), end)]) + m.group(0)[max(len(head), end):]
        keep = not m.group(1) and not (scripts and m.group(2)) and not (tags and m.group(5))
        return m.group(0) if keep else re.sub(r"[^\n]", " ", m.group(0))
    out, last = [], 0
    for m in _markup_parts(text, textarea, expressions):
        out += [text[last:m.start()], blank(m)]
        last = m.end()
    return "".join(out) + text[last:]


PREFIXED_RAW_TEXT = re.compile(r"(?i)(</?)((?:[^\W\d]|[^\x00-\x7f])(?:[\w.-]|[^\x00-\x7f])*:)(script|style)(?=[\t\n\f\r />]|$)")


def _offline_web(text, same_origin, markup, framework=None, jsx=False, depth=0, prefixed=True, xml=False):
    # In XML (a standalone SVG), a prefix bound to the SVG namespace names the same element, so
    # <s:script> runs (Codex on #33, 1a18208). Prefixes are not resolved: a reading with every
    # prefixed script or style tag unprefixed (same length) is added, which can only add.
    if prefixed and markup and framework is None and PREFIXED_RAW_TEXT.search(text):
        unprefixed = PREFIXED_RAW_TEXT.sub(lambda m: m.group(1) + m.group(3) + " " * len(m.group(2)), text)
        return list(dict.fromkeys(_offline_web(text, same_origin, markup, framework, jsx, depth, False, xml)
                                  + _offline_web(unprefixed, same_origin, markup, framework, jsx, depth, False, xml)))
    map_entities = None   # the DOCTYPE's entities, in an XML document (set below)
    # Markup goes through the JS scanner one <script> body at a time: read whole, "</div>" looks
    # like a regex and "https://" like a comment, which hid calls after them (dissent review).
    if markup:
        # A handler or script inside an HTML comment never runs (Codex on #33, f79c0d8); absolute
        # URLs below are still read from the raw text, comments included.
        # <textarea> holds text only in plain HTML: in inline SVG or MathML, and in an .svg file,
        # it is an ordinary element whose children parse (and a <script> there runs).
        # Which namespace a textarea is in is read per element (Codex on #33, 70754a9).
        # An .svg file is XML with or without a declaration (Codex on #33, 63eefc7).
        plain = framework is None and not xml and not re.match(r"\s*<\?xml", text)
        # Svelte and Vue parse a textarea's contents themselves (expressions included), so it is
        # kept whole there; only inline SVG or MathML, or an .svg file, makes it an ordinary element.
        textarea = "html" if plain else bool(framework)
        # Two readings in Svelte and Vue: markup first (a "<" in an expression can't open a tag
        # that hides code), and expressions first (a "<style>" or "<!--" in an expression's string
        # can't open an element or comment that hides code; Codex on #33, 974957c). The second
        # reading's bodies are added, so either misreading can only add.
        notes = []   # data: URL script sources that fail closed
        def read(expr):
            live = _markup_mask(text, rcdata=plain, textarea=textarea, expressions=expr)
            if framework == "vue":
                # v-pre subtrees are shown as written: no handler, directive or {{ }} there runs.
                pre = _vue_pre_spans(_markup_mask(text, scripts=True, expressions=expr))
            # The opening tag is read quote-aware, so a ">" in an attribute value doesn't end it
            # (<script data-note=">">; Codex on #33, 781ce81).
            # In HTML and SVG, a <script> whose type isn't JavaScript or "module" is a data block and never runs
            # (type="text/plain", "text/x-template"; Codex on #33, dfdafe5). The type is decoded, its
            # parameters dropped and its case folded, as the browser does; no type, or an empty one, is JS.
            bodies = []
            # The opening tag's attributes are read atomically and an unclosed tag runs to the end,
            # so a file of unclosed "<script type=" stays linear (each one rescanned to the end before).
            # Scripts are found by walking markup tokens, so "<script" inside another tag's quoted
            # value is skipped with that tag (<div title="<script>...">; Codex on #33, 59fd21c).
            # In HTML a script with a src attribute (any value, even none) runs the file, never its
            # body (Codex on #33, 58676c3); the src URL and its handlers are read elsewhere. An SVG
            # script has no src, and Svelte and Vue compile every script block, so those bodies stay.
            # A classic script's decoded source runs as a classic script, so its top-level
            # this.fetch is the global fetch too (Codex on #33, 0e67e12); a module's is not.
            def script_source(name, value, attrs):
                if name.lower() in ("src", "href", "xlink:href"):
                    payload = _data_url_document(value, None)
                    if isinstance(payload, list):
                        bodies.append(tuple(payload))
                        if not framework and any(k != "module" for k in script_kinds(attrs)) \
                                and any(_global_this_fetch(r, same_origin) for r in payload):
                            notes.append("fetch")
                    elif payload:
                        notes.append(payload[0])
            # Script sources are read once the document's entities are known: in an XML document
            # the type and the URL are what the parser hands over, entities expanded (below).
            inside, scripts, sources = [], [], []
            for m in _markup_parts(live, textarea, expr, inside):
                name = m.group(5) and TAG_NAME.match(m.group(5))
                if name and not name.group(1) and name.group(2).lower() == "script":
                    # A self-closing SVG <script href="data:..."/> has no body, but its source runs,
                    # unless its type makes it a data block (Codex on #33, aff43fa).
                    # Names are kept as written: XML's are case-sensitive (script_kinds).
                    tag_attrs = [(a.group(1), next((v for v in a.groups()[1:] if v is not None), ""))
                                 for a in HTML_ATTR.finditer(m.group(5), name.end())]
                    sources.append((m.group(5)[:name.end()].lstrip("<"), tag_attrs))
                if not (m.group(2) and m.group(3).lower() == "script"):
                    continue
                # Inside SVG or MathML (and in an .svg file) the parser decodes a script's text:
                # its character references can spell a call (f&#101;tch), so the decoded text is
                # read too (Codex on #33, 04ccd92), and CDATA holds end tags (662611f).
                foreign = (inside[-1] if textarea == "html" else not textarea) and not framework
                script = (SCRIPT_ELEMENT_FOREIGN.match(m.group(2)) if foreign else
                          SCRIPT_ELEMENT.match(m.group(2)) if framework else _html_script(m.group(2)))
                attrs = [(a.group(1), next((v for v in a.groups()[1:] if v is not None), ""))
                         for a in HTML_ATTR.finditer(script.group(1))]
                # A script's source that is a data: URL runs the URL's payload, whatever the URL's
                # own MIME type (Codex on #33, 04ccd92): src in HTML, href or xlink:href in SVG. The
                # element's type still decides: a data block's source never runs (aff43fa).
                sources.append((m.group(3), attrs))
                if textarea == "html" and not inside[-1] and any(name.lower() == "src" for name, _ in attrs):
                    continue
                scripts.append((script, foreign))
            if framework:
                # javascript: URLs in URL attributes of tags (Codex on #33, aff43fa), read before
                # v-pre blanking: a v-pre element's attributes are static, so its href still runs.
                # Tags are found with script and style bodies blanked, and in Svelte {...}
                # expressions too, so a ">" in one can't cut a tag short; values come from live.
                urls = _markup_mask(text, bodies=True, rcdata=plain, textarea=textarea, expressions=expr)
                urls = _svelte_braces_blanked(urls) if framework == "svelte" else urls
                for tag in HTML_TAG.finditer(urls):
                    for attr in HTML_ATTR.finditer(urls, tag.start(1), tag.end(1)):
                        if attr.group(1).lower() in JS_URL_ATTRS:
                            value = next((live[attr.start(k):attr.end(k)] for k in (2, 3, 4) if attr.start(k) >= 0), "")
                            if (found := _javascript_url(value)):
                                bodies.append(found)
            if framework == "vue":
                # v-pre subtrees are shown as written: no handler, directive or {{ }} there runs. Script
                # elements were taken above, so a v-pre span can't hide one.
                live = _blank_spans(live, pre)
            # In an XML document an entity's replacement can be markup, which makes elements no raw
            # tag shows (<!ENTITY s "<script>...</script>"> and &s;; Codex security review on #33,
            # bbe1774), so an .svg file's subset is read whether or not a raw script was found.
            xml_document = not framework and textarea != "html"
            entities = _xml_entities(text) if xml_document or any(foreign for _, foreign in scripts) else {}
            used = _xml_content_refs(text) if xml_document else set()
            if entities is None:
                # A parameter entity can declare any general entity, markup included: with a
                # script, or with an entity used in the content that the reader can't account for.
                # In an XML document it can also declare an ATTLIST default handler, which needs
                # neither (<!ENTITY % d "<!ATTLIST svg onload CDATA 'fetch(u)'>"> %d;; Codex
                # security review on #33, e500d58), so there it always fails closed.
                if xml_document or scripts or used - XML_PREDEFINED:
                    notes.append(XML_PARAMETER_UNREAD)
                entities = {}
            elif any(entities.get(name) is not None and "<" in entities[name] for name in used):
                notes.append(XML_ENTITY_MARKUP)
            elif any(name in entities and entities[name] is None for name in used):
                # A used entity past the budget wasn't read, so it may be markup too (Codex on
                # #33, f028160): fails closed with or without a raw script.
                notes.append(XML_ENTITY_OVERFLOW)
            budget = [XML_ENTITY_CAP]   # what entity expansion may add, for the whole document

            def xml_attr(value):
                """An attribute value's readings: as written, HTML-decoded, and, in an XML
                document, with declared entities expanded, as the XML parser hands it to the
                handler (Codex security review on #33, f028160). Past the budget it fails closed."""
                if not (xml_document and entities) or "&" not in value:
                    return (_html_unescape(value),)
                try:
                    return (_html_unescape(value), _html_unescape(_xml_expand(value, entities, budget)))
                except _XmlEntityOverflow:
                    notes.append(XML_ENTITY_OVERFLOW)
                    return (_html_unescape(value),)

            def script_kinds(attrs):
                """A script's type readings, parameters dropped and case folded: HTML-decoded, and
                in an XML document also with declared entities expanded, since the parser decides
                with the expanded value (<script type="&js;">; Codex security review on #33,
                18bcd39). It runs if any reading is JavaScript. HTML folds attribute names; XML
                doesn't, so there TYPE is not the type and an exact-name reading is added too
                (<script TYPE="text/plain"> runs in an .svg file; Codex security review on #33,
                93e9341)."""
                kinds = [next((value for name, value in attrs if name.lower() == "type"), "")]
                if xml_document:
                    kinds.append(next((value for name, value in attrs if name == "type"), ""))
                return [k.split(";")[0].strip(" \t\n\f\r").lower() for kind in dict.fromkeys(kinds) for k in xml_attr(kind)]
            # In an XML document the DOCTYPE's ATTLIST defaults are attributes too (f028160): a
            # default href on <script> is its source (Codex on #33, 93e9341). A defaulted type is
            # one more reading, so a default can only add a way for the script to run.
            defaults = _xml_attlist_defaults(text) if xml_document else {}
            def declared_for(element):
                """The defaults that reach an element. The unprefixed reading renames <s:script>
                to <script> but not its ATTLIST key, so an unprefixed script or style also takes
                the defaults declared for any prefixed name with that local part (Codex on #33,
                2ba3e92). Prefixes aren't resolved, so this can only add."""
                declared = dict(defaults.get(element, {}))
                if ":" not in element and element.lower() in ("script", "style"):
                    for name, attrs in defaults.items():
                        if name.rpartition(":")[2] == element and name != element:
                            for attr, value in attrs.items():
                                declared.setdefault(attr, value)
                return declared
            def with_defaults(element, attrs):
                declared = declared_for(element)
                return attrs + [(name, value) for name, value in declared.items() if all(name != given for given, _ in attrs)]
            for element, attrs in sources:
                merged = with_defaults(element, attrs)
                if framework or any(k in JS_TYPES for k in script_kinds(attrs) + script_kinds(merged)):
                    attrs = merged
                    for name, value in attrs:
                        # An entity can spell the source URL too (href="&d;"): both readings,
                        # each decoded once by script_source.
                        readings = [value]
                        if xml_document and entities and "&" in value:
                            try:
                                readings.append(_xml_expand(value, entities, budget))
                            except _XmlEntityOverflow:
                                notes.append(XML_ENTITY_OVERFLOW)
                        for reading in dict.fromkeys(readings):
                            script_source(name, reading, attrs)
            for script, foreign in scripts:
                written = [(a.group(1), next((v for v in a.groups()[1:] if v is not None), ""))
                           for a in HTML_ATTR.finditer(script.group(1))]
                kinds = script_kinds(written) + script_kinds(with_defaults(re.match(r"<([^\t\n\f\r />]*)", script.group(0)).group(1), written))
                # Svelte and Vue compile every <script> block in a component, whatever its type.
                if script.group(2) is not None and (framework or any(k in JS_TYPES for k in kinds)):
                    if foreign:
                        try:
                            parsed = _xml_text(script.group(2), entities, budget)
                        except _XmlEntityOverflow:
                            notes.append(XML_ENTITY_OVERFLOW)
                            parsed = _xml_text(script.group(2))
                    bodies.append((script.group(2), parsed) if foreign else script.group(2))
                    # In a classic script, top-level "this" is the global object, so this.fetch is
                    # the global fetch (Codex on #33, 7d69bf1); a module's top-level this is
                    # undefined, and inside a function or class it is something else.
                    if not framework and any(k != "module" for k in kinds) and \
                            any(_global_this_fetch(b, same_origin) for b in ([script.group(2), parsed] if foreign else [script.group(2)])):
                        notes.append("fetch")
            # Handlers quoted or not (<body onload=fetch(u)>; Codex on #33).
            if framework:
                # Only a tag's attributes are handlers: the same text in a text node, in another
                # attribute's value or in a <script> or <style> body is inert (Codex on #33,
                # ac356c7 and 00506b2). Script and style bodies are blanked before tags are found,
                # and in Svelte so are {...} expressions, so a ">" in one can't end a tag early.
                # Values are read from the unblanked text. A Svelte brace value (on:click={...},
                # onclick={...}; Codex on #33, 781ce81) is read to its matching "}" by the JS
                # scanner, so a "}" in a comment, string or regex doesn't close it (6de6e66).
                masked = _markup_mask(text, bodies=True, rcdata=plain, textarea=textarea, expressions=expr)
                if framework == "vue":
                    masked = _blank_spans(masked, pre)
                masked = _svelte_braces_blanked(masked) if framework == "svelte" else masked
                for tag in HTML_TAG.finditer(masked):
                    for attr in HTML_ATTR.finditer(masked, tag.start(1), tag.end(1)):
                        if FRAMEWORK_HANDLER.match(attr.group(1)) and attr.group(0) != attr.group(1):
                            start = attr.start(4)
                            if start >= 0 and live.startswith("{", start):
                                end = _scan_code(live, start + 1, False, True)[1]
                                bodies.append(live[start + 1:max(start + 1, end - 1)])
                                continue
                            bodies.append(tuple(_html_unescape(live[attr.start(k):attr.end(k)])
                                                for k in (2, 3, 4) if attr.start(k) >= 0))
            else:
                # In plain HTML and SVG a handler is an attribute of a real tag: read each tag's
                # attributes in order, so "onclick=..." inside another attribute's value or in text is
                # inert (Codex on #33, 8af81e0). A tag ends where the browser ends it, at a ">" outside
                # quotes. Svelte and Vue keep the broad search above: a ">" inside {...} would cut a tag
                # short there and hide the handlers after it.
                # Script and style contents are raw text, not markup: a tag spelled inside a string
                # there is no element (Codex on #33, 037662d); the bodies themselves are scanned as code.
                # In an XML document the DOCTYPE's ATTLIST defaults are attributes too: a default
                # handler runs on every element of that type with no tag showing it (f028160).
                masked = _markup_mask(text, bodies=True, rcdata=plain, textarea=textarea)
                tags = []
                for tag in (XML_TAG if xml_document else HTML_TAG).finditer(masked):
                    attrs = [(a.group(1), next((v for v in a.groups()[1:] if v), "")) for a in HTML_ATTR.finditer(tag.group(1))]
                    # A default reaches only elements of its type that don't set the attribute
                    # (Codex on #33, e500d58): an explicit onload replaces the declared one.
                    element = masked[tag.start() + 1:tag.start(1)]
                    declared = declared_for(element)
                    added = [(name, value) for name, value in declared.items()
                             if all(name != given for given, _ in attrs)]
                    # An entity-expanded or defaulted value is loaded like a written one (<image
                    # href="&u;"/>; Codex security review on #33, 93e9341): each is written out as
                    # a tag of its own, as the parser hands it over, and read as markup, so the
                    # absolute-URL and data: readers see it.
                    if xml_document:
                        merged = [(name, readings[-1]) for name, readings in ((n, xml_attr(v)) for n, v in attrs)
                                  if readings[-1] != readings[0]] + \
                                 [(name, reading) for name, value in added for reading in dict.fromkeys(xml_attr(value))]
                        def quote(value):
                            return value.replace("&", "&amp;").replace("<", "&lt;").replace('"', "&quot;")
                        for name, value in merged:
                            if value:
                                notes.extend(_offline_web(f'<{element} {name}="{quote(value)}"/>', same_origin,
                                                          True, None, False, depth, True, True))
                        # The merged element is also read whole, its sibling attributes and, for a
                        # script, its body included: an entity-expanded or defaulted
                        # type="importmap" makes the body an import map (Codex security review on
                        # #33, 2ba3e92). The prefixed reading stays on, so <s:script> is a script.
                        if merged:
                            whole = {name: xml_attr(value)[-1] for name, value in attrs}
                            for name, value in added:
                                whole.setdefault(name, xml_attr(value)[-1])
                            body = ""
                            if element.rpartition(":")[2].lower() == "script" and not tag.group(0).endswith("/>"):
                                close = text.find("</" + element, tag.end())
                                body = text[tag.end():close if close >= 0 else len(text)] + f"</{element}>"
                            opened = " ".join(f'{n}="{quote(v)}"' for n, v in whole.items())
                            notes.extend(_offline_web(f"<{element} {opened}>" + (body or "</" + element + ">"),
                                                      same_origin, True, None, False, depth, True, True))
                    tags.append(attrs + added)
                for tag_attrs in tags:
                    for attr_name, value in tag_attrs:
                        if HANDLER_NAME.match(attr_name):
                            if value:
                                bodies.append(xml_attr(value))
                        elif attr_name.lower() in JS_URL_ATTRS:
                            for reading in dict.fromkeys((value,) + xml_attr(value) if xml_document else (value,)):
                                if (payload := _javascript_url(reading)):
                                    bodies.append(payload)
            # Template expressions run when the component renders, not only in handlers (Codex on #33,
            # a99e25f), but only in a framework's own files: in plain HTML or SVG "{fetch(u)}" is text
            # (Codex on #33, e1f58f6). Read: every {...} outside <script>, <style> and HTML comments
            # (Svelte {#await fetch(u)}, {x}; Vue {{ x }}), to its matching "}" by the JS scanner, and
            # in Vue its bound and directive attributes (:src="...", v-if="...", v-bind:title="...").
            if framework in ("svelte", "vue"):
                rest = _markup_mask(text, scripts=True, expressions=expr)
                if framework == "vue":
                    rest = _blank_spans(rest, pre)
                scan = rest
                if framework == "vue":
                    # Vue interpolates {{ }} only in text, so walk left to right: a tag (its quoted
                    # values included) is skipped whole, so {{ }} in an attribute is text (Codex on #33,
                    # f79c0d8), and {{ }} is read to its close by the JS scanner before any "<" inside
                    # it can be taken for a tag ({{ a <b ? fetch(u) : v }}; Codex on #33, 8af81e0).
                    pos, scan = 0, ""   # nothing left for the single-brace loop below
                    while (m := VUE_PARTS.search(rest, pos)):
                        if m.group(0) == "{{":
                            end = _scan_code(rest, m.end(), False, True)[1]
                            bodies.append(rest[m.end():max(m.end(), end - 1)])
                            pos = max(end, m.end())
                        else:
                            pos = m.end()
                # Svelte's single-brace expressions (Vue's were read above, and in Vue a single brace is
                # text; Codex on #33, 9fb9707).
                brace = "{"
                i = scan.find(brace)
                while i >= 0:
                    # A Svelte block tag is not JS: {/if} is skipped whole (its "/" would open a regex
                    # that hides what follows), and {#if x}, {:else if x}, {@html x} lose the tag word.
                    close = framework == "svelte" and re.compile(r"\{\s*/[\w-]*\s*\}").match(scan, i)
                    if close:
                        i = scan.find(brace, close.end())
                        continue
                    start = re.compile(r"\{\s*(?:[#:@/][\w-]*)?").match(scan, i).end()
                    end = _scan_code(scan, start, False, True)[1]
                    bodies.append(scan[start:max(start, end - 1)])
                    i = scan.find(brace, max(end, i + 1))
                if framework == "vue":
                    # Directive values are read quoted or not (v-if=fetch(u); Codex on #33, 8545982).
                # "#name=" is v-slot:name, whose pattern's default initializers run (Codex on #33,
                # 801d7e8).
                # A dynamic argument is an expression in the attribute's name (:[fetch(u)]="v",
                    # v-bind:[x], @[x], #[x]; Codex security review on #33, 2367ade).
                    # Only in a tag's attribute names: other attributes' quoted values are blanked
                    # first, and text nodes are not read (Codex on #33, 2ae3a23). Vue reads the
                    # argument to the end of the attribute name, not to the first "]"
                    # (:[(keys[0],fetch(u))]; Codex on #33, efb95a8): the whole name after "[" is
                    # read, modifiers and the closing "]" included, which can only add.
                    bodies += [_html_unescape(arg) for tag in HTML_TAG.finditer(rest) for arg in
                               re.findall(r"(?<![\w-])(?:v-[\w-]+:|[:@#])\[([^\t\n\f\r >=]*)", re.sub(
                                   r"=[\t\n\f\r ]*(?:\"[^\"]*\"|'[^']*')", lambda v: " " * len(v.group(0)), tag.group(1)))]
                    # Only a tag's attributes are directives: the same words in a text node or in
                    # another attribute's value are displayed, not run (Codex on #33, 377f423).
                    bodies += [tuple(_html_unescape(v or "") for v in attr.groups()[1:])
                               for tag in HTML_TAG.finditer(rest)
                               for attr in HTML_ATTR.finditer(tag.group(1))
                               if VUE_DIRECTIVE.fullmatch(attr.group(1)) and attr.group(0) != attr.group(1)]
            return bodies

        bodies = read(None)
        if framework:
            known = set(bodies)
            bodies += [body for body in read(framework) if body not in known]
        parts = [part for body in bodies for part in ([body] if isinstance(body, str) else body) if part]
        # A decoded body (a script's data: source, an HTML-decoded handler) can hold a data:
        # import the raw text doesn't show (import('d&#97;ta:...'); Codex on #33, 93e9341).
        found = list(dict.fromkeys(notes)) + [api for part in parts for api in _offline_script(part, same_origin)] \
            + list(dict.fromkeys(api for part in parts for api in _data_imports(part, same_origin, depth)))
        # A decoded body can also name an absolute URL the raw text spells encoded
        # (src="data:text/javascript,import%28%27https%3A..."; Codex on #33, 2ba3e92): bodies not
        # found verbatim in the text are read for absolute URLs too.
        found += list(dict.fromkeys(api for part in dict.fromkeys(parts) if part not in text
                                    for api in _absolute_urls(part)))
        # A JS body's string escapes are decoded before a URL in it is loaded (<script>s.src =
        # '\150ttps://x'</script>; Codex security review on #33, 571bc1a).
        known = set(found)
        found += list(dict.fromkeys(api for part in dict.fromkeys(parts) if "\\" in part
                                    for unescaped in [_js_unescape(part)] if unescaped != part
                                    for api in _absolute_urls(unescaped) if api not in known))
    else:
        found = _offline_script(text, same_origin)
        # JSX text isn't JS: its apostrophes (Don't ... it's) would pair up as a string and hide the
        # {...} between them. A second reading blanks JSX text first; its findings are added, so a
        # misread (a TS cast taken for a tag) can only add, never hide (Codex on #33, 854114a).
        # In a .jsx or .tsx file JSX is the grammar, so only that reading counts: its text is text
        # (<p>fetch(url)</p>; Codex on #33, 59fd21c). Elsewhere both readings are kept.
        # Two JSX readings: one where "<" can start an element anywhere, one where only in code.
        # A "<p>" in a comment can't hide code from the second, and JSX-text apostrophes that pair
        # like a string can't hide an element from the first.
        try:
            views = [_jsx_view(text), _jsx_view(text, lexical=True)]
            # "<panel extends>" is JSX with a prop named extends, while "<T extends U>(x) =>" is a
            # generic arrow; TypeScript tries the one and falls back to the other. Both are read:
            # the readings below take extends as a prop (Codex security review on #33, 5d8f9ee).
            if re.search(r"<\s*(?:[^\W\d]|\$|(?![\x00-\x7f])[" + JS_ID + r"])[" + JS_ID + r"]*\s+extends\b", text):
                views += [_jsx_view(text, generic_extends=False), _jsx_view(text, lexical=True, generic_extends=False)]
            if _slash_before_element(text):
                views += [_jsx_view(text, slash=True), _jsx_view(text, lexical=True, slash=True)]
        except ValueError:
            found.append("JSX nested too deeply to read (fails closed)")
        else:
            seen = [api for view in views for api in _offline_script(view, same_origin)]
            if jsx:
                found = list(dict.fromkeys(seen))
            else:
                found += [api for api in dict.fromkeys(seen) if api not in found]
    if markup:
        # These readers mask text-only contents as the handler reader does, so an iframe, meta
        # or import map spelled inside a textarea or title makes nothing (Codex on #33, 87efa40).
        # In an XML document the import map is read with the DOCTYPE's entities (49132c7).
        map_entities = (_xml_entities(text) or {}) if framework is None and textarea != "html" else None
        found += _meta_refresh_urls(text, plain, textarea) + \
            _import_map_urls(text, textarea, same_origin, depth, map_entities)
        # An iframe's srcdoc is a document of its own, parsed and run (Codex security review on
        # #33, 2367ade): decoded once and read as HTML, three levels deep at most.
        tag_pattern = XML_TAG if framework is None and not plain else HTML_TAG
        for tag in tag_pattern.finditer(_markup_mask(text, bodies=True, rcdata=plain, textarea=textarea)):
            for attr in HTML_ATTR.finditer(tag.group(1)):
                # A data: URL holding an HTML, XML or SVG document (<iframe src>, <object data>,
                # <embed src>) is loaded and run like srcdoc (Codex security review on #33,
                # 58676c3): decoded and read as markup the same way. Any element counts, but only
                # in an attribute followed as a URL: in title or data-* it is text (Codex on #33,
                # 839cda8).
                value = next((v for v in attr.groups()[1:] if v is not None), None)
                # An element that loads its URL as an image or a stylesheet never runs the
                # document's scripts (Codex on #33, 522f728).
                loads = not (re.match(r"<([^\t\n\f\r />\"']*)", tag.group(0)).group(1).lower().split(":")[-1] in IMAGE_ELEMENTS
                             and attr.group(1).lower() in ("src", "href", "xlink:href"))
                doc = (_data_url_document(value) if value and loads and attr.group(1).lower() in JS_URL_ATTRS
                       else None)
                if doc is not None:
                    if depth >= 3:
                        found.append("data: URL nested too deeply to read (fails closed)")
                    elif isinstance(doc, list):
                        for reading in doc:
                            # Read as HTML and as XML: an XHTML or SVG document is parsed as XML,
                            # where a script's character references are decoded (Codex on #33,
                            # 522f728). Both readings' findings are added.
                            found += _offline_web(reading, same_origin, True, None, False, depth + 1)
                            found += _offline_web(reading, same_origin, True, None, False, depth + 1, xml=True)
                    else:
                        found.append(doc[0])
                if not re.match(r"(?i)<iframe(?=[\t\n\f\r />]|$)", tag.group(0)):
                    continue
                if attr.group(1).lower() == "srcdoc":
                    doc = _html_unescape(next((v for v in attr.groups()[1:] if v is not None), ""))
                    if depth >= 3:
                        found.append("srcdoc nested too deeply to read (fails closed)")
                    elif doc:
                        found += _offline_web(doc, same_origin, True, None, False, depth + 1)
    # URLs in attributes, CSS (<style>, style="", el.style) and module imports, read from the raw
    # text: a commented-out one is flagged too, which an allow line or deleting it fixes.
    found += _absolute_urls(text)
    # A JS string's escapes are decoded before its URL is loaded (s.src = '\x68ttps://x'; Codex
    # security review on #33, 058dca3): a reading with every escape decoded is added. Only code
    # takes JS escapes: in markup the JS bodies are decoded (above), never an HTML attribute value
    # (<a href="\x68ttps://x"> is a relative path; Codex on #33, 571bc1a).
    if not markup and "\\" in text:
        unescaped = _js_unescape_outside_jsx_attrs(text) if jsx else _js_unescape(text)
        if unescaped != text:
            known = set(found)   # not the list: a file can name thousands of hosts
            found += [f for f in _absolute_urls(unescaped) if f not in known]
    # In an XML document a <style>'s text, like any text, reaches CSS with the DOCTYPE's entities
    # expanded (@import "&scheme;&rest;"; Codex security review on #33, 49132c7): the document
    # is read once more with them expanded, which can only add. Past the budget it fails closed.
    if markup and map_entities and "&" in text:
        try:
            expanded = _xml_expand(text, map_entities, [XML_ENTITY_CAP])
        except _XmlEntityOverflow:
            found.append(XML_ENTITY_OVERFLOW)
        else:
            if expanded != text:
                found += _absolute_urls(expanded)
    if RAW_HTML_SINK.search(text):
        known = set(found)
        found += [f for f in _raw_html_literals(text, same_origin, depth, markup, textarea if markup else True, framework if markup else None) if f not in known]
    return found + _data_imports(text, same_origin, depth)


# Bindings that render their value as HTML: Vue v-html, Svelte {@html}, JSX srcDoc and
# dangerouslySetInnerHTML's __html (Codex security review on #33, 4a9cc06). Group 1 is v-html's
# HTML attribute value (entity-encoded JS), group 2 a JSX string attribute (HTML, no JS escapes).
RAW_HTML_SINK = re.compile(r"(?<![\w$-])(?:v-html\s*=\s*(\"[^\"]*\"|'[^']*'|[^\s>]+)|srcDoc\s*=\s*(?:(\"[^\"]*\"|'[^']*')|\{)"
                           r"|dangerouslySetInnerHTML\s*=\s*\{|[\"'`]?__html[\"'`]?\s*:|\{\s*@html\b)")
JS_STRING_LITERAL = re.compile(r"\"(?:[^\"\\\n]|\\[\s\S])*\"|'(?:[^'\\\n]|\\[\s\S])*'|`(?:[^`\\]|\\[\s\S])*`")
# A literal or a comment, whichever starts first: a comment's apostrophes and punctuation are not
# code (Codex on #33, 9a1cfa0). Group 1 is a literal.
JS_LITERAL_OR_COMMENT = re.compile(r"(" + JS_STRING_LITERAL.pattern + r")|/\*[^*]*\*+(?:[^/*][^*]*\*+)*/|//[^\n\r\u2028\u2029]*")
SCRIPT_BODY = re.compile(r"(?is)<script(?=[\t\n\f\r />])(?:[^>\"']|\"[^\"]*\"|'[^']*')*>(.*?)(?:</script|$)")
RAW_HTML_WINDOW = 65536
# Payload characters read per file: sinks whose expressions run on past each other (no closing
# bracket) would otherwise be read once per sink. Past it the file fails closed.
RAW_HTML_BUDGET = 1 << 18


def _js_skip(text, i, mask):
    """At i in text (one expression's code), the end of the string, template or regex literal or
    comment starting there and whether it is a string or template literal; or None. A regex
    literal is lexed as one token, so its quotes open no string (/don't/; Codex security review on
    #33, 2c10866). mask (as long as text) records the literals (1) and comments (2) passed, so a
    "/" is judged on code only: neither a comment's punctuation nor a literal's text can decide
    whether it divides."""
    c = text[i]
    if c not in "\"'`/":
        return None
    m = JS_LITERAL_OR_COMMENT.match(text, i)
    if m:
        mask[i:m.end()] = (b"\x01" if m.group(1) else b"\x02") * (m.end() - i)
        return m.end(), bool(m.group(1))
    if c == "/":
        end = _regex_literal_end(text, i, 0, mask)
        if end > 0:
            mask[i:end] = b"\x01" * (end - i)
            return end, False
    return None


def _js_string_literals(text):
    """The string and template literals of an expression's code, in order (comments and regex
    literals passed over)."""
    i, n, mask, found = 0, len(text), bytearray(len(text)), []
    while i < n:
        token = _js_skip(text, i, mask)
        if token:
            if token[1]:
                found.append(text[i:token[0]])
            i = token[0]
        else:
            i += 1
    return found


def _expression_end(text, start):
    """Where the expression starting at start ends: the first , ; ) ] or } outside strings,
    comments, regex literals and brackets, or the end of a bounded window."""
    window = text[start:min(len(text), start + RAW_HTML_WINDOW)]
    depth, i, end, mask = 0, 0, len(window), bytearray(len(window))
    while i < end:
        c = window[i]
        token = _js_skip(window, i, mask)
        if token:
            i = token[0]
            continue
        if c in "([{":
            depth += 1
        elif c in ")]}":
            if not depth:
                return start + i
            depth -= 1
        elif c in ",;" and not depth:
            return start + i
        i += 1
    return start + end


def _code_at(mask, text, p):
    """Whether position p is code: outside every comment and literal, or the opening quote of a
    quoted key that is the whole literal ('__html': ...)."""
    return not mask[p] or (text[p] in "\"'`" and (p == 0 or not mask[p - 1])
                           and text.startswith(text[p] + "__html" + text[p], p))


# A <title> element holds text only (RCDATA), so a "<script>" inside it opens nothing. The markup
# walk doesn't model it (it errs toward reading more), so raw-HTML sinks get a second reading with
# titles blanked (Codex security review on #33, 2c10866).
TITLE_ELEMENT = re.compile(r"(?is)<title(?=[\t\n\f\r />]|$)(?:[^>\"']|\"[^\"]*\"|'[^']*')*>.*?(?:</title(?=[\t\n\f\r />])[^>]*>?|$)")
SCRIPT_END_TAG = re.compile(r"(?is)</script(?=[\t\n\f\r />])[^>]*>?$")


def _script_spans(text, textarea, expressions=None):
    """The (start, end) of each script body the markup walk finds, as _offline_web finds them:
    a "<script>" inside a comment, a <textarea> or a quoted value is not one, and an HTML
    script ends where the tokenizer ends it. With expressions ("vue" or "svelte"), nor is one
    inside a template expression ({'<script>'})."""
    spans = []
    for part in _markup_parts(text, textarea, expressions):
        if not (part.group(2) and part.group(3).lower() == "script"):
            continue
        head = SCRIPT_ELEMENT.match(text, part.start())
        if not head or head.group(2) is None:
            continue
        tail = SCRIPT_END_TAG.search(part.group(2))
        spans.append((head.start(2), part.start() + len(part.group(2)) - (len(tail.group(0)) if tail else 0)))
    return spans


def _raw_html_active(text, markup, textarea=True, framework=None):
    """Whether a raw-HTML sink starting at a position is live syntax, not words in a comment or a
    string (Codex on #33, 9a1cfa0). In JS, outside every comment and literal in one of the readings
    (the raw text and its two JSX views, so JSX-text apostrophes can't hide a sink). In markup,
    v-html and {@html} outside HTML comments and scripts, and the JS sinks only in a script's code.
    With framework, as _offline_web reads it: markup first and expressions first."""
    if not markup:
        views = [text]
        try:
            views += [_jsx_view(text), _jsx_view(text, lexical=True)]
        except ValueError:
            pass
        masks = [_js_lexical_mask(v, True) for v in views if len(v) == len(text)]
        return lambda m: any(_code_at(mask, text, m.start()) for mask in masks)
    # Script bodies come from the markup walk, not a search for "<script>": one inside an HTML
    # comment (Codex security review on #33, 984fc98), a <textarea> or a <title> (2c10866) opens
    # nothing. Readings: titles kept and titles blanked; in Svelte and Vue, each also with
    # template expressions read first, as _offline_web does, so a "<script>" or "<!--" in an
    # expression's string opens nothing (ea07067). A sink live in any reading is live.
    untitled = TITLE_ELEMENT.sub(lambda t: re.sub(r"[^\n]", " ", t.group(0)), text)
    readings = []
    for expr in (None, framework) if framework else (None,):
        shown = _markup_mask(text, expressions=expr)
        readings.append((shown, _script_spans(text, textarea, expr)))
        if untitled != text:
            readings.append((shown, _script_spans(untitled, textarea, expr)))
    bodies = {}   # (start, end): the body and its lexical mask, made once
    def body(a, b):
        if (a, b) not in bodies:
            bodies[(a, b)] = (text[a:b], _js_lexical_mask(text[a:b], True))
        return bodies[(a, b)]
    def active(m):
        p = m.start()
        js = m.group(0).lstrip("\"'`").startswith(("srcDoc", "dangerously", "__html"))
        for shown, spans in readings:
            if shown[p] != text[p]:
                continue
            # Spans are in order and disjoint: the one holding p, if any, is the last to start
            # at or before it.
            k = bisect.bisect_right(spans, (p, len(text) + 1)) - 1
            inside = spans[k] if k >= 0 and spans[k][0] <= p < spans[k][1] else None
            if inside:
                if js and _code_at(body(*inside)[1], body(*inside)[0], p - inside[0]):
                    return True
            elif not js:
                return True
        return False
    return active


def _raw_html_literals(text, same_origin, depth, markup=False, textarea=True, framework=None):
    """Findings in the literal markup a raw-HTML binding renders: its string literals, joined in
    order and JS-unescaped, read as an HTML document like an iframe's srcdoc (three levels deep at
    most). Only literals are read; an expression's runtime value is not known here."""
    found, seen, active, budget = [], set(), _raw_html_active(text, markup, textarea, framework), RAW_HTML_BUDGET
    for m in RAW_HTML_SINK.finditer(text):
        if not active(m):
            continue
        if m.group(2) is not None:
            doc = _html_unescape(m.group(2)[1:-1])
        else:
            if m.group(1) is not None:
                value = m.group(1)
                expr = _html_unescape(value[1:-1] if value[0] in "\"'" else value)
            else:
                expr = text[m.end():_expression_end(text, m.end())]
            doc = _js_unescape("".join(s[1:-1] for s in _js_string_literals(expr)))
        # Each distinct payload is read once: a file repeating one binding costs one reading.
        if "<" not in doc or doc in seen:
            continue
        seen.add(doc)
        budget -= len(doc)
        if budget < 0:
            found.append("raw HTML too large to read (fails closed)")
            break
        if depth >= 3:
            found.append("raw HTML nested too deeply to read (fails closed)")
        else:
            found += [f for f in _offline_web(doc, same_origin, True, None, False, depth + 1) if f not in found]
    return found


# JS escapes, Annex B legacy octal included (\150 is "h" in a classic script; Codex security
# review on #33, 571bc1a): \0 to \377, at most two digits after a 4-7.
JS_ESCAPE = re.compile(r"\\(?:x([0-9A-Fa-f]{2})|u([0-9A-Fa-f]{4})|u\{([0-9A-Fa-f]{1,6})\}|(\r\n|[\n\r\u2028\u2029])"
                       r"|([0-3][0-7]{0,2}|[4-7][0-7]?)|([\s\S]))")
JS_SIMPLE_ESCAPES = {"n": "\n", "t": "\t", "r": "\r", "b": "\b", "f": "\f", "v": "\v"}


def _js_unescape_outside_jsx_attrs(text):
    """For a .jsx or .tsx file: _js_unescape everywhere but the JSX literal attribute values that
    both JSX readings (any "<", and only a "<" in code) agree on, which stay as written. A JSX
    attribute string takes no JS escapes (<a href="\\x68ttps://x"> is a relative path; Codex on
    #33, 3e137f6), while a JS string holding markup ('<img src="\\x68ttps://x">') is decoded: the
    reading that starts no element in a string doesn't take it for an attribute. (Doubling their
    backslashes instead would turn a leading \\ into //, a protocol-relative URL.) Past the JSX
    budget everything is decoded, so it can only add."""
    try:
        first, second = set(), set()
        _jsx_view(text, spans=first)
        _jsx_view(text, lexical=True, spans=second)
    except ValueError:
        return _js_unescape(text)
    out, last = [], 0
    for start, end in sorted(first & second):
        if start < last:
            continue
        out += [_js_unescape(text[last:start]), text[start:end]]
        last = end
    return "".join(out) + _js_unescape(text[last:])


def _js_unescape(text):
    """The text with every JS escape decoded wherever it stands (s.src = '\\x68ttps://x' reads as
    'https://x'; Codex security review on #33, 058dca3). Literals aren't looked for: an apostrophe
    in a comment or a regex paired with a literal's opener and hid its escapes (571bc1a), and a
    backslash pairs the same way inside a literal or out. A decoded quote or backslash keeps its
    escape, so every literal's bounds stay where they were. Escapes outside strings (a regex, a
    comment) are decoded too: this reading can only add findings."""
    def one(e):
        if e.group(4) is not None:
            return ""   # a line continuation
        if e.group(6) is not None:
            c = JS_SIMPLE_ESCAPES.get(e.group(6), e.group(6))
        elif e.group(5) is not None:
            c = chr(int(e.group(5), 8))
        else:
            code = int(e.group(1) or e.group(2) or e.group(3), 16)
            c = chr(code) if code <= 0x10FFFF else "\ufffd"
        return e.group(0) if c in "\"'`\\" else c
    return JS_ESCAPE.sub(one, text)


# A .js file may be loaded as a classic script, where top-level this is the global object, so
# this.fetch(...) is the global fetch (Codex security review on #33, 058dca3). A file with an
# import or export statement is a module, and one using require, module.exports or exports. is
# CommonJS: in both, top-level this is not the global object. "import" and "export" must end
# there (imported() is a call; Codex on #33, 571bc1a), and a bare require( is no evidence: AMD
# spells it the same in a browser classic script (Codex security review on #33, 571bc1a).
# The keywords end at a JS identifier boundary, not a Python one: a combining mark (U+0301)
# continues an identifier, so export\u0301ed() is a call (Codex on #33, 3e137f6).
JS_MODULE_SYNTAX = re.compile(r"(?m)(?:^|[;}])[ \t]*(?:import(?:[ \t]*[*{\"'`]|[ \t]+[\w$]|[ \t]*\.meta(?![" + JS_ID + r"]))"
                              r"|export(?![" + JS_ID + r"]))"
                              r"|(?<![" + JS_ID + r".])import\.meta(?![" + JS_ID + r"])")
JS_COMMONJS = re.compile(r"(?<![" + JS_ID + r".])(?:module\s*\.\s*exports(?![" + JS_ID + r"])"
                         r"|exports\s*\.\s*[" + JS_ID + r"])")


def _classic_script(text):
    code = code_only(text, False)
    return not (JS_MODULE_SYNTAX.search(code) or JS_COMMONJS.search(code))


def _data_imports(text, same_origin, depth):
    """Findings in the modules that data: import specifiers hold (import "data:text/javascript,...",
    import('data:...;base64,...'), export ... from "data:..."; Codex security review on #33,
    18bcd39). Each payload is decoded as a script's data: source is (_data_url_document, any MIME
    type) and read as a module of its own, three levels deep at most. Read from the raw text, as
    absolute URLs are, so a commented-out one counts too. A specifier with no closing quote, a line
    break in a quoted one, or an interpolated template can't be read and fails closed; a backslash
    escape already fails closed as ESCAPED_IMPORT."""
    found = []
    for m in DATA_IMPORT.finditer(text):
        quote = m.group(1)
        end = text.find(quote, m.end())
        value = text[m.end(1):end]
        if end < 0 or (quote != "`" and "\n" in value) or (quote == "`" and "${" in value):
            found.append("data: module specifier not readable (fails closed)")
            continue
        # JS doesn't HTML-decode a specifier (&quot; stays text; Codex security review on #33,
        # 93e9341), but an SVG script's text is decoded first: both readings.
        docs = [_data_url_document(value, None, html=False)] + \
               ([_data_url_document(value, None)] if "&" in value else [])
        doc = next((d for d in docs if isinstance(d, tuple)), None) or \
            [r for d in docs if isinstance(d, list) for r in d] or None
        if doc is None:
            continue
        if depth >= 3:
            found.append("data: module nested too deeply to read (fails closed)")
        elif isinstance(doc, list):
            for reading in doc:
                found += _offline_web(reading, same_origin, False, None, False, depth + 1)
        else:
            found.append(doc[0])
    return found


DATA_URL_DOCUMENT_TYPES = {"text/html", "application/xhtml+xml", "image/svg+xml", "text/xml", "application/xml"}


def _data_url_document(value, types=DATA_URL_DOCUMENT_TYPES, html=True):
    """The document a data: URL attribute value holds, when its type is in types (HTML, XML or
    SVG by default; None for any type, as for a script's source, which runs whatever it holds): the
    value is decoded once, tabs and line breaks dropped and edge spaces and controls stripped as
    the URL parser does, then the body base64- or percent-decoded, returned as a list of
    readings (see the charset note below). None for any other value. A body
    that can't be decoded, or decodes past 2 MB, is returned as a one-item tuple naming the
    failure, so it fails closed. With html=False the value is not HTML-decoded first: JS reads a
    module specifier as written."""
    url = re.sub(r"[\t\n\r]", "", _html_unescape(value) if html else value).strip(URL_STRIP)
    head = re.match(r"(?i)data:([^,]*),", url)
    if not head:
        return None
    params = [p.strip(" \t\n\f\r").lower() for p in head.group(1).split(";")]
    if types is not None and params[0] not in types:
        return None
    body = urllib.parse.unquote_to_bytes(url[head.end():])
    if "base64" in params[1:]:
        try:
            body = base64.b64decode(re.sub(rb"[\t\n\f\r ]", b"", body) + b"==", validate=False)
        except ValueError:
            return ("data: URL document not decodable (fails closed)",)
    if len(body) > 2 * 1024 * 1024:
        return ("data: URL document too large to read (fails closed)",)
    # Decoded as the browser decodes it (Codex security review on #33, 00994de): a byte-order mark
    # is certain, then the declared charset, then UTF-8. A charset Python doesn't know fails
    # closed rather than being read as UTF-8.
    for bom, codec in ((b"\xef\xbb\xbf", "utf-8"), (b"\xff\xfe", "utf-16-le"), (b"\xfe\xff", "utf-16-be")):
        if body.startswith(bom):
            return [body[len(bom):].decode(codec, "replace")]
    charset = next((p.split("=", 1)[1].strip(" \t\n\f\r\"'") for p in params[1:] if p.startswith("charset=")), "utf-8")
    try:
        text = body.decode(charset or "utf-8", "replace")
    except LookupError:
        return ("data: URL document in an unknown encoding (fails closed)",)
    # A charset Python knows but a browser may not (utf-7) must not hide what the browser's
    # fallback reading shows: any reading other than UTF-8 comes with the UTF-8 one.
    plain = body.decode("utf-8", "replace")
    return [text] if text == plain else [text, plain]


XML_DOCTYPE_OPEN = re.compile(r"""(?i)<!DOCTYPE(?:[^\["'>]|"[^"]*"|'[^']*')*\[""")
# Where the real DOCTYPE can start: one spelled inside a comment, processing instruction or CDATA
# section is text, so the scan steps over those (Codex security review on #33, e500d58).
XML_DOCTYPE_SCAN = re.compile(r"(?s)<!--.*?(?:-->|$)|<\?.*?(?:\?>|$)|<!\[CDATA\[.*?(?:\]\]>|$)|(?i:<!DOCTYPE)")
# The internal subset's parts: comments, processing instructions, declarations read
# quote-aware (so a "]>" or "-->" in an entity value is part of the value), the closing "]",
# and anything else. A "]" that ends the subset is one outside all of these (Codex on #33, dc9b60a).
XML_SUBSET_TOKEN = re.compile(r"""(?s)<!--.*?(?:-->|$)|<\?.*?(?:\?>|$)|<!(?:[^"'>]|"[^"]*"|'[^']*')*>?|\]|[^<\]]+|<""")
XML_ENTITY = re.compile(r"(?s)<!ENTITY\s+([^\s%\"'<>&;]+)\s+(?:\"([^\"]*)\"|'([^']*)')\s*>")
XML_ENTITY_CAP = 1 << 16
XML_ENTITY_REF = re.compile(r"&([^\s&;<]+);")
XML_ENTITY_OVERFLOW = "SVG entities expand too far to read (fails closed)"
XML_PARAMETER_REF = re.compile(r"%[^\s%;<>&\"'\]]+;")
XML_PARAMETER_UNREAD = "SVG parameter entity in the DOCTYPE, not read (fails closed)"
XML_ENTITY_MARKUP = "SVG entity expands to markup, not read (fails closed)"
XML_PREDEFINED = frozenset(("lt", "gt", "amp", "quot", "apos"))


def _xml_subset_open(text):
    """The match that opens the document's real DOCTYPE internal subset (up to its "["), or None.
    A "<!DOCTYPE svg [ ]>" inside a prolog comment or processing instruction is not the DOCTYPE:
    searching the raw text found it first, so the real subset's entities went unread while the
    parser expanded them (Codex security review on #33, e500d58). The first DOCTYPE outside
    comments, PIs and CDATA is the one; if it has no internal subset, there is none."""
    for m in XML_DOCTYPE_SCAN.finditer(text):
        if m.group().upper() == "<!DOCTYPE":
            return XML_DOCTYPE_OPEN.match(text, m.start())
    return None


def _xml_char_refs(value):
    """An entity value's character references decoded, as an XML parser does when it reads the
    declaration (Codex on #33, dc9b60a): <!ENTITY a "&#38;b;"> holds the text "&b;", which then
    expands where a is used. A reference to no valid character is kept as written."""
    def char(m):
        code = int(m.group(1), 10) if m.group(1) else int(m.group(2), 16)
        return chr(code) if 0 < code <= 0x10FFFF and not 0xD800 <= code <= 0xDFFF else m.group(0)
    return re.sub(r"&#([0-9]+);|&#[xX]([0-9A-Fa-f]+);", char, value)


def _xml_entities(text):
    """The internal general entities a document's DOCTYPE declares (<!ENTITY net "fetch">), which
    an XML parser expands in script text (Codex security review on #33, 8b5b6ed), each mapped to
    its full expansion, nested references included. The first declaration of a name wins, as in
    XML; a declaration inside a DTD comment or processing instruction is none (dc9b60a).
    Parameter and external entities are left out: neither expands in content here, and nothing
    is ever fetched. An entity that refers to itself, directly or through others, is left out
    too: using one makes the document not well-formed, so the parser runs none of its scripts.
    Expansions share one XML_ENTITY_CAP budget; an entity past it maps to None, and using it
    fails closed (_xml_expand). A parameter-entity reference in the subset (%defs;) can declare
    whatever its text holds (<!ENTITY % defs "<!ENTITY net 'fetch'>">), and this reader doesn't
    expand those: the whole map is then None, and the caller fails closed (Codex security review
    on #33, 2402058). A "%" inside a declaration, comment or processing instruction is text."""
    found = {}
    opened = _xml_subset_open(text)
    for token in XML_SUBSET_TOKEN.finditer(text, opened.end()) if opened else ():
        if token.group() == "]":
            break
        if not token.group().startswith("<") and XML_PARAMETER_REF.search(token.group()):
            return None
        if (m := XML_ENTITY.fullmatch(token.group())):
            found.setdefault(m.group(1), _xml_char_refs(m.group(2) if m.group(2) is not None else m.group(3)))
    refs = {name: set(XML_ENTITY_REF.findall(value)) & found.keys() for name, value in found.items()}
    # Kahn's order on "refers to": an entity is expanded once everything it uses is, so each
    # value is read once; what is left waiting is on a cycle, or uses one, and is left out.
    waiting = {name: len(names) for name, names in refs.items()}
    users = {name: [] for name in found}
    for name, names in refs.items():
        for used in names:
            users[used].append(name)
    ready = [name for name, count in waiting.items() if not count]
    expanded, budget = {}, [XML_ENTITY_CAP]
    for name in ready:
        try:
            expanded[name] = _xml_expand(found[name], expanded, budget)
        except _XmlEntityOverflow:
            expanded[name] = None
        else:
            budget[0] -= len(expanded[name])
        for user in users[name]:
            waiting[user] -= 1
            if not waiting[user]:
                ready.append(user)
    return expanded


XML_ATTLIST = re.compile(r"(?s)<!ATTLIST\s+([^\s>]+)(.*)>")
XML_ATTDEF = re.compile(r"""\s+([^\s"'>()|]+)\s+(?:NOTATION\s*)?(?:\([^)]*\)|[A-Za-z]+)\s+(?:#REQUIRED|#IMPLIED|(?:#FIXED\s+)?(?:"([^"]*)"|'([^']*)'))""")


def _xml_attlist_defaults(text):
    """The default values the DOCTYPE's internal subset declares in ATTLIST declarations
    (<!ATTLIST svg onload CDATA "fetch(u)">), as {element name: {attribute: default}}. An XML
    parser gives each default to every element of that type that doesn't set the attribute itself,
    #FIXED ones included (Codex security review on #33, f028160); the caller applies them only so
    (Codex on #33, e500d58). Names compare exactly, as in XML, and the first declaration of an
    element's attribute wins. Character references are decoded, as the parser does; entity
    references are left for the caller. A declaration inside a DTD comment or processing
    instruction is none. An attribute with no default (#REQUIRED, #IMPLIED) gives nothing, but
    still binds the name, so a later default for it is ignored."""
    found = {}
    opened = _xml_subset_open(text)
    for token in XML_SUBSET_TOKEN.finditer(text, opened.end()) if opened else ():
        if token.group() == "]":
            break
        if (m := XML_ATTLIST.fullmatch(token.group())):
            element = found.setdefault(m.group(1), {})
            for d in XML_ATTDEF.finditer(m.group(2)):
                value = d.group(2) if d.group(2) is not None else d.group(3)
                element.setdefault(d.group(1), None if value is None else _xml_char_refs(value))
    return {name: {a: v for a, v in attrs.items() if v is not None} for name, attrs in found.items()}


def _xml_content_refs(text):
    """The entity names an XML document references in its content, after the DOCTYPE's internal
    subset: comments, processing instructions and CDATA sections are dropped, since a reference
    in them doesn't expand. Character references (&#60;) are not names. Read to fail closed on an
    entity whose replacement is markup (Codex security review on #33, bbe1774)."""
    start, opened = 0, _xml_subset_open(text)
    for token in XML_SUBSET_TOKEN.finditer(text, opened.end()) if opened else ():
        start = token.end()
        if token.group() == "]":
            break
    content = re.sub(r"(?s)<!\[CDATA\[.*?(?:\]\]>|$)|<!--.*?(?:-->|$)|<\?.*?(?:\?>|$)", "", text[start:])
    return {name for name in XML_ENTITY_REF.findall(content) if not name.startswith("#")}


class _XmlEntityOverflow(Exception):
    pass


def _xml_expand(segment, entities, budget):
    """A text segment with entity references replaced by their full expansions (_xml_entities),
    in one pass; a name not declared (&lt;, &#38;) is left for _html_unescape. What expansion adds
    is counted against budget, a one-item list holding the characters left for the whole
    document, before anything is built, so an entity used many times, in one script or across
    many, can't exhaust memory (Codex on #33, dc9b60a). Past it, or on an entity whose own
    expansion was past it, _XmlEntityOverflow: the caller fails closed, since what a cap left
    unread could be the call."""
    if not entities or "&" not in segment:
        return segment
    parts, grown, pos = [], 0, 0
    for m in XML_ENTITY_REF.finditer(segment):
        if m.group(1) not in entities:
            continue
        value = entities[m.group(1)]
        if value is None:
            raise _XmlEntityOverflow
        grown += len(value) - len(m.group(0))
        if grown > budget[0]:
            raise _XmlEntityOverflow
        parts += [segment[pos:m.start()], value]
        pos = m.end()
    if not parts:
        return segment
    budget[0] -= max(grown, 0)
    return "".join(parts) + segment[pos:]


def _xml_text(body, entities=None, budget=None):
    """An SVG or MathML script's text as the parser hands it over: declared entities expanded,
    character references decoded, CDATA sections kept as written, their markers dropped (Codex on
    #33, 04ccd92), and comments and processing instructions outside CDATA dropped, as they are
    nodes of their own (a39a615). Raises _XmlEntityOverflow past the entity budget."""
    budget = [XML_ENTITY_CAP] if budget is None else budget
    out, pos = [], 0
    for m in re.finditer(r"(?s)<!\[CDATA\[(.*?)(?:\]\]>|$)|<!--.*?(?:-->|$)|<\?.*?(?:\?>|$)", body):
        out += [_html_unescape(_xml_expand(body[pos:m.start()], entities, budget)), m.group(1) or ""]
        pos = m.end()
    return "".join(out) + _html_unescape(_xml_expand(body[pos:], entities, budget))


def _import_map_urls(text, textarea=True, same_origin=False, depth=0, entities=None):
    """The absolute targets of <script type="importmap"> elements, which point module specifiers
    at URLs the page then loads (Codex on #33, 7bad8a1). The map is read as JSON, so escapes are
    decoded; every string value counts, scoped mappings included. A map that isn't JSON is
    ignored by the browser, but every string literal in it is still read, failing closed. Each
    target is read as the URL parser reads it: tabs and line breaks dropped, edge spaces and
    controls stripped. Reported like any absolute URL, so an allow line names the host.
    A data: target is a module the page runs when it imports the specifier (Codex security
    review on #33, 49132c7): decoded and read as one, three levels deep at most. In an XML
    document (entities given, {} when none are declared) the type and the body are also read as
    the parser hands them over, entities expanded and references decoded (<script type="&m;">
    {"imports":{"x":"&u;"}}; Codex on #33, 49132c7); past the entity budget it fails closed."""
    found = []
    budget = [XML_ENTITY_CAP]
    defaults = _xml_attlist_defaults(text) if entities is not None else {}
    for part in _markup_parts(text, textarea):
        script = part.group(2) and part.group(3).lower() == "script" and _html_script(part.group(2))
        if not script or script.group(2) is None:
            continue
        kind = next((attr.groups()[1:] for attr in HTML_ATTR.finditer(script.group(1))
                     if attr.group(1).lower() == "type"), None)
        kind = next((v for v in kind if v is not None), "") if kind else ""
        bodies, kinds = [script.group(2)], [_html_unescape(kind)]
        if entities is not None:
            # An XML script with no type of its own (exact name) takes an ATTLIST default, which
            # can make it an import map (Codex on #33, 105f776). As for running scripts, an
            # unprefixed script also takes a default declared for a prefixed name with the same
            # local part, so this can only add.
            if not any(attr.group(1) == "type" for attr in HTML_ATTR.finditer(script.group(1))):
                name = part.group(3)
                defaulted = [attrs["type"] for declared, attrs in defaults.items()
                             if "type" in attrs and (declared == name or (":" not in name and declared.rpartition(":")[2] == name))]
            else:
                defaulted = []
            try:
                # Defaults already have character references decoded; entities still expand.
                kinds += defaulted + [_xml_expand(k, entities, budget) for k in defaulted]
                kinds.append(_html_unescape(_xml_expand(kind, entities, budget)))
                bodies.append(_xml_text(script.group(2), entities, budget))
            except _XmlEntityOverflow:
                found.append(XML_ENTITY_OVERFLOW)
        if all(k.strip(" \t\n\f\r").lower() != "importmap" for k in kinds):
            continue
        for body in dict.fromkeys(bodies):
            try:
                values, stack = [], [json.loads(body)]
                while stack:
                    item = stack.pop()
                    if isinstance(item, dict):
                        stack += item.values()
                    elif isinstance(item, list):
                        stack += item
                    elif isinstance(item, str):
                        values.append(item)
            except (ValueError, RecursionError):
                # A map nested past json's recursion limit is still read, string by string, so it
                # neither aborts the run nor hides a target (Copilot on #33, c6c400b).
                # Each string's JSON escapes are decoded as the browser decodes them ("\u0068ttps:";
                # Codex on #33, 8094a5a); one that won't decode is read as written.
                values = []
                for m in re.finditer(r'"((?:[^"\\]|\\.)*)"', body):
                    try:
                        values.append(json.loads(f'"{m.group(1)}"'))
                    except ValueError:
                        values.append(m.group(1))
            for value in values:
                host = re.match(URL_HOST, re.sub(r"[\t\n\r]", "", value).strip(URL_STRIP))
                if host:
                    found.append(_url_finding(host))
                doc = _data_url_document(value, None, html=False)
                if doc is None:
                    continue
                if isinstance(doc, tuple):
                    found.append(doc[0])
                elif depth >= 3:
                    found.append("data: module nested too deeply to read (fails closed)")
                else:
                    for reading in doc:
                        found += _offline_web(reading, same_origin, False, None, False, depth + 1)
    return found


# An opening quote ends the URL at the same quote; with none, the URL runs to the end, quotes included
# (0;url=https://alice:1&quot;@host).
REFRESH_CONTENT = re.compile(r"(?is)\s*[\d.]+[;,\s]\s*(?:url\s*=\s*)?(?:\"([^\"]*)|'([^']*)|(.*))")


def _meta_refresh_urls(text, rcdata=False, textarea=True):
    """The absolute targets of <meta http-equiv="refresh" content="N;url=...">, which navigates
    without any script (Codex security review on #33, dfdafe5). Read from real tags' attribute
    tokens (script and style contents blanked), decoded once, with the refresh grammar: a delay of
    digits and dots, then ";" "," or whitespace, an optional "url=", an optional quote. Reported
    like any absolute URL, so an allow line names the host."""
    found = []
    for tag in HTML_TAG.finditer(_markup_mask(text, bodies=True, rcdata=rcdata, textarea=textarea)):
        if not re.match(r"(?i)<meta(?=[\t\n\f\r />]|$)", tag.group(0)):
            continue
        attrs = {}
        for attr in HTML_ATTR.finditer(tag.group(1)):
            attrs.setdefault(attr.group(1).lower(), _html_unescape(next((v for v in attr.groups()[1:] if v is not None), "")))
        if attrs.get("http-equiv", "").strip(" \t\n\f\r").lower() != "refresh":
            continue
        target = REFRESH_CONTENT.match(attrs.get("content", ""))
        # A URL parser drops tabs and line breaks anywhere in it (h&#9;ttps://, cdn.&#9;example;
        # Codex on #33, b6e734a), so they go before the scheme and host are read.
        url = re.sub(r"[\t\n\r]", "", next(g for g in target.groups() if g is not None)) if target else ""
        host = url and re.match(r"[\x00-\x20]*" + URL_HOST, url)
        if host:
            found.append(_url_finding(host))
    return found


def _go_code(text):
    """Go source with comments dropped and string and rune contents emptied, by Go's own rules: a
    raw `...` string has no escapes (`C:\\` ends at its backtick), "..." and '...' do, and neither
    runs past its line. The JS scanner read `C:\\` as escaping the backtick and hid the code after it
    (Codex on #33, 4920799). One pass, so nothing here can backtrack."""
    out, i, n = [], 0, len(text)
    while i < n:
        c = text[i]
        if text.startswith("//", i):
            end = text.find("\n", i)
            i = n if end < 0 else end
        elif text.startswith("/*", i):
            end = text.find("*/", i + 2)
            out.append(" " + "\n" * text.count("\n", i, n if end < 0 else end))
            i = n if end < 0 else end + 2
        elif c == "`":
            end = text.find("`", i + 1)
            out.append('""' + "\n" * text.count("\n", i, n if end < 0 else end))
            i = n if end < 0 else end + 1
        elif c in "\"'":
            j = i + 1
            while j < n and text[j] not in (c, "\n"):
                j += 2 if text[j] == "\\" else 1
            if j < n and text[j] == c:
                out.append('""')
                i = j + 1
            else:
                # Unterminated, which Go rejects: the rest of the line stays visible as code, and
                # no later quote on it is rescanned, so a line of "\ repeated stays linear.
                out.append(text[i:j])
                i = j
        else:
            out.append(c)
            i += 1
    return "".join(out)


def _offline_go(text):
    code = _go_code(text)
    found = []
    # Comments may sit inside an import spec (import h /* x */ "net/http"; Codex security review on
    # #33): drop them first, keeping line breaks.
    # Lexically, so "/*" inside a line comment can't swallow the imports after it (Codex on #33).
    bare = re.sub(r'"(?:\\.|[^"\\\n])*"|`[^`]*`|//[^\n]*|/\*.*?\*/',
                  lambda m: m.group(0) if m.group(0)[0] in '"`' else " " + "\n" * m.group(0).count("\n"),
                  text, flags=re.S)
    # Import specs only: a single "import [name] path" line, or a line inside an "import ( ... )"
    # block, so an ordinary string elsewhere (return "hello\\n") is never read as one (Codex on
    # #33, d8d1090). Either Go string form counts: "net/http" or `net/http`.
    # The name may sit right against the path (h"net/http", ."net/http"; Codex on #33, 6f02eb2).
    spec = r"(?:([\w.]+)[ \t]*)?(\"[^\"\n]*\"|`[^`\n]*`)"
    # Find declarations in a copy whose string contents are blanked (same length, line breaks kept),
    # so `import (. "net/http")` inside a string is never one (Codex on #33, 63621f2); then read
    # the specs from the same span of the real text.
    masked = re.sub(r'"(?:\\.|[^"\\\n])*"|`[^`]*`',
                    lambda m: m.group(0)[0] + re.sub(r"[^\n]", "\0", m.group(0)[1:-1]) + m.group(0)[-1], bare)
    specs = []
    # Every declaration, including one after a ";" on the same line (Codex security review on #33).
    # Go allows a line break after "import" (import\n"net/http"; Codex security review on #33).
    # No space is needed before a quoted path (import"net/http"; Codex on #33, ae93ceb).
    for decl in re.finditer(r"(?:^|(?<=[;\s]))import(?:\s+(?=\w)|\s*(?=[.\"`]))", masked):
        one = re.compile(spec).match(bare, decl.end())
        if one:
            specs.append(one.groups(""))
    # A block can follow a ";" on the same line too (package main; import (...); Codex on #33).
    for block in re.finditer(r"(?s)(?:^|[;\s])import\s*\((.*?)\)", masked):
        # Every spec, including ones after a ";" on the same line (Codex security review on #33).
        for piece in re.finditer(r"[^;\n]+", masked[block.start(1):block.end(1)]):
            start = block.start(1) + piece.start()
            specs += re.findall(r"^[ \t]*" + spec, bare[start:start + len(piece.group(0))])
    # An escape in an import path ("net\x2fhttp") is legal Go but has no ordinary use: fail closed
    # rather than decode Go strings here (Codex security review on #33, 367ac4d).
    if any(literal.startswith('"') and "\\" in literal for _, literal in specs):
        found.append("escaped import path")
    imports = [(alias, literal[1:-1]) for alias, literal in specs
               if literal[1:-1] in ("net/http", "net", "crypto/tls", "net/smtp")]
    aliases = {"net/http": set(), "net": set(), "crypto/tls": set(), "net/smtp": set()}
    for alias, path in imports:
        alias = alias.strip()
        if alias == ".":
            found.append(f"{path} dot-import")
        elif alias != "_":
            aliases[path].add(alias or path.rsplit("/", 1)[-1])
    for path, members, label in (("net/http", GO_CLIENT, "http"), ("net", GO_NET, "net"),
                                 ("crypto/tls", GO_TLS, "tls"), ("net/smtp", GO_SMTP, "smtp")):
        for alias in aliases[path]:
            for member in members:
                after = r"(?!\s*\.\s*LookupPort\b)" if member == "DefaultResolver" else ""
                if re.search(r"(?<![\w.])" + re.escape(alias) + r"\s*\.\s*" + member + r"\b" + after, code):
                    found.append(f"{label}.{member}")
    return found


def _offline_allow(config, root):
    allow = config.get("allow", [])
    if not isinstance(allow, list):
        raise KitError("offline-promise allow must be a list")
    entries = []
    for entry in allow:
        if not isinstance(entry, dict) or set(entry) != {"path", "match", "reason"} \
                or not all(isinstance(entry[k], str) and entry[k].strip() for k in entry):
            raise KitError("offline-promise allow entries need exactly path, match and a non-empty reason")
        within(root, entry["path"])
        entries.append(entry)
    return entries


def _gitlinks(root):
    """The submodule paths in the checkout's index. CI doesn't fetch submodules, so each is an empty
    folder there whose code was never read (Codex security review on #33, 3009ea8). Read from the
    index, not .gitmodules, which a gitlink can lack."""
    if not (root / ".git").exists():
        return []   # not a checkout, so there is no index to hold one
    entries = git_out(root, "ls-files", "--stage", "-z").split(b"\0")
    return [os.fsdecode(e.split(b"\t", 1)[1]) for e in entries if e.startswith(b"160000 ")]


def offline_promise(root, config, policy):
    """Fail when code under the adapter's offline paths makes a network call (handoff
    HO-LYD-20261201-HRJ7). Opt-in: a repository that declares no offline paths is not checked.
    Python by its syntax tree (imports, __import__/import_module, dotted uses); JS, TS and HTML by
    their code with comments and strings emptied (fetch, XMLHttpRequest, WebSocket, EventSource,
    sendBeacon), plus absolute URLs in resource attributes, CSS and module imports; Go by its
    net/http client and net.Dial calls. `same_origin_fetch: true` lets fetch() take a relative
    string literal (a local same-origin server). Each exception is one `allow` line: a file (or a
    folder ending in /), the finding's name, and a reason."""
    if set(config) - OFFLINE_KEYS:
        raise KitError("offline-promise adapter has an unknown key")
    paths = config.get("paths")
    if not isinstance(paths, list) or not paths or not all(isinstance(p, str) and p.strip() for p in paths):
        raise KitError("offline-promise needs a non-empty list of paths")
    same_origin = config.get("same_origin_fetch", False)
    if not isinstance(same_origin, bool):
        raise KitError("offline-promise same_origin_fetch must be true or false")
    allow = _offline_allow(config, root)
    files, findings = [], []
    gitlinks = _gitlinks(root)
    for value in paths:
        if Path(value).is_absolute():
            raise KitError("offline-promise paths must be relative")
        top = within(root, value)
        # A submodule under the path, the path itself, or a folder on the way to it.
        covered = [link for link in gitlinks if (root / link).is_relative_to(top) or top.is_relative_to(root / link)]
        findings += [(link, "submodule") for link in covered]
        # A link anywhere along the configured path, not only at its end (link/sub; Copilot on #33,
        # c6c400b): its target is scanned under another name, so allow lines wouldn't match.
        parts = Path(value).parts
        if any((root.joinpath(*parts[:k])).is_symlink() for k in range(1, len(parts) + 1)):
            findings.append((value, "symlink"))
            continue
        if not top.exists():
            raise KitError(f"offline-promise path not found: {value}")
        if top.is_file():
            files.append(top)
            continue
        def unreadable(error):
            # os.walk skips a folder it can't list; a partial scan must not pass (Copilot on #33,
            # c6c400b).
            where = Path(error.filename or top)
            where = where.relative_to(root).as_posix() if where.is_relative_to(root) else value
            raise KitError(f"offline-promise can't read {where}: {error.strerror or error}")
        for folder, dirs, names in os.walk(top, onerror=unreadable):
            for name in sorted(dirs + names):
                path = Path(folder) / name
                if path.is_symlink():
                    # Not followed: its target may be outside the promise, or outside the checkout.
                    findings.append((path.relative_to(root).as_posix(), "symlink"))
                elif name in names:
                    files.append(path)
            dirs[:] = [d for d in dirs if not (Path(folder) / d).is_symlink()]
    def read(path):
        # A UTF-8 or UTF-16 byte-order mark decides the encoding, as a browser decides it (Codex
        # on #33, a39a615); otherwise UTF-8. Line ends are translated as read_text did.
        raw = path.read_bytes()
        codec = next((c for bom, c in ((b"\xef\xbb\xbf", "utf-8-sig"), (b"\xff\xfe", "utf-16"), (b"\xfe\xff", "utf-16"))
                      if raw.startswith(bom)), "utf-8")
        return raw.decode(codec, errors="replace").replace("\r\n", "\n").replace("\r", "\n")
    def read_python(path):
        # Python's own rule: a BOM or a coding declaration in the first two lines (Copilot on #33,
        # c6c400b). An unknown or conflicting declaration falls back to UTF-8, which then fails
        # closed in the parser rather than being guessed.
        try:
            with open(path, "rb") as handle:
                codec = tokenize.detect_encoding(handle.readline)[0]
            raw = path.read_bytes()
            return raw.decode(codec, errors="replace").lstrip("\ufeff").replace("\r\n", "\n").replace("\r", "\n")
        except (SyntaxError, LookupError):
            return read(path)
    scanned = 0
    for path in sorted(set(files)):
        rel = path.relative_to(root).as_posix()
        lower = rel.lower()
        if lower.endswith((".py", ".go") + OFFLINE_JS_EXT + OFFLINE_MARKUP_EXT + OFFLINE_CSS_EXT):
            text = read(path)
            if _lfs_pointer(text):
                findings.append((rel, "git-lfs-pointer"))
                continue
        if lower.endswith(".py"):
            # Python that writes HTML (Fathom's reports) carries its resource URLs in strings.
            text = read_python(path)
            found = _offline_python(text) + _absolute_urls(text)
        elif lower.endswith(OFFLINE_JS_EXT) or lower.endswith(OFFLINE_MARKUP_EXT):
            text = read(path)
            found = _offline_web(text, same_origin,
                                 lower.endswith(OFFLINE_MARKUP_EXT),
                                 next((f for f in ("svelte", "vue") if lower.endswith("." + f)), None),
                                 lower.endswith((".jsx", ".tsx")), xml=lower.endswith(".svg"))
            if lower.endswith(".js") and "fetch" not in found and _classic_script(text) \
                    and _global_this_fetch(text, same_origin):
                found.append("fetch")
        elif lower.endswith(OFFLINE_CSS_EXT):
            text = read(path)
            found = _absolute_urls(text)
        elif lower.endswith(".go"):
            found = _offline_go(read(path))
        else:
            continue
        scanned += 1
        findings += [(rel, what) for what in dict.fromkeys(found)]
    used, left = set(), []
    for rel, what in findings:
        hit = next((i for i, e in enumerate(allow) if e["match"] == what and
                    (rel == e["path"] or e["path"].endswith("/") and rel.startswith(e["path"]))), None)
        if hit is None:
            left.append(f"{rel}: {what}")
        else:
            used.add(hit)
    if left:
        shown = "; ".join(left[:20]) + (f"; and {len(left) - 20} more" if len(left) > 20 else "")
        raise KitError(f"network use under offline paths ({len(left)}): {shown}. Remove it, or add one "
                       "adapter allow line {path, match, reason} per legitimate exception")
    if not scanned:
        raise KitError("offline-promise found no files to check (.py, .js/.ts/.html, .css, .go) under its paths")
    unused = [f"{e['path']} {e['match']}" for i, e in enumerate(allow) if i not in used]
    if unused:
        return {"cases": scanned, "warnings": ["unused offline-promise allow line(s): " + "; ".join(unused)]}
    return scanned


MODULES = {"interoperability": interoperability, "modularity": modularity,
           "repository-tests": repository_tests, "repository-commands": repository_commands,
           "hook-guard": hook_guard, "telosmith": telosmith,
           "test-tampering": test_tampering, "new-dependencies": new_dependencies,
           "offline-promise": offline_promise}


def flag(policy, key):
    """True only when a module's policy is an object and sets `key` to exactly true (not 1 or "yes")."""
    return isinstance(policy, dict) and policy.get(key) is True


def evaluate(root, adapter, suite):
    root = Path(root).resolve()
    if not isinstance(adapter, dict) or not isinstance(suite, dict):
        raise KitError("adapter and suite must be objects")
    if adapter.get("schema") != 1 or suite.get("schema") != 1:
        raise KitError("unsupported adapter or suite schema")
    if adapter.get("profile") != suite.get("profile"):
        raise KitError("adapter and suite profile differ")
    definitions = suite.get("modules")
    if not isinstance(definitions, dict) or not definitions:
        raise KitError("central suite has no modules")
    config = adapter.get("modules", {})
    if not isinstance(config, dict):
        raise KitError("adapter modules must be an object")
    if not isinstance(suite.get("profile"), str) or not suite["profile"]:
        raise KitError("suite needs a named profile")
    if set(config) - set(MODULES):
        raise KitError("adapter names an unknown module")
    results = []
    # A module whose policy says run_first (hook-guard) inspects the checkout before any module
    # runs repository-controlled code, which could otherwise delete what it looks for
    # (Codex P1 and Copilot on Lydian#7). Other modules keep their declared order.
    ordered = sorted(definitions.items(), key=lambda kv: not flag(kv[1], "run_first"))
    # A run_first module is a security preflight: if it doesn't pass, nothing after it runs.
    # The checkout it rejected must never reach repository-controlled code (Abigail's probe of
    # 0743ae2: hook-guard failed and repository-tests still ran). Later modules are reported as
    # not-run, with the preflight named, so the report shows why.
    preflight_failed = None
    for name, policy in ordered:
        if preflight_failed:
            results.append({"module": name, "status": "not-run", "cases": 0,
                            "reason": f"not run: security preflight {preflight_failed!r} did not pass"})
            continue
        result = {"module": name, "status": "failed", "cases": 0}
        try:
            if name not in MODULES:
                result["status"] = "blocked"
                raise KitError("central suite names an unknown module")
            if name not in config and flag(policy, "optional"):
                result["status"] = "not-declared"
                results.append(result)
                continue
            if name not in config and flag(policy, "adapter_optional"):
                config = dict(config, **{name: {}})
            if name not in config:
                result["status"] = "blocked"
                raise KitError("required module lacks an adapter")
            if not isinstance(config[name], dict) or not isinstance(policy, dict):
                raise KitError("module configuration and policy must be objects")
            outcome = MODULES[name](root, config[name], policy)
            # A module returns its case count, or {"cases", "note"?, "warnings"?}: a warning is
            # reported and never fails the gate (the PR guards' warn-only rollout).
            if isinstance(outcome, dict):
                result.update({k: outcome[k] for k in ("note", "warnings") if outcome.get(k)})
                outcome = outcome.get("cases", 0)
            result["cases"] = outcome
            result["status"] = "passed"
        except (KitError, KeyError, ValueError, TypeError, SyntaxError, OSError) as exc:
            # Do not echo source snippets, process output, or secrets into a shared report.
            result["reason"] = str(exc) if isinstance(exc, KitError) else type(exc).__name__
        if flag(policy, "run_first") and result["status"] != "passed":
            preflight_failed = name
        results.append(result)
    return {"schema": "kairos-testkit/result@1", "kit_version": VERSION,
            "suite": suite["profile"], "scope": "local-prototype",
            "suite_sha256": hashlib.sha256(json.dumps(suite, sort_keys=True).encode()).hexdigest(),
            "adapter_sha256": hashlib.sha256(json.dumps(adapter, sort_keys=True).encode()).hexdigest(),
            "gate": "passed" if results and any(r["status"] == "passed" for r in results)
                    and all(r["status"] in ("passed", "not-declared") for r in results) else "failed",
            "modules": results}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repo", required=True)
    parser.add_argument("--adapter", required=True)
    parser.add_argument("--suite", required=True)
    args = parser.parse_args()
    try:
        report = evaluate(args.repo, read_json(args.adapter), read_json(args.suite))
    except (KitError, ValueError, OSError) as exc:
        report = {"gate": "failed", "reason": str(exc) if isinstance(exc, KitError) else type(exc).__name__}
    print(json.dumps(report, indent=2))
    return 0 if report["gate"] == "passed" else 1


if __name__ == "__main__":
    sys.exit(main())
