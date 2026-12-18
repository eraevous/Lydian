# Lydian

The shared touchstone for Kairos (Zach Rhodes's umbrella project for Cognitive Augmentation: its tools, coordination environment and research): one test kit and CI that every Kairos repository runs, so a check changes once and applies everywhere.

Named for the Lydian stone, the touchstone that showed whether gold was real.

## What it is for

Kairos has many repositories. Without a shared kit, adding, removing or fixing a test means editing every repository by hand. Lydian keeps the tests, fixtures and policies in one place. Each repository keeps only:

- a ~10-line workflow that calls Lydian's (`examples/caller/kairos.yml`), which never changes when tests change;
- a small adapter file (`.kairos/adapter.json`) that says how that repository differs: paths, its own test folder, which checks apply.

## Suites

Both production suites run `hook-guard` first, in every repository.

- `kairos-v1` (default, what repositories run): `hook-guard` (a preventive control), `repository-tests`, `telosmith`, and `repository-commands` when the repository declares any.
- `kairos-records-v1`: `hook-guard` and `telosmith`, plus `repository-commands` when declared, for repositories with no unittest suite Lydian can run yet (no Python tests, or pytest/third-party dependencies). Their own CI keeps running their tests.
- `component-v1`: a demo profile that exercises `repository-tests`, `modularity` and `interoperability` against `examples/component_repo`.

## Checks (modules)

| Module | What it checks |
| --- | --- |
| `repository-tests` | Runs the repository's own unittest suite. Zero tests, all-skipped, failures and unexpected skips fail. |
| `repository-commands` | Runs the test commands the repository declares in its adapter (`{"commands": [{"name": ..., "argv": [...]}]}`): suites unittest can't discover, such as a custom runner, node tests or a scanner. Only programs the central suite allows (`{python}`, `node`) may start a command. Each passes on exit 0; output is never copied into the report. Optional: a repository that declares none shows `not-declared`. A gate still needs at least one module that passed. |
| `hook-guard` | Runs in every repository, with no adapter entry. Each agent hook command in `.claude/settings.json` (and in a committed `settings.local.json`) and in Codex's root `.codex/hooks.json` or inline `[hooks]` in `.codex/config.toml` must match a fingerprint (a SHA-256 content hash on an allowlist) listed in the suite: under `*` for every repository, or under the repository's name. A new or changed hook fails until its fingerprint is added here in Lydian, so a branch can't quietly change what runs on the next person's machine. Every other setting in the Claude settings files (for example `env`, which could redirect an approved hook) and a root `.mcp.json` need fingerprints too (in `.codex/config.toml` only `[hooks]` is checked: its other settings, such as `notify` and `mcp_servers`, which also start programs, are not), and unknown fields in hook entries fail (Codex's `commandWindows` among them); Codex hooks anywhere but the exact root `.codex/hooks.json` or `.codex/config.toml` fail. Hooks and servers declared in the frontmatter of a skill, subagent or command file under any `.claude` folder fail outright (Claude Code runs those too, and the guard keeps no fingerprints for them: `hooks`, and `mcpServers` or `lspServers`, which start programs as `.mcp.json` does); with no YAML parser, the rule is strict: any of those words anywhere in such frontmatter fails, in any case, as does an escape that could spell a letter or a YAML tag, as does any symlink inside a `.claude` folder and any git submodule or Git LFS pointer under `.claude` (CI fetches neither, so their real contents are never scanned); a hook that must exist goes in `.claude/settings.json`, an MCP server in the root `.mcp.json`. It runs before any repository code, and if it fails, no later module runs: they're reported as `not-run`, naming the guard. It also fails on a root module file, compiled file or package folder that would shadow a module a hook imports (`aec`, `runpy`, `site`, `sitecustomize`, …). It can't vet code a hook legitimately runs from the checkout, and it can't stop a PR that rewrites the workflow calling it. Owner review of `.github/` and `.claude/` changes covers those. Adding a fingerprint follows `docs/hook-allowlist.md`, which also records where each one came from. |
| `telosmith` | Runs Telosmith, the Kairos requirements-traceability tool (purposes → requirements → claims → code). It takes the structural edges snapshot of the code and checks the repository's traceability records in `.aec/records.jsonl`. Telosmith is pinned here, not in each repository. Missing or malformed records fail. After a passing check it reports code-impact against the PR base in the job summary: structural, report-only (a detective control, never part of the gate), and skipped with a note when there is no base revision. This replaces each repository's `aec.yml` (DEC-256, an entry in the Kairos decision ledger, which works like Architecture Decision Records). |
| `offline-promise` | Opt-in, for products that promise to stay offline. The adapter declares offline paths (`{"paths": ["src/fathom"], "allow": [{"path": ..., "match": ..., "reason": ...}], "same_origin_fetch": true}`); code there that reaches for the network fails: Python network imports and calls (`socket`, `urllib.request`, `http.client`, `requests`, `httpx`, `aiohttp`, …, read from the syntax tree), JS/TS (and each `<script>` and `on…=` handler in HTML) `fetch`, `XMLHttpRequest`, `WebSocket`, `EventSource` and `sendBeacon` (comments and strings ignored), absolute `http(s)://` or `//` URLs in `src`/`href`-style attributes, DOM loaders (`setAttribute('src', …)`, `setAttributeNS(…, 'src', …)`, `new Worker(…)`, `importScripts(…)`; comments may sit between their tokens), literal markup that a raw-HTML binding renders (Vue `v-html`, Svelte `{@html}`, JSX `srcDoc` and `dangerouslySetInnerHTML`, read as a document like an iframe's `srcdoc`), CSS and module imports (read from the raw text, so a commented-out one fails too: delete it or allow it; a JS string's escapes are decoded first, `'\x68ttps://…'`), a top-level `this.fetch(…)` in a `.js` file with no import, export or CommonJS use (it may load as a classic script; `same_origin_fetch` applies to it too), asyncio event-loop connections and name lookups, and Go `net/http` clients, `net.Dial`, DNS lookups, `crypto/tls` and `net/smtp`. `same_origin_fetch` lets `fetch()` take a relative string literal (a local same-origin server). Each legitimate exception is one `allow` line: a file (or a folder ending in `/`), the finding's name as the report prints it (a URL's credentials never appear in it; one whose userinfo holds a `)`, a quote or a space is named `absolute-url userinfo@<host>`, and one whose authority can't be read safely, or holds an encoded `@`, `absolute-url userinfo@(unreadable)`), and a reason; an unused line warns. Symlinks under an offline path fail, and so do a git submodule under, at or above it (`submodule`: CI doesn't fetch submodules, so their code is never read) and a covered file that is a Git LFS pointer (`git-lfs-pointer`: CI checks out without LFS, so its real contents are never read). Static only: it reads files and runs no code, so it catches ordinary network use, not a call spelled indirectly (`window["fe" + "tch"]`); a runtime harness like Fathom's `tests/test_offline.py` is what catches those. The paths and allow lines live in the repository's own adapter, so a PR can widen them; owner review of adapter changes is what holds that. Not covered: library calls that fetch a URL they're given (`pd.read_csv(url)`, `axios`, `node:https`), `subprocess` running `curl`, and files other than .py, JS/TS, HTML/Vue/Svelte/SVG, CSS and Go. A repository that declares none shows `not-declared`. |
| `modularity` | Declared forbidden absolute Python imports, by static parsing (no candidate code is imported). |
| `interoperability` | Producer and consumer commands against central wire fixtures, including explicit rejection of invalid input. |

Every check has a case it must flag and a clean decoy it must not (see `tests/`).

## How a repository uses it

1. Copy `examples/caller/kairos.yml` to `.github/workflows/kairos.yml`.
2. Add `.kairos/adapter.json` (copy `examples/consumer_repo/.kairos/adapter.json`, profile `kairos-v1`), and keep at least one record in `.aec/records.jsonl`.
3. Require the single check `checks / kairos-checks` in the repository's ruleset.

The shared workflow runs with a read-only token, and its checkouts keep no credentials. Its inputs reach the script through environment variables, never as `${{ }}` expressions inside `run:`, and `suite` must be a plain suite name (lowercase letters, digits and hyphens) from Lydian's `suites/`.

## Versions

Callers use `@main` (DEC-210). A merged change reaches every repository on its next run; there is no tag to move and no per-repository pull request.

- **Trust:** callers follow mutable code. The guard is this repository's protected `main`, its own tests, and review before merge. A green check in a consumer is not proof the shared workflow is safe.
- **Rollback:** revert the change on Lydian `main`, or pin one caller to a full commit SHA while it's fixed.
- **Breaking changes:** if one is ever needed, it gets a new suite name (for example `kairos-v2`), so existing callers keep working.
- **Pinning:** what moving callers to a tag or SHA would take, and what it would break, is in `docs/pinning.md` (a note for a decision, not one).

## Status

- In use: the Kairos repositories call it from `.github/workflows/kairos.yml`.
- Not a sandbox outside GitHub Actions: locally, run it only on reviewed code.
- Earlier design notes, kept as history (before DEC-210): `docs/prototype-notes.md`.

## Running the kit's tests

```sh
KAIROS_TELOSMITH_SRC=/path/to/Telosmith/src python3 -I -B -m unittest discover -s tests -v
```

## License

MIT (see [LICENSE](LICENSE)). Contributions are under the [CLA](CLA.md).
