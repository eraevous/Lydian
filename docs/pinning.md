# Pinning Lydian: what it would take, and what breaks

**Status: a note for Zach's decision. It decides nothing.** Written for HO-LYD-20261201-HRJ7 (trust-boundaries row 29, "Lydian @main"). Callers use `@main` today under DEC-210.

## How a caller reaches Lydian today

Every caller's `.github/workflows/kairos.yml` (copied from `examples/caller/kairos.yml`) has two refs that must agree:

```yaml
uses: eraevous/Lydian/.github/workflows/kairos-checks.yml@main   # which workflow file runs
with:
  kit_ref: main                                                   # which kit code and suites it checks out
```

The workflow file, and with it the Telosmith pin (hard-coded in that file's Telosmith checkout), comes from the `uses:` ref. The kit (`kit/run.py`) and the suites (fingerprints, allowed skips, policies) come from a second checkout at `kit_ref`, because a reusable workflow can't reliably read its own ref. Nothing checks that the two agree. And `kit_ref` defaults to `main` in `kairos-checks.yml`, so a caller that pins `uses:` to a SHA but leaves `kit_ref` out still runs the kit and suites from `main`, silently.

## What pinning would take

1. **Pick the form.**
   - **Full commit SHA** (40 hex characters): immutable. This is what GitHub's hardening guide recommends for third-party actions.
   - **Tag** (`v1.4.0`): readable, but a tag can be moved or deleted by anyone with push rights to Lydian unless a tag ruleset forbids it. A tag is only as fixed as that ruleset.
2. **Change both refs in every caller, in one commit per repository:** `uses: …@<sha>` and `kit_ref: <sha>`. About 16 repositories today. Each is a `.github/` change, so each needs its owner's review.
3. **A way to bump.** Every Lydian merge then reaches a repository only when that repository's pin moves. Either Dependabot (`package-ecosystem: github-actions` updates `uses:` refs) or a lane opens the bump PRs.
4. **A guard against half-bumps.** Dependabot moves `uses:` but not the `kit_ref` input. A half-bumped caller runs the new workflow file against the old kit and suites, and it stays green, so nobody notices. Something has to catch that. One option: a Lydian check that fails when `kit_ref` isn't a full SHA, or isn't the revision the job's workflow came from. Whether a reusable workflow can see its own SHA at run time is **unverified** here. Test that before relying on it.

## What breaks, or gets worse

- **The one-change-everywhere property (DEC-210).** A fix, a new check or a new hook fingerprint reaches each repository only after its bump PR merges. That's up to about 16 merges per Lydian change, instead of none.
- **Hook fingerprints lag.** The allowlist lives in the suite. A repository pinned to an older Lydian rejects a newly approved hook until its pin moves, and keeps accepting a fingerprint Lydian has since removed.
- **Security fixes lag the same way.** A hole fixed in Lydian stays open in every repository whose pin hasn't moved. Pinning trades the risk of a bad change landing everywhere for the risk of a fix landing nowhere until it's bumped.
- **Mixed revisions across repositories.** The daily sheet and the Cockpit can no longer assume every repository ran the same checks. The report already carries `suite_sha256`, which would show the difference.

## What doesn't change

- **The required check name:** `checks / kairos-checks`. Rulesets need no edit.
- **The Telosmith pin:** it stays inside `kairos-checks.yml`, so it follows the caller's `uses:` ref. In a half-bump it moves with the workflow file, not with the kit.
- **The read-only token and credential-free checkouts:** both are in the workflow file, so they come with any pin.
- **Rollback (already in the README):** pin one caller to a full SHA while a bad change is reverted. That still works without pinning everyone.

## Options (for Zach; none chosen)

- **A. Keep `@main`** (DEC-210, status quo). The guard is Lydian's protected `main`, its tests and review before merge.
- **B. SHA-pin every caller,** with Dependabot or lane bump PRs, plus a half-bump guard (step 4).
- **C. Hybrid.** Pin only the repositories where a bad shared change would cost most. The rest stay on `@main`.
- **D. Protected release tags.** A tag ruleset that forbids moving or deleting `v*` tags; callers use tags. More readable than SHAs, but only as fixed as that ruleset.

Each option except A also needs a decision on who opens bump PRs, and how fast after a Lydian merge.
