# SWE-2 Flash PR Reviewer

Standalone GitHub Actions project that posts advisory, summary-only pull request reviews using Cognition SWE-2 Flash through the official Devin CLI ACP interface.

## What it does

- Triggers on `pull_request_target` for `opened`, `reopened`, `synchronize`, and `ready_for_review`.
- Refreshes after relevant CI `workflow_run` completions.
- Reviews only the PR file list, patches, and directly related CI failures.
- Skips generated, vendored, binary, lockfile, and dependency-artifact paths.
- Caps context at 90,000 characters and 40 file records by default.
- Deduplicates by head SHA, CI state, and model.
- Cancels superseded runs through concurrency.
- Posts exactly one GitHub PR review with `event: COMMENT`.
- Never edits code, pushes commits, approves, requests changes, or merges.

## Verified model and CLI contract

Verified on 2026-12-29 with Devin CLI `3000.18.13`:

- `WINDSURF_API_KEY` is accepted by `devin acp`; `devin auth status` and `devin models list` still report “Not logged in” in this environment, so the workflow should rely on ACP rather than those subcommands.
- ACP `initialize` succeeds non-interactively.
- ACP `session/new` accepts `configOptions: [{"configId":"model","value":"swe-2-flash-medium"}]`; `swe-2-flash-medium` and `swe-1-6-slow` were the advertised options.
- The workflow pins `SWE_REVIEW_MODEL=swe-2-flash-medium` to avoid fuzzy-name drift.
- Official docs list SWE-2 Flash as available in Devin Desktop and Devin CLI, not Devin cloud: https://docs.devin.ai/desktop/models

No direct public Cognition inference endpoint was found in the official docs available during verification, so this project uses the documented ACP path.

## Repository layout

```text
.github/workflows/pr-review.yml  reusable workflow entrypoint
scripts/reviewer.py              GitHub + ACP orchestration
tests/test_reviewer.py           offline unit tests
docs/github-app.md               GitHub App creation and installation
examples/consumer-workflow.yml   copy-paste consumer workflow
action.yml                       GitHub Action metadata
```

## Local verification

```bash
python3 -m unittest discover -s tests -v
python3 -m py_compile scripts/reviewer.py tests/test_reviewer.py
```

## Security model

- The workflow checks out only the default-branch copy of this reviewer.
- PR content is treated as untrusted text and is never executed.
- The ACP client launches Devin in a temporary empty directory with MCP servers disabled and filesystem/terminal client capabilities disabled.
- The review agent is read-only by design, and the script posts only `COMMENT` reviews.
- `WINDSURF_API_KEY` must be stored as an encrypted GitHub secret.
- GitHub App credentials must be separate from the model credential.
- Do not install the GitHub App or enable secrets until you approve deployment.

## GitHub App distribution

See `docs/github-app.md` for the minimum-permission app setup, secret names, environment setup, and installation checklist.
