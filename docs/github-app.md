# GitHub App setup for swe-flash-pr-reviewer

Do not create or install the app until you approve deployment.

## 1. Create the GitHub App

1. Open GitHub → Settings → Developer settings → GitHub Apps → New GitHub App.
2. Use a clear name such as `SWE-2 Flash PR Reviewer`.
3. Homepage URL: your organization or project URL.
4. Webhook: leave inactive unless you later add a central webhook service.
5. Repository permissions:
   - `Pull requests`: Read and write
   - `Contents`: Read-only
   - `Checks`: Read-only
   - `Metadata`: Read-only
6. Organization permissions: none required.
7. Where can this app be installed: Only on this account, or selected organizations if you want org-wide use.
8. Create the app.

## 2. Generate credentials

1. On the app page, generate a private key and store the downloaded `.pem` file securely.
2. Note the App ID.
3. Install the app on the repositories you want reviewed.
4. For each installation, note the Installation ID from the installation URL or API response.

## 3. Configure GitHub secrets and variables

Create a GitHub environment named `swe-flash-pr-review` in each consumer repository, restricted to protected branches if possible.

Secrets:

- `SWE_REVIEW_GITHUB_TOKEN` — optional fallback token; normally leave unset if using the app.
- `SWE_REVIEW_APP_PRIVATE_KEY` — full contents of the GitHub App private key PEM.
- `WINDSURF_API_KEY` — Cognition/Windsurf API key used by Devin CLI ACP.

Variables:

- `SWE_REVIEW_APP_ID`
- `SWE_REVIEW_INSTALLATION_ID`

If you use one installation across many repositories, store the app credentials as organization secrets/variables where GitHub allows it. Otherwise repeat the environment setup per repository.

## 4. Add the workflow

Copy `examples/consumer-workflow.yml` into each repository as `.github/workflows/swe-flash-pr-review.yml`, or vendor this project and call its reusable workflow.

Minimum consumer permissions:

```yaml
permissions:
  contents: read
  pull-requests: write
  checks: read
```

## 5. Required Devin CLI behavior

The workflow installs the official Devin CLI from `https://cli.devin.ai/install.sh` and runs:

```bash
devin acp --agent-type review --process-model in-process
```

The Python client sends ACP `initialize`, `session/new`, and `session/prompt` messages over stdio. It sets:

- `DEVIN_MODEL=swe-2-flash-medium`
- `WINDSURF_API_KEY`
- `DEVIN_PERMISSION_MODE=ask`
- empty `mcpServers`
- `fs.readTextFile=false`
- `fs.writeTextFile=false`
- `terminal=false`

## 6. Cost and timeout controls

Defaults:

- `SWE_REVIEW_TIMEOUT=600` seconds
- `SWE_REVIEW_MAX_CONTEXT_CHARS=90000`
- `SWE_REVIEW_MAX_FILES=40`
- GitHub job timeout: 20 minutes

Tune these variables downward for high-volume repositories. The model is instructed to return compact JSON only.

## 7. Verification checklist before enabling

- Confirm the GitHub App private key is stored only in encrypted secret storage.
- Confirm `WINDSURF_API_KEY` is never committed or printed.
- Open a disposable same-repository PR and verify one COMMENT review appears.
- Push a second commit and verify a new review appears only for the new head/CI state.
- Confirm the bot does not approve, request changes, edit files, or merge.
- Confirm generated files are skipped in the review coverage text.
