# Agent identity inventory: rules for Claude Code

Read DECISIONS.md before starting work. Log finished work in PROGRESS.md.

## Rules
- Build fresh. No data, code or client details from any company or college. People, companies, agents and credentials in samples are fictional. Addresses use `.example`.
- No secrets ever. Never commit keys, tokens or .env files. The tool must never print or store a credential value, only a short hash prefix.
- Reads files you give it. No calls to any cloud, identity provider or vault. Ask Andrew before adding one.
- Standard library only. Ask Andrew before adding a dependency or anything that costs money.
- Every rule needs a test that fires, an edge test that does not, and a row in the README. The sample must trigger every rule.
- `examples/` are generated. After changing rules or the sample, regenerate them; a test checks they are current.
- Plain writing: no em dashes, no filler. A test checks the em dash rule.
- The README says it was built with Claude Code and reviewed by Andrew Goldstein, and lists known limits.
- Andrew reviews and merges every change. Small and done beats big. New ideas go in NEXT.md.

## Workflow
- Work on a feature branch and open a draft PR. Never push to main.
- Tests must pass before finishing: `python -m pytest -q`.
- Before every push or PR, run `scripts/check.sh` and paste its summary block into the PR description. GitHub Actions may be unavailable, so don't rely on it.
- Dev tools: `pip install -r requirements-dev.txt`.
