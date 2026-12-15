# Agent identity inventory

A small tool to answer "which identities do our agents run as, and which are risky?" You give it a list of agent identities, it checks them and writes a Markdown report and a CSV. A second command finds credential variables in MCP-style config files and makes inventory stubs from them.

Everything here is sample data. Companies, people, agents and fingerprints are made up.

```
python -m inventory report samples/inventory.sample.json --as-of 2026-12-15
python -m inventory report samples/inventory.sample.json --as-of 2026-12-15 --csv
python -m inventory discover PATH > found.json     # stubs from MCP config files
```
The date is passed in, so the same file gives the same report. Exit code is 1 when a high or critical finding exists. See [examples/report.md](examples/report.md).

## Inventory file
A JSON file with an `identities` list. Each has `id`, `agent`, `kind` (service_account, api_key, oauth_app, user_token, managed_identity), `owner`, `environment`, `created`, `last_used`, `expires`, `scopes` and `fingerprint`. The fingerprint is a label your collector makes for the credential so shared use can be spotted. It must not be the secret.

## Checks
| Rule | Severity | Meaning |
|---|---|---|
| AII-001 | high | No owner |
| AII-002 | medium | No expiry date |
| AII-003 | medium | Not used for 60 days or more |
| AII-004 | high | Same credential used by more than one agent |
| AII-005 | high | Wildcard or admin scope |
| AII-006 | high | Agent runs on a person's token |
| AII-007 | critical | Used after it expired |
| AII-008 | low | Created more than 180 days ago |
| AII-009 | medium | Never used |

Findings sort critical first. The sample has 11 identities. 8 have findings, 3 are clean, and every rule fires at least once.

## Known limits
- **You supply the inventory.** The tool does not call a cloud, an identity provider or a vault. Real inventories need collectors for each, and those need access I did not use.
- **`discover` sees only MCP-style JSON config files** and only variables whose names end in token, key, secret, password or pat. It misses credentials in code, shell profiles, CI settings and secret stores.
- **Fingerprints from `discover` are the first 12 hex characters of a SHA-256 of the value.** That is enough to spot reuse. For a weak or guessable secret, a hash prefix could help an attacker guess it, so keep those files private.
- **Thresholds are my choices.** 60 days unused, 180 days old and the wildcard patterns are not from a standard. Change them in `inventory/checks.py`.
- **No risk scoring across identities.** It does not weigh what an agent can reach, only what its credential looks like.
- **Dates are trusted as given.** A wrong `last_used` gives wrong findings.

Built with Claude Code, reviewed by Andrew Goldstein.
