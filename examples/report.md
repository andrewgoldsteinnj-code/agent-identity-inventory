# Agent identity inventory report

Sample data. Checked as of 2026-12-15. 11 identities, 8 with at least one finding.

| Severity | Findings |
|---|---|
| critical | 1 |
| high | 6 |
| medium | 3 |
| low | 5 |

## Findings

- **critical** `AII-007` oauth-calendar-agent: Used after it expired (expired 2026-11-30, last used 2026-12-14). Fix: Expiry is not enforced. Revoke it and find out why it still works.
- **high** `AII-004` key-report-agent: Same credential used by more than one agent (shared by report-agent, summary-agent). Fix: Give each agent its own identity so access and audit trails are separate.
- **high** `AII-005` key-report-agent: Wildcard or admin scope (scopes warehouse:*). Fix: Replace it with the narrowest scopes the agent needs.
- **high** `AII-004` key-report-agent-2: Same credential used by more than one agent (shared by report-agent, summary-agent). Fix: Give each agent its own identity so access and audit trails are separate.
- **high** `AII-001` key-research-agent: No owner (agent research-agent). Fix: Name a person or team who answers for this identity.
- **high** `AII-006` pat-triage-bot: Agent runs on a person's token (agent triage-bot). Fix: Use a service identity. A person's token carries all of that person's access and leaves with them.
- **high** `AII-005` sa-admin-runner: Wildcard or admin scope (scopes admin). Fix: Replace it with the narrowest scopes the agent needs.
- **medium** `AII-002` key-research-agent: No expiry date (kind api_key). Fix: Give every agent credential an expiry and a rotation date.
- **medium** `AII-009` key-unused-pilot: Never used (created 2026-09-15, never used). Fix: A credential nobody uses is risk with no value. Remove it.
- **medium** `AII-003` sa-old-importer: Not used for 60 days or more (last used 2026-09-20, 86 days ago). Fix: Confirm the agent still needs it. Remove it if not.
- **low** `AII-008` key-report-agent: Created more than 180 days ago (created 2026-02-01, 317 days ago). Fix: Rotate it.
- **low** `AII-008` key-report-agent-2: Created more than 180 days ago (created 2026-03-01, 289 days ago). Fix: Rotate it.
- **low** `AII-008` key-research-agent: Created more than 180 days ago (created 2025-11-01, 409 days ago). Fix: Rotate it.
- **low** `AII-008` oauth-calendar-agent: Created more than 180 days ago (created 2026-06-01, 197 days ago). Fix: Rotate it.
- **low** `AII-008` sa-old-importer: Created more than 180 days ago (created 2026-01-05, 344 days ago). Fix: Rotate it.

## Inventory

| Identity | Agent | Kind | Owner | Env | Scopes | Findings |
|---|---|---|---|---|---|---|
| sa-support-bot | support-bot | service_account | platform-team@corp.example | prod | tickets:read, kb:read | none |
| sa-billing-agent | billing-agent | service_account | finance-ops@corp.example | prod | invoices:read, invoices:write | none |
| key-research-agent | research-agent | api_key | NONE | prod | search:read | AII-001, AII-002, AII-008 |
| key-report-agent | report-agent | api_key | analytics@corp.example | prod | warehouse:* | AII-004, AII-005, AII-008 |
| key-report-agent-2 | summary-agent | api_key | analytics@corp.example | dev | warehouse:read | AII-004, AII-008 |
| pat-triage-bot | triage-bot | user_token | a.person@corp.example | prod | repo:read, issues:write | AII-006 |
| sa-old-importer | importer-agent | service_account | data-team@corp.example | prod | files:read | AII-003, AII-008 |
| oauth-calendar-agent | calendar-agent | oauth_app | it-team@corp.example | prod | calendar:read | AII-007, AII-008 |
| sa-admin-runner | runner-agent | service_account | platform-team@corp.example | prod | admin | AII-005 |
| key-unused-pilot | pilot-agent | api_key | platform-team@corp.example | dev | search:read | AII-009 |
| mi-docs-agent | docs-agent | managed_identity | docs-team@corp.example | prod | docs:read | none |
