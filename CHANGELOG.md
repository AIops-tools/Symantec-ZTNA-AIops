# Changelog

## Unreleased

- Add layered PR/push CI, weekly full/compatibility runs, and full release checks with verified wheel artifacts.

## v0.1.2 — 2026-12-27

- Fixed execution failures and unknown outcomes being returned with a successful MCP envelope. Governance completes on the original result before one SDK conversion; the operation executes once.
- Explicit legacy list/text failure carriers preserve JSON shapes while recording truthful error/unknown audit summaries and avoiding false undo records. Ordinary business lists, nested item errors and literal text remain successful.
- Added direct and actual stdio regressions for outcome flags, audit results, a single durable intent, one execution, success boundaries and raw value compatibility. Authorization, durable-intent enforcement, budgets and undo policy are unchanged.

## v0.1.1 — 2026-11-14

- Describe bounded ZTNA read-tool parameters, continuation and neighboring-tool selection in the MCP schema.

## v0.1.0 — initial read-only preview

- Stream login and resource responses; abort and close the response at the 16 MiB decoded-body limit.
- 40 governed MCP and matching CLI read operations across ZTNA connectivity, applications, policies, DNS, identities, integrations and audit.
- OAuth token refresh, bounded paging, explicit identity cursors and a 16 MiB response cap.
- Partial health probe errors remain visible; audit search terms are redacted from local audit parameters.
- Official API contract review and local HTTP tests; live tenant behavior remains unverified.
