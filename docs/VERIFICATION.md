# Verification

## Confirmed from official documentation

- [ZTNA overview](https://apidocs.securitycloud.symantec.com/resources/configs/_markdown/ztna_about.md) describes tenant API origins, `/v2/` resources and page-size maximum 100. [Authentication](https://apidocs.securitycloud.symantec.com/resources/configs/_markdown/ztna_auth.md) defines Basic client-credential exchange at `/v1/oauth/token` and a 60-minute bearer token.
- [Sites](https://apidocs.securitycloud.symantec.com/resources/configs/_markdown/ztna_sites.md), [connectors](https://apidocs.securitycloud.symantec.com/resources/configs/_markdown/ztna_connectors.md), [applications](https://apidocs.securitycloud.symantec.com/resources/configs/_markdown/ztna_apps.md) and [policies](https://apidocs.securitycloud.symantec.com/resources/configs/_markdown/ztna_policies.md) define the read resources and the `content`/`last`/`number`/`totalElements` page envelope.
- [Audit logs](https://apidocs.securitycloud.symantec.com/resources/configs/_markdown/ztna_audit.md) use query-only POST with `SearchAfterValues`; [connector utilization](https://apidocs.securitycloud.symantec.com/resources/configs/_markdown/ztna_observability.md) accepts a seven-day maximum window.

## Locally verified

- Contract-shaped HTTP mock tests cover OAuth Basic exchange and one 401 refresh, bad-login backoff, strict page metadata, query-only audit POST, measured truncation and cursor, TLS-origin validation, metric window limits and read-only endpoint allowlist.
- Local build review: 47 pytest tests passed; Ruff passed; Bandit reported 0 Medium+ findings. The wheel installed in a clean external virtual environment and its MCP server imported from site-packages with 40 tools.

## Unverified

- No live ZTNA tenant or client credentials have been supplied. Endpoint response shapes, privileges, audit pagination and utilization behavior remain unverified against a real tenant.
- No configuration write is exposed. Adding writes requires an independent end-to-end result and rollback verification.

## Expanded coverage review

The [operations catalog](OPERATIONS.md) lists every implemented tool, source API topic and excluded operation. New read paths have contract-shaped HTTP tests. Public API examples may differ from a real tenant; all added paths remain live-unverified.

Successful login and resource responses are read as a stream with a 16 MiB decoded-body limit. The client closes the stream and raises an explicit error as soon as the limit is exceeded, before JSON parsing. Local mock-stream regression tests verify that unread chunks are not consumed, including during login. This does not replace server-side pagination; unpaged endpoints report measured output truncation.


## MCP execution outcome consistency — 2026-12-27

The shared adapter now executes the SDK tool callable once without result
conversion, waits for the original governed value to complete audit/undo,
then uses SDK metadata conversion and projects explicit execution errors or
outcomeUnknown into isError=true. Ordinary business lists or strings are not
classified by searching their content. Legacy list/text failures have internal
carriers; JSON shapes are retained. Unknown list failures add outcomeUnknown
and the existing verify-before-retry note to their error item. Audit keeps
summary-only error/unknown metadata and does not record false failure undo.
This corrects implementation of the existing outcome contract; no authorization
switch, approval gate, audit bypass or automatic retry was introduced.

The new test_mcp_execution_outcomes.py regressions fail against this repository's
pre-fix HEAD. They cover explicit unknown without an error field, null and
nested item-error successes, raw value compatibility and real stdio sessions.
A synthetic mutation checks durable pending intent before its one execution,
final audit status and no undo on failure. Synthetic failures use this tool's
own existing exception classification; no production requests or faults are
involved. Read-only previews have no uncertain-exception handler and skip that
specific case while still testing explicit unknown result projection. These
are local protocol tests, not newly claimed live platform acceptance.

Release validation for 0.1.2: 57 passed, 2 skipped in 11.33s. Ruff, Bandit (zero Medium+)
and all five root gates passed. Fresh outside-checkout wheel installation with
site-packages imports and the resolved MCP SDK passed the outcome suite;
additional declared-return-schema regressions passed in source and installed
environments. This is local protocol evidence, not new live platform testing.
