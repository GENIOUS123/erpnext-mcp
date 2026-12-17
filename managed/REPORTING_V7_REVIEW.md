# Managed MCP reporting V7 — release review (not deployed)

## Findings
- The managed worker already has dynamically named, permission-aware list/summary tools. The personal OAuth worker is a separate product and remains unchanged.
- The checked-in legacy ERP table-profile API accepts a static list excluding Camp Event Details and Sales Order. Managed V6 requires this profile even for short universal summaries, so that mismatch can reject a valid DocType. The deployed ERP script and actual Claude connection have not been inspected; the source finding is not proof of a live mismatch.
- One active aggregate is a documented global DB protection. Previously every overlapping aggregate was rejected. V7 queues up to the existing four total admitted calls, with a 20-second queue deadline; one aggregate still executes at a time.
- V6 accepts COUNT/SUM and one approved business grouping; selecting an exact date or datetime is not calendar bucketing. V7 offers day, Monday-based week, calendar month/year with clipped endpoints and at most 12 buckets per request. Larger trends use disjoint requests. Results have no implicit grand total; never sum distinct counts.
- V7 exact count distinct is limited to the metadata-approved business dimensions and the primary key (internal count only). Other identity fields and distinct joins fail closed. No new raw rows, SQL, write methods, or privileges exposed. Live Frappe aggregate-expression validation remains required.

## Safe main-branch deployment and activation
The candidate ships with V7 activation OFF by default. In that mode the Worker retains the legacy profile endpoint and COUNT/SUM schema; time series and distinct are disabled; the bounded FIFO queue remains enabled. No production ERP dependency is introduced by merging. After staging checks and explicit activation approval, set the managed Worker environment variable `MANAGED_V7_ENABLED=true` (not personal Worker). Verify health reports `v7_enabled: true`. Never switch to legacy on a permission error; profile selection is explicit at configuration time.

## Candidate setup, staging only after review
1. Install new API Server Script `erp_mcp_managed_table_profile` using the matching repository file, Guest OFF. Retain personal API `erp_mcp_table_profile` unchanged. Verify installed Frappe v14 safe_exec supports the metadata and permission-aware APIs. Do not enable production guest access.
2. Verify real Camp Event Details and Sales Order date fields, actual indexes, cardinality and permitted fields using the intended managed user and a differently scoped user. The new profile only returns eligible requested date prefixes and approximate size. No business-row SQL. Do not change indexes without migration review.
3. Stage the managed Worker (not personal OAuth). Confirm health build `managed-key-v7.1-history-queue`, refresh Claude tools, verify tools/list and run actual permission-scoped calls. The tool uses civil ERP dates, not inferred UTC timestamps. Confirm ERP timezone and boundary behavior.
4. Compare prescribed counts/sums/distincts with independent ERP controls, including no data, dates, cancelled and draft records, currencies, restricted territories, duplicate facts, group overflow, concurrent requests and timeouts. Confirm count distinct expression is genuinely supported and enforces readonly field access on installed Frappe. Verify DB latency/rows scanned and server timeout using admin diagnostics, not agent-exposed SQL. Do not ship if any check fails.
5. Rollback: restore prior managed Worker revision; disable the new script if not in use, leaving existing personal and managed credentials/policies intact. No DB schema change.

## Approved ERP reports — required review, not enabled
No reviewed report adapter or report allowlist was found. Do not expose arbitrary `frappe.desk.query_report.run`: the report can contain SQL or code and report roles alone do not prove row-level permission enforcement. The next reviewed fixed endpoint should use an exact versioned report ID, approved filters and output fields, current ERP caller authorization for every source, bounded runtime, no raw rows, and audited reconciliation.

Proposed review plan:
| Candidate | Required definition before implementation |
|---|---|
| Daily Tracker | Exact walk-in logic, fact grain, visits vs unique patient, ERP date, site and business-unit classification, permitted scopes, control totals. |
| Daily Complete Funnel | Confirm d1/d2, Store/Camp/Hub classification, current NDTH definitions and status filters. |
| Camp Complete Funnel | Confirm organizer camp cohort, actual patient/customer relationship keys, downstream attribution/date windows, unique procedure/order/invoice grain and approved scope. |
| Sales Order MIS | Confirm booked vs submitted vs delivered, cancelled records, transaction currency, returns, transaction date and approved status/grouping. |

Retrieve and review the actual saved report definitions, real schema/indexes and control totals before implementation. Explicit approval of business definitions is required by managed/AGENTS.md. Never equate generic encounter count to walk-ins or generic order SUM to revenue. No report execution is enabled in this candidate.

## Tests
Local typecheck, 20 existing unit/personal OAuth tests, 9 integration tests including new camp/order, period clipping, privacy, distinct expressions, concurrent queue (one ERP aggregate), failure atomicity, date bounds and scope. Tests use synthetic ERP responses and do not substitute for live deployment and reconciliation. Fresh npm network access was unavailable; used existing local dependencies.

## V7.1 historical request handling
Queue admission is independent of the dynamic ERP-profile feature flag; four requests may be admitted, with one aggregate executing and a 20-second bounded wait. Single-source additive summaries on a metadata-verified table of at most 100,000 estimated rows can automatically execute up to four disjoint 31-day windows under the existing total time and group budgets. Longer unindexed additive ranges return the exact disjoint windows, with explicit guidance that separate windows are not retries. Indexed summaries continue to accept a full three-calendar-year scope. Distinct counts, unknown or inaccessible index profiles, large unindexed tables and arbitrary joins must not bypass the policy. No new DB index/schema changes.
