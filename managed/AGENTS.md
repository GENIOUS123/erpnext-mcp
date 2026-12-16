# ERC managed MCP — mandatory privacy policy

Applies to every managed Worker tool, ERP API Server Script, System Console snippet, report, test and generated output related to managed access. This is a fixed policy, not a per-user option. Do not modify the separate personal OAuth Worker.

- Use the authenticated ERP user's own permissions. Use permission-aware `frappe.get_list`/REST, never arbitrary SQL, `get_all`, permission bypass, or unrestricted System Console execution.
- Do not request as agent-visible columns, filter by arbitrary caller-supplied values, group into exposed identities, print, log, or return personal contact data (phone/mobile/email/address), Aadhaar/other government IDs, PAN, bank account numbers, IFSC, IBAN, payment card details, UPI IDs, passwords, tokens, other personal names/IDs or similar identifiers (except the explicit patient identity exception below). Check custom field labels/types/options too. Exclude notes, attachments, unrestricted text and non-approved identity-link fields.
- Explicit admin-approved exception: allow patient name, Patient primary key, patient ID and MRD/MRN/UHID/medical record number fields in permission-checked lists and reports. Do not treat these fields as permission to return phones, Aadhaar or financial identifiers. Exact patient IDs and their explicit aliases can be used as safe filters. Keep patient identities out of audit logs.
- Use only explicitly selected approved fields. Mask detected sensitive values completely as [REDACTED] or omit the field. Never echo SQL, raw metadata, upstream errors or credentials. Mask other personal primary keys; use opaque encrypted pagination cursors. Do not accept directly identifying filters except explicitly allowed patient IDs or names.
- Sensitive identifiers may be used internally by a fixed, permission-aware backend calculation (e.g. counting permitted Patient primary keys or a reviewed internal join). Never return protected identifiers or raw intermediate rows to an agent; the explicit patient identity exception applies only to selected permitted fields.
- Any new report/analytics tool must use reviewed permission-aware queries and an output allowlist, with synthetic regression tests covering privacy and permissions. Prefer aggregate results without individual identifiers. Unknown fields and unsafe output formats must fail closed.
- Never claim that heuristic masking guarantees anonymization; review local custom fields and re-identification risk before exposing new data types.
- Console scripts for admin verification must not print prohibited personal values. Approved patient identifiers may be printed only when needed and permission-checked. Example safe metadata-free business read (ERPNext v14, read only; respect actual current user):
  ```python
  rows = frappe.get_list("Sales Invoice", fields=["posting_date", "docstatus", "base_grand_total"], filters={"docstatus": 1}, limit_page_length=10)
  for row in rows:
      print({"posting_date": row.get("posting_date"), "docstatus": row.get("docstatus"), "base_grand_total": row.get("base_grand_total")})
  ```
  Review report-level permissions and data scope before using any output with an agent. Never expose the System Console as a managed tool.


# ERC analytics and optimized query policy — mandatory (2026-12-16)

This policy applies to all new or modified managed analytics tools, ERP reports,
API Server Scripts, and console query plans for ERC MIS. Use it as the standard
for ERP analytics work. Keep the existing personal OAuth Worker, managed
authentication, and mandatory privacy policy above intact. This document is
a development/review requirement, not a runtime change or grant of data access.

## 1. Aggregate at source; choose the least expensive correct method

- For a total, use a permission-aware server-side COUNT (or a reviewed distinct
  count when the metric requires unique entities); for amounts use SUM; for
  breakdowns use approved GROUP BY dimensions. Use bounded date ranges and
  business filters. Do not retrieve 100-row pages merely to count/sum records.
- Use existing approved metrics/reports when their semantics match exactly.
  Prefer one permission-aware aggregate request to many lookup calls.
- Use `erp_describe_doctype` to verify date, sum, group and filter fields.
  Managed V5 defines `erp_count_records` and `erp_aggregate_records`
  (COUNT/SUM, one approved dimension, date ranges up to three calendar years,
  at most 500 summary groups). For >31 days require an eligible date-index
  prefix; otherwise use sequential disjoint windows of at most 31 days. Confirm the deployed build/tool list and validate on live ERPNext
  v14 with the intended user; do not claim it works from mocked tests alone.
- For unindexed or unavailable-index windows, use sequential disjoint windows
  of at most 31 days, preferably smaller if the query is expensive. Keep the
  overall requested scope within three calendar years and combined group
  count at most 500. Stop on ERP permission denial or repeated timeout;
  report missing chunks and never claim a partial total is complete. Use a
  reviewed bounded report or disjoint date windows
  for additive metrics ONLY (sum/count of disjoint facts). Never add distinct
  patient counts, ratios, averages, or overlapping cohorts across windows.
  Compute numerator/denominator or distinct counts at the correct full scope.
  Never download raw rows for aggregation; individual record limits remain
  unchanged. All-time summaries are no longer supported.
- For child tables, cross-DocType attribution and complex metrics use a
  dedicated, versioned, fixed-purpose ERP endpoint/report, not arbitrary SQL,
  arbitrary report execution, raw data export or agent-defined joins.

## 2. PLAN FIRST — required before writing or changing a complex query

A query with multiple joins, any one-to-many/many-to-many join, large-table
scan, child-table aggregation, cross-DocType attribution, financial metric,
or a changed existing MIS formula needs a written plan and review before
implementation. For production report changes, obtain approval of the
business definition and plan before changing the report or running expensive
tests. Record:

1. Business question, named canonical ERP report, metric definition/version,
   reporting grain (e.g. one procedure, unique patient, invoice, invoice
   item, camp, partner/day), and acceptance totals.
2. Verified DocTypes and actual field names/types/indexes; source-of-truth
   relationship keys; estimated table sizes and date/filter selectivity.
   Never guess custom fields, date columns or join keys.
3. Relationship map with 1:1, 1:N, N:M cardinality, nullable keys, duplicate
   handling, and exact attribution precedence; show each fact's grain before
   and after every join. Keep optional records from multiplying facts.
4. Explicit date semantics: transaction vs cohort date, ERP site timezone
   (verify Asia/Kolkata), inclusive business start and exclusive end,
   submitted/cancelled/draft rules, returns, currency, territory, company,
   business unit and partner permission scopes. Cohort downstream attribution
   windows can differ from transaction windows; follow the canonical report.
5. Query strategy: narrow the permitted fact/cohort first, pre-aggregate at
   each source's correct grain, then join reduced results. Compare an
   indexed single query, staged aggregates, semi-join/EXISTS and approved
   report options. Select based on correctness and measured plans, not
   number of SQL statements alone.
6. Security plan: actual caller's ERP identity, permission and field checks
   across every contributing parent/child source, allowed filters/dimensions,
   protected internal join keys, output allowlist and audit scope. No
   unrestricted SQL or administrative credential fallback.
7. Performance plan: inspect current indexes and EXPLAIN, estimated rows,
   access paths, join order, temporary tables/filesort; define time and row
   budgets, representative tests, expected load, rollback and monitoring.
8. Reconciliation plan: independent control totals, known examples, duplicate
   and missing-link cases, concurrent users, permission-denied cases and
   exact expected output schema. Do not write the final query until the
   plan is reviewed; document unresolved definitions rather than guessing.

## 3. Query construction and performance rules

- Filter by indexed fact/cohort date and authorized company/territory/partner
  as early as semantically correct. Use half-open ranges (date >= start,
  date < exclusive_end); avoid wrapping indexed dates in DATE(), MONTH(),
  YEAR(), CAST(), or applying leading-wildcard text searches unless measured
  and necessary. SQL predicate order alone does not guarantee index usage.
- Select required fields only; no SELECT *, unnecessary ORDER BY, correlated
  subqueries per row, N+1 lookups, repeated scans of the same large fact
  table, unbounded IN lists or full-history scans by default.
- Pre-aggregate invoice items by invoice, procedures by eligible procedure
  identity, distinct patients/customers by the approved cohort, and payments
  at their own transaction grain. Join only compatible grains. Use EXISTS
  for existence checks where appropriate; never use DISTINCT or SUM(DISTINCT
  amount) to conceal join multiplication (equal amounts may be legitimate).
- Use approved numeric fields and decimal/currency-safe calculations; specify
  base vs transaction currency, returns, net/gross, tax, rounding and
  conversion semantics. No totals over mixed currencies without a reviewed
  conversion rule. A missing value is not automatically zero or a classification.
- Verify available composite indexes and selectivity before proposing new
  indexes. Do not create, drop or change production indexes, schema, SQL
  mode, server configuration or data without a separate approved migration
  plan, backup/rollback and maintenance-window review.
- Use EXPLAIN/EXPLAIN FORMAT=JSON in a restricted admin diagnostic context;
  SELECT execution for ANALYZE FORMAT=JSON actually runs the query, so only
  use on staging or with approved bounded production windows. Do not expose
  SQL execution, execution plans, raw metadata or System Console to agents.
- Prefer subsecond to 2-second common MIS queries as a design target, aim
  below 5 seconds for approved complex interactive reports, and budget
  database work below the existing 8-second aggregate HTTP timeout. These
  are proposed engineering targets, not measured SLAs. Bound server-side
  execution and enforce workload limits; HTTP abort is not DB cancellation.
  Keep existing 40 reads/minute per user, 4 global reads, 1 aggregate globally
  unless separately reviewed. Avoid stress tests during business hours;
  investigate slow logs and query contention before raising timeouts.

## 4. Permission and privacy guardrails

- Every aggregation and join must respect current ERP user row, field,
  company/territory, role, report and applicable user permissions for all
  contributing records. Check child rows through an authorized parent and
  approved child fields. Query builder/parameterization alone does not
  enforce Frappe permissions. Frappe get_list applies session permissions;
  get_all does not. Validate aggregation behavior on installed v14.
- Prefer permission-aware Frappe get_list/REST. A reviewed internal fixed
  multi-source query is considered only when the permission mapping is
  proven for every source; no raw SQL from the agent, no arbitrary function,
  identifier, filter operator, report name or join supplied by callers.
  Fail closed if permission enforcement cannot be demonstrated.
- Never send protected contact/government/bank/credential data, raw
  intermediate rows, or sensitive grouping labels to an AI. Approved
  patient-name and ID exceptions above remain available for appropriate
  permission-checked record lookups, but not as generic analytics group
  dimensions. Review small-group disclosure and inference risks.
- Bind all values, allowlist identifiers, limit date span, groups and result
  size, recheck authorization before return, preserve opaque pagination,
  do not log patient IDs or protected fields. Use safe structured error
  codes for unsupported metric/field, denied access, timeout and overflow;
  never present a partial or failed result as a complete total.

## 5. ERC business reconciliation rules (prior reporting lessons)

- Camp Complete Funnel is the approved comparison for camp/partner funnel
  metrics where the business definition is the same. Start with dated,
  authorized organizer camps and actual patient/customer relationships;
  aggregate downstream encounters, orders, procedures and invoice facts
  separately. Do not assume a direct from_camp-only query is equivalent to
  cohort attribution. Preserve canonical downstream date semantics; avoid
  overlapping cohort/source paths counting a fact twice.
- Preserve the exact Marketing Partner/territory filters and existing API
  field mapping for Partner Dashboard, Organizer Payment-Surgery for Partner
  and Organizer Performance Breakup for Partner. Compare monthly, daily and
  partner-specific totals against Camp Complete Funnel before replacement.
- Count unique eligible entities at the intended reporting grain, not joined
  row counts. Separate surgeries performed, bookings, OT done, surgery
  packages and invoiced revenue; do not equate them without an approved
  mapping. Verify cancellation, rescheduling, and return treatment.
- Distinguish orders (online/offline where explicitly classified), delivered/
  submitted invoices and payments. Preserve existing source classification;
  never infer Optical Sales from a blank invoice_for or remap a partner.
  The prior approved optical classification uses invoice_for='Optical Sales';
  confirm live canonical definitions and fix source data only following
  item verification and separate approval.
- When Daily Tracker, Daily Complete Funnel, Camp Complete Funnel or the
  Counsellor KPI Scorecard disagree, inspect schema, actual saved filters
  and formulas, row grain and report SQL/logic before changing any metric.
  For Daily Complete Funnel, preserve approved d1/d2 filter contract and
  Store/Camp/Hub classification (unclassified -> Hub) where applicable;
  validate current approved NDTH definitions instead of inventing them.
- For eligibility/compliance rates, preserve approved numerator,
  denominator, live/snapshot and bypass rules; do not change the reporting
  definition during performance optimization.

## 6. Mandatory verification and release gate

- Read-only schema/index audit before implementation. Use approved bench
  or System Console diagnostics; respect v14 safe_exec constraints
  (no imports/raw sensitive printouts, use log for admin-safe summaries).
- Test empty results, one record, 1:N and N:M fanout, equal-value invoices,
  duplicates, returns/cancellations, missing links, date boundaries,
  multiple currencies, unauthorized records/fields and protected response
  data. Compare direct independent control totals with the revised report.
- Compare before/after query plans, duration, rows scanned, output size and
  database load on representative data. Test small then realistic ranges
  on staging or an explicitly approved production window. Avoid automatic
  fallback to downloading all rows.
- Validate with the intended managed ERP account (not Administrator), and
  separately verify that another restricted account receives only its scope.
  Run existing managed and personal OAuth regression tests when code changes.
- Release only if exact business reconciliation, permission/privacy
  tests, agreed performance budgets, and regression checks pass. Record
  metric version, plan/results, deployment/build and rollback steps. If not
  proven, return an explicit unsupported/unverified response and propose
  a reviewed metric endpoint; do not fabricate a report.

References for engineering review (verify behavior on installed versions):
- Frappe Database API: https://docs.frappe.io/framework/user/en/api/database
- Frappe security guidance: https://docs.frappe.io/framework-git/security/security-best-practices
- MariaDB EXPLAIN: https://mariadb.com/docs/server/reference/sql-statements/administrative-sql-statements/analyze-and-explain-statements/explain
