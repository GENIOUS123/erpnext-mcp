# ERC Managed MCP - isolated pilot

This directory is a separate Cloudflare Worker, not a modification to the
personal MCP. **Do not run the root deploy command for this project.**
No existing OAuth routes, KV, GitHub app, grant, personal secret or ERP
server script is changed. The managed configuration has no production route.

## Pilot scope
- Admin: explicit environment-configured password login (see below), or Cloudflare Access application scoped to /managed/admin and
  /managed/admin/* on a new staging host, signed JWT verification and one
  explicit admin email. Never put Cloudflare Access in front of the MCP route.
- Independently generated 256-bit API keys, only a SHA-256 digest stored,
  one-time display, expiry, rotate, suspend, managed kill switch.
- Each managed account provides its own pre-provisioned ERP API key/secret,
  verified via frappe.auth.get_logged_user at onboarding and before every read.
  Existing ERP user permissions apply. The upstream credentials are encrypted
  with AES-GCM and the account ID is authenticated as additional data.
- No ERP password is collected/stored; admin must securely provision or reuse
  the approved ERP credentials first. Do not regenerate an existing Frappe
  secret without reviewing integrations that may already use it.
- Policy defaults to no data. Initial allowlist: Camp and Pre Camp safe fields;
  explicit territory scope and exact named records only. No clinical data,
  unrestricted lists, aggregates, reports, SQL or write operations.
  This is not complete management-report coverage; more tools need a
  separately reviewed ERP metadata/index and record permission mapping.
- The claimed Claude email is for admin inventory only: possession of the
  API key authenticates the request. It is not a verified binding to Claude.
- Strongly consistent Durable Object store, revision rechecks before returning
  ERP data, four global concurrent reads, 40 reads/user/minute, 8-second ERP
  request timeouts, bounded single-record response. Upstream timeout is not
  a MariaDB cancellation guarantee.
- Audit metadata only, no record content or credential values. The pilot UI
  shows the latest 100 events. Set retention/storage limits before scale-out.

## Validation (no real ERP requests)
From repository root:
```sh
npm ci
npm run check
npm run test:oauth
npx tsc --noEmit --target ES2022 --module ESNext --moduleResolution Bundler --types @cloudflare/workers-types --lib ES2022,DOM --strict --skipLibCheck managed/*.ts
node --experimental-transform-types --test managed/test.mjs
npx esbuild managed/index.ts --bundle --platform=node --format=esm --packages=external --outfile=managed/.integration-bundle.mjs
node --test managed/integration.test.mjs
rm managed/.integration-bundle.mjs
npx wrangler deploy --config managed/wrangler.jsonc --dry-run
```

## Staging provisioning (Cloudflare account owner only)
1. Create a new Worker named erc-mcp-managed using the isolated config.
   Set a dedicated staging domain (do not change the existing mcp.erclens.com
   custom domain, OAuth config, or personal Worker routes). Protect only
   managed admin paths using a Cloudflare Access application and exact admin
   identity policy. Validate path precedence and direct workers.dev behavior.
2. Set MANAGED_PUBLIC_ORIGIN to that exact HTTPS origin, ADMIN_ACCESS_ISSUER
   to the Cloudflare Access team issuer (https://TEAM.cloudflareaccess.com),
   ADMIN_ACCESS_AUDIENCE to the admin app AUD, ADMIN_EMAIL to the exact
   authorized administrator email. Set MANAGED_ENCRYPTION_KEY as a Worker
   secret using a fresh 32-byte random base64 key generated locally
   (e.g. openssl rand -base64 32); never commit or share it. Keep secure backup:
   losing it renders stored ERP credentials unreadable.
3. Deploy only with `npx wrangler deploy --config managed/wrangler.jsonc`.
   No production route is included. Verify /managed/health, Access admin,
   anonymous denial, personal-token denial, API key with a test ERP user,
   policy changes, revocation, and separate real Claude connection.
4. For an approved pilot, open /managed/admin, create an account using
   its authorized ERP credentials, choose explicit policy, generate and
   securely transfer the one-time MCP key. Configure Claude with
   the staging origin + /managed/mcp, API key, Authorization: Bearer.
   No GitHub access needed. Actual ERP account and key not created by this code
   deployment. Never paste real credentials in GitHub issues or chat.
5. Before any production route, verify legacy /health and existing personal
   ChatGPT/Claude sessions unchanged, review the draft, and test route isolation.
   A dedicated managed subdomain is preferred over modifying an existing
   custom domain. Rollback: disable only managed service or remove its new
   route. Do not change personal Worker deployments.


## Administrator username/password login (optional)

On the **separate managed Worker only**, the root page redirects to
`/managed/admin`. With password authentication selected, an unauthenticated
administrator is redirected to `/managed/admin/login`. The original personal
Worker and its root / OAuth configuration are not changed.

For local development, copy `managed/.env.example` to `managed/.env` (the
same directory as the managed Wrangler configuration). Set:
```dotenv
MANAGED_ADMIN_AUTH_MODE=password
MANAGED_ADMIN_USERNAME=admin
MANAGED_ADMIN_PASSWORD=<a unique randomly generated password, at least 16 characters>
MANAGED_PUBLIC_ORIGIN=http://localhost:8787
MANAGED_ENCRYPTION_KEY=<random 32-byte base64 key>
```
Use either .env or .dev.vars, not both. Actual files are Git-ignored.
Run `npx wrangler dev --config managed/wrangler.jsonc`.

For the deployed managed Worker, use Cloudflare Dashboard environment
variables or Wrangler secrets for the mode, username and public HTTPS origin.
**Use a Worker secret for the password and encryption key.** A local .env is
not automatically a production binding. For example, after authorization,
```sh
npx wrangler secret put MANAGED_ADMIN_PASSWORD --config managed/wrangler.jsonc
npx wrangler secret put MANAGED_ENCRYPTION_KEY --config managed/wrangler.jsonc
```
Set MANAGED_ADMIN_AUTH_MODE=password explicitly; leave it unset or set it
to access to retain the Cloudflare Access-only configuration. Misconfigured
or unknown modes fail closed. Do not configure both as interchangeable
fallback authentication mechanisms. Always use HTTPS in production.
If Access is configured upstream on the same paths, it may prompt first.

Password login allows one eight-hour session at a time, with a random opaque
session token stored only as a proof in the Durable Object, Secure/HttpOnly/
SameSite=Strict cookie, same-origin form submission, rate limiting (10
attempts per five-minute global window), logout and revalidation on every
admin request. A password/username change invalidates the previous session
when new secret bindings take effect. The browser session cannot authenticate
MCP tool requests. Keep this login separate from ERC employee credentials
and personal OAuth. Restrict the admin origin and use network access
protection/MFA for production where feasible.

## Inherit ERP permissions (read only)

Choose **Inherit ERP permissions — read only** when creating a managed account,
or use its **inherit ERP read only** action. Confirm the expanded scope.
The equivalent policy is `{"mode":"inherit_erp"}`. Existing restricted policies
stay restricted and an empty policy still denies access. Changes apply on the
next request; no key regeneration needed. The ERP credentials must belong to
the selected user's own ERP identity, not Administrator.

This mode exposes `erp_describe_doctype` and `erp_list_records`. It checks
the user's live ERP identity, probes the ERP resource list to verify permission,
requests authenticated ERP Desk metadata, and uses Frappe REST GET with explicit
fields only. Standard scalar fields and ordinary DocTypes can be read subject
to ERP roles and record/field permissions. It rejects protected security/system
DocTypes, known secret-like fields, Password and attachment fields, hidden or
non-scalar fields, raw metadata and arbitrary SQL or methods. Higher permission
level fields are not accepted as equality filters. Exact name and bounded
name-cursor listing (default 25, max 100 rows; record response capped at 150 KB), up to four safe equality filters, no joins,
arbitrary aggregation, Single/child table direct reads or report execution.
Metadata or permission rejection fails closed. This is not a guarantee that
every permitted field or DocType is supported; unusual schemas, ERP Desk metadata
access, custom fields and protected content may be rejected. Fields with generic
names cannot be guaranteed free of sensitive values; approve scope accordingly.
For clinical/employee/accounting data, ensure the ERP account is explicitly
authorized and the organization's policy permits disclosure to the AI provider.

Metadata retrieval has a separate 2 MiB response cap; only projected field names leave the Worker. Use real DocType names (e.g. Camp Event Details) in inherited mode; legacy restricted policies are unchanged. Every read still uses current ERP identity and permissions.

## Mandatory privacy policy (managed-patient-identity-exception-v2)

Privacy restrictions apply to all managed users, including inherited ERP roles and restricted Camp reads. They are not editable per user. Sensitive fieldnames, labels, field types and known identity-link targets are excluded before requesting data. Contact information, government identifiers, personal names/IDs (except approved patient identities), bank/payment credentials, addresses and free-text notes are restricted. Approved scalar values are defensively redacted when common personal identifiers are detected. Other identity DocType names are masked; use the encrypted, account-bound, expiring next_cursor for pagination (pass it as cursor). Never expose raw metadata, upstream errors, credentials or personal values in logs. The existing personal Worker is outside this policy.

This is data minimization and defense in depth, not a formal guarantee of anonymization: arbitrary custom fields, unusual encodings, free-form names and record combinations can evade pattern classification or enable re-identification. Review local custom fields and additional report endpoints before allowing them, and prefer explicitly approved aggregated outputs for sensitive clinical or HR analytics. The existing general-purpose ERP SQL API is not used by managed MCP.

For every future managed console/API/report script, follow AGENTS.md. Do not export or print prohibited personal fields or use permission-bypassing query methods.

Inherited users can use erp_count_records for a permission-aware total without fetching personal values: provide a bounded, metadata-approved date range with safe equality filters (see V5 below; all_time is no longer supported). The backend uses count(name) internally and returns only the number and scope. Only one count can run at once globally; the 8-second upstream timeout is not a database cancellation guarantee. Generic report execution and joins are still not exposed; approved SUM/GROUP BY are available through the managed aggregate tool. Future reviewed internal calculations can use protected identifiers without returning them to agents.

Patient name, Patient primary key, patient ID, MRD ID/number, MRN and UHID are specifically permitted when ERP permissions allow. Numeric patient IDs may resemble other numbers, so correctly classifying the source field is essential. Contact, government and financial identifiers remain excluded even for patient records. Other identity primary keys remain masked; opaque cursors are still available. Patient identity data is identifiable, not anonymized.

## Managed analytics V4
List reads accept optional date_field, date_from and date_to_exclusive with a metadata-verified Date/Datetime field (default creation), bounded to 1–31 days. erp_describe_doctype advertises date_fields, sum_fields and group_fields. erp_count_records returns permitted counts; erp_aggregate_records uses Frappe client.get_list with fixed COUNT/SUM and reviewed numeric/dimension fields, 1–31 day range, at most 100 groups, one aggregate globally. No user SQL, arbitrary grouping, patient identity groups, child tables or report execution. No raw next_after_name is returned; pass next_cursor as cursor with the same date/filter scope. Metadata timeout is 15 seconds while record/aggregate timeouts remain 8 seconds; HTTP timeout does not guarantee database cancellation. Live ERP v14 aggregate compatibility requires validation.


## Managed analytics V5 — summary limits and chunk fallback

Build: `managed-key-v5-summary-3y`. Individual records remain at a maximum
100 per page (25 default), 31-day optional date window, opaque cursors,
existing 150 KB cap and mandatory privacy/ERP permission policy.

For inherited-ERP accounts:
- `erp_count_records` and `erp_aggregate_records` compute COUNT and SUM
  on the ERP server with an approved date field, inclusive start/exclusive
  end, and a maximum of three calendar years. All-time counts are no longer
  supported; this also bounds previously unfiltered summary requests.
- Optionally group COUNT/SUM by a metadata-approved business dimension
  (including business_unit and invoice_for where available). A grouped
  summary requests 501 groups upstream to detect overflow, returns at most
  500, and fails closed instead of truncating. No raw records are returned.
- Requests longer than 31 days require the current user's metadata-only
  `erp_mcp_table_profile` API and a usable date-index prefix (earlier
  index columns must have equality filters). This does not prove optimizer
  choice or guarantee database cancellation; request timeout remains 8s.
- If the index is missing or the profile cannot be obtained, split into
  disjoint date windows <=31 days, preferably monthly or smaller as needed,
  run sequentially, and combine complete additive COUNT/SUM by group in the
  agent. Unindexed chunks can still scan a large table; stop on timeout or
  ERP denial, do not hammer the server. Never fetch raw pages to compensate.
  Keep the overall requested span <=3 years, final summary <=500 groups,
  report all failed/missing chunks; do not claim a complete total unless
  all chunks succeeded. Do not add distinct populations, ratios or averages.
  Limits are enforced per call; the agent must enforce combined scope.
- Use Clinical Procedure booking_date for booked records or end_date with
  verified completed/submitted criteria where appropriate; validate the
  canonical surgery definition. Sales Invoice posting_date and submitted
  docstatus=1 with base_grand_total are a starting point for invoice revenue
  (check returns, currency, invoice_for, attribution, and approved report
  definition). For cross-DocType MIS or line items, a separate reviewed
  permission-aware report endpoint is still required.
- The live index profile was reviewed for Clinical Procedure (booking_date,
  docstatus/end_date) and Sales Invoice (posting_date, docstatus/posting_date).
  Mocked regression tests validate the request and response paths; live
  aggregate results need validation with the intended managed ERP account.

## V6 automatic managed query policy

The new preferred Claude analytics tool is `erp_managed_universal_read`.
It automatically builds a fresh permission-aware plan before every execution.
`erp_managed_query_plan` is an optional metadata/index-only preview; no preview
token is trusted and no separate planning call is required to enforce policy.
`erp_describe_doctype` now includes `business_links` (only reviewed, metadata-
confirmed business-master links). The previous seven tools and account keys
are retained; managed connector discovery should now return nine tools.

The V6 strategy is an ERP-side COUNT/SUM, optionally first grouped by an
approved source Link field, followed by permission-aware primary-key lookups
through up to two many-to-one business links. It never calls the personal
universal Server Script or passes SQL/Python to ERP. It uses the authenticated
ERP user's own existing GET-only Frappe APIs for every source and target.
Missing/inaccessible linked rows, protected group values, duplicates, excessive
groups and a silently capped aggregate fail closed rather than returning a
partial summary. It is not an arbitrary join engine, does not support child
tables, target filters or report execution, and does not implement official
MIS-specific definitions. Multi-call results are not a transactional snapshot.

Policy: up to three calendar years on an eligible date index, unindexed
windows at most 31 days only if the table profile estimates at most 100,000
rows, at most 500 intermediate and final groups, batch lookups of at most 20
business keys, and a 25-second Worker planning/execution budget checked between
requests. The table profile is mandatory and checks index eligibility rather
than actual EXPLAIN; ERP timeout/cancellation is not guaranteed. The global
aggregate lock, per-user rate limit, account revision checks, and privacy
projection still apply. Existing V5 tools retain their original limits.

Acceptance examples (verify metadata for the actual ERP schema):

```json
{"doctype":"Clinical Procedure","metric":"count","group_by":"business_unit","date_field":"end_date","date_from":"2026-12-01","date_to_exclusive":"2026-12-16","equals":[["docstatus",1]],"joins":[]}
```

```json
{"doctype":"Sales Invoice","metric":"sum","sum_field":"grand_total","group_by":"territory","date_field":"posting_date","date_from":"2026-12-01","date_to_exclusive":"2026-12-16","equals":[["docstatus",1]],"joins":[]}
```

If the invoice does not have a direct territory group and metadata confirms
Sales Invoice.business_unit links to Business Unit and Business Unit.territory
is an approved group, use `"joins":[{"link_field":"business_unit","doctype":"Business Unit"}]`
with the same source metric, dates and filters. This computes a group using
the current Business Unit master, not necessarily historical invoice territory.
Reconcile the definition and results against the official report with the same
user scope before management use. If a genuine report needs child tables,
historical dimensions, or different business rules, implement a separately
reviewed permission-aware endpoint rather than broadening the generic tool.

Deploy only `npx wrangler deploy --config managed/wrangler.jsonc`. Verify
`/managed/health` reports `managed-key-v6-query-policy`, then authenticated
`tools/list` returns nine tools. Refresh Claude's connector tool discovery if
needed; retain the existing managed URL and key. Ask Claude to use
`erp_managed_universal_read` for analytics and explicitly report policy blocks,
never switch to browser/row pagination to bypass checks.

### V6.1 analyst workflow and query recovery

The MCP initialization instructions and capabilities now direct Claude to
discover approved metadata for each DocType, plan complex queries, execute
the preferred tool, and recover from correctable errors. A misspelled or
missing approved field returns a structured error with approved choices,
schema-discovery arguments and retry guidance. Claude may retry at most twice
as instructed, only for semantically equivalent corrections. This is agent
guidance, not a server-side retry counter; the server validates every
execution and continues enforcing the existing rate/concurrency limits.

A field/relationship excluded by policy returns `managed_policy_denied`,
`retryable:false`, and no query results. For example, sales_partner grouping
remains excluded; the connector must explain the limitation rather than
substituting business_unit, extracting raw records, or trying another API.
Large unindexed tables require index review; small unindexed tables may be
queried over complete disjoint windows within the existing limit. No approval
or privacy exception is changed. A successful technical aggregate is not
necessarily the official MIS figure.

Release health: `managed-key-v6.1-query-recovery`. Same nine tools, URL,
accounts, native MCP and managed permissions.
