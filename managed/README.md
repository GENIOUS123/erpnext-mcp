# ERC Managed MCP - isolated pilot

This directory is a separate Cloudflare Worker, not a modification to the
personal MCP. **Do not run the root deploy command for this project.**
No existing OAuth routes, KV, GitHub app, grant, personal secret or ERP
server script is changed. The managed configuration has no production route.

## Pilot scope
- Admin: Cloudflare Access application scoped to /managed/admin and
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
  ERP data, two global concurrent reads, 20 reads/user/minute, 8-second ERP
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
