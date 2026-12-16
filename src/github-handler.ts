import type { AuthRequest, OAuthHelpers } from "@cloudflare/workers-oauth-provider";
import { Hono } from "hono";
import { Octokit } from "octokit";
import { fetchUpstreamAuthToken, getUpstreamAuthorizeUrl, type Props } from "./oauth-utils";
import {
	addApprovedClient,
	bindStateToSession,
	createOAuthState,
	storeConsentRequest,
	consumeConsentRequest,
	generateCSRFProtection,
	isClientApproved,
	OAuthError,
	renderApprovalDialog,
	validateCSRFToken,
	validateOAuthState,
} from "./workers-oauth-utils";

const app = new Hono<{ Bindings: Env & { OAUTH_PROVIDER: OAuthHelpers } }>();

// Use one canonical public callback for GitHub OAuth. Request hostnames may
// vary through proxies/workers.dev; GitHub OAuth Apps register one callback.
function publicCallbackUri(bindings: Env): string {
  const origin = new URL(bindings.MCP_PUBLIC_ORIGIN || "https://mcp.erclens.com");
  if (origin.protocol !== "https:" || origin.username || origin.password ||
      origin.pathname !== "/" || origin.search || origin.hash ||
      origin.hostname !== "mcp.erclens.com") {
    throw new Error("Invalid MCP_PUBLIC_ORIGIN; expected https://mcp.erclens.com");
  }
  return new URL("/callback", origin).href;
}


// Public liveness endpoint. Do not expose binding values or OAuth identities.
app.get("/health", (c) => c.json({
  status:"ok",
  service:"erpnext-mcp",
  mode:"read-only",
  oauth:true,
  mcp_path:"/mcp",
  build_id:"multi-client-oauth-20261216-1",
  universal_tool_registered:true,
  registered_tool_count:9,
  diagnostics_tool_registered:true
}));

app.get("/authorize", async (c) => {
	if (!c.env.COOKIE_ENCRYPTION_KEY || c.env.COOKIE_ENCRYPTION_KEY.length < 32) {
		return c.text("OAuth is not configured: COOKIE_ENCRYPTION_KEY secret must contain at least 32 characters", 503);
	}
	const oauthReqInfo = await c.env.OAUTH_PROVIDER.parseAuthRequest(c.req.raw);
	const { clientId } = oauthReqInfo;
	if (!clientId) {
		return c.text("Invalid request", 400);
	}

	// Check if client is already approved
	if (await isClientApproved(c.req.raw, clientId, c.env.COOKIE_ENCRYPTION_KEY)) {
		// Skip approval dialog but still create secure state and bind to session
		const { stateToken } = await createOAuthState(oauthReqInfo, c.env.OAUTH_KV);
		const { setCookie: sessionBindingCookie } = await bindStateToSession(stateToken);
		return redirectToGithub(stateToken, c.env.GITHUB_CLIENT_ID, publicCallbackUri(c.env), new Headers({ "Set-Cookie": sessionBindingCookie }));
	}

	// Generate CSRF protection for the approval form
	const { token: csrfToken, setCookie } = generateCSRFProtection();
	await storeConsentRequest(csrfToken, oauthReqInfo, c.env.OAUTH_KV);

	return renderApprovalDialog(c.req.raw, {
		client: await c.env.OAUTH_PROVIDER.lookupClient(clientId),
		csrfToken,
		server: {
			description: "Authorize this client for read-only ERC ERPNext access using your approved GitHub account.",
			logo: "https://avatars.githubusercontent.com/u/314135?s=200&v=4",
			name: "ERC ERPNext MCP",
		},
		setCookie,
		state: {}, // validated request is stored server-side, not posted by the browser
	});
});

app.post("/authorize", async (c) => {
	if (!c.env.COOKIE_ENCRYPTION_KEY || c.env.COOKIE_ENCRYPTION_KEY.length < 32) {
		return c.text("OAuth is not configured: COOKIE_ENCRYPTION_KEY secret must contain at least 32 characters", 503);
	}
	try {
		// Read form data once
		const formData = await c.req.raw.formData();

		// Validate the flow cookie and consume the provider-validated request.
		const { clearCookie: clearCsrfCookie } = validateCSRFToken(formData, c.req.raw);
		const csrfToken = formData.get("csrf_token") as string;
		const oauthReqInfo = await consumeConsentRequest(csrfToken, c.env.OAUTH_KV);

		// Add client to approved list
		const approvedClientCookie = await addApprovedClient(
			c.req.raw,
			oauthReqInfo.clientId,
			c.env.COOKIE_ENCRYPTION_KEY,
		);

		// Create OAuth state and bind it to this user's session
		const { stateToken } = await createOAuthState(oauthReqInfo, c.env.OAUTH_KV);
		const { setCookie: sessionBindingCookie } = await bindStateToSession(stateToken);

		// Set both cookies: approved client list + session binding
		const headers = new Headers();
		headers.append("Set-Cookie", clearCsrfCookie);
		headers.append("Set-Cookie", approvedClientCookie);
		headers.append("Set-Cookie", sessionBindingCookie);

		return redirectToGithub(stateToken, c.env.GITHUB_CLIENT_ID, publicCallbackUri(c.env), headers);
	} catch (error: any) {
		console.error("POST /authorize failed", error instanceof OAuthError ? error.code : "server_error");
		if (error instanceof OAuthError) {
			return error.toResponse();
		}
		// Unexpected non-OAuth error
		return c.text("Internal server error", 500);
	}
});

async function redirectToGithub(
  stateToken: string,
  clientId: string,
  callbackUri: string,
  headers: Headers = new Headers(),
) {
  // Keep multiple Set-Cookie values separate through the OAuth redirect.
  headers.set("location", getUpstreamAuthorizeUrl({
    client_id: clientId,
    redirect_uri: callbackUri,
    scope: "read:user",
    state: stateToken,
    upstream_url: "https://github.com/login/oauth/authorize",
  }));
  return new Response(null, { headers, status: 302 });
}

/**
 * OAuth Callback Endpoint
 *
 * This route handles the callback from GitHub after user authentication.
 * It exchanges the temporary code for an access token, then stores some
 * user metadata & the auth token as part of the 'props' on the token passed
 * down to the client. It ends by redirecting the client back to _its_ callback URL
 *
 * SECURITY: This endpoint validates that the state parameter from GitHub
 * matches both:
 * 1. A valid state token in KV (proves it was created by our server)
 * 2. The __Host-CONSENTED_STATE cookie (proves THIS browser consented to it)
 *
 * This prevents CSRF attacks where an attacker's state token is injected
 * into a victim's OAuth flow.
 */
app.get("/callback", async (c) => {
	// Validate OAuth state with session binding
	// This checks both KV storage AND the session cookie
	let oauthReqInfo: AuthRequest;
	let clearSessionCookie: string;

	try {
		const result = await validateOAuthState(c.req.raw, c.env.OAUTH_KV);
		oauthReqInfo = result.oauthReqInfo;
		clearSessionCookie = result.clearCookie;
	} catch (error: any) {
		if (error instanceof OAuthError) {
			return error.toResponse();
		}
		// Unexpected non-OAuth error
		return c.text("Internal server error", 500);
	}

	if (!oauthReqInfo.clientId) {
		return c.text("Invalid OAuth request data", 400);
	}

	// Exchange the code for an access token
	const [accessToken, errResponse] = await fetchUpstreamAuthToken({
		client_id: c.env.GITHUB_CLIENT_ID,
		client_secret: c.env.GITHUB_CLIENT_SECRET,
		code: c.req.query("code"),
		redirect_uri: publicCallbackUri(c.env),
		upstream_url: "https://github.com/login/oauth/access_token",
	});
	if (errResponse) return errResponse;

	// Fetch the user info from GitHub
	const user = await new Octokit({ auth: accessToken }).rest.users.getAuthenticated();
	const { login, name, email, id } = user.data;
	// Do not issue ERP access tokens for unapproved GitHub identities.
	const allowedGithubId = String(c.env.GITHUB_ALLOWED_USER_ID || "").trim();
	if (!allowedGithubId || String(id) !== allowedGithubId) {
		// GitHub numeric IDs are public, but never reveal the configured allowlist
		// or any OAuth tokens. This identifies which signed-in account was denied.
		return c.text(
			"GitHub account is not authorized for ERPNext access. Signed in as @" +
			login + " (GitHub ID " + String(id) +
			"). Check the Production GITHUB_ALLOWED_USER_ID binding.",
			403,
		);
	}

	// Return back to the MCP client a new token
	const { redirectTo } = await c.env.OAUTH_PROVIDER.completeAuthorization({
		metadata: {
			label: name,
		},
		// This will be available through getMcpAuthContext() in MCP handlers.
		props: {
			email,
			login,
			name,
			githubId: String(id),
			oauthClientId: oauthReqInfo.clientId,
		} as Props,
		request: oauthReqInfo,
		scope: oauthReqInfo.scope,
		userId: login,
		// Independent grants even when multiple installations share one client ID.
		revokeExistingGrants: false,
	});

	// Clear the session binding cookie (one-time use) by creating response with headers
	const headers = new Headers({ Location: redirectTo });
	if (clearSessionCookie) {
		headers.set("Set-Cookie", clearSessionCookie);
	}

	return new Response(null, {
		status: 302,
		headers,
	});
});

export { app as GitHubHandler };

