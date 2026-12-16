import test from "node:test";
import assert from "node:assert/strict";
import {
  generateCSRFProtection, validateCSRFToken, storeConsentRequest, consumeConsentRequest,
  createOAuthState, bindStateToSession, validateOAuthState, addApprovedClient, isClientApproved,
} from "../src/workers-oauth-utils.ts";

class MemoryKV {
  entries = new Map();
  async put(key,value,options) { this.entries.set(key,{value,options}); }
  async get(key) { return this.entries.get(key)?.value ?? null; }
  async delete(key) { this.entries.delete(key); }
}
const host = "https://mcp.erclens.com";
const csrfForm = (token) => { const f = new FormData(); f.set("csrf_token",token); return f; };
const cookie = (header) => header.split(";")[0];
const browser = (path, ...headers) => new Request(host+path,{headers:{Cookie:headers.map(cookie).join("; ")}});
const chat = {clientId:"chatgpt-id",redirectUri:"https://chatgpt.example/callback",scope:["read"],state:"chat-state",codeChallenge:"chat-challenge"};
const claude = {clientId:"claude-id",redirectUri:"https://claude.ai/api/mcp/auth_callback",scope:["read"],state:"claude-state",codeChallenge:"claude-challenge"};

test("simultaneous consent requests preserve separate validated requests", async () => {
  const kv = new MemoryKV();
  const a = generateCSRFProtection(), b = generateCSRFProtection();
  assert.notEqual(a.setCookie.split("=")[0],b.setCookie.split("=")[0]);
  await storeConsentRequest(a.token,chat,kv);
  await storeConsentRequest(b.token,claude,kv);
  const both = browser("/authorize",a.setCookie,b.setCookie);
  assert.match(validateCSRFToken(csrfForm(b.token),both).clearCookie,/Max-Age=0/);
  assert.deepEqual(await consumeConsentRequest(b.token,kv),claude);
  validateCSRFToken(csrfForm(a.token),both);
  assert.deepEqual(await consumeConsentRequest(a.token,kv),chat);
  await assert.rejects(consumeConsentRequest(a.token,kv),/expired/);
});
test("missing, swapped or malformed CSRF cookie rejected", () => {
  const a = generateCSRFProtection(), b = generateCSRFProtection();
  assert.throws(()=>validateCSRFToken(csrfForm(a.token),browser("/authorize",b.setCookie)),/Missing CSRF/);
  assert.throws(()=>validateCSRFToken(csrfForm("invalid;key"),browser("/authorize",a.setCookie)),/Missing CSRF/);
});
test("client-supplied form state cannot replace validated request", async () => {
  const kv = new MemoryKV(), a = generateCSRFProtection();
  await storeConsentRequest(a.token,chat,kv);
  const f = csrfForm(a.token);
  f.set("state",JSON.stringify({clientId:"attacker",redirectUri:"https://evil.example"}));
  validateCSRFToken(f,browser("/authorize",a.setCookie));
  assert.deepEqual(await consumeConsentRequest(a.token,kv),chat);
});
test("parallel callback states survive out-of-order completion", async () => {
  const kv = new MemoryKV();
  const a = await createOAuthState(chat,kv), b = await createOAuthState(claude,kv);
  const ac = await bindStateToSession(a.stateToken), bc = await bindStateToSession(b.stateToken);
  assert.notEqual(ac.setCookie.split("=")[0],bc.setCookie.split("=")[0]);
  const resultB = await validateOAuthState(browser("/callback?state="+b.stateToken,ac.setCookie,bc.setCookie),kv);
  assert.deepEqual(resultB.oauthReqInfo,claude);
  assert.equal(resultB.clearCookie.split("=")[0],bc.setCookie.split("=")[0]);
  assert.deepEqual((await validateOAuthState(browser("/callback?state="+a.stateToken,ac.setCookie),kv)).oauthReqInfo,chat);
  await assert.rejects(validateOAuthState(browser("/callback?state="+b.stateToken,bc.setCookie),kv),/expired state/);
});
test("callback from a different browser and invalid state fail closed", async () => {
  const kv = new MemoryKV();
  const a = await createOAuthState(chat,kv), b = await createOAuthState(claude,kv);
  const other = await bindStateToSession(b.stateToken);
  await assert.rejects(validateOAuthState(browser("/callback?state="+a.stateToken,other.setCookie),kv),/Missing session binding/);
  await assert.rejects(validateOAuthState(browser("/callback?state=bad"),kv),/Missing state/);
  assert.ok(await kv.get("oauth:state:"+a.stateToken));
});
test("legacy in-flight GitHub callback still works", async () => {
  const kv = new MemoryKV(), a = await createOAuthState(chat,kv);
  const {setCookie} = await bindStateToSession(a.stateToken);
  const legacy = setCookie.replace("__Host-CONSENTED_STATE-"+a.stateToken,"__Host-CONSENTED_STATE");
  const result = await validateOAuthState(browser("/callback?state="+a.stateToken,legacy),kv);
  assert.deepEqual(result.oauthReqInfo,chat);
  assert.match(result.clearCookie,/^__Host-CONSENTED_STATE=;/);
});
test("remembered approvals are isolated by registered client ID", async () => {
  const secret = "test-secret-not-production-32-characters";
  const initial = await addApprovedClient(browser("/authorize"),chat.clientId,secret);
  assert.equal(await isClientApproved(browser("/authorize",initial),chat.clientId,secret),true);
  assert.equal(await isClientApproved(browser("/authorize",initial),claude.clientId,secret),false);
  const both = await addApprovedClient(browser("/authorize",initial),claude.clientId,secret);
  assert.equal(await isClientApproved(browser("/authorize",both),chat.clientId,secret),true);
  assert.equal(await isClientApproved(browser("/authorize",both),claude.clientId,secret),true);
});
