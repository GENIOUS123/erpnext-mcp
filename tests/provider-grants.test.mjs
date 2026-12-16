// Real OAuth library (no Cloudflare account, real credentials, or ERP calls).
// A WorkerEntrypoint stub allows the library to load in Node; all HTTP
// requests use provider.fetch with in-memory KV and mock identity approval.
import { registerHooks } from "node:module";
import test from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
registerHooks({resolve(specifier, context, next) {
  if (specifier === "cloudflare:workers")
    return {url:"data:text/javascript,export class WorkerEntrypoint {}",shortCircuit:true};
  return next(specifier,context);
}});
globalThis.Cloudflare = {compatibilityFlags:{global_fetch_strictly_public:true}};
const {default: OAuthProvider} = await import("@cloudflare/workers-oauth-provider");
class KV {
  entries = new Map();
  async put(key,value,options={}) { this.entries.set(key,{value,options}); }
  async get(key,opts) {
    const v=this.entries.get(key)?.value;
    if(v===undefined)return null;
    return opts==="json"||opts?.type==="json"?JSON.parse(v):v;
  }
  async delete(key){this.entries.delete(key);}
  async list({prefix=""}={}) {
    return {keys:[...this.entries].filter(([k])=>k.startsWith(prefix)).map(([name,v])=>({name,metadata:v.options.metadata})),list_complete:true};
  }
}
const root="https://mcp.erclens.com", resource=root+"/mcp";
const context={waitUntil(){}};
test("provider DCR, PKCE, concurrent grants and independent revocation",async()=>{
  const env={OAUTH_KV:new KV()};
  const provider=new OAuthProvider({
    apiRoute:"/mcp",apiHandler:{fetch(){return new Response("authenticated")}},
    authorizeEndpoint:"/authorize",tokenEndpoint:"/token",clientRegistrationEndpoint:"/register",
    resourceMetadata:{resource},clientIdMetadataDocumentEnabled:true,
    defaultHandler:{async fetch(req,e) {
      const parsed=await e.OAUTH_PROVIDER.parseAuthRequest(req);
      const {redirectTo}=await e.OAUTH_PROVIDER.completeAuthorization({
        request:parsed,userId:"mock-approved-user",metadata:{label:"test"},scope:parsed.scope,
        props:{githubId:"mock-approved-id",oauthClientId:parsed.clientId},revokeExistingGrants:false
      });
      return Response.redirect(redirectTo,302);
    }}
  });
  const send=(path,options)=>provider.fetch(new Request(root+path,options),env,context);
  assert.equal((await send("/mcp")).status,401);
  const authMetadata=await (await send("/.well-known/oauth-authorization-server")).json();
  assert.equal(authMetadata.registration_endpoint,root+"/register");
  assert.equal(authMetadata.client_id_metadata_document_supported,true);
  const register=async (name,callback)=>{
    const r=await send("/register",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify({
      client_name:name,redirect_uris:[callback],token_endpoint_auth_method:"none",
      grant_types:["authorization_code","refresh_token"],response_types:["code"]
    })});
    const data=await r.json();assert.ok(r.ok,JSON.stringify(data));return data;
  };
  const a=await register("ChatGPT test","https://chatgpt.example/callback");
  const b=await register("Claude test","https://claude.ai/api/mcp/auth_callback");
  assert.notEqual(a.client_id,b.client_id);
  const form=(path,params)=>send(path,{method:"POST",body:new URLSearchParams(params)});
  async function grant(client) {
    const verifier=crypto.randomUUID()+crypto.randomUUID();
    const redirect_uri=client.redirect_uris[0];
    const params=new URLSearchParams({response_type:"code",client_id:client.client_id,redirect_uri,
      state:"test-state",code_challenge:createHash("sha256").update(verifier).digest("base64url"),code_challenge_method:"S256",resource});
    const r=await send("/authorize?"+params);
    assert.equal(r.status,302);
    const code=new URL(r.headers.get("location")).searchParams.get("code");
    const t=await form("/token",{grant_type:"authorization_code",client_id:client.client_id,redirect_uri,
      code,code_verifier:verifier,resource});
    const tokens=await t.json();assert.ok(t.ok,JSON.stringify(tokens.error??"token error"));return tokens;
  }
  const a1=await grant(a), b1=await grant(b), a2=await grant(a);
  assert.notEqual(a1.access_token,a2.access_token);
  assert.notEqual(a1.access_token,b1.access_token);
  const valid=async token=>(await send("/mcp",{headers:{Authorization:"Bearer "+token}})).status===200;
  for(const t of [a1,b1,a2])assert.equal(await valid(t.access_token),true);
  const refresh=await form("/token",{grant_type:"refresh_token",client_id:b.client_id,refresh_token:b1.refresh_token,resource});
  const b2=await refresh.json();assert.ok(refresh.ok,JSON.stringify(b2.error??"refresh failed"));
  const revokeEndpoint=authMetadata.revocation_endpoint;
  assert.ok(revokeEndpoint);
  const revocation=await form(new URL(revokeEndpoint).pathname,{client_id:b.client_id,token:b2.refresh_token,token_type_hint:"refresh_token"});
  assert.ok(revocation.ok);
  assert.equal(await valid(b2.access_token),false);
  assert.equal(await valid(a1.access_token),true);
  assert.equal(await valid(a2.access_token),true);
});

test("published client metadata is fetched and validated without DCR",async()=>{
  const client_id="https://claude.example/oauth-client.json";
  const redirect_uri="https://claude.ai/api/mcp/auth_callback";
  const env={OAUTH_KV:new KV()};
  const oldFetch=globalThis.fetch;
  const metadata={client_id,client_name:"Claude test published identity",redirect_uris:[redirect_uri],
    token_endpoint_auth_method:"none",grant_types:["authorization_code","refresh_token"],response_types:["code"]};
  let fetched=0;
  globalThis.fetch=async (input)=>{
    const url=typeof input==="string"?input:input instanceof URL?input.href:input.url;
    assert.equal(url,client_id);fetched++;
    return Response.json(metadata);
  };
  try{
    const p=new OAuthProvider({
      apiRoute:"/mcp",apiHandler:{fetch(){return new Response("authenticated")}},
      authorizeEndpoint:"/authorize",tokenEndpoint:"/token",clientRegistrationEndpoint:"/register",
      resourceMetadata:{resource},clientIdMetadataDocumentEnabled:true,
      defaultHandler:{async fetch(req,e) {
        const parsed=await e.OAUTH_PROVIDER.parseAuthRequest(req);
        const {redirectTo}=await e.OAUTH_PROVIDER.completeAuthorization({
          request:parsed,userId:"mock-approved-user",metadata:{label:"test"},scope:parsed.scope,
          props:{githubId:"mock-approved-id",oauthClientId:parsed.clientId},revokeExistingGrants:false});
        return Response.redirect(redirectTo,302);
      }}
    });
    const verifier=crypto.randomUUID()+crypto.randomUUID();
    const params=new URLSearchParams({response_type:"code",client_id,redirect_uri,state:"test-state",
      code_challenge:createHash("sha256").update(verifier).digest("base64url"),code_challenge_method:"S256",resource});
    const r=await p.fetch(new Request(root+"/authorize?"+params),env,context);
    assert.equal(r.status,302);
    const code=new URL(r.headers.get("location")).searchParams.get("code");
    const token=await p.fetch(new Request(root+"/token",{method:"POST",body:new URLSearchParams({
      grant_type:"authorization_code",client_id,redirect_uri,code,code_verifier:verifier,resource})}),env,context);
    const result=await token.json();assert.ok(token.ok,JSON.stringify(result.error??"token error"));
    assert.ok(fetched>0);
    const authorized=await p.fetch(new Request(resource,{headers:{Authorization:"Bearer "+result.access_token}}),env,context);
    assert.equal(authorized.status,200);
  }finally{globalThis.fetch=oldFetch;}
});
