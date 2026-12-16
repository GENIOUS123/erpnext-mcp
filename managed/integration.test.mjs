import {test} from "node:test";
import assert from "node:assert/strict";
import {ManagedStore} from "./.integration-bundle.mjs";
const clone=x=>x===undefined?undefined:structuredClone(x);
function storage(){const m=new Map();const db={get:async k=>clone(m.get(k)),put:async(k,v)=>m.set(k,clone(v)),list:async opts=>new Map([...m].filter(([k])=>k.startsWith(opts.prefix)).slice(0,opts.limit).map(([k,v])=>[k,clone(v)])),transaction:async fn=>fn(db)};return {db,m};}
test("managed end-to-end with mocked ERP: provisioning, isolation, revocation, scope, no credential disclosure",async()=>{
 const {db,m}=storage();const env={ERP_ORIGIN:"https://erp.erchms.com",MANAGED_ENCRYPTION_KEY:Buffer.from(crypto.getRandomValues(new Uint8Array(32))).toString("base64")};
 const s=new ManagedStore({storage:db},env);const original=globalThis.fetch;let outOfScope=false,expected="pilot@example.test",erpCalls=0;
 globalThis.fetch=async (url,opts)=>{erpCalls++;assert.equal(opts.method,"GET");const u=new URL(url);assert.equal(u.origin,env.ERP_ORIGIN);assert.equal(opts.headers.Authorization,"token fake_key_123:fake_secret_123");if(u.pathname.endsWith("get_logged_user"))return Response.json({message:expected});assert.equal(u.pathname,"/api/resource/Camp");assert.deepEqual(JSON.parse(u.searchParams.get("filters")),[["name","=","CMP-DEMO"],["territory","in",["Nagaon"]]]);return Response.json({data:[{name:"CMP-DEMO",territory:outOfScope?"Silchar":"Nagaon",unapproved:"secret"}]});};
 const call=(path,body,key)=>s.fetch(new Request("https://internal"+path,{method:body===undefined?"GET":"POST",headers:{...(key?{Authorization:"Bearer "+key}:{}),"Content-Type":"application/json"},...(body===undefined?{}:{body:JSON.stringify(body)})}));
 try{
  const policy=[{doctype:"Camp",fields:["name","territory"],territories:["Nagaon"],allTerritories:false}];
  const form={name:"Demo",erpUser:"pilot@example.test",claudeEmail:"pilot@gmail.com",credentials:{key:"fake_key_123",secret:"fake_secret_123"},policy,days:90};
  expected="wrong@example.test";assert.equal((await call("/admin/create",form)).status,400);expected=form.erpUser;
  const res=await call("/admin/create",form);assert.equal(res.status,200);const {user,apiKey}=await res.json();assert.ok(apiKey.startsWith("erc_mcp_"));assert.equal(user.hash,undefined);assert.equal(user.encrypted,undefined);
  assert.ok(!JSON.stringify([...m]).includes(form.credentials.secret));assert.ok(!JSON.stringify([...m]).includes(apiKey));
  assert.equal((await call("/auth",undefined,"existing-personal-oauth")).status,401);
  assert.equal((await call("/auth",undefined,apiKey)).status,200);
  const read={doctype:"Camp",name:"CMP-DEMO",fields:["name"]};
  const prior=erpCalls;assert.equal((await call("/read",{...read,fields:["unapproved"]},apiKey)).status,403);assert.equal(erpCalls,prior);
  const valid=await call("/read",read,apiKey);assert.equal(valid.status,200);assert.deepEqual((await valid.json()).records,[{name:"CMP-DEMO"}]);
  outOfScope=true;assert.equal((await call("/read",read,apiKey)).status,403);outOfScope=false;
  await call("/admin/change",{id:user.id,action:"policy",policy:[]});assert.equal((await call("/read",read,apiKey)).status,403);
  await call("/admin/change",{id:user.id,action:"suspend"});assert.equal((await call("/auth",undefined,apiKey)).status,401);
  await call("/admin/change",{id:user.id,action:"resume"});const rotated=await (await call("/admin/change",{id:user.id,action:"rotate",days:1})).json();assert.equal((await call("/auth",undefined,apiKey)).status,401);assert.equal((await call("/auth",undefined,rotated.apiKey)).status,200);
  await call("/admin/disable",{disabled:true});assert.equal((await call("/auth",undefined,rotated.apiKey)).status,401);
  assert.equal((await call("/write",{},rotated.apiKey)).status,401);
 }finally{globalThis.fetch=original}
});
