import {test} from "node:test";
import assert from "node:assert/strict";
import worker, {ManagedStore} from "./.integration-bundle.mjs";
const clone=x=>x===undefined?undefined:structuredClone(x);
function storage(){const m=new Map();const db={get:async k=>clone(m.get(k)),put:async(k,v)=>m.set(k,clone(v)),delete:async k=>m.delete(k),list:async opts=>new Map([...m].filter(([k])=>k.startsWith(opts.prefix)).slice(0,opts.limit).map(([k,v])=>[k,clone(v)])),transaction:async fn=>fn(db)};return {db,m};}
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

test("managed admin login: missing config, protected page, origin, session cookie, rotation, logout and rate limit",async()=>{
 const {db,m}=storage();const origin="https://managed.example.test";
 const env={ERP_ORIGIN:"https://erp.erchms.com",MANAGED_PUBLIC_ORIGIN:origin,MANAGED_ADMIN_AUTH_MODE:"password",MANAGED_ADMIN_USERNAME:"admin",MANAGED_ADMIN_PASSWORD:"unit-test-only-strong-password-123"};
 const store=new ManagedStore({storage:db},env);
 env.MANAGED_STORE={idFromName:x=>x,get:()=>({fetch:(input,init)=>store.fetch(new Request(input,init))})};
 const request=(path,init={})=>worker.fetch(new Request(origin+path,init),env);
 const login=(password=env.MANAGED_ADMIN_PASSWORD,requestOrigin=origin)=>request("/managed/admin/login",{method:"POST",headers:{Origin:requestOrigin,"Content-Type":"application/x-www-form-urlencoded"},body:new URLSearchParams({username:"admin",password})});
 assert.equal((await request("/")).headers.get("Location"),"/managed/admin");
 assert.equal((await request("/managed/admin")).headers.get("Location"),"/managed/admin/login");
 assert.equal((await request("/managed/admin/list")).status,401);
 assert.equal((await request("/mcp")).status,404);
 assert.equal((await request("/managed/mcp")).status,401);
 assert.match(await (await request("/managed/admin/login")).text(),/Sign in/);
 assert.equal((await login(env.MANAGED_ADMIN_PASSWORD,"https://attacker.example.test")).status,401);
 assert.equal((await login("invalid")).status,401);
 const logged=await login();assert.equal(logged.status,303);
 const setCookie=logged.headers.get("Set-Cookie");assert.match(setCookie,/Secure; HttpOnly; SameSite=Strict/);
 const cookie=setCookie.split(";")[0];assert.equal((await request("/managed/admin",{headers:{Cookie:cookie}})).status,200);
 assert.equal((await request("/managed/admin/list",{headers:{Cookie:cookie}})).status,200);
 assert.equal((await request("/managed/admin/disable",{method:"POST",headers:{Cookie:cookie,Origin:"https://other.example.test","Content-Type":"application/json"},body:'{"disabled":true}'})).status,404);
 assert.equal((await request("/managed/mcp",{headers:{Cookie:cookie}})).status,401);
 const session=await db.get("admin:session");await db.put("admin:session",{...session,expires:Date.now()-1});
 assert.equal((await request("/managed/admin/list",{headers:{Cookie:cookie}})).status,401);await db.put("admin:session",session);
 const old=env.MANAGED_ADMIN_PASSWORD;env.MANAGED_ADMIN_PASSWORD="new-test-only-password-123456";
 assert.equal((await request("/managed/admin/list",{headers:{Cookie:cookie}})).status,401);env.MANAGED_ADMIN_PASSWORD=old;
 const logout=await request("/managed/admin/logout",{method:"POST",headers:{Cookie:cookie,Origin:origin}});assert.equal(logout.status,303);assert.match(logout.headers.get("Set-Cookie"),/Max-Age=0/);
 assert.equal((await request("/managed/admin/list",{headers:{Cookie:cookie}})).status,401);
 assert.ok(!JSON.stringify([...m]).includes(old));assert.ok(!JSON.stringify([...m]).includes(cookie.split("=")[1]));
 for(let i=0;i<8;i++)assert.equal((await login("wrong")).status,401);
 assert.equal((await login()).status,429);
 env.MANAGED_ADMIN_PASSWORD="short";assert.equal((await request("/managed/admin/login")).status,503);
});

test("inherited read-only: use actual user permissions, project fields, deny writes, switch policy without changing key",async()=>{
 const {db}=storage();const env={ERP_ORIGIN:"https://erp.erchms.com",MANAGED_ENCRYPTION_KEY:Buffer.from(crypto.getRandomValues(new Uint8Array(32))).toString("base64")};
 const s=new ManagedStore({storage:db},env);const original=globalThis.fetch;let denied=false,reads=0,paths=[],metadataSize=1113737,largeRecords=false;
 globalThis.fetch=async(url,opts)=>{const u=new URL(url);paths.push(u.pathname);assert.equal(opts.method,"GET");assert.equal(opts.headers.Authorization,"token fake_key_123:fake_secret_123");
   if(u.pathname.endsWith("get_logged_user"))return Response.json({message:"pilot@example.test"});
   if(denied)return new Response(null,{status:403});
   if(u.pathname.endsWith("getdoctype"))return Response.json({padding:"x".repeat(metadataSize),docs:[{name:"Sales Invoice",fields:[{fieldname:"customer",fieldtype:"Link"},{fieldname:"api_secret",fieldtype:"Data"},{fieldname:"mystery",fieldtype:"Password"}]}]});
   if(u.pathname==="/api/resource/Sales%20Invoice"){
     reads++;return Response.json({data:[{name:"SI-1",customer:largeRecords&&u.searchParams.get("fields")?.includes("customer")?"x".repeat(150001):"CUST-1",api_secret:"should-not-leak"}]});
   }throw Error("Unexpected ERP endpoint");
 };
 const call=(path,body,key)=>s.fetch(new Request("https://internal"+path,{method:body===undefined?"GET":"POST",headers:{...(key?{Authorization:"Bearer "+key}:{}),"Content-Type":"application/json"},...(body===undefined?{}:{body:JSON.stringify(body)})}));
 try{
  const form={name:"Demo",erpUser:"pilot@example.test",claudeEmail:"pilot@gmail.com",credentials:{key:"fake_key_123",secret:"fake_secret_123"},policy:[],days:90};
  const {user,apiKey}=await (await call("/admin/create",form)).json();assert.ok(apiKey);
  const q={doctype:"Sales Invoice",fields:["customer"],name:"SI-1"};
  assert.equal((await call("/inherited/read",q,apiKey)).status,403);assert.equal(reads,0);
  assert.equal((await call("/admin/change",{id:user.id,action:"policy",policy:{mode:"inherit_erp"}})).status,200);
  const r=await call("/inherited/read",q,apiKey);assert.equal(r.status,200);const payload=await r.json();assert.deepEqual(payload.records,[{customer:"CUST-1"}]);assert.ok(!JSON.stringify(payload).includes("should-not-leak"));
  const meta=await (await call("/inherited/schema",{doctype:"Sales Invoice"},apiKey)).json();assert.ok(meta.fields.includes("customer"));assert.ok(!meta.fields.includes("api_secret"));assert.ok(!meta.fields.includes("mystery"));assert.equal(meta.padding,undefined);
  metadataSize=2100000;const tooLarge=await call("/inherited/schema",{doctype:"Sales Invoice"},apiKey);assert.equal(tooLarge.status,502);assert.equal((await tooLarge.json()).stage,"doctype_metadata");metadataSize=1113737;
  largeRecords=true;const recordTooLarge=await call("/inherited/read",q,apiKey);assert.equal(recordTooLarge.status,502);assert.equal((await recordTooLarge.json()).stage,"record_list");largeRecords=false;
  assert.equal((await call("/inherited/read",{...q,fields:["api_secret"]},apiKey)).status,403);
  assert.equal((await call("/inherited/read",{...q,doctype:"Server Script"},apiKey)).status,403);assert.ok(!paths.includes("/api/resource/Server%20Script"));
  denied=true;assert.equal((await call("/inherited/read",q,apiKey)).status,403);denied=false;
  assert.equal((await call("/write",q,apiKey)).status,404);
  assert.equal((await call("/admin/change",{id:user.id,action:"policy",policy:[]})).status,200);
  assert.equal((await call("/inherited/read",q,apiKey)).status,403);
 }finally{globalThis.fetch=original}
});

test("provisioning returns safe actionable diagnostics without exposing credentials",async()=>{
 const {db,m}=storage();const env={ERP_ORIGIN:"https://erp.erchms.com",MANAGED_ENCRYPTION_KEY:Buffer.from(crypto.getRandomValues(new Uint8Array(32))).toString("base64")};
 const store=new ManagedStore({storage:db},env), original=globalThis.fetch, good=env.MANAGED_ENCRYPTION_KEY;
 const form={name:"Demo",erpUser:"pilot@example.test",claudeEmail:"pilot@gmail.com",credentials:{key:"fake_key_123",secret:"fake_secret_123"},policy:{mode:"inherit_erp"},days:90};
 const call=async(body=form)=>{const r=await store.fetch(new Request("https://internal/admin/create",{method:"POST",body:JSON.stringify(body)}));const result=await r.json();assert.ok(!JSON.stringify(result).includes(form.credentials.secret));return {status:r.status,...result};};
 try{
   globalThis.fetch=async()=>{throw Error("unexpected request");};
   assert.equal((await call({...form,credentials:{key:"bad",secret:"bad"}})).code,"invalid_registration");
   assert.equal((await call({...form,policy:{mode:"wrong"}})).code,"invalid_policy");
   env.MANAGED_ENCRYPTION_KEY="invalid";assert.equal((await call()).code,"encryption_unavailable");env.MANAGED_ENCRYPTION_KEY=good;
   env.ERP_ORIGIN="";assert.equal((await call()).code,"erp_origin_invalid");env.ERP_ORIGIN="https://erp.erchms.com";
   assert.equal((await call()).code,"erp_connection_failed");
   globalThis.fetch=async()=>new Response("fake_secret_123",{status:403});assert.equal((await call()).code,"erp_auth_rejected");
   globalThis.fetch=async(url,opts)=>{assert.equal(typeof url,"string");assert.equal(opts.redirect,"manual");return new Response("fake_secret_123",{status:302,headers:{Location:"https://untrusted.example.test"}});};assert.equal((await call()).code,"erp_redirect");
   globalThis.fetch=async()=>new Response("<html>fake_secret_123</html>");assert.equal((await call()).code,"erp_response_invalid");
   globalThis.fetch=async()=>new Response("x".repeat(150001));assert.equal((await call()).code,"erp_response_too_large");
   globalThis.fetch=async()=>new Response("fake_secret_123",{status:502});assert.equal((await call()).code,"erp_http_error");
   globalThis.fetch=async()=>Response.json({message:"Guest"});assert.equal((await call()).code,"erp_identity_missing");
   globalThis.fetch=async()=>Response.json({message:"other@example.test"});assert.equal((await call()).code,"erp_identity_mismatch");
   assert.equal([...m.keys()].filter(k=>k.startsWith("u:")).length,0);
   globalThis.fetch=async()=>Response.json({message:form.erpUser});assert.equal((await call()).status,200);
   assert.equal((await call()).code,"duplicate_user");
 }finally{globalThis.fetch=original;}
});

test("managed privacy retains approved patient identifiers and protects unrelated identity pagination keys",async()=>{
 const {db}=storage();const env={ERP_ORIGIN:"https://erp.erchms.com",MANAGED_ENCRYPTION_KEY:Buffer.from(crypto.getRandomValues(new Uint8Array(32))).toString("base64")};
 const store=new ManagedStore({storage:db},env);const original=globalThis.fetch;
 const identity="synthetic@example.test";let recordCalls=0,rangedCalls=0;
 globalThis.fetch=async(url,opts)=>{
   const u=new URL(url);assert.equal(opts.method,"GET");
   if(u.pathname.endsWith("get_logged_user"))return Response.json({message:"pilot@example.test"});
   if(u.pathname.endsWith("getdoctype"))return Response.json({docs:[{name:"Patient",fields:[{fieldname:"status",fieldtype:"Select"},{fieldname:"posting_date",fieldtype:"Date"},{fieldname:"base_grand_total",fieldtype:"Currency"},{fieldname:"patient_name",fieldtype:"Data"},{fieldname:"mrd_id",fieldtype:"Data"},{fieldname:"custom_mobile",label:"Phone",fieldtype:"Data"},{fieldname:"reference",fieldtype:"Data"}]}]});
   if(u.pathname.endsWith("frappe.client.get_list")){
     assert.equal(u.searchParams.get("doctype"),"Patient");const aggFields=JSON.parse(u.searchParams.get("fields"));assert.ok(aggFields[1]==="sum(base_grand_total) as total"||aggFields[1]==="count(name) as total");assert.equal(aggFields[0],"status");assert.equal(u.searchParams.get("group_by"),"status");
     assert.deepEqual(JSON.parse(u.searchParams.get("filters")), [["posting_date",">=","2026-12-01"],["posting_date","<","2026-12-08"]]);
     return Response.json({message:[{status:"Active",total:aggFields[1].startsWith("count")?42:1500,secret:identity}]});
   }
   if(u.pathname==="/api/resource/Patient"){
     const requested=JSON.parse(u.searchParams.get("fields"));
     if(requested.includes("count(name) as total"))return Response.json({data:[{total:1234567,unapproved:identity}]});
     assert.ok(!requested.includes("custom_mobile"));
     if(requested.length>1)recordCalls++;
     const predicates=JSON.parse(u.searchParams.get("filters")||"[]");const second=predicates.some(f=>f[0]==="name"&&f[1]===">"&&f[2]===identity);if(predicates.some(f=>f[0]==="posting_date")){assert.deepEqual(predicates,[["posting_date",">=","2026-12-01"],["posting_date","<","2026-12-08"]]);rangedCalls++;}
     return Response.json({data:[{name:second?"SYNTHETIC-SECOND":identity,status:"Active",patient_name:"Synthetic Patient",mrd_id:"MRD-DEMO",reference:"0000 0000 0000",custom_mobile:"0000000000"}]});
   }throw Error("Unexpected ERP endpoint");
 };
 const call=(path,body,key)=>store.fetch(new Request("https://internal"+path,{method:body===undefined?"GET":"POST",headers:{...(key?{Authorization:"Bearer "+key}:{}),"Content-Type":"application/json"},...(body===undefined?{}:{body:JSON.stringify(body)})}));
 try{
   const form={name:"Demo",erpUser:"pilot@example.test",claudeEmail:"pilot@gmail.com",credentials:{key:"fake_key_123",secret:"fake_secret_123"},policy:{mode:"inherit_erp"},days:90};
   const {apiKey}=await (await call("/admin/create",form)).json();
   const schema=await (await call("/inherited/schema",{doctype:"Patient"},apiKey)).json();assert.ok(!schema.fields.includes("custom_mobile"));
   assert.equal((await call("/inherited/read",{doctype:"Patient",fields:["custom_mobile"]},apiKey)).status,403);
   assert.equal((await call("/inherited/read",{doctype:"Patient",fields:["status"],name:identity},apiKey)).status,403);
   const q={doctype:"Patient",fields:["name","status","patient_name","mrd_id","reference"],limit:1};
   const r=await call("/inherited/read",q,apiKey);assert.equal(r.status,200);const page=await r.json();
   assert.deepEqual(page.records,[{name:"[REDACTED]",status:"Active",patient_name:"Synthetic Patient",mrd_id:"MRD-DEMO",reference:"[REDACTED]"}]);
   assert.equal(page.next_after_name,undefined);assert.ok(page.next_cursor);assert.ok(!JSON.stringify(page).includes(identity));
   const next=await call("/inherited/read",{...q,cursor:page.next_cursor},apiKey);assert.equal(next.status,200);assert.equal(recordCalls,2);const nextPage=await next.json();assert.equal(nextPage.records[0].name,"SYNTHETIC-SECOND");
   assert.equal((await call("/inherited/read",{...q,cursor:"invalid.token"},apiKey)).status,403);
   const count=await call("/inherited/count",{doctype:"Patient",all_time:true},apiKey);assert.equal(count.status,200);const aggregate=await count.json();assert.equal(aggregate.total,1234567);assert.ok(!JSON.stringify(aggregate).includes(identity));assert.equal(aggregate.records,undefined);
   assert.equal((await call("/inherited/count",{doctype:"Patient",all_time:true,equals:[["status","Active"]]},apiKey)).status,403);
   assert.equal((await call("/inherited/count",{doctype:"Patient",date_from:"2026-12-01",date_to_exclusive:"2026-12-08",equals:[["custom_mobile","0000000000"]]},apiKey)).status,403);
   assert.equal((await call("/inherited/count",{doctype:"Patient",date_from:"2026-12-01",date_to_exclusive:"2026-12-08"},apiKey)).status,200);
   assert.equal((await call("/inherited/count",{doctype:"Patient",date_from:"2026-12-01",date_to_exclusive:"2027-02-01"},apiKey)).status,403);
   const window={date_field:"posting_date",date_from:"2026-12-01",date_to_exclusive:"2026-12-08"};
   const ranged=await call("/inherited/read",{...q,...window},apiKey);assert.equal(ranged.status,200);assert.equal(rangedCalls,1);const rp=await ranged.json();assert.equal(rp.next_after_name,undefined);
   assert.equal((await call("/inherited/read",{...q,cursor:rp.next_cursor},apiKey)).status,403);
   const a=await call("/inherited/aggregate",{doctype:"Patient",metric:"sum",sum_field:"base_grand_total",group_by:"status",...window},apiKey);assert.equal(a.status,200);assert.deepEqual((await a.json()).groups,[{status:"Active",total:1500}]);const groupedCount=await call("/inherited/aggregate",{doctype:"Patient",metric:"count",group_by:"status",...window},apiKey);assert.equal(groupedCount.status,200);assert.deepEqual((await groupedCount.json()).groups,[{status:"Active",total:42}]);
   assert.equal((await call("/inherited/aggregate",{doctype:"Patient",metric:"sum",sum_field:"mrd_id",group_by:"patient_name",...window},apiKey)).status,403);
   assert.equal((await call("/inherited/read",{...q,date_field:"custom_mobile",...{date_from:window.date_from,date_to_exclusive:window.date_to_exclusive}},apiKey)).status,403);
 }finally{globalThis.fetch=original;}
});
