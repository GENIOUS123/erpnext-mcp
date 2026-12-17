import {test} from "node:test";
import assert from "node:assert/strict";
import worker, {ManagedStore} from "./.integration-bundle.mjs";
const clone=x=>x===undefined?undefined:structuredClone(x);
function storage(){const m=new Map();const db={get:async k=>clone(m.get(k)),put:async(k,v)=>m.set(k,clone(v)),delete:async k=>m.delete(k),list:async opts=>new Map([...m].filter(([k])=>k.startsWith(opts.prefix)).slice(0,opts.limit).map(([k,v])=>[k,clone(v)])),transaction:async fn=>fn(db)};return {db,m};}
test("managed end-to-end with mocked ERP: provisioning, isolation, revocation, scope, no credential disclosure",async()=>{
 const {db,m}=storage();const env={MANAGED_V7_ENABLED:"true",ERP_ORIGIN:"https://erp.erchms.com",MANAGED_ENCRYPTION_KEY:Buffer.from(crypto.getRandomValues(new Uint8Array(32))).toString("base64")};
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
 const env={MANAGED_V7_ENABLED:"true",ERP_ORIGIN:"https://erp.erchms.com",MANAGED_PUBLIC_ORIGIN:origin,MANAGED_ADMIN_AUTH_MODE:"password",MANAGED_ADMIN_USERNAME:"admin",MANAGED_ADMIN_PASSWORD:"unit-test-only-strong-password-123"};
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
 const {db}=storage();const env={MANAGED_V7_ENABLED:"true",ERP_ORIGIN:"https://erp.erchms.com",MANAGED_ENCRYPTION_KEY:Buffer.from(crypto.getRandomValues(new Uint8Array(32))).toString("base64")};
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
 const {db,m}=storage();const env={MANAGED_V7_ENABLED:"true",ERP_ORIGIN:"https://erp.erchms.com",MANAGED_ENCRYPTION_KEY:Buffer.from(crypto.getRandomValues(new Uint8Array(32))).toString("base64")};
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
 const {db}=storage();const env={MANAGED_V7_ENABLED:"true",ERP_ORIGIN:"https://erp.erchms.com",MANAGED_ENCRYPTION_KEY:Buffer.from(crypto.getRandomValues(new Uint8Array(32))).toString("base64")};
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
   const schema=await (await call("/inherited/schema",{doctype:"Patient"},apiKey)).json();assert.ok(!schema.fields.includes("custom_mobile"));assert.ok(!schema.fields.includes("patient_name"));assert.ok(!schema.fields.includes("mrd_id"));
   assert.equal((await call("/inherited/read",{doctype:"Patient",fields:["custom_mobile"]},apiKey)).status,403);
   assert.equal((await call("/inherited/read",{doctype:"Patient",fields:["patient_name"]},apiKey)).status,403);
   assert.equal((await call("/inherited/read",{doctype:"Patient",fields:["status"],name:identity},apiKey)).status,403);
   const q={doctype:"Patient",fields:["name","status","reference"],limit:1};
   const r=await call("/inherited/read",q,apiKey);assert.equal(r.status,200);const page=await r.json();
   assert.deepEqual(page.records,[{name:"[REDACTED]",status:"Active",reference:"[REDACTED]"}]);
   assert.equal(page.next_after_name,undefined);assert.ok(page.next_cursor);assert.ok(!JSON.stringify(page).includes(identity));
   const next=await call("/inherited/read",{...q,cursor:page.next_cursor},apiKey);assert.equal(next.status,200);assert.equal(recordCalls,2);const nextPage=await next.json();assert.equal(nextPage.records[0].name,"[REDACTED]");
   assert.equal((await call("/inherited/read",{...q,cursor:"invalid.token"},apiKey)).status,403);
   const count=await call("/inherited/count",{doctype:"Patient",date_from:"2026-12-01",date_to_exclusive:"2026-12-08"},apiKey);assert.equal(count.status,200);const aggregate=await count.json();assert.equal(aggregate.total,1234567);assert.ok(!JSON.stringify(aggregate).includes(identity));assert.equal(aggregate.records,undefined);
   assert.equal((await call("/inherited/count",{doctype:"Patient",all_time:true},apiKey)).status,403);
   assert.equal((await call("/inherited/count",{doctype:"Patient",all_time:true,equals:[["status","Active"]]},apiKey)).status,403);
   assert.equal((await call("/inherited/count",{doctype:"Patient",date_from:"2026-12-01",date_to_exclusive:"2026-12-08",equals:[["custom_mobile","0000000000"]]},apiKey)).status,403);
   assert.equal((await call("/inherited/count",{doctype:"Patient",date_from:"2026-12-01",date_to_exclusive:"2026-12-08"},apiKey)).status,200);
   assert.equal((await call("/inherited/count",{doctype:"Patient",date_from:"2026-12-01",date_to_exclusive:"2029-12-02"},apiKey)).status,403);
   const window={date_field:"posting_date",date_from:"2026-12-01",date_to_exclusive:"2026-12-08"};
   const ranged=await call("/inherited/read",{...q,...window},apiKey);assert.equal(ranged.status,200);assert.equal(rangedCalls,1);const rp=await ranged.json();assert.equal(rp.next_after_name,undefined);
   assert.equal((await call("/inherited/read",{...q,cursor:rp.next_cursor},apiKey)).status,403);
   const a=await call("/inherited/aggregate",{doctype:"Patient",metric:"sum",sum_field:"base_grand_total",group_by:"status",...window},apiKey);assert.equal(a.status,200);assert.deepEqual((await a.json()).groups,[{status:"Active",total:1500}]);const groupedCount=await call("/inherited/aggregate",{doctype:"Patient",metric:"count",group_by:"status",...window},apiKey);assert.equal(groupedCount.status,200);assert.deepEqual((await groupedCount.json()).groups,[{status:"Active",total:42}]);
   assert.equal((await call("/inherited/aggregate",{doctype:"Patient",metric:"sum",sum_field:"mrd_id",group_by:"patient_name",...window},apiKey)).status,403);
   assert.equal((await call("/inherited/read",{...q,date_field:"custom_mobile",...{date_from:window.date_from,date_to_exclusive:window.date_to_exclusive}},apiKey)).status,403);
 }finally{globalThis.fetch=original;}
});

test("V5 three-year summaries: indexed surgery COUNT and revenue SUM, 500 group boundary, unchanged raw limits",async()=>{
 const {db}=storage();const env={MANAGED_V7_ENABLED:"true",ERP_ORIGIN:"https://erp.erchms.com",MANAGED_ENCRYPTION_KEY:Buffer.from(crypto.getRandomValues(new Uint8Array(32))).toString("base64")};
 const store=new ManagedStore({storage:db},env),original=globalThis.fetch;
 const calls=[];let rows=2,denyProfile=false,denyAggregate=false,invalidIndex=false,privateGroup=false;
 const common=[{fieldname:"business_unit",label:"Business Unit",fieldtype:"Link",options:"Business Unit"},{fieldname:"territory",fieldtype:"Link",options:"Territory"},{fieldname:"patient_name",fieldtype:"Data"},{fieldname:"mobile_no",fieldtype:"Data"}];
 const fields={"Clinical Procedure":[...common,{fieldname:"booking_date",fieldtype:"Date"},{fieldname:"end_date",fieldtype:"Date"}],"Sales Invoice":[...common,{fieldname:"posting_date",fieldtype:"Date"},{fieldname:"base_grand_total",fieldtype:"Currency"},{fieldname:"invoice_for",fieldtype:"Select"},{fieldname:"api_secret",fieldtype:"Data"}]};
 globalThis.fetch=async(url,opts)=>{
   const u=new URL(url);assert.equal(opts.method,"GET");assert.equal(opts.headers.Authorization,"token fake_key_123:fake_secret_123");const dt=u.searchParams.get("doctype");
   if(u.pathname.endsWith("get_logged_user"))return Response.json({message:"pilot@example.test"});
   if(u.pathname.endsWith("getdoctype"))return Response.json({docs:[{name:dt,fields:fields[dt]}]});
   if(u.pathname.endsWith("erp_mcp_managed_table_profile")){calls.push({kind:"profile",dt});if(denyProfile)return new Response(null,{status:403});return Response.json({message:{doctype:dt,indexes:invalidIndex?[]:dt==="Clinical Procedure"?[{columns:["booking_date"]},{columns:["docstatus","end_date"]}]:[{columns:["posting_date"]},{columns:["docstatus","posting_date"]}]}});}
   if(u.pathname.endsWith("frappe.client.get_list")){
     calls.push({kind:"aggregate",dt,fields:JSON.parse(u.searchParams.get("fields")),filters:JSON.parse(u.searchParams.get("filters")),limit:u.searchParams.get("limit_page_length")});
     if(denyAggregate)return new Response(null,{status:403});
     const group=u.searchParams.get("group_by");
     const total=dt==="Clinical Procedure"?2:1250.25;
     return Response.json({message:group?Array.from({length:rows},(_,i)=>({[group]:privateGroup?"private@example.test":"Unit "+i,total,patient_name:"never return"})):[{total,patient_name:"never return"}]});
   }
   if(u.pathname.startsWith("/api/resource/")){
     const requested=JSON.parse(u.searchParams.get("fields"));
     if(requested.includes("count(name) as total")){calls.push({kind:"count",filters:JSON.parse(u.searchParams.get("filters"))});return Response.json({data:[{total:4321,name:"never return"}]});}
     assert.deepEqual(requested,["name"]);assert.equal(u.searchParams.get("limit_page_length"),"1");return Response.json({data:[{name:"SYNTHETIC"}]});
   }throw Error("Unexpected ERP endpoint");
 };
 const call=(path,body,key)=>store.fetch(new Request("https://internal"+path,{method:body===undefined?"GET":"POST",headers:{...(key?{Authorization:"Bearer "+key}:{}),"Content-Type":"application/json"},...(body===undefined?{}:{body:JSON.stringify(body)})}));
 try{
   const form={name:"Demo",erpUser:"pilot@example.test",claudeEmail:"pilot@gmail.com",credentials:{key:"fake_key_123",secret:"fake_secret_123"},policy:{mode:"inherit_erp"},days:90};
   const {user,apiKey}=await (await call("/admin/create",form)).json();assert.ok(apiKey);
   const cap=await (await call("/capabilities",undefined,apiKey)).json();assert.equal(cap.limits.max_rows,100);assert.equal(cap.limits.date_range_days,31);assert.equal(cap.limits.summary_date_range_years,3);assert.equal(cap.limits.summary_max_groups,500);
   const window={date_from:"2023-12-16",date_to_exclusive:"2026-12-16"};
   const surgery={doctype:"Clinical Procedure",metric:"count",group_by:"business_unit",date_field:"end_date",equals:[["docstatus",1]],...window};
   const revenue={doctype:"Sales Invoice",metric:"sum",sum_field:"base_grand_total",group_by:"business_unit",date_field:"posting_date",equals:[["docstatus",1]],...window};
   const surgical=await call("/inherited/aggregate",surgery,apiKey);assert.equal(surgical.status,200);assert.deepEqual((await surgical.json()).groups,[{business_unit:"Unit 0",total:2},{business_unit:"Unit 1",total:2}]);assert.deepEqual(calls.at(-1),{kind:"aggregate",dt:"Clinical Procedure",fields:["business_unit","count(name) as total"],filters:[["end_date",">=","2023-12-16"],["end_date","<","2026-12-16"],["docstatus","=",1]],limit:"501"});
   const sales=await call("/inherited/aggregate",revenue,apiKey);assert.equal(sales.status,200);assert.equal((await sales.json()).groups[0].total,1250.25);assert.deepEqual(calls.at(-1).fields,["business_unit","sum(base_grand_total) as total"]);
   rows=500;const max=await call("/inherited/aggregate",revenue,apiKey);assert.equal(max.status,200);const data=await max.json();assert.equal(data.group_count,500);assert.equal(data.complete,true);assert.ok(!JSON.stringify(data).includes("never return"));
   rows=501;const overflow=await call("/inherited/aggregate",revenue,apiKey);assert.equal(overflow.status,403);assert.match((await overflow.json()).error,/500 groups/);rows=2;
   const count=await call("/inherited/count",{doctype:"Clinical Procedure",date_field:"end_date",equals:[["docstatus",1]],...window},apiKey);assert.equal(count.status,200);assert.equal((await count.json()).total,4321);
   const prior=calls.filter(x=>x.kind==="aggregate").length;
   assert.equal((await call("/inherited/aggregate",{...surgery,date_to_exclusive:"2026-12-17"},apiKey)).status,403);
   assert.equal((await call("/inherited/aggregate",{...surgery,date_from:"2024-02-30"},apiKey)).status,403);
   assert.equal((await call("/inherited/aggregate",{...surgery,equals:[]},apiKey)).status,403);
   assert.equal((await call("/inherited/aggregate",{...surgery,group_by:"patient_name"},apiKey)).status,403);
   assert.equal((await call("/inherited/aggregate",{...revenue,sum_field:"api_secret"},apiKey)).status,403);
   invalidIndex=true;const unindexed=await call("/inherited/aggregate",revenue,apiKey);assert.equal(unindexed.status,403);const advice=await unindexed.json();assert.equal(advice.code,"summary_index_required");assert.equal(advice.max_chunk_days,31);invalidIndex=false;
   denyProfile=true;const unavailable=await call("/inherited/aggregate",revenue,apiKey);assert.equal(unavailable.status,403);assert.equal((await unavailable.json()).code,"summary_index_unavailable");denyProfile=false;
   assert.equal(calls.filter(x=>x.kind==="aggregate").length,prior);
   invalidIndex=true;denyProfile=true;const smallOne=await call("/inherited/aggregate",{...revenue,date_from:"2026-11-01",date_to_exclusive:"2026-12-01"},apiKey);assert.equal(smallOne.status,200);const smallTwo=await call("/inherited/aggregate",{...revenue,date_from:"2026-12-01",date_to_exclusive:"2026-12-16"},apiKey);assert.equal(smallTwo.status,200);const first=await smallOne.json(),second=await smallTwo.json();assert.equal(first.groups[0].total+second.groups[0].total,2500.5);invalidIndex=false;denyProfile=false;
   denyAggregate=true;assert.equal((await call("/inherited/aggregate",revenue,apiKey)).status,403);denyAggregate=false;
   privateGroup=true;assert.equal((await call("/inherited/aggregate",revenue,apiKey)).status,403);privateGroup=false;
   assert.equal((await call("/inherited/aggregate",{...revenue,date_from:"2024-02-29",date_to_exclusive:"2027-02-28"},apiKey)).status,200);
   assert.equal((await call("/inherited/aggregate",{...revenue,date_from:"2024-02-29",date_to_exclusive:"2027-03-01"},apiKey)).status,403);
   assert.equal((await call("/inherited/read",{doctype:"Sales Invoice",fields:["name"],limit:101},apiKey)).status,400);
   assert.equal((await call("/inherited/read",{doctype:"Sales Invoice",fields:["name"],date_field:"posting_date",...window},apiKey)).status,403);
   assert.equal((await call("/inherited/count",{doctype:"Sales Invoice",all_time:true},apiKey)).status,403);
   await call("/admin/change",{id:user.id,action:"policy",policy:[]});
   assert.equal((await call("/inherited/aggregate",revenue,apiKey)).status,403);
 }finally{globalThis.fetch=original;}
});

test("published MCP tool schemas use portable object tuple-tail schemas without widening validation",async()=>{
 const origin="https://managed.example.test",calls=[];
 const env={MANAGED_V7_ENABLED:"true",MANAGED_PUBLIC_ORIGIN:origin,MANAGED_STORE:{idFromName:x=>x,get:()=>({fetch:async(input,init)=>{
   const path=new URL(input).pathname;
   if(path==="/auth")return Response.json({ok:true});
   calls.push({path,body:JSON.parse(init.body)});
   return Response.json({ok:true});
 }})}};
 let id=0;
 async function rpc(method,params){
   const r=await worker.fetch(new Request(origin+"/managed/mcp",{method:"POST",headers:{Authorization:"Bearer synthetic-test-key",Accept:"application/json, text/event-stream","Content-Type":"application/json","MCP-Protocol-Version":"2025-03-26"},body:JSON.stringify({jsonrpc:"2.0",id:++id,method,params})}),env);
   const raw=await r.text();assert.equal(r.status,200,raw);
   return JSON.parse(r.headers.get("content-type")?.includes("text/event-stream")?raw.split("\n").find(line=>line.startsWith("data:")).slice(5):raw);
 }
 const list=await rpc("tools/list",{});assert.ok(list.result,JSON.stringify(list));
 const names=["erp_list_records","erp_count_records","erp_aggregate_records"];
 for(const name of names){
   const schema=list.result.tools.find(t=>t.name===name).inputSchema;
   const equals=schema.properties.equals;assert.equal(equals.maxItems,4);assert.deepEqual(equals.default,[]);
   assert.deepEqual(equals.items.items,{not:{}});assert.equal(equals.items.minItems,2);assert.equal(equals.items.maxItems,2);
   assert.equal(equals.items.prefixItems[0].type,"string");assert.equal(schema.additionalProperties,false);
 }
 const args={doctype:"Sales Invoice",metric:"sum",sum_field:"base_grand_total",date_from:"2026-12-01",date_to_exclusive:"2026-12-17"};
 let r=await rpc("tools/call",{name:"erp_aggregate_records",arguments:{...args,equals:[["docstatus",1]]}});assert.ok(!r.error&&!r.result.isError,JSON.stringify(r));assert.deepEqual(calls.at(-1).body.equals,[["docstatus",1]]);
 r=await rpc("tools/call",{name:"erp_aggregate_records",arguments:args});assert.ok(!r.error&&!r.result.isError,JSON.stringify(r));assert.deepEqual(calls.at(-1).body.equals,[]);
 const previous=calls.length;
 for(const equals of [[["docstatus",1,"extra"]],[[1,1]],[["docstatus"]],[["docstatus",{unsafe:true}]],Array.from({length:5},()=>["docstatus",1])]){
   r=await rpc("tools/call",{name:"erp_aggregate_records",arguments:{...args,equals}});assert.ok(r.error||r.result?.isError,JSON.stringify(r));assert.equal(calls.length,previous);
 }
});

test("V6 preferred universal analytics always plans, joins only permitted business master records, and fails closed",async()=>{
 const {db}=storage(),origin="https://managed.example.test";
 const env={MANAGED_V7_ENABLED:"true",ERP_ORIGIN:"https://erp.erchms.com",MANAGED_PUBLIC_ORIGIN:origin,MANAGED_ENCRYPTION_KEY:Buffer.from(crypto.getRandomValues(new Uint8Array(32))).toString("base64")};
 const store=new ManagedStore({storage:db},env),original=globalThis.fetch;
 env.MANAGED_STORE={idFromName:x=>x,get:()=>({fetch:(input,init)=>store.fetch(new Request(input,init))})};
 let profileReads=0,aggregateReads=0,linkReads=0,missingLink=false,privateGroup=false,indexed=true,tableRows=90000,denyTarget=false,overflow=false,silentCap=false,wrongMetadata=false;
 const field=(fieldname,fieldtype,options)=>({fieldname,fieldtype,options});
 const meta={"Sales Invoice":[field("posting_date","Date"),field("grand_total","Currency"),field("business_unit","Link","Business Unit"),field("territory","Link","Territory"),field("patient","Link","Patient"),field("sales_partner","Link","Sales Partner"),field("mobile_no","Data")],"Business Unit":[field("territory","Link","Territory"),field("company","Link","Company")],"Territory":[field("company","Link","Company"),field("status","Select")]};
 globalThis.fetch=async(url,opts)=>{
  const u=new URL(url),dt=u.searchParams.get("doctype");assert.equal(opts.method,"GET");assert.equal(opts.headers.Authorization,"token fake_key_123:fake_secret_123");
  if(u.pathname.endsWith("get_logged_user"))return Response.json({message:"pilot@example.test"});
  if(u.pathname.endsWith("getdoctype"))return Response.json({docs:[{name:dt,fields:wrongMetadata&&dt==="Sales Invoice"?meta[dt].map(f=>f.fieldname==="business_unit"?{...f,options:"Patient"}:f):meta[dt]}]});
  if(u.pathname.startsWith("/api/resource/")){
    if(denyTarget&&u.pathname.endsWith("Business%20Unit"))return new Response(null,{status:403});
    return Response.json({data:[{name:"SYNTHETIC"}]});
  }
  if(u.pathname.endsWith("erp_mcp_managed_table_profile")){profileReads++;return Response.json({message:{doctype:dt,approximate_rows:tableRows,indexes:indexed?[{columns:["docstatus","posting_date"]}]:[]}});}
  if(u.pathname.endsWith("frappe.client.get_list")){
    const fields=JSON.parse(u.searchParams.get("fields")),filters=JSON.parse(u.searchParams.get("filters"));
    if(dt==="Sales Invoice"){
      aggregateReads++;assert.ok(profileReads>0);assert.deepEqual(filters.at(-1),["docstatus","=",1]);const g=u.searchParams.get("group_by");
      if(Number(u.searchParams.get("limit_start"))>0)return Response.json({message:silentCap?[{[g]:"Extra",total:1}]:[]});
      if(!g)return Response.json({message:[{total:350.25}]});
      if(overflow)return Response.json({message:Array.from({length:501},(_,i)=>({[g]:"Unit "+i,total:1}))});
      return Response.json({message:[{[g]:"Unit A",total:100.25,mobile_no:"9999999999"},{[g]:"Unit B",total:250}]});
    }
    linkReads++;assert.deepEqual(filters[0].slice(0,2),["name","in"]);const ids=filters[0][2];
    assert.equal(fields[0],"name");
    const next=fields[1];
    return Response.json({message:ids.slice(0,missingLink?1:ids.length).map(name=>({name,[next]:privateGroup?"synthetic@example.test":dt==="Business Unit"?"Nagaon":"ERC",mobile_no:"9999999999"}))});
  }
  throw Error("Unexpected ERP endpoint");
 };
 const call=(path,body,key)=>store.fetch(new Request("https://internal"+path,{method:body===undefined?"GET":"POST",headers:{...(key?{Authorization:"Bearer "+key}:{}),"Content-Type":"application/json"},...(body===undefined?{}:{body:JSON.stringify(body)})}));
 try{
  const form={name:"Demo",erpUser:"pilot@example.test",claudeEmail:"pilot@gmail.com",credentials:{key:"fake_key_123",secret:"fake_secret_123"},policy:{mode:"inherit_erp"},days:90};
  const {user,apiKey}=await (await call("/admin/create",form)).json();assert.ok(apiKey);
  const cap=await (await call("/capabilities",undefined,apiKey)).json();assert.equal(cap.preferred_analytics_tool,"erp_managed_universal_read");
  const schema=await (await call("/inherited/schema",{doctype:"Sales Invoice"},apiKey)).json();assert.equal(schema.business_links.business_unit,"Business Unit");assert.ok(!schema.business_links.patient);
  const q={doctype:"Sales Invoice",metric:"sum",sum_field:"grand_total",date_field:"posting_date",date_from:"2026-12-01",date_to_exclusive:"2026-12-16",equals:[["docstatus",1]],group_by:"territory",joins:[{link_field:"business_unit",doctype:"Business Unit"}]};
  const planned=await call("/inherited/query-plan",q,apiKey);assert.equal(planned.status,200);assert.equal((await planned.json()).index_eligible,true);assert.equal(aggregateReads,0);
  const execute=async input=>call("/inherited/universal",input,apiKey);
  const direct=await execute({...q,joins:[]});assert.equal(direct.status,200);assert.equal((await direct.json()).groups.length,2);
  const before=profileReads;const joined=await execute(q);assert.equal(joined.status,200);assert.ok(profileReads>before);
  const result=await joined.json();assert.deepEqual(result.groups,[{territory:"Nagaon",total:350.25}]);assert.equal(result.complete,true);assert.ok(!JSON.stringify(result).includes("9999999999"));assert.ok(!JSON.stringify(result).includes("Unit A"));
  const two=await execute({...q,group_by:"company",joins:[...q.joins,{link_field:"territory",doctype:"Territory"}]});assert.equal(two.status,200);assert.deepEqual((await two.json()).groups,[{company:"ERC",total:350.25}]);
  const previous=aggregateReads;
  const typo=await execute({...q,joins:[],group_by:"territroy"});assert.equal(typo.status,403);
  const recovery=await typo.json();assert.equal(recovery.code,"managed_schema_repair_required");assert.equal(recovery.retryable,true);assert.equal(recovery.next_action,"discover_and_retry_equivalent");assert.ok(recovery.approved_choices.includes("territory"));assert.ok(!recovery.approved_choices.includes("sales_partner"));assert.ok(!JSON.stringify(recovery).includes("mobile_no"));assert.equal(recovery.aggregate_executed,false);
  const denied=await execute({...q,joins:[],group_by:"sales_partner"});assert.equal(denied.status,403);const blocked=await denied.json();assert.equal(blocked.code,"managed_policy_denied");assert.equal(blocked.retryable,false);assert.equal(blocked.max_retries,0);assert.equal(blocked.next_action,"stop_and_explain");assert.equal(aggregateReads,previous);
  for(const input of [{...q,joins:[{link_field:"patient",doctype:"Patient"}]},{...q,group_by:"mobile_no"},{...q,sum_field:"mobile_no"},{...q,sql:"SELECT 1"},{...q,joins:[{link_field:"business_unit",doctype:"Business Unit"},{link_field:"territory",doctype:"Business Unit"}]},{...q,date_from:"2020-01-01"}])assert.ok((await execute(input)).status>=400);
  assert.equal(aggregateReads,previous);
  wrongMetadata=true;assert.equal((await execute(q)).status,403);wrongMetadata=false;
  denyTarget=true;assert.equal((await execute(q)).status,403);denyTarget=false;
  assert.equal(aggregateReads,previous);
  missingLink=true;const missing=await execute(q);assert.equal(missing.status,403);assert.ok(!(await missing.json()).groups);missingLink=false;
  privateGroup=true;assert.equal((await execute(q)).status,403);privateGroup=false;
  overflow=true;assert.equal((await execute(q)).status,403);overflow=false;
  silentCap=true;assert.equal((await execute(q)).status,403);silentCap=false;
  indexed=false;assert.equal((await execute(q)).status,200);tableRows=100001;assert.equal((await execute(q)).status,403);tableRows=90000;assert.equal((await execute({...q,date_from:"2026-10-01"})).status,403);
  const partitioned=await execute({...q,joins:[],date_from:"2026-10-01"});assert.equal(partitioned.status,200);
  const partitionResult=await partitioned.json();assert.equal(partitionResult.complete,true);
  assert.deepEqual(partitionResult.plan.date_partitions,[{date_from:"2026-10-01",date_to_exclusive:"2026-11-01"},{date_from:"2026-11-01",date_to_exclusive:"2026-12-02"},{date_from:"2026-12-02",date_to_exclusive:"2026-12-16"}]);
  assert.deepEqual(partitionResult.groups,[{territory:"Unit A",total:300.75},{territory:"Unit B",total:750}]);
  const long=await execute({...q,joins:[],date_from:"2025-12-01"});assert.equal(long.status,403);const recoveryPlan=await long.json();assert.equal(recoveryPlan.partition_requests_are_not_retries,true);assert.equal(recoveryPlan.date_windows[0].date_from,"2025-12-01");assert.equal(recoveryPlan.date_windows.at(-1).date_to_exclusive,q.date_to_exclusive);assert.ok(recoveryPlan.date_windows.every((w,i,arr)=>!i||arr[i-1].date_to_exclusive===w.date_from));indexed=true;
  // Real MCP discovery and automatic execution, not just Durable Object paths.
  const rpc=async(method,params)=>{const r=await worker.fetch(new Request(origin+"/managed/mcp",{method:"POST",headers:{Authorization:"Bearer "+apiKey,Accept:"application/json, text/event-stream","Content-Type":"application/json","MCP-Protocol-Version":"2025-03-26"},body:JSON.stringify({jsonrpc:"2.0",id:1,method,params})}),env);const raw=await r.text();assert.equal(r.status,200,raw);return JSON.parse(r.headers.get("content-type")?.includes("text/event-stream")?raw.split("\n").find(l=>l.startsWith("data:")).slice(5):raw);};
  const initialized=await rpc("initialize",{protocolVersion:"2025-03-26",capabilities:{},clientInfo:{name:"synthetic-analytics",version:"1.0"}});
  assert.match(initialized.result.instructions,/work like a data analyst/);
  const list=await rpc("tools/list",{});assert.equal(list.result.tools.length,10);assert.ok(list.result.tools.find(t=>t.name==="erp_managed_universal_read").description.includes("PREFERRED"));
  const bad=await rpc("tools/call",{name:"erp_managed_universal_read",arguments:{...q,joins:[],group_by:"territroy"}});
  assert.equal(bad.result.isError,true);const hint=JSON.parse(bad.result.content[0].text);assert.equal(hint.retryable,true);assert.equal(hint.discovery_tool,"erp_describe_doctype");
  const discovery=await rpc("tools/call",{name:hint.discovery_tool,arguments:hint.discovery_arguments});assert.ok(JSON.parse(discovery.result.content[0].text).group_fields.includes("territory"));
  const repaired=await rpc("tools/call",{name:hint.retry_tool,arguments:{...q,joins:[],group_by:"territory"}});assert.ok(!repaired.result.isError);assert.equal(JSON.parse(repaired.result.content[0].text).complete,true);
  const reply=await rpc("tools/call",{name:"erp_managed_universal_read",arguments:q});assert.ok(!reply.error&&!reply.result.isError,JSON.stringify(reply));assert.deepEqual(JSON.parse(reply.result.content[0].text).groups,[{territory:"Nagaon",total:350.25}]);
  delete env.MANAGED_V7_ENABLED;
  const v6List=await rpc("tools/list",{});assert.equal(v6List.result.tools.length,10);assert.ok(v6List.result.tools.some(t=>t.name==="erp_managed_time_series"));
  assert.deepEqual(v6List.result.tools.find(t=>t.name==="erp_managed_universal_read").inputSchema.properties.metric.enum,["count","sum","count_distinct"]);
  await call("/admin/change",{id:user.id,action:"policy",policy:[]});assert.equal((await execute(q)).status,403);
  assert.ok(linkReads>0);
 }finally{globalThis.fetch=original;}
});


test("V7 dynamic camp and order MIS, distinct fields, calendar windows, bounded concurrent work and denied access",async()=>{
 const {db}=storage();const env={MANAGED_V7_ENABLED:"true",ERP_ORIGIN:"https://erp.erchms.com",MANAGED_ENCRYPTION_KEY:Buffer.from(crypto.getRandomValues(new Uint8Array(32))).toString("base64")};
 const store=new ManagedStore({storage:db},env),original=globalThis.fetch;
 let active=0,maxActive=0,denied=false,failDate=null;const requests=[];
 globalThis.fetch=async(url,opts)=>{
   const u=new URL(url),dt=u.searchParams.get("doctype");
   assert.equal(opts.method,"GET");assert.equal(opts.headers.Authorization,"token fake_key_123:fake_secret_123");
   if(u.pathname.endsWith("get_logged_user"))return Response.json({message:"pilot@example.test"});
   if(u.pathname.startsWith("/api/resource/"))return denied?new Response(null,{status:403}):Response.json({data:[]});
   if(u.pathname.endsWith("getdoctype"))return Response.json({docs:[{name:dt,fields:[{fieldname:"event_date",fieldtype:"Date"},{fieldname:"transaction_date",fieldtype:"Date"},{fieldname:"territory",fieldtype:"Link",options:"Territory"},{fieldname:"grand_total",fieldtype:"Currency"},{fieldname:"patient",fieldtype:"Link",options:"Patient"}]}]});
   if(u.pathname.endsWith("erp_mcp_managed_table_profile"))return Response.json({message:{doctype:dt,approximate_rows:200000,indexes:[{columns:[u.searchParams.get("date_field")]}]}});
   if(u.pathname.endsWith("erp_mcp_table_profile"))return Response.json({message:{doctype:dt,approximate_rows:200000,indexes:[{columns:["transaction_date"]}]}});
   if(u.pathname.endsWith("frappe.client.get_list")){
      const fields=JSON.parse(u.searchParams.get("fields")),filters=JSON.parse(u.searchParams.get("filters"));
      requests.push({dt,fields,filters});active++;maxActive=Math.max(active,maxActive);
      await new Promise(r=>setTimeout(r,10));active--;
      if(filters[0][2]===failDate)return new Response(null,{status:403});
      if(Number(u.searchParams.get("limit_start"))>0)return Response.json({message:[]});
      const total=fields.includes("sum(grand_total) as total")?1500:fields.includes("count(distinct territory) as total")?2:7;
      return Response.json({message:[{total,patient:"PTNT-PRIVATE",mobile_no:"9876543210"}]});
   }
   throw Error("Unexpected ERP path");
 };
 const call=(path,body,key)=>store.fetch(new Request("https://internal"+path,{method:"POST",headers:{...(key?{Authorization:"Bearer "+key}:{}),"Content-Type":"application/json"},body:JSON.stringify(body)}));
 try{
   const {apiKey}=await (await call("/admin/create",{name:"Demo",erpUser:"pilot@example.test",claudeEmail:"pilot@gmail.com",credentials:{key:"fake_key_123",secret:"fake_secret_123"},policy:{mode:"inherit_erp"},days:90})).json();
   const camp={doctype:"Camp Event Details",metric:"count",date_field:"event_date",date_from:"2024-01-01",date_to_exclusive:"2026-12-01",equals:[]};
   const order={...camp,doctype:"Sales Order",metric:"sum",sum_field:"grand_total",date_field:"transaction_date"};
   const both=await Promise.all([call("/inherited/universal",camp,apiKey),call("/inherited/universal",order,apiKey)]);
   assert.deepEqual(both.map(r=>r.status),[200,200]);assert.equal(maxActive,1);
   assert.deepEqual((await both[0].json()).groups,[{total:7}]);assert.deepEqual((await both[1].json()).groups,[{total:1500}]);
   const distinct={...camp,metric:"count_distinct",distinct_field:"territory"};
   const d=await call("/inherited/aggregate",distinct,apiKey);assert.equal(d.status,200);assert.deepEqual((await d.json()).groups,[{total:2}]);assert.deepEqual(requests.at(-1).fields,["count(distinct territory) as total"]);
   const previous=requests.length;
   for(const field of ["patient","mobile_no","territory) FROM tabUser --"])assert.equal((await call("/inherited/universal",{...distinct,distinct_field:field},apiKey)).status,403);
   assert.equal(requests.length,previous);
   const trend={...camp,date_grain:"month",date_from:"2026-10-15",date_to_exclusive:"2026-12-10"};
   const resp=await call("/inherited/series",trend,apiKey);assert.equal(resp.status,200);
   const result=await resp.json();assert.equal(result.complete,true);assert.deepEqual(result.buckets.map(b=>[b.date_from,b.date_to_exclusive]),[["2026-10-15","2026-11-01"],["2026-11-01","2026-12-01"],["2026-12-01","2026-12-10"]]);
   assert.ok(!JSON.stringify(result).includes("PRIVATE"));assert.ok(!JSON.stringify(result).includes("9876543210"));
   failDate="2026-11-01";const failure=await call("/inherited/series",trend,apiKey);assert.equal(failure.status,403);assert.equal((await failure.json()).buckets,undefined);failDate=null;
   assert.equal((await call("/inherited/series",{...trend,date_from:"2025-01-01"},apiKey)).status,403);
   denied=true;assert.equal((await call("/inherited/universal",order,apiKey)).status,403);denied=false;
   delete env.MANAGED_V7_ENABLED;
   const cap=await (await store.fetch(new Request("https://internal/capabilities",{headers:{Authorization:"Bearer "+apiKey}}))).json();
   assert.equal(cap.limits.series_max_buckets,12);assert.equal(cap.limits.distinct_metrics,true);assert.equal(cap.limits.dynamic_profile_enabled,true);assert.equal(cap.limits.aggregate_queue_capacity,4);
   const quarter=await call("/inherited/series",{...camp,date_grain:"quarter",date_from:"2026-02-15",date_to_exclusive:"2026-08-10"},apiKey);
   assert.equal(quarter.status,200);
   const qData=await quarter.json();
   assert.deepEqual(qData.buckets.map(b=>[b.date_from,b.date_to_exclusive]),[["2026-02-15","2026-04-01"],["2026-04-01","2026-07-01"],["2026-07-01","2026-08-10"]]);
   assert.equal(qData.partition_stats.partition_count,3);assert.ok(qData.request_id);assert.equal(typeof qData.execution_time_ms,"number");assert.equal(qData.retry_count,0);
   assert.equal((await call("/inherited/schema",{doctype:"User"},apiKey)).status,403);
   assert.equal((await call("/inherited/count",{doctype:"Opportunity",date_from:"2026-12-01",date_to_exclusive:"2026-12-17",equals:[["abha_id","12-3456-7890-1234"]]},apiKey)).status,403);
 }finally{globalThis.fetch=original;}
});

test("V6 bounded aggregate queue (1 active + 4 waiting, 6th rejected) and transient 502/503 backoff retry",async()=>{
 const {db}=storage();const env={ERP_ORIGIN:"https://erp.erchms.com",MANAGED_ENCRYPTION_KEY:Buffer.from(crypto.getRandomValues(new Uint8Array(32))).toString("base64")};
 const store=new ManagedStore({storage:db},env),original=globalThis.fetch;
 let active=0,maxActive=0,failTransient=0;
 globalThis.fetch=async(url)=>{
   const u=new URL(url),dt=u.searchParams.get("doctype");
   if(u.pathname.endsWith("get_logged_user"))return Response.json({message:"pilot@example.test"});
   if(u.pathname.startsWith("/api/resource/"))return Response.json({data:[]});
   if(u.pathname.endsWith("getdoctype"))return Response.json({docs:[{name:dt,fields:[{fieldname:"posting_date",fieldtype:"Date"},{fieldname:"grand_total",fieldtype:"Currency"}]}]});
   if(u.pathname.endsWith("erp_mcp_managed_table_profile"))return Response.json({message:{doctype:dt,approximate_rows:50000,indexes:[{columns:["posting_date"]}]}});
   if(u.pathname.endsWith("frappe.client.get_list")){
     if(failTransient>0){failTransient--;return new Response("bad gateway",{status:502});}
     active++;maxActive=Math.max(active,maxActive);
     await new Promise(r=>setTimeout(r,25));
     active--;
     return Response.json({message:[{total:100}]});
   }
   throw Error("Unexpected ERP path");
 };
 const call=(path,body,key)=>store.fetch(new Request("https://internal"+path,{method:"POST",headers:{...(key?{Authorization:"Bearer "+key}:{}),"Content-Type":"application/json"},body:JSON.stringify(body)}));
 try{
   const {apiKey}=await (await call("/admin/create",{name:"Demo",erpUser:"pilot@example.test",claudeEmail:"pilot@gmail.com",credentials:{key:"fake_key_123",secret:"fake_secret_123"},policy:{mode:"inherit_erp"},days:90})).json();
   const q={doctype:"Sales Invoice",metric:"count",date_field:"posting_date",date_from:"2026-12-01",date_to_exclusive:"2026-12-17",equals:[]};
   const six=await Promise.all(Array.from({length:6},()=>call("/inherited/universal",q,apiKey)));
   const statuses=six.map(r=>r.status);
   assert.equal(statuses.filter(s=>s===200).length,5);
   assert.equal(statuses.filter(s=>s===429).length,1);
   assert.equal(maxActive,1);
   const rejected=await six[statuses.indexOf(429)].json();
   assert.equal(rejected.code,"concurrency_limit");
   failTransient=2;
   const retried=await call("/inherited/universal",q,apiKey);
   assert.equal(retried.status,200);
   const body=await retried.json();
   assert.equal(body.retry_count,2);
   assert.ok(body.request_id);
   assert.equal(typeof body.execution_time_ms,"number");
 }finally{globalThis.fetch=original;}
});
