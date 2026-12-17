import {test} from "node:test";
import assert from "node:assert/strict";
import {validatePolicy,plan} from "./policy.ts";
import {digest,randomHex,parseKey,seal,open,adminIdentity} from "./security.ts";
const rule={doctype:"Camp",fields:["name","territory"],territories:["Nagaon"],allTerritories:false};
test("empty policy denies by default",()=>assert.throws(()=>plan(validatePolicy([]),"Camp",["name"],"CMP-1")));
test("scope predicate and field allowlist",()=>{assert.deepEqual(plan(validatePolicy([rule]),"Camp",["name"],"CMP-1").filters,[["name","=","CMP-1"],["territory","in",["Nagaon"]]]);assert.throws(()=>plan([rule],"Camp",["patient"],"CMP-1"));});
test("invalid policies rejected",()=>{for(const x of [{...rule,doctype:"Patient"},{...rule,fields:["*"]},{...rule,territories:[]},{...rule,allTerritories:true},{...rule,doctype:"__proto__"}])assert.throws(()=>validatePolicy([x]));});
test("API key format and high entropy",async()=>{const id=randomHex(16),secret=randomHex(32);assert.notEqual(secret,randomHex(32));assert.deepEqual(parseKey("Bearer erc_mcp_"+id+"."+secret),{id,secret});assert.equal(parseKey("Bearer existing-oauth-token"),null);assert.equal((await digest(secret)).length,64);});
test("encrypted credentials bound to user",async()=>{const key=Buffer.from(crypto.getRandomValues(new Uint8Array(32))).toString("base64");const data={key:"erp_demo_key",secret:"erp_demo_secret"};const cipher=await seal(key,"id1",data);assert.ok(!cipher.includes(data.secret));assert.deepEqual(await open(key,"id1",cipher),data);await assert.rejects(()=>open(key,"id2",cipher));});
test("admin authentication fails closed",async()=>{assert.equal(await adminIdentity(new Request("https://example.test"),"","",""),null);assert.equal(await adminIdentity(new Request("https://example.test",{headers:{"Cf-Access-Jwt-Assertion":"fake"}}),"https://test.cloudflareaccess.com","aud","admin@example.test"),null);});

// Rendered admin JavaScript must parse; this catches escapes inside the HTML
// template and verifies that the form never falls back to a credential GET.
import {adminPage} from "./ui.ts";
import vm from "node:vm";
test("admin dashboard script parses and safely submits without navigation",async()=>{
 const script=adminPage.match(/<script>([\s\S]*?)<\/script>/)[1];const compiled=new vm.Script(script);
 assert.match(adminPage,/<form id="create" method="post" action="\/managed\/admin">/);
 assert.match(adminPage,/<button id="issueButton" type="submit" disabled>/);
 const fakeNode=(tag)=>({tag,value:"",hidden:true,disabled:false,children:[],_text:"",set textContent(v){this._text=v;this.children=[]},get textContent(){return this._text+this.children.map(c=>c.textContent).join("")},append(...nodes){this.children.push(...nodes)}});
 const elements=new Map();const $=id=>{if(!elements.has(id))elements.set(id,fakeNode(id));return elements.get(id);};
 const users=[{id:"demo-id",name:"<img src=x onerror=alert(1)>",erpUser:"demo@example.test",claudeEmail:"demo@gmail.test",active:true,expires:Date.now()+86400000,policy:{mode:"inherit_erp"}},{id:"restricted",name:"Restricted demo",erpUser:"other@example.test",claudeEmail:"other@gmail.test",active:false,expires:Date.now()+86400000,policy:[{doctype:"Camp",fields:["name"],territories:["Nagaon"],allTerritories:false}]}];
 const events=[{id:"demo-id",event:"inherited_read_allowed",at:1797415306098},{id:"admin",event:"admin_login_denied",at:1797407109205}];
 const calls=[];const rpc=async(path,opts)=>{calls.push({path,opts});return {ok:true,json:async()=>path.endsWith("/create")?{apiKey:"mock-key-not-real"}:path.endsWith("/list")?{users,disabled:false}:events};};
 compiled.runInNewContext({document:{getElementById:$,createElement:fakeNode},fetch:rpc,confirm:()=>false});
 assert.equal($("issueButton").disabled,false);
 Object.assign($("name"),{value:"Demo"});Object.assign($("erp"),{value:"demo@example.test"});Object.assign($("claude"),{value:"demo@gmail.com"});Object.assign($("key"),{value:"fake-key"});Object.assign($("secret"),{value:"fake-secret"});Object.assign($("policy"),{value:"[]"});Object.assign($("days"),{value:"90"});
 let blocked=false;await $("create").onsubmit({preventDefault(){blocked=true}});
 assert.equal(blocked,true);assert.ok(calls.some(r=>r.path==="/managed/admin/create"&&r.opts.method==="POST"));assert.match($("issued").textContent,/mock-key-not-real/);assert.equal($("issued").hidden,false);assert.equal($("key").value,"");assert.equal($("secret").value,"");assert.equal($("issueButton").disabled,false);
 assert.match(adminPage,/\.audit-scroll\{max-height:360px/);assert.match(adminPage,/\.audit-scroll th\{position:sticky/);assert.match(adminPage,/<tbody id="audit">/);
 assert.equal($("users").children.length,2);assert.match($("users").textContent,/Inherit ERP/);assert.match($("users").textContent,/Camp/);assert.match($("users").textContent,/Nagaon/);assert.match($("users").textContent,/Suspended/);
 assert.equal($("audit").children.length,2);assert.equal($("auditCount").textContent,"2 events");assert.match($("audit").textContent,/Inherited ERP readAllowed/);assert.match($("audit").textContent,/AdministratorAdmin sign-inDenied/);assert.match($("audit").textContent,/<img src=x onerror=alert\(1\)>/);assert.doesNotMatch($("audit").textContent,/1797415306098/);assert.equal($("audit").children[0].children[1].children.length,0);
});

import {validateManagedPolicy,isInherited,safeDoctype,metadataFields,planInherited} from "./policy.ts";
test("inheritance is opt-in and denies protected names/fields",()=>{
 assert.equal(isInherited(validateManagedPolicy([])),false);
 assert.equal(isInherited(validateManagedPolicy({mode:"inherit_erp"})),true);
 assert.throws(()=>validateManagedPolicy({mode:"inherit_erp",extra:true}));
 for(const d of ["Server Script","OAuth Token","Email Account","../User","__UNIVERSAL__"])assert.throws(()=>safeDoctype(d));
 const meta={docs:[{name:"Sales Invoice",fields:[{fieldname:"customer",fieldtype:"Link"},{fieldname:"total",fieldtype:"Currency"},{fieldname:"weird_name",fieldtype:"Password"},{fieldname:"api_token",fieldtype:"Data"},{fieldname:"items",fieldtype:"Table"},{fieldname:"hidden_field",fieldtype:"Data",hidden:1}]}]};
 const fields=metadataFields("Sales Invoice",meta);
 assert.ok(fields.includes("customer"));assert.ok(!fields.includes("weird_name"));assert.ok(!fields.includes("api_token"));assert.ok(!fields.includes("items"));assert.ok(!fields.includes("hidden_field"));
 assert.throws(()=>planInherited({doctype:"Sales Invoice",fields:["*"]},fields));
 assert.throws(()=>planInherited({doctype:"Sales Invoice",fields:["name"],equals:[["api_token","test"]]},fields));
 assert.throws(()=>planInherited({doctype:"Sales Invoice",fields:["name"],limit:101},fields));
 assert.equal(planInherited({doctype:"Camp Event Details",fields:["name"],limit:100},["name"]).limit,100);
 assert.deepEqual(planInherited({doctype:"Sales Invoice",fields:["customer"],after_name:"SI-1",equals:[["customer","CUST-1"]]},fields).filters,[["name",">","SI-1"],["customer","=","CUST-1"]]);
});

import {privateField,projectPrivateRecord,sensitiveValue,safeField,safeAgentName} from "./policy.ts";
test("mandatory privacy policy excludes sensitive fields, labels, options and identity links",()=>{
  const blocked=["phone","mobile_no","partner_mobile","organiser_mobile","custom_Aadhaar_Number","adhar","abha_id","abha_number","health_id","last_ip","last_login","role_profile_name","bank_account","accountNumber","ifsc_code","PAN","pan_no","custom_pan_number","upi_id","email_id","owner","modified_by","full_name","date_of_birth","address_line1","remarks","description"];
  for(const f of blocked)assert.equal(safeField(f),false,f);
  const metadata={docs:[{name:"Sales Invoice",fields:[
    ...blocked.map(fieldname=>({fieldname,fieldtype:"Data"})),
    {fieldname:"custom_ref",label:"Mobile Number",fieldtype:"Data"},
    {fieldname:"other_ref",fieldtype:"Data",options:"Phone"},
    {fieldname:"party",fieldtype:"Link",options:"Patient"},
    {fieldname:"any_link",fieldtype:"Dynamic Link"},
    {fieldname:"base_grand_total",fieldtype:"Currency"},
    {fieldname:"territory",fieldtype:"Link",options:"Territory"}
  ]}]};
  const fields=metadataFields("Sales Invoice",metadata);
  assert.ok(fields.includes("base_grand_total"));assert.ok(fields.includes("territory"));
  for(const f of [...blocked,"custom_ref","other_ref","party","any_link"])assert.ok(!fields.includes(f),f);
  for(const dt of ["Bank Account","Contact","Address","KYC Document","Bank_Account","User","Has Role","User Permission","Role Profile","Access Log","Version"])assert.throws(()=>safeDoctype(dt));
  assert.throws(()=>planInherited({doctype:"Sales Invoice",fields:["phone"]},["phone"]));
  assert.throws(()=>planInherited({doctype:"Sales Invoice",fields:["name"],equals:[["territory","person@example.test"]]},["name","territory"]));
});
test("mandatory output projection masks synthetic identifiers and does not mask normal dates or business totals",()=>{
  for(const v of ["person@example.test","+91 (000) 000-0000","0000 0000 0000","12-3456-7890-1234","000000000000000","ABCD0123456","ABCDE0000F","person@upi","PTNT-DEMO-123","MRD-DEMO","০০০০০০০০০০"])assert.equal(sensitiveValue(v),true,v);
  for(const v of ["CMP-12345","2026-12-16","2026-12-16 14:03:00","Nagaon"])assert.equal(sensitiveValue(v),false,v);
  const row={name:"person@example.test",status:"Approved",mobile:"0000000000",custom_reference:"0000 0000 0000",another:1234567890,base_grand_total:12345678,posting_date:"2026-12-16",unknown:{mobile:"0000000000"}};
  assert.deepEqual(projectPrivateRecord("Sales Invoice",Object.keys(row),row),{name:"[REDACTED]",status:"Approved",custom_reference:"[REDACTED]",another:"[REDACTED]",base_grand_total:12345678,posting_date:"2026-12-16"});
  assert.deepEqual(projectPrivateRecord("Patient",["name","status"],{name:"PTNT-DEMO",status:"Active"}),{name:"[REDACTED]",status:"Active"});
  assert.equal(safeAgentName("Patient","PTNT-DEMO"),false);assert.equal(safeAgentName("Patient","person@example.test"),false);assert.equal(safeDoctype("Patient Appointment"),"Patient Appointment");assert.equal(safeDoctype("Patient Encounter"),"Patient Encounter");
  assert.equal(safeAgentName("Sales Invoice","SI-DEMO"),true);
});

test("strict no-PII policy blocks patient identity and sensitive clinical fields across metadata, reads and filters",()=>{
 const blockedPatient=["patient_name","patient","patient_id","mrd_id","mrd_no","custom_mrd_number","mrn","uhid","ocular_history","systemic_disorder_details","spectacle_rx","diagnosis","chief_complaint","symptoms","blood_group","allergy"];
 for(const f of blockedPatient)assert.equal(safeField(f),false,f);
 for(const dt of ["Patient Medical Record","Clinical Note","Vital Signs","Lab Test"])assert.throws(()=>safeDoctype(dt));
 const meta={docs:[{name:"Clinical Procedure",fields:[...blockedPatient.map(fieldname=>({fieldname,fieldtype:fieldname==="patient"?"Link":"Data",...(fieldname==="patient"?{options:"Patient"}:{})})),{fieldname:"patient_number",label:"Mobile Number",fieldtype:"Data"},{fieldname:"patient_no",fieldtype:"Data",options:"Phone"},{fieldname:"mobile",fieldtype:"Data"},{fieldname:"other",fieldtype:"Link",options:"Patient"},{fieldname:"procedure_template",fieldtype:"Link",options:"Clinical Procedure Template"},{fieldname:"status",fieldtype:"Select"}]}]};
 const fields=metadataFields("Clinical Procedure",meta);
 assert.ok(fields.includes("status"));assert.ok(fields.includes("procedure_template"));
 for(const f of [...blockedPatient,"patient_number","patient_no","mobile","other"])assert.ok(!fields.includes(f),f);
 assert.deepEqual(projectPrivateRecord("Clinical Procedure",["status","patient_name","patient","mrd_id","ocular_history","spectacle_rx","mobile","aadhaar","bank_account"],{status:"Completed",patient_name:"Synthetic Patient",patient:"PTNT-DEMO-123",mrd_id:"0000000000",ocular_history:"Myopia",spectacle_rx:"-2.00",mobile:"0000000000",aadhaar:"000000000000",bank_account:"00000000000000"}),{status:"Completed"});
 assert.throws(()=>planInherited({doctype:"Clinical Procedure",fields:["patient"],equals:[["patient","PTNT-DEMO-123"]]},fields));
 assert.throws(()=>planInherited({doctype:"Clinical Procedure",fields:["status"],equals:[["ocular_history","Myopia"]]},fields));
 assert.throws(()=>planInherited({doctype:"Clinical Procedure",fields:["status"],equals:[["abha_id","12-3456-7890-1234"]]},fields));
});
