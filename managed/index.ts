import {McpServer,createMcpHandler} from "@modelcontextprotocol/server";
import {z} from "zod";
import {catalog,validateManagedPolicy,plan,isInherited,safeDoctype,metadataFields,analyticsFields,planInherited,privacyPolicyId,projectPrivateRecord,safeAgentName,sensitiveValue,safeField,type ManagedPolicy} from "./policy";
import {adminIdentity,digest,equal,parseKey,randomHex,seal,open} from "./security";
import {adminPage,loginPage} from "./ui";
interface Env {
 MANAGED_STORE:DurableObjectNamespace; ERP_ORIGIN:string; MANAGED_ENCRYPTION_KEY:string;
 ADMIN_ACCESS_ISSUER:string; ADMIN_ACCESS_AUDIENCE:string; ADMIN_EMAIL:string;
 MANAGED_PUBLIC_ORIGIN:string;
 MANAGED_V7_ENABLED?:string;
 MANAGED_ADMIN_AUTH_MODE?:string; MANAGED_ADMIN_USERNAME?:string; MANAGED_ADMIN_PASSWORD?:string;
}
const v7Enabled=(env:Env)=>env.MANAGED_V7_ENABLED==="true";
type Cred={key:string;secret:string};
type Account={id:string;name:string;erpUser:string;claudeEmail:string;encrypted:string;policy:ManagedPolicy;active:boolean;hash:string;expires:number;revision:number;lastUsed?:number};
const json=(data:unknown,status=200)=>Response.json(data,{status,headers:{"Cache-Control":"no-store","X-Content-Type-Options":"nosniff"}});
const deny=()=>json({error:"Unauthorized or inactive key"},401);
const SESSION_COOKIE="__Secure-erc-managed-admin";
const SESSION_SECONDS=8*60*60;
const adminLoginIssue=(env:Env):string|null=>{
  if(env.MANAGED_ADMIN_AUTH_MODE!=="password")return "password_mode_not_enabled";
  if(typeof env.MANAGED_ADMIN_USERNAME!=="string"||!env.MANAGED_ADMIN_USERNAME)return "username_binding_missing";
  if(env.MANAGED_ADMIN_USERNAME.length>120)return "username_length_invalid";
  if(env.MANAGED_ADMIN_PASSWORD===undefined||env.MANAGED_ADMIN_PASSWORD==="")return "password_binding_missing";
  if(typeof env.MANAGED_ADMIN_PASSWORD!=="string")return "password_binding_not_text";
  if(env.MANAGED_ADMIN_PASSWORD.length<16||env.MANAGED_ADMIN_PASSWORD.length>512)return "password_length_invalid";
  return null;
};
const loginEnabled=(env:Env)=>adminLoginIssue(env)===null;
const sessionCookie=(token:string,maxAge=SESSION_SECONDS)=>SESSION_COOKIE+"="+token+"; Path=/managed/admin; Max-Age="+maxAge+"; Secure; HttpOnly; SameSite=Strict";
const sessionToken=(req:Request)=>{const match=(req.headers.get("Cookie")||"").split(";").map(s=>s.trim()).filter(s=>s.startsWith(SESSION_COOKIE+"="));const v=match.length===1?match[0].slice(SESSION_COOKIE.length+1):"";return /^[a-f0-9]{64}$/.test(v)?v:"";};
const sessionProof=(env:Env,token:string)=>digest(JSON.stringify([token,env.MANAGED_ADMIN_USERNAME,env.MANAGED_ADMIN_PASSWORD]));
const adminHtml=(html:string,status=200)=>new Response(html,{status,headers:{"Content-Type":"text/html; charset=utf-8","Cache-Control":"no-store","Content-Security-Policy":"default-src 'none';script-src 'unsafe-inline';style-src 'unsafe-inline';connect-src 'self';frame-ancestors 'none';base-uri 'none';form-action 'self'","Referrer-Policy":"same-origin","X-Content-Type-Options":"nosniff"}});
const adminRedirect=(location:string,cookie?:string)=>new Response(null,{status:303,headers:{Location:location,"Cache-Control":"no-store",...(cookie?{"Set-Cookie":cookie}:{})}});
const accountView=({encrypted,hash,...visible}:Account)=>visible;
const credential=z.object({key:z.string().regex(/^[A-Za-z0-9_-]{8,128}$/),secret:z.string().regex(/^[A-Za-z0-9_-]{8,128}$/)}).strict();
const registration=z.object({name:z.string().trim().min(1).max(120),erpUser:z.string().email().max(254),claudeEmail:z.string().email().max(254),credentials:credential,policy:z.unknown(),days:z.number().int().min(1).max(365)}).strict();
class ErpHttpError extends Error {constructor(readonly status:number,readonly stage:string){super("ERP rejected request");}}
class ErpConnectionError extends Error {constructor(readonly code:"erp_timeout"|"erp_connection_failed"|"erp_response_invalid"|"erp_response_too_large"|"erp_response_interrupted",readonly stage="erp_request"){super(code);}}
const QUERY_BUDGET_MS=25000;
type ErpTracker={retries:number;deadline?:number};
async function erpOnce(env:Env,creds:Cred,path:string,params:Record<string,string>={},maxBytes=150000,stage="erp_request",timeoutMs=8000){
  const base=new URL(env.ERP_ORIGIN);
  if(base.origin!=="https://erp.erchms.com"||base.href!==base.origin+"/")throw Error("ERP origin not configured");
  const url=new URL(path,base);Object.entries(params).forEach(([k,v])=>url.searchParams.set(k,v));
  const controller=new AbortController();
  const timer=setTimeout(()=>controller.abort(),timeoutMs);
  try{
    // Match the working personal Worker's fetch options. The newer redirect
    // "error" mode is not enabled under our existing compatibility date.
    // Manual mode still refuses redirects and never forwards ERP credentials.
    let r:Response;
    try{r=await fetch(url.toString(),{method:"GET",headers:{Authorization:"token "+creds.key+":"+creds.secret,Accept:"application/json"},redirect:"manual",signal:controller.signal});}
    catch{throw new ErpConnectionError(controller.signal.aborted?"erp_timeout":"erp_connection_failed",stage);}
    if(!r.ok){try{await r.body?.cancel();}catch{}throw new ErpHttpError(r.status,stage);}
    if(!r.body)throw new ErpConnectionError("erp_response_invalid",stage);
    const reader=r.body.getReader();let total=0;const chunks:Uint8Array[]=[];let finished=false;
    try{
      while(true){const {done,value}=await reader.read();if(done){finished=true;break;}total+=value.byteLength;if(total>maxBytes)throw new ErpConnectionError("erp_response_too_large",stage);chunks.push(value);}
    }catch(e){if(e instanceof ErpConnectionError)throw e;throw new ErpConnectionError(controller.signal.aborted?"erp_timeout":"erp_response_interrupted",stage);}
    finally{if(!finished){try{await reader.cancel();}catch{}}reader.releaseLock();}
    const bytes=new Uint8Array(total);let offset=0;for(const chunk of chunks){bytes.set(chunk,offset);offset+=chunk.length;}
    try{return JSON.parse(new TextDecoder().decode(bytes));}catch{throw new ErpConnectionError("erp_response_invalid",stage);}
  }finally{clearTimeout(timer);}
}
async function erp(env:Env,creds:Cred,path:string,params:Record<string,string>={},maxBytes=150000,stage="erp_request",timeoutMs=8000,tracker?:ErpTracker){
  for(let attempt=0;;attempt++){
    try{
      return await erpOnce(env,creds,path,params,maxBytes,stage,timeoutMs);
    }catch(e){
      const transient=(e instanceof ErpHttpError&&(e.status===502||e.status===503))||(e instanceof ErpConnectionError&&e.code==="erp_connection_failed");
      if(!transient||attempt>=2)throw e;
      const delayMs=250*Math.pow(3,attempt);
      if(tracker?.deadline!==undefined&&Date.now()+delayMs>=tracker.deadline)throw e;
      if(tracker)tracker.retries++;
      await new Promise(r=>setTimeout(r,delayMs));
    }
  }
}
async function verifyUser(env:Env,creds:Cred,user:string,tracker?:ErpTracker){const r=await erp(env,creds,"/api/method/frappe.auth.get_logged_user",{},150000,"erp_request",8000,tracker);if(r.message!==user)throw Error("ERP credentials do not match the selected user");}
const RECORD_RANGE_DAYS=31;
const SUMMARY_RANGE_YEARS=3;
const SUMMARY_MAX_GROUPS=500;
const dateKey=z.string().regex(/^\d{4}-\d{2}-\d{2}$/);
const inheritedInput=z.object({date_field:z.string().max(80).optional(),date_from:dateKey.optional(),date_to_exclusive:dateKey.optional(),doctype:z.string().min(1).max(80),fields:z.array(z.string()).min(1).max(16),name:z.string().min(1).max(140).optional(),after_name:z.string().min(1).max(140).optional(),cursor:z.string().min(1).max(2048).optional(),limit:z.number().int().min(1).max(100).default(25),equals:z.array(z.tuple([z.string(),z.union([z.string().max(140),z.number(),z.boolean()])])).max(4).default([])}).strict();
const schemaInput=z.object({doctype:z.string().min(1).max(80)}).strict();
const countInput=z.object({date_field:z.string().max(80).optional(),doctype:z.string().min(1).max(80),all_time:z.boolean().default(false),date_from:z.string().regex(/^\d{4}-\d{2}-\d{2}$/).optional(),date_to_exclusive:z.string().regex(/^\d{4}-\d{2}-\d{2}$/).optional(),equals:z.array(z.tuple([z.string(),z.union([z.string().max(140),z.number(),z.boolean()])])).max(4).default([])}).strict();
const aggregateInput=z.object({doctype:z.string().min(1).max(80),metric:z.enum(["count","sum","count_distinct"]),distinct_field:z.string().max(80).optional(),sum_field:z.string().max(80).optional(),group_by:z.string().max(80).optional(),date_field:z.string().max(80).optional(),date_from:dateKey,date_to_exclusive:dateKey,equals:countInput.shape.equals}).strict();
// V6 is deliberately a bounded business-link aggregate engine, not a generic
// SQL executor. The same plan builder is called immediately before execution.
const QUERY_POLICY="managed-query-v6-business-links";
const QUERY_LINKS=new Map<string,string>([
 ["business_unit","Business Unit"],["territory","Territory"],["company","Company"],
 ["branch","Branch"],["department","Department"],["item_code","Item"],["item_group","Item Group"]
]);
const universalInput=aggregateInput.extend({joins:z.array(z.object({
 link_field:z.string().max(80),doctype:z.string().min(1).max(80)
}).strict()).max(2).default([])}).strict();
type UniversalInput=z.infer<typeof universalInput>;
const profilePath=()=>"/api/method/erp_mcp_managed_table_profile";
const seriesInput=aggregateInput.extend({date_grain:z.enum(["day","week","month","quarter","year"])}).strict();
const SERIES_MAX_BUCKETS=12;
const AUTO_PARTITION_MAX=4;
function dateWindows(from:string,to:string){
 const windows:Array<{date_from:string;date_to_exclusive:string}>=[];
 const end=Date.parse(to+"T00:00:00Z");
 for(let start=Date.parse(from+"T00:00:00Z");start<end;){
   const stop=Math.min(end,start+RECORD_RANGE_DAYS*86400000);
   windows.push({date_from:new Date(start).toISOString().slice(0,10),date_to_exclusive:new Date(stop).toISOString().slice(0,10)});
   start=stop;
 }
 return windows;
}
function periods(from:string,to:string,grain:z.infer<typeof seriesInput>["date_grain"]){
 const end=new Date(to+"T00:00:00Z"),ranges:Array<{from:string;to:string}>=[];
 let start=new Date(from+"T00:00:00Z");
 while(start<end){
   const next=new Date(start);
   if(grain==="day")next.setUTCDate(next.getUTCDate()+1);
   if(grain==="week")next.setUTCDate(next.getUTCDate()+7-((next.getUTCDay()+6)%7));
   if(grain==="month")next.setUTCMonth(next.getUTCMonth()+1,1);
   if(grain==="quarter")next.setUTCMonth(next.getUTCMonth()+3-(next.getUTCMonth()%3),1);
   if(grain==="year")next.setUTCFullYear(next.getUTCFullYear()+1,0,1);
   const stop=next<end?next:end;
   ranges.push({from:start.toISOString().slice(0,10),to:stop.toISOString().slice(0,10)});
   if(ranges.length>SERIES_MAX_BUCKETS)throw Error("Too many time buckets");
   start=stop;
 }
 return ranges;
}
function validDistinct(v:z.infer<typeof aggregateInput>,groups:string[]){
 if(v.metric==="count_distinct"){
   if(v.sum_field||!v.distinct_field||!["name",...groups].includes(v.distinct_field))throw Error("Distinct metric field is not approved");
 }else if(v.distinct_field)throw Error("Distinct metric field is not approved");
}
function aggregateExpression(v:z.infer<typeof aggregateInput>){
 return v.metric==="count"||v.metric==="count_distinct"&&v.distinct_field==="name"?"count(name) as total":v.metric==="count_distinct"?"count(distinct "+v.distinct_field+") as total":"sum("+v.sum_field+") as total";
}
const JOIN_BATCH=20,UNINDEXED_TABLE_MAX=100000;
// Some MCP clients reject boolean tuple-tail schemas even though draft
// 2020-12 permits them. Keep the exact Zod validator (including defaults)
// and publish the equivalent object schema instead of widening the tuple.
function portableInput<S extends z.ZodType>(schema:S){
 const convert=(io:"input"|"output")=>z.toJSONSchema(schema,{io,target:"draft-2020-12",override:({jsonSchema})=>{
   if(jsonSchema.items===false)jsonSchema.items={not:{}};
 }});
 return {"~standard":{...schema["~standard"],jsonSchema:{input:()=>convert("input"),output:()=>convert("output")}}};
}
function dateFilters(v:{date_field?:string;date_from?:string;date_to_exclusive?:string},approved:string[],required=false,summary=false):unknown[][]{
 if(!v.date_from&&!v.date_to_exclusive&&!v.date_field&&!required)return [];
 const field=v.date_field??"creation";
 if(!approved.includes(field)||!v.date_from||!v.date_to_exclusive)throw Error("Date range requires an approved date field and both dates");
 const a=Date.parse(v.date_from+"T00:00:00Z"),b=Date.parse(v.date_to_exclusive+"T00:00:00Z");
 const error=summary?"Summary date range must be within 3 years":"Date range must be 1 to 31 days";
 if(!Number.isFinite(a)||!Number.isFinite(b)||new Date(a).toISOString().slice(0,10)!==v.date_from||new Date(b).toISOString().slice(0,10)!==v.date_to_exclusive||b<=a)throw Error(error);
 if(summary){
   const max=new Date(a),month=max.getUTCMonth();max.setUTCFullYear(max.getUTCFullYear()+SUMMARY_RANGE_YEARS);
   // Clamp leap-day anniversary to the last day of February.
   if(max.getUTCMonth()!==month)max.setUTCDate(0);
   if(b>max.getTime())throw Error(error);
 }else if(b-a>RECORD_RANGE_DAYS*86400000)throw Error(error);
 return [[field,">=",v.date_from],[field,"<",v.date_to_exclusive]];
}
function countDateFilters(v:z.infer<typeof countInput>,approved:string[]):unknown[][]{
 if(v.all_time)throw Error("All-time summaries are not supported");
 return dateFilters(v,approved,true,true);
}

// Longer-range aggregates must have an eligible B-tree prefix. Profile is
// metadata-only, requested with the same ERP identity after permission and
// field validation. This is an index eligibility check, not an EXPLAIN or
// proof of actual optimizer choice. Never return raw index metadata.
async function checkLongSummaryIndex(env:Env,creds:Cred,doctype:string,v:{date_field?:string;date_from?:string;date_to_exclusive?:string;equals:[string,string|number|boolean][]},tracker?:ErpTracker){
 const days=(Date.parse(v.date_to_exclusive!+"T00:00:00Z")-Date.parse(v.date_from!+"T00:00:00Z"))/86400000;
 if(days<=RECORD_RANGE_DAYS)return;
 const response=await erp(env,creds,profilePath(),{doctype,date_field:v.date_field??"creation",equals_fields:v.equals.map(([f])=>f).join(",")},150000,"summary_index_profile",8000,tracker);
 const profile=response?.message;
 const date=v.date_field??"creation",eq=new Set(v.equals.map(([f])=>f));
 const eligible=profile?.doctype===doctype&&Array.isArray(profile.indexes)&&profile.indexes.some((index:any)=>{
   if(!Array.isArray(index?.columns)||index.columns.some((c:unknown)=>typeof c!=="string"))return false;
   const pos=index.columns.indexOf(date);
   return pos>=0&&index.columns.slice(0,pos).every((c:string)=>eq.has(c));
 });
 if(!eligible)throw Error("Long summary requires an eligible date index");
}

async function inheritedMetadata(env:Env,creds:Cred,doctype:string,tracker?:ErpTracker) {
  safeDoctype(doctype);
  // First check actual ERP read permission for the requested DocType. Never
  // hand out metadata from a DocType whose records cannot be listed by this user.
  const probe=await erp(env,creds,"/api/resource/"+encodeURIComponent(doctype),{fields:'["name"]',limit_page_length:"1",limit_start:"0",order_by:"name asc"},150000,"doctype_permission_probe",8000,tracker);
  if(!Array.isArray(probe.data)||probe.data.length>1)throw Error("Read permission could not be verified");
  const meta=await erp(env,creds,"/api/method/frappe.desk.form.load.getdoctype",{doctype},2*1024*1024,"doctype_metadata",15000,tracker);
  const fields=metadataFields(doctype,meta),filterable=metadataFields(doctype,meta,true);
  const doc=meta.docs.find((d:any)=>d?.name===doctype);
  const links:Record<string,string>=Object.fromEntries(doc.fields.filter((f:any)=>filterable.includes(f.fieldname)&&f.fieldtype==="Link"&&QUERY_LINKS.get(f.fieldname)===f.options).map((f:any)=>[f.fieldname,f.options]));
  return {fields,filterable,analytics:analyticsFields(doctype,meta),links,knownFields:new Set<string>([...fields,...doc.fields.map((f:any)=>f.fieldname).filter((f:unknown)=>typeof f==="string")])};
}
// Recovery is a machine-readable contract for an MCP agent, not an automatic
// business-metric substitution. Only already-approved metadata is returned.
type QueryMetadata=Awaited<ReturnType<typeof inheritedMetadata>>;
const ANALYTICS_INSTRUCTIONS="For ERP analytics, use exact DocTypes including Camp Event Details and Sales Order; never assume Camp is equivalent. For date trends use erp_managed_time_series with day/week/month/quarter/year buckets; split into disjoint requests of at most 12 buckets. For distinct metrics never sum separate periods. Always work like a data analyst: identify the exact requested KPI, DocType, dates, document status, units and grouping. Call erp_describe_doctype for every source and business link before constructing a query; use advertised sum_fields, group_fields, date_fields and business_links. For complex joins preview erp_managed_query_plan, then execute erp_managed_universal_read; it validates a fresh plan even if the preview was skipped. If a tool returns managed_schema_repair_required, inspect the approved metadata, correct only an equivalent field or link and retry at most twice. Historical aggregate queries use up to three calendar years; the 31-day limit is only for raw reads and unindexed partitions. For an approved date-window plan, submit every provided window, not as retries, and merge only complete additive results. Independent reporting calls may queue within four waiting slots; if a queue timeout or concurrency limit is returned, retry after the advised delay. A policy or permission denial is final for that request. Never change business meaning, date range, submission filters, or switch to legacy tools, raw record extraction or browser to bypass policy. Distinguish procedure counts and invoice totals from verified official MIS metrics.";
const RECOVERY_RULE="Keep metric meaning, date field, date range, filters and permissions unchanged. Never substitute a different business dimension, remove a restriction, switch tools to bypass a denial, or claim partial results are complete.";
class ManagedQueryRecovery extends Error {
 constructor(readonly payload:Record<string,unknown>){super("Managed query recovery");}
}
function recoverField(doctype:string,meta:QueryMetadata,argument:"sum_field"|"group_by"|"date_field"|"join_link",requested:string|undefined,knownPolicyBlock=false):never{
 const blocked=knownPolicyBlock||!!requested&&(!safeField(requested)||meta.knownFields.has(requested));
 const choices=argument==="sum_field"?meta.analytics.sums:argument==="group_by"?meta.analytics.groups:argument==="date_field"?meta.analytics.dates:Object.keys(meta.links);
 throw new ManagedQueryRecovery({
   error:blocked?"Requested field or relationship is not approved for this operation.":"Requested field or relationship is not recognized in the approved schema.",
   code:blocked?"managed_policy_denied":"managed_schema_repair_required",
   argument,doctype,retryable:!blocked,complete:false,aggregate_executed:false,
   approved_choices:choices.slice(0,100),business_links:meta.links,
   next_action:blocked?"stop_and_explain":"discover_and_retry_equivalent",
   discovery_tool:"erp_describe_doctype",discovery_arguments:{doctype},
   retry_tool:"erp_managed_universal_read",max_retries:blocked?0:2,
   guidance:blocked?RECOVERY_RULE+" Admin review is required for the blocked metric.":RECOVERY_RULE+" Discover exact fields and retry only if an equivalent approved field or relationship can be verified; otherwise stop and explain."
 });
}
// Planning uses fresh metadata and index profile under the current ERP user.
// The profile is an estimate, not a database EXPLAIN or cancellation guarantee.
async function prepareUniversal(env:Env,creds:Cred,v:UniversalInput,allowPartitions=true,tracker?:ErpTracker){
 const source=await inheritedMetadata(env,creds,v.doctype,tracker);
 const q=planInherited({doctype:v.doctype,fields:["name"],equals:v.equals},source.fields,source.filterable);
 if(!source.analytics.dates.includes(v.date_field??"creation"))recoverField(v.doctype,source,"date_field",v.date_field);
 const dates=dateFilters(v,source.analytics.dates,true,true);
 validDistinct(v,source.analytics.groups);
 if(v.metric==="count_distinct"&&v.joins.length)throw Error("Distinct joins not supported");
 if(v.metric==="sum"&&(!v.sum_field||!source.analytics.sums.includes(v.sum_field)))recoverField(v.doctype,source,"sum_field",v.sum_field);
 if(v.metric==="count"&&v.sum_field)throw new ManagedQueryRecovery({error:"COUNT must not supply a sum_field.",code:"managed_schema_repair_required",argument:"sum_field",retryable:true,complete:false,aggregate_executed:false,next_action:"remove_inapplicable_sum_field",retry_tool:"erp_managed_universal_read",max_retries:2,guidance:RECOVERY_RULE});
 let last=source,lastDoc=v.doctype;
 const seen=new Set([v.doctype]);
 for(const j of v.joins){
   if(seen.has(j.doctype)||last.links[j.link_field]!==j.doctype)recoverField(lastDoc,last,"join_link",j.link_field,seen.has(j.doctype)||last.knownFields.has(j.link_field));
   seen.add(j.doctype);
   last=await inheritedMetadata(env,creds,j.doctype,tracker);lastDoc=j.doctype;
 }
 if(v.joins.length&&!v.group_by||v.group_by&&!last.analytics.groups.includes(v.group_by))recoverField(lastDoc,last,"group_by",v.group_by,v.group_by==="sales_partner");
 const profile=(await erp(env,creds,profilePath(),{doctype:q.doctype,date_field:v.date_field??"creation",equals_fields:v.equals.map(([f])=>f).join(",")},150000,"managed_query_profile",8000,tracker)).message;
 if(profile?.doctype!==q.doctype||typeof profile.approximate_rows!=="number"||!Number.isFinite(profile.approximate_rows)||profile.approximate_rows<0||!Array.isArray(profile.indexes))throw Error("Managed query profile unavailable");
 const date=v.date_field??"creation",eq=new Set(v.equals.map(([f])=>f));
 const indexed=profile.indexes.some((x:any)=>Array.isArray(x?.columns)&&x.columns.every((f:any)=>typeof f==="string")&&x.columns.includes(date)&&x.columns.slice(0,x.columns.indexOf(date)).every((f:string)=>eq.has(f)));
 const days=(Date.parse(v.date_to_exclusive)-Date.parse(v.date_from))/86400000;
 const windows=days>RECORD_RANGE_DAYS?dateWindows(v.date_from,v.date_to_exclusive):[];
 const additive=v.metric==="count"||v.metric==="sum";
 const partitionable=!indexed&&profile.approximate_rows<=UNINDEXED_TABLE_MAX&&additive;
 const autoPartition=partitionable&&allowPartitions&&v.joins.length===0&&windows.length>0&&windows.length<=AUTO_PARTITION_MAX;
 if(!indexed&&(days>RECORD_RANGE_DAYS||profile.approximate_rows>UNINDEXED_TABLE_MAX)&&!autoPartition){
   const chunkable=partitionable&&windows.length>0;
   throw new ManagedQueryRecovery({error:chunkable?"Complete this historical aggregate using the provided disjoint windows.":"An eligible date index is required for this scope or non-additive metric.",code:"managed_query_index_required",retryable:chunkable,aggregate_executed:false,complete:false,next_action:chunkable?"split_complete_disjoint_windows":"stop_and_request_index_review",...(chunkable?{max_chunk_days:RECORD_RANGE_DAYS,date_windows:windows,partition_tool:"erp_managed_universal_read",partition_requests_are_not_retries:true}:{}),max_retries:chunkable?2:0,guidance:RECOVERY_RULE+" Execute every provided date window as its own request; they are not retries. Keep metric, filters and grouping identical; combine only complete disjoint additive results. Do not sum distinct metrics."});
 }
 const partitions=autoPartition?windows:[];

 return {filters:[...dates,...q.filters],lastDoc,partitions,plan:{approved:true,policy:QUERY_POLICY,source:v.doctype,metric:v.metric,sum_field:v.sum_field??null,distinct_field:v.distinct_field??null,group_by:v.group_by??null,joins:v.joins,date_field:date,date_from:v.date_from,date_to_exclusive:v.date_to_exclusive,index_eligible:indexed,date_partitions:partitions,estimated_table_rows:profile.approximate_rows,max_groups:SUMMARY_MAX_GROUPS,intermediate_group_limit:SUMMARY_MAX_GROUPS,execution:"ERP permission-aware aggregate then bounded primary-key lookup; no SQL, no row multiplication",readOnly:true}};
}
function numericAggregate(raw:unknown,metric:UniversalInput["metric"]):number{
 const n=raw===null&&metric==="sum"?0:typeof raw==="number"?raw:typeof raw==="string"&&/^-?\d+(?:\.\d+)?$/.test(raw)?Number(raw):NaN;
 if(!Number.isFinite(n)||metric!=="sum"&&(!Number.isSafeInteger(n)||n<0))throw Error("Invalid aggregate value");
 return n;
}
function linkId(value:unknown):string{
 if(typeof value!=="string"||!value||value.length>140||/[\u0000-\u001f]/.test(value)||sensitiveValue(value))throw Error("Managed query join incomplete");
 return value;
}
async function executeUniversal(env:Env,creds:Cred,v:UniversalInput,prepared:Awaited<ReturnType<typeof prepareUniversal>>,assertActive:()=>Promise<void>,started:number,tracker?:ErpTracker){
 const check=async()=>{if(Date.now()-started>QUERY_BUDGET_MS)throw Error("Managed query time budget exceeded");await assertActive();};
 await check();
 const g=v.joins[0]?.link_field??v.group_by;
 const expression=aggregateExpression(v);
 const params:Record<string,string>={doctype:v.doctype,fields:JSON.stringify([...(g?[g]:[]),expression]),filters:JSON.stringify(prepared.filters),limit_page_length:g?String(SUMMARY_MAX_GROUPS+1):"1",limit_start:"0",order_by:g?g+" asc":""};
 if(g)params.group_by=g;
 const rows=(await erp(env,creds,"/api/method/frappe.client.get_list",params,150000,"managed_query_aggregate",8000,tracker)).message;
 if(!Array.isArray(rows)||rows.length>(g?SUMMARY_MAX_GROUPS:1)||(!g&&rows.length!==1))throw Error("Aggregate result invalid or too many groups");
 // Confirm the ERP did not silently cap grouped rows at a smaller page size.
 if(g&&rows.length){await check();const extra=(await erp(env,creds,"/api/method/frappe.client.get_list",{...params,limit_page_length:"1",limit_start:String(rows.length)},150000,"managed_query_group_boundary",8000,tracker)).message;
   if(!Array.isArray(extra)||extra.length)throw Error("Aggregate result invalid or too many groups");
 }
 let buckets=rows.map((r:any)=>{if(g&&!Object.hasOwn(r,g))throw Error("Aggregate group is protected or invalid");return {key:g?r[g]:null,total:numericAggregate(r?.total,v.metric)};});
 if(g&&new Set(buckets.map(b=>JSON.stringify(b.key))).size!==buckets.length)throw Error("Aggregate result invalid or too many groups");
 for(let i=0;i<v.joins.length;i++){
   const j=v.joins[i],next=v.joins[i+1]?.link_field??v.group_by!;
   const ids=[...new Set(buckets.map(b=>linkId(b.key)))],lookup=new Map<string,unknown>();
   for(let offset=0;offset<ids.length;offset+=JOIN_BATCH){
     await check();
     const batch=ids.slice(offset,offset+JOIN_BATCH);
     const records=(await erp(env,creds,"/api/method/frappe.client.get_list",{doctype:j.doctype,fields:JSON.stringify(["name",next]),filters:JSON.stringify([["name","in",batch]]),limit_page_length:String(batch.length),limit_start:"0",order_by:"name asc"},150000,"managed_query_link",8000,tracker)).message;
     if(!Array.isArray(records)||records.length!==batch.length)throw Error("Managed query join incomplete");
     for(const r of records){if(!r||!batch.includes(r.name)||lookup.has(r.name)||!Object.hasOwn(r,next))throw Error("Managed query join incomplete");lookup.set(r.name,r[next]);}
   }
   buckets=buckets.map(b=>({key:lookup.get(linkId(b.key)),total:b.total}));
 }
 const totals=new Map<string,{value:unknown,total:number,compensation:number}>();
 for(const b of buckets){
   let key:unknown=null;
   if(v.group_by){
     const projected=projectPrivateRecord(prepared.lastDoc,[v.group_by],{[v.group_by]:b.key});
     if(!Object.hasOwn(projected,v.group_by)||projected[v.group_by]==="[REDACTED]")throw Error("Aggregate group is protected or invalid");
     key=projected[v.group_by];
   }
   const k=JSON.stringify(key),old=totals.get(k)??{value:key,total:0,compensation:0};
   // Compensated addition avoids significant rounding drift when regrouping.
   const y=b.total-old.compensation,t=old.total+y;old.compensation=(t-old.total)-y;old.total=t;
   if(!Number.isFinite(t)||v.metric!=="sum"&&!Number.isSafeInteger(t))throw Error("Invalid aggregate value");
   totals.set(k,old);
 }
 await check();
 if(totals.size>SUMMARY_MAX_GROUPS)throw Error("Aggregate result invalid or too many groups");
 return {doctype:v.doctype,metric:v.metric,sum_field:v.sum_field??null,distinct_field:v.distinct_field??null,group_by:v.group_by??null,group_doctype:prepared.lastDoc,date_field:v.date_field??"creation",date_from:v.date_from,date_to_exclusive:v.date_to_exclusive,groups:[...totals.values()].map(x=>({...v.group_by?{[v.group_by]:x.value}:{},total:x.total})),group_count:totals.size,complete:true,readOnly:true,permission_enforced_by:"ERPNext",privacy_policy:privacyPolicyId,query_policy:QUERY_POLICY,plan:prepared.plan,consistency:"Live permission-aware reads, not a transactional snapshot."};
}
// Aggregate only disjoint date partitions, preserving all original filters and the
// same session permission checks. Return a full result or fail without partial totals.
async function executePlannedUniversal(env:Env,creds:Cred,v:UniversalInput,prepared:Awaited<ReturnType<typeof prepareUniversal>>,assertActive:()=>Promise<void>,started:number,tracker?:ErpTracker){
 if(!prepared.partitions.length)return executeUniversal(env,creds,v,prepared,assertActive,started,tracker);
 const totals=new Map<string,{key:unknown,total:number,compensation:number}>();
 let intermediate=0;
 for(const range of prepared.partitions){
   const request={...v,...range};
   const scoped={...prepared,partitions:[],filters:prepared.filters.map((f,i)=>i===0?[f[0],">=",range.date_from]:i===1?[f[0],"<",range.date_to_exclusive]:f),plan:{...prepared.plan,...range,date_partitions:[]}};
   const part=await executeUniversal(env,creds,request,scoped,assertActive,started,tracker);
   intermediate+=part.group_count;
   if(intermediate>SUMMARY_MAX_GROUPS)throw Error("Aggregate result invalid or too many groups");
   for(const group of part.groups){
     const key=v.group_by?(group as Record<string,unknown>)[v.group_by]:null;
     const k=JSON.stringify(key),old=totals.get(k)??{key,total:0,compensation:0};
     const y=group.total-old.compensation,t=old.total+y;
     old.compensation=(t-old.total)-y;old.total=t;
     if(!Number.isFinite(t)||v.metric==="count"&&!Number.isSafeInteger(t))throw Error("Invalid aggregate value");
     totals.set(k,old);
   }
 }
 await assertActive();
 return {doctype:v.doctype,metric:v.metric,sum_field:v.sum_field??null,group_by:v.group_by??null,group_doctype:prepared.lastDoc,date_field:v.date_field??"creation",date_from:v.date_from,date_to_exclusive:v.date_to_exclusive,groups:[...totals.values()].map(x=>({...v.group_by?{[v.group_by]:x.key}:{},total:x.total})),group_count:totals.size,partition_stats:{partition_count:prepared.partitions.length,completed_partitions:prepared.partitions.length,max_chunk_days:RECORD_RANGE_DAYS},complete:true,readOnly:true,permission_enforced_by:"ERPNext",privacy_policy:privacyPolicyId,query_policy:QUERY_POLICY,plan:prepared.plan,consistency:"Complete disjoint date partitions; live reads, not a transactional snapshot."};
}
const toolInput=z.object({doctype:z.enum(["Camp","Pre Camp"]),name:z.string().min(1).max(140),fields:z.array(z.string()).min(1).max(8)}).strict();
function out(v:unknown){return {content:[{type:"text" as const,text:JSON.stringify(v)}]};}
export class ManagedStore {
 constructor(private state:DurableObjectState,private env:Env){}
 private readInFlight=0;
 private countInFlight=false;
 private aggregateWaiters:Array<()=>void>=[];
 private async acquireAggregate():Promise<"acquired"|"full"|"timeout">{
   if(!this.countInFlight){this.countInFlight=true;return "acquired";}
   if(this.aggregateWaiters.length>=4)return "full";
   return new Promise<"acquired"|"full"|"timeout">(resolve=>{
     const grant=()=>{clearTimeout(timer);resolve("acquired");};
     const timer=setTimeout(()=>{const i=this.aggregateWaiters.indexOf(grant);if(i>=0)this.aggregateWaiters.splice(i,1);resolve("timeout");},20000);
     this.aggregateWaiters.push(grant);
   });
 }
 private releaseAggregate(){
   const next=this.aggregateWaiters.shift();
   if(next)next();else this.countInFlight=false;
 }
 private async authorized(header:string|null):Promise<Account|null>{
   const k=parseKey(header);if(!k)return null;const a=await this.state.storage.get<Account>("u:"+k.id);
   if(!a||!a.active||a.expires<=Date.now()||!equal(a.hash,await digest(k.secret))||await this.state.storage.get("disabled"))return null;return a;
 }
 private async audit(event:string,id:string){const now=Date.now();await this.state.storage.put("a:"+String(now).padStart(16,"0")+":"+randomHex(6),{event,id,at:now});}
 private async budget(id:string){
   const minute=Math.floor(Date.now()/60000);return this.state.storage.transaction(async tx=>{
     const k="rate:"+id;const r=await tx.get<{minute:number;n:number}>(k);const n=r?.minute===minute?r.n:0;
     if(n>=40)return false;await tx.put(k,{minute,n:n+1});return true;
   });
 }
 async fetch(req:Request):Promise<Response>{
   const path=new URL(req.url).pathname;
   try{
    if(path==="/admin/session/login"){
      if(!loginEnabled(this.env))return deny();
      const v=z.object({username:z.string().max(120),password:z.string().max(512)}).strict().parse(await req.json());
      const admitted=await this.state.storage.transaction(async tx=>{
        const minute=Math.floor(Date.now()/300000);const rate=await tx.get<{minute:number;n:number}>("admin:login-rate");const n=rate?.minute===minute?rate.n:0;
        if(n>=10)return false;await tx.put("admin:login-rate",{minute,n:n+1});return true;
      });
      if(!admitted)return json({error:"Too many attempts"},429);
      const actual=await digest(JSON.stringify([v.username,v.password]));const expected=await digest(JSON.stringify([this.env.MANAGED_ADMIN_USERNAME,this.env.MANAGED_ADMIN_PASSWORD]));
      if(!equal(actual,expected)){await this.audit("admin_login_denied","admin");return deny();}
      const token=randomHex(32);
      await this.state.storage.put("admin:session",{proof:await sessionProof(this.env,token),expires:Date.now()+SESSION_SECONDS*1000});
      await this.audit("admin_login","admin");return json({token});
    }
    if(path==="/admin/session/check"||path==="/admin/session/logout"){
      if(!loginEnabled(this.env))return deny();
      const v=z.object({token:z.string().regex(/^[a-f0-9]{64}$/)}).strict().parse(await req.json());
      const s=await this.state.storage.get<{proof:string;expires:number}>("admin:session");
      const proof=await sessionProof(this.env,v.token);
      if(!s||s.expires<=Date.now()||!equal(s.proof,proof))return deny();
      if(path.endsWith("/logout")){
        await this.state.storage.transaction(async tx=>{const current=await tx.get<{proof:string}>("admin:session");if(current?.proof===proof)await tx.delete("admin:session");});
        await this.audit("admin_logout","admin");
      }
      return json({ok:true});
    }
    if(path==="/admin/list"){const entries=await this.state.storage.list<Account>({prefix:"u:",limit:200});return json({users:[...entries.values()].map(accountView),disabled:!!await this.state.storage.get("disabled"),catalog});}
    if(path==="/admin/audit"){const entries=await this.state.storage.list({prefix:"a:",reverse:true,limit:100});return json([...entries.values()]);}
    if(path==="/admin/disable"){const v=z.object({disabled:z.boolean()}).strict().parse(await req.json());await this.state.storage.put("disabled",v.disabled);await this.audit(v.disabled?"shutdown":"resume","all");return json({ok:true});}
    if(path==="/admin/create"){
      const parsed=registration.safeParse(await req.json());
      if(!parsed.success){
        const fields=[...new Set(parsed.error.issues.map(i=>i.path[0]))];
        return json({error:fields.includes("credentials")?"ERP API key and API secret must each contain 8–128 letters, numbers, underscores or hyphens. Do not enter the ERP password or token prefix.":"Check the full name, ERP email, Claude email and key validity (1–365 days).",code:"invalid_registration"},400);
      }
      const v=parsed.data;
      let policy:ManagedPolicy;
      try{policy=validateManagedPolicy(v.policy);}catch{return json({error:"Invalid access policy. Select Inherit ERP permissions — read only, or enter valid restricted policy JSON.",code:"invalid_policy"},400);}
      if(await this.state.storage.get("email:"+v.erpUser.toLowerCase()))return json({error:"ERP user is already registered. Use the existing account in Managed accounts; rotate its key only if needed.",code:"duplicate_user"},409);
      const id=randomHex(16),secret=randomHex(32);
      let encrypted:string;
      try{encrypted=await seal(this.env.MANAGED_ENCRYPTION_KEY,id,v.credentials);}catch{return json({error:"Managed encryption is not configured correctly. Check MANAGED_ENCRYPTION_KEY in the deployed managed Worker's runtime secrets; it must decode from Base64 to 32 bytes. Do not replace an existing working key.",code:"encryption_unavailable"},503);}
      try{const base=new URL(this.env.ERP_ORIGIN);if(base.origin!=="https://erp.erchms.com"||base.href!==base.origin+"/")throw Error();}catch{return json({error:"ERP_ORIGIN is missing or incorrect. Set it to https://erp.erchms.com in the managed Worker.",code:"erp_origin_invalid"},503);}
      let identity:unknown;
      try{identity=(await erp(this.env,v.credentials,"/api/method/frappe.auth.get_logged_user")).message;}
      catch(e){
        if(e instanceof ErpHttpError&&(e.status===401||e.status===403))return json({error:"ERP rejected the API credentials (HTTP "+e.status+"). Verify that the API key and API secret belong to the selected enabled ERP user.",code:"erp_auth_rejected"},400);
        if(e instanceof ErpHttpError&&e.status>=300&&e.status<400)return json({error:"ERP returned an HTTP redirect ("+e.status+"). Redirect was refused to protect credentials. Check the ERP HTTPS endpoint and proxy or login redirects.",code:"erp_redirect"},502);
        if(e instanceof ErpHttpError)return json({error:"ERP verification failed (HTTP "+e.status+"). Check ERP availability or firewall rules.",code:"erp_http_error"},502);
        if(e instanceof ErpConnectionError){
          const messages={erp_timeout:"ERP verification timed out after 8 seconds.",erp_connection_failed:"The managed Worker could not establish the ERP HTTPS connection. Check ERP availability, DNS, TLS and firewall rules.",erp_response_invalid:"ERP did not return valid JSON. Check the ERP API endpoint and any proxy or login page.",erp_response_too_large:"ERP returned an unexpectedly large verification response.",erp_response_interrupted:"The ERP connection was interrupted while reading the response."};
          return json({error:messages[e.code],code:e.code},502);
        }
        return json({error:"ERP verification failed unexpectedly.",code:"erp_verification_failed"},502);
      }
      if(typeof identity!=="string"||identity==="Guest")return json({error:"ERP did not return an authenticated user. Check the selected user's API credentials.",code:"erp_identity_missing"},400);
      if(identity!==v.erpUser)return json({error:"ERP API credentials belong to a different user than the ERP email entered. Use the selected user's own API key and secret.",code:"erp_identity_mismatch"},400);
      const a:Account={id,name:v.name,erpUser:v.erpUser,claudeEmail:v.claudeEmail,policy,active:true,encrypted,hash:await digest(secret),expires:Date.now()+v.days*86400000,revision:1};
      let created:boolean;
      try{created=await this.state.storage.transaction(async tx=>{const key="email:"+v.erpUser.toLowerCase();if(await tx.get(key))return false;await tx.put("u:"+id,a);await tx.put(key,id);return true;});}catch{return json({error:"Managed storage failed. Check the Managed accounts list before retrying.",code:"storage_failed"},503);}
      if(!created)return json({error:"ERP user is already registered. Refresh Managed accounts.",code:"duplicate_user"},409);
      await this.audit("create",id);return json({user:accountView(a),apiKey:"erc_mcp_"+id+"."+secret});
    }
    if(path==="/admin/change"){
      const v=z.object({id:z.string().regex(/^[a-f0-9]{32}$/),action:z.enum(["suspend","resume","rotate","policy","credentials"]),policy:z.unknown().optional(),days:z.number().int().min(1).max(365).optional(),credentials:credential.optional()}).strict().parse(await req.json());
      const a=await this.state.storage.get<Account>("u:"+v.id);if(!a)return json({error:"Not found"},404);
      let apiKey:string|undefined;
      const revision=a.revision;
      if(v.action==="credentials"){if(!v.credentials)throw Error("Credentials required");await verifyUser(this.env,v.credentials,a.erpUser);a.encrypted=await seal(this.env.MANAGED_ENCRYPTION_KEY,a.id,v.credentials);}
      if(v.action==="policy")a.policy=validateManagedPolicy(v.policy);
      if(v.action==="suspend")a.active=false;
      if(v.action==="resume")a.active=true;
      if(v.action==="rotate"){if(!v.days)throw Error("Validity required");const s=randomHex(32);a.hash=await digest(s);a.expires=Date.now()+v.days*86400000;apiKey="erc_mcp_"+a.id+"."+s;}
      a.revision++;
      await this.state.storage.transaction(async tx=>{const current=await tx.get<Account>("u:"+a.id);if(current?.revision!==revision)throw Error("Concurrent change");await tx.put("u:"+a.id,a);});
      await this.audit(v.action,a.id);return json({user:accountView(a),...(apiKey?{apiKey}:{})});
    }
    const a=await this.authorized(req.headers.get("Authorization"));if(!a)return deny();
    if(path==="/auth")return json({ok:true});
    if(path==="/capabilities")return json({readOnly:true,policy:isInherited(a.policy)?a.policy:a.policy.map(r=>({...r,territories:r.territories.map(t=>sensitiveValue(t)?"[REDACTED]":t)})),privacy_policy:privacyPolicyId,privacy_enforced:true,limits:{max_rows:isInherited(a.policy)?100:1,default_rows:isInherited(a.policy)?25:1,reads_per_minute:40,global_concurrency:4,aggregate_concurrency:1,aggregate_queue:true,aggregate_queue_capacity:4,metadata_max_bytes:2097152,metadata_timeout_seconds:15,record_max_bytes:150000,date_range_days:RECORD_RANGE_DAYS,summary_date_range_years:isInherited(a.policy)?SUMMARY_RANGE_YEARS:0,summary_max_groups:isInherited(a.policy)?SUMMARY_MAX_GROUPS:0,series_max_buckets:isInherited(a.policy)?SERIES_MAX_BUCKETS:0,distinct_metrics:isInherited(a.policy),dynamic_profile_enabled:true,summary_long_range_requires_index:true,summary_unindexed_chunk_days:RECORD_RANGE_DAYS,summary_auto_partitions:AUTO_PARTITION_MAX,summary_all_time:false,universal_query:isInherited(a.policy),universal_max_joins:2,universal_intermediate_groups:500,universal_unindexed_table_max:UNINDEXED_TABLE_MAX},query_policy:QUERY_POLICY,analytics_workflow:isInherited(a.policy)?ANALYTICS_INSTRUCTIONS:null,preferred_analytics_tool:isInherited(a.policy)?"erp_managed_universal_read":null,scope:isInherited(a.policy)?"Inherit current ERP account read permissions for ordinary listable DocTypes, with protected DocTypes/fields excluded and bounded queries.":"Only explicitly approved fields and exact named camp records; no patient, HR, accounts, writes or arbitrary queries"});
    if(!["/read","/inherited/read","/inherited/schema","/inherited/count","/inherited/aggregate","/inherited/query-plan","/inherited/universal","/inherited/series"].includes(path))return json({error:"Not found"},404);
    const aggregatePath=["/inherited/count","/inherited/aggregate","/inherited/query-plan","/inherited/universal","/inherited/series"].includes(path);
    if(!aggregatePath&&this.readInFlight>=4)return json({error:"Managed concurrency limit reached. Run fewer simultaneous calls and retry.",code:"concurrency_limit",retry_after_seconds:3},429);
    const requestId=randomHex(8),started=Date.now(),tracker:ErpTracker={retries:0,deadline:started+QUERY_BUDGET_MS};
    let readAcquired=false,aggregateAcquired=false;
    if(!aggregatePath){this.readInFlight++;readAcquired=true;}
    try{
      if(!await this.budget(a.id))return json({error:"Managed per-user rate limit reached (40 reads per minute). Wait before retrying.",code:"user_rate_limit",retry_after_seconds:60-Math.floor(Date.now()/1000)%60,request_id:requestId},429);
      if(aggregatePath){
        const slot=await this.acquireAggregate();
        if(slot==="full")return json({error:"Managed concurrency limit reached. Run fewer simultaneous calls and retry.",code:"concurrency_limit",retry_after_seconds:3,complete:false,request_id:requestId},429);
        if(slot==="timeout")return json({error:"Aggregate queue wait expired. Retry shortly; no aggregate was executed.",code:"aggregate_queue_timeout",retry_after_seconds:3,complete:false,request_id:requestId},429);
        aggregateAcquired=true;
        const current=await this.authorized(req.headers.get("Authorization"));
        if(!current||current.revision!==a.revision)return deny();
      }
      if(path!=="/read"){
        if(!isInherited(a.policy))throw Error("Inherited permission mode not enabled");
        const creds=credential.parse(await open(this.env.MANAGED_ENCRYPTION_KEY,a.id,a.encrypted));
        await verifyUser(this.env,creds,a.erpUser,tracker);
        let result:Record<string,unknown>;
        if(path==="/inherited/query-plan"||path==="/inherited/universal"){
          const v=universalInput.parse(await req.json());
          const prepared=await prepareUniversal(this.env,creds,v,true,tracker);
          const assertActive=async()=>{const current=await this.authorized(req.headers.get("Authorization"));if(!current||current.revision!==a.revision)throw Error("Access changed");};
          await assertActive();
          result=path==="/inherited/query-plan"?{...prepared.plan,execution_required:"erp_managed_universal_read",note:"Preview only; execution always creates a fresh plan."}:await executePlannedUniversal(this.env,creds,v,prepared,assertActive,started,tracker);
        }else if(path==="/inherited/series"){
          const v=seriesInput.parse(await req.json());
          const {date_grain,...input}=v;
          const base={...input,joins:[]};
          const prepared=await prepareUniversal(this.env,creds,base,false,tracker);
          const ranges=periods(v.date_from,v.date_to_exclusive,date_grain);
          const assertActive=async()=>{const current=await this.authorized(req.headers.get("Authorization"));if(!current||current.revision!==a.revision)throw Error("Access changed");};
          const buckets=[];
          let groupCount=0;
          for(const range of ranges){
            const request={...base,date_from:range.from,date_to_exclusive:range.to};
            const scoped={...prepared,filters:prepared.filters.map((f,i)=>i===0?[f[0],">=",range.from]:i===1?[f[0],"<",range.to]:f),plan:{...prepared.plan,date_from:range.from,date_to_exclusive:range.to}};
            const bucket=await executeUniversal(this.env,creds,request,scoped,assertActive,started,tracker);
            groupCount+=bucket.group_count;
            if(groupCount>SUMMARY_MAX_GROUPS)throw Error("Aggregate result invalid or too many groups");
            buckets.push({date_from:range.from,date_to_exclusive:range.to,groups:bucket.groups});
          }
          result={doctype:v.doctype,metric:v.metric,date_field:v.date_field??"creation",date_grain,date_from:v.date_from,date_to_exclusive:v.date_to_exclusive,group_by:v.group_by??null,sum_field:v.sum_field??null,distinct_field:v.distinct_field??null,buckets,group_count:groupCount,partition_stats:{partition_count:ranges.length,completed_partitions:ranges.length,date_grain},complete:true,readOnly:true,permission_enforced_by:"ERPNext",privacy_policy:privacyPolicyId,consistency:"Live independent period totals, not a snapshot. Never sum distinct counts across periods."};
        }else if(path==="/inherited/schema"){
          const v=schemaInput.parse(await req.json());const {fields,filterable,analytics,links}=await inheritedMetadata(this.env,creds,v.doctype,tracker);
          result={doctype:v.doctype,business_links:links,fields,filterable_fields:filterable,date_fields:analytics.dates,sum_fields:analytics.sums,group_fields:analytics.groups,distinct_fields:["name",...analytics.groups],readOnly:true,privacy_policy:privacyPolicyId,note:"Actual ERP permissions remain enforced; protected fields and identity links are excluded and sensitive values redacted."};
        }else if(path==="/inherited/count"){
          const v=countInput.parse(await req.json());
          const {fields,filterable,analytics}=await inheritedMetadata(this.env,creds,v.doctype,tracker);const dates=countDateFilters(v,analytics.dates);
          const q=planInherited({doctype:v.doctype,fields:["name"],equals:v.equals},fields,filterable);
          await checkLongSummaryIndex(this.env,creds,q.doctype,v,tracker);
          // Count only, using the user's permission-aware REST API. The ERP
          // primary key is used internally; no record identifiers are returned.
          const r=await erp(this.env,creds,"/api/resource/"+encodeURIComponent(v.doctype),{fields:'["count(name) as total"]',filters:JSON.stringify([...dates,...q.filters]),limit_page_length:"1",limit_start:"0",order_by:""},150000,"record_count",8000,tracker);
          const value=r?.data?.[0]?.total;
          const total=typeof value==="number"?value:typeof value==="string"&&/^\d+$/.test(value)?Number(value):NaN;
          if(!Array.isArray(r.data)||r.data.length!==1||!Number.isSafeInteger(total)||total<0)throw Error("Invalid ERP count result");
          result={doctype:v.doctype,total,all_time:v.all_time,date_field:v.all_time?null:v.date_field??"creation",date_from:v.date_from??null,date_to_exclusive:v.date_to_exclusive??null,readOnly:true,permission_enforced_by:"ERPNext",privacy_policy:privacyPolicyId};
        }else if(path==="/inherited/aggregate"){
          const v=aggregateInput.parse(await req.json());
          if(v.metric==="count_distinct"){
            const input={...v,joins:[]};
            const prepared=await prepareUniversal(this.env,creds,input,true,tracker);
            const assertActive=async()=>{const current=await this.authorized(req.headers.get("Authorization"));if(!current||current.revision!==a.revision)throw Error("Access changed");};
            result=await executeUniversal(this.env,creds,input,prepared,assertActive,started,tracker);
          }else{
          const {fields,filterable,analytics}=await inheritedMetadata(this.env,creds,v.doctype,tracker);
          const q=planInherited({doctype:v.doctype,fields:["name"],equals:v.equals},fields,filterable);
          const dates=dateFilters(v,analytics.dates,true,true);
          validDistinct(v,analytics.groups);
          if(v.metric==="sum"&&(!v.sum_field||!analytics.sums.includes(v.sum_field))||v.metric==="count"&&v.sum_field||v.group_by&&!analytics.groups.includes(v.group_by))throw Error("Metric or grouping field is not approved");
          await checkLongSummaryIndex(this.env,creds,q.doctype,v,tracker);
          const expression=aggregateExpression(v);
          const params:Record<string,string>={doctype:q.doctype,fields:JSON.stringify([...(v.group_by?[v.group_by]:[]),expression]),filters:JSON.stringify([...dates,...q.filters]),limit_page_length:v.group_by?String(SUMMARY_MAX_GROUPS+1):"1",limit_start:"0",order_by:v.group_by?v.group_by+" asc":""};
          if(v.group_by)params.group_by=v.group_by;
          // Frappe client.get_list uses the authenticated user's permissions.
          const r=await erp(this.env,creds,"/api/method/frappe.client.get_list",params,150000,"aggregate",8000,tracker);
          const rows=r?.message;
          if(!Array.isArray(rows)||rows.length>(v.group_by?SUMMARY_MAX_GROUPS:1)||(!v.group_by&&rows.length!==1))throw Error("Aggregate result invalid or too many groups");
          const groups=rows.map((row:any)=>{
            const raw=row?.total;const total=raw===null&&v.metric==="sum"?0:typeof raw==="number"?raw:typeof raw==="string"&&/^-?\d+(?:\.\d+)?$/.test(raw)?Number(raw):NaN;
            if(!Number.isFinite(total)||v.metric!=="sum"&&(!Number.isSafeInteger(total)||total<0))throw Error("Invalid aggregate value");
            if(v.group_by&&!Object.hasOwn(row,v.group_by))throw Error("ERP omitted group field");
            const projected=v.group_by?projectPrivateRecord(q.doctype,[v.group_by],row):{};
            if(v.group_by&&(!Object.hasOwn(projected,v.group_by)||projected[v.group_by]==="[REDACTED]"))throw Error("Aggregate group is protected or invalid");
            return {...projected,total};
          });
          result={doctype:q.doctype,metric:v.metric,sum_field:v.sum_field??null,distinct_field:v.distinct_field??null,group_by:v.group_by??null,date_field:v.date_field??"creation",date_from:v.date_from,date_to_exclusive:v.date_to_exclusive,groups,group_count:groups.length,complete:true,readOnly:true,permission_enforced_by:"ERPNext",privacy_policy:privacyPolicyId};
          }
        }else{
          const v=inheritedInput.parse(await req.json());
          if(v.name&&!safeAgentName(v.doctype,v.name)||v.after_name&&!safeAgentName(v.doctype,v.after_name)||v.cursor&&(v.after_name||v.name))throw Error("Sensitive identifier or conflicting cursor");
          let after_name=v.after_name;
          const cursorScope=await digest(JSON.stringify([v.doctype,v.equals,v.date_field??null,v.date_from??null,v.date_to_exclusive??null]));
          if(v.cursor){
            const c=await open(this.env.MANAGED_ENCRYPTION_KEY,"cursor:"+a.id,v.cursor);
            if(!c||c.doctype!==v.doctype||c.revision!==a.revision||c.scope!==cursorScope||c.expires<=Date.now()||typeof c.after_name!=="string")throw Error("Invalid cursor");
            after_name=c.after_name;
          }
          const {fields,filterable,analytics}=await inheritedMetadata(this.env,creds,v.doctype,tracker);
          const q=planInherited({...v,after_name},fields,filterable);const dates=dateFilters(v,analytics.dates);
          const r=await erp(this.env,creds,"/api/resource/"+encodeURIComponent(q.doctype),{fields:JSON.stringify(q.fetchFields),filters:JSON.stringify([...dates,...q.filters]),limit_page_length:String(q.limit),limit_start:"0",order_by:"name asc"},150000,"record_list",8000,tracker);
          if(!Array.isArray(r.data)||r.data.length>q.limit||r.data.some((row:any)=>!row||typeof row.name!=="string"||(v.name&&row.name!==v.name)))throw Error("Invalid ERP response");
          const records=r.data.map((row:Record<string,unknown>)=>projectPrivateRecord(q.doctype,q.fields,row));
          const last=!v.name&&records.length===q.limit?r.data.at(-1)?.name:null;
          const next_cursor=typeof last==="string"?await seal(this.env.MANAGED_ENCRYPTION_KEY,"cursor:"+a.id,{doctype:q.doctype,revision:a.revision,scope:cursorScope,expires:Date.now()+900000,after_name:last}):null;
          result={doctype:q.doctype,records,count_returned:records.length,next_cursor,readOnly:true,permission_enforced_by:"ERPNext",privacy_policy:privacyPolicyId,scope:"Current ERP user permissions; protected fields excluded and sensitive values redacted"};
        }
        const current=await this.authorized(req.headers.get("Authorization"));if(!current||current.revision!==a.revision)throw Error("Access changed");
        await this.audit("inherited_read_allowed",a.id);
        await this.state.storage.transaction(async tx=>{const current=await tx.get<Account>("u:"+a.id);if(current?.revision===a.revision){current.lastUsed=Date.now();await tx.put("u:"+a.id,current);}});
        const final=await this.authorized(req.headers.get("Authorization"));if(!final||final.revision!==a.revision)throw Error("Access changed");
        return json({...result,request_id:requestId,execution_time_ms:Date.now()-started,retry_count:tracker.retries});
      }
      if(isInherited(a.policy))throw Error("Use generic read-only tools for inherited mode");
      const v=toolInput.parse(await req.json());const q=plan(a.policy,v.doctype,v.fields,v.name);
      const creds=credential.parse(await open(this.env.MANAGED_ENCRYPTION_KEY,a.id,a.encrypted));
      await verifyUser(this.env,creds,a.erpUser,tracker);
      const rule=a.policy.find(p=>p.doctype===v.doctype)!;
      const fetchFields=[...new Set([...q.fields,"name",...(!rule.allTerritories?["territory"]:[])])];
      const r=await erp(this.env,creds,"/api/resource/"+encodeURIComponent(v.doctype),{fields:JSON.stringify(fetchFields),filters:JSON.stringify(q.filters),limit_page_length:"1",limit_start:"0"},150000,"erp_request",8000,tracker);
      if(!Array.isArray(r.data)||r.data.length>1||r.data.some((row:any)=>!row||row.name!==v.name||(!rule.allTerritories&&!rule.territories.includes(row.territory))))throw Error("Invalid or out-of-scope ERP response");
      const updated=await this.authorized(req.headers.get("Authorization"));
      if(!updated||updated.revision!==a.revision)throw Error("Access changed");
      // Explicit response projection; never return upstream error/body or extra fields.
      const records=r.data.map((row:Record<string,unknown>)=>projectPrivateRecord(v.doctype,q.fields,row));
      await this.audit("read_allowed",a.id);
      await this.state.storage.transaction(async tx=>{const current=await tx.get<Account>("u:"+a.id);if(current?.revision===a.revision){current.lastUsed=Date.now();await tx.put("u:"+a.id,current);}});
      const final=await this.authorized(req.headers.get("Authorization"));if(!final||final.revision!==a.revision)throw Error("Access changed");
      return json({doctype:v.doctype,records,scope:a.policy.find(p=>p.doctype===v.doctype)?.allTerritories?"All approved ERP-visible territories":"Restricted territories",readOnly:true,request_id:requestId,execution_time_ms:Date.now()-started,retry_count:tracker.retries});
    }catch(e){
      await this.audit("read_denied",a.id);
      if(e instanceof ManagedQueryRecovery){
        const current=await this.authorized(req.headers.get("Authorization"));
        if(!current||current.revision!==a.revision)return deny();
        return json(e.payload,403);
      }
      if((e instanceof ErpHttpError||e instanceof ErpConnectionError)&&e.stage==="summary_index_profile")return json({error:"ERP could not verify an eligible index for the long summary. Use non-overlapping date windows of at most 31 days, one aggregate at a time; combine only complete additive counts or sums. Never bypass actual ERP data permission errors.",code:"summary_index_unavailable",max_chunk_days:RECORD_RANGE_DAYS},403);
      if(e instanceof ErpHttpError)return json({error:e.status===401||e.status===403?"ERP rejected the current user's request. Check their actual ERP permissions.":"ERP request failed (HTTP "+e.status+").",code:"erp_http_error",stage:e.stage,erp_status:e.status},e.status===401||e.status===403?403:502);
      if(e instanceof ErpConnectionError)return json({error:e.code==="erp_response_too_large"?(e.stage==="doctype_metadata"?"ERP DocType metadata exceeds the 2 MiB limit.":"ERP record response exceeds 150 KB. Retry with fewer fields or rows."):"ERP connection or response failed.",code:e.code,stage:e.stage},502);
      if(e instanceof z.ZodError)return json({error:"Invalid tool arguments. Refresh connector tools and check the required fields and limits.",code:"invalid_tool_input"},400);
      const known:Record<string,string>={"Too many time buckets":"Use at most 12 calendar buckets per request; partition longer trends into disjoint bounded requests.","Distinct metric field is not approved":"Use distinct_fields from erp_describe_doctype; protected identity fields are not generic distinct dimensions.","Distinct joins not supported":"Distinct counts cannot be added across joined groups; request a reviewed metric endpoint.","Fields not approved by metadata":"Requested fields are unavailable or protected. Use erp_describe_doctype.","Invalid equality filter":"Filter field or value is not allowed. Use filterable_fields from erp_describe_doctype.","Protected or invalid DocType":"DocType is invalid or blocked by the mandatory security/privacy policy.","Unsupported or inaccessible DocType metadata":"DocType metadata is unavailable or unsupported (e.g. child or Single DocType).","Date range requires an approved date field and both dates":"Select a date_fields entry and supply both dates.","Date range must be 1 to 31 days":"Individual records must use a 1–31 day date range, with exclusive end date.","Summary date range must be within 3 years":"Summaries require a valid date range of up to 3 calendar years, with exclusive end date.","All-time summaries are not supported":"Provide a bounded summary date range of up to 3 calendar years (all_time is no longer supported).","Long summary requires an eligible date index":"For summaries longer than 31 days, use an indexed date field and any required leading equality filters, or split the request into non-overlapping windows of at most 31 days; combine only complete additive aggregate results.","Metric or grouping field is not approved":"Choose a sum_fields/group_fields entry advertised by erp_describe_doctype.","Invalid cursor":"Cursor expired or invalid for this account or query. Begin a new page sequence.","Aggregate result invalid or too many groups":"Aggregate result is invalid or exceeds 500 groups. Narrow the range or filters. No partial total was returned.","Aggregate group is protected or invalid":"ERP returned a protected group value; use a different approved grouping."};
      if(e instanceof Error){
        const queryErrors:Record<string,string>={"Unapproved or cyclic business link":"Choose a metadata-confirmed business_links relationship, up to two non-cyclic hops.","Managed query profile unavailable":"Live ERP table profile is unavailable; no aggregate was executed.","Managed query requires an eligible index or smaller indexed scope":"Use an eligible indexed date field, or non-overlapping windows of at most 31 days when the estimated table has at most 100000 rows.","Managed query join incomplete":"A linked record was missing, invalid, or not readable by this ERP user. No partial result returned.","Managed query time budget exceeded":"Query exceeded its time budget. Narrow the scope; no partial result returned."};
        if(Object.hasOwn(queryErrors,e.message)){
          const retryable=["Managed query requires an eligible index or smaller indexed scope","Managed query time budget exceeded"].includes(e.message);
          return json({error:queryErrors[e.message],code:"managed_query_rejected",retryable,complete:false,next_action:retryable?"narrow_scope_or_split_complete_disjoint_windows":"stop_and_explain",max_retries:retryable?2:0,guidance:RECOVERY_RULE+" For permitted disjoint windows preserve the full requested period and combine complete additive results only."},403);
        }
      }
      const detail=e instanceof Error&&Object.hasOwn(known,e.message)?known[e.message]:null;
      if(e instanceof Error&&e.message==="Long summary requires an eligible date index")return json({error:detail,code:"summary_index_required",max_chunk_days:RECORD_RANGE_DAYS},403);
      return json({error:detail??"Read rejected by managed policy or unsupported fields. Use erp_describe_doctype to check readable, filterable and analytics fields.",code:"managed_policy_or_input"},403);
    }finally{if(readAcquired)this.readInFlight--;if(aggregateAcquired)this.releaseAggregate();}
   }catch{return json({error:"Request rejected. Check configuration, credentials and policy."},400);}
 }
}
const TOOLS=["erp_connection_status","erp_capabilities","erp_read_camp_record","erp_describe_doctype","erp_list_records","erp_count_records","erp_aggregate_records","erp_managed_query_plan","erp_managed_universal_read","erp_managed_time_series"];
export default {
 async fetch(req:Request,env:Env):Promise<Response>{
  try{
   const url=new URL(req.url),path=url.pathname;
   if(!env.MANAGED_PUBLIC_ORIGIN||url.origin!==env.MANAGED_PUBLIC_ORIGIN)return json({error:"Unknown origin"},404);
   const stub=env.MANAGED_STORE.get(env.MANAGED_STORE.idFromName("managed-v1"));
   const internal=(p:string,method="GET",body?:unknown)=>stub.fetch("https://internal"+p,{method,headers:{"Content-Type":"application/json",Authorization:req.headers.get("Authorization")||""},...(body===undefined?{}:{body:JSON.stringify(body)})});
   if(path==="/managed/health")return json({status:"ok",build:"managed-key-v6-rectified",read_only:true,tools:TOOLS,v7_enabled:false,admin_auth_mode:env.MANAGED_ADMIN_AUTH_MODE==="password"?"password":!env.MANAGED_ADMIN_AUTH_MODE||env.MANAGED_ADMIN_AUTH_MODE==="access"?"access":"invalid",admin_login_ready:loginEnabled(env),admin_login_issue:adminLoginIssue(env)});
   // Root applies only to this separately deployed managed Worker.
   if((path==="/"||path==="/managed")&&req.method==="GET")return adminRedirect("/managed/admin");
   if(path==="/managed/admin"||path.startsWith("/managed/admin/")){
     const mode=env.MANAGED_ADMIN_AUTH_MODE||"access";
     if(mode==="password"){
       if(!loginEnabled(env))return json({error:"Administrator login is not configured"},503);
       if(path==="/managed/admin/login"&&req.method==="GET")return adminHtml(loginPage());
       if(path==="/managed/admin/login"&&req.method==="POST"){
         if(req.headers.get("Origin")!==url.origin||!req.headers.get("Content-Type")?.startsWith("application/x-www-form-urlencoded"))return deny();
         const raw=await req.text();if(raw.length>4096)return json({error:"Request too large"},413);
         const form=new URLSearchParams(raw);
         const result=await internal("/admin/session/login","POST",{username:form.get("username")||"",password:form.get("password")||""});
         if(!result.ok)return adminHtml(loginPage(result.status===429?"Too many login attempts. Try again in five minutes.":"Invalid username or password."),result.status===429?429:401);
         const {token}=await result.json() as {token:string};
         if(!/^[a-f0-9]{64}$/.test(token))return deny();
         return adminRedirect("/managed/admin",sessionCookie(token));
       }
       const token=sessionToken(req);
       if(path==="/managed/admin/logout"&&req.method==="POST"){
         if(req.headers.get("Origin")!==url.origin)return deny();
         if(token)await internal("/admin/session/logout","POST",{token});
         return adminRedirect("/managed/admin/login",sessionCookie("",0));
       }
       const auth=token?await internal("/admin/session/check","POST",{token}):null;
       if(!auth?.ok)return path==="/managed/admin"&&req.method==="GET"?adminRedirect("/managed/admin/login"):deny();
     }else if(mode!=="access"||!await adminIdentity(req,env.ADMIN_ACCESS_ISSUER,env.ADMIN_ACCESS_AUDIENCE,env.ADMIN_EMAIL))return deny();
     if(path==="/managed/admin"&&req.method==="GET")return adminHtml(adminPage.replace("<!--ADMIN_LOGOUT-->",mode==="password"?'<form action="/managed/admin/logout" method="post"><button type="submit">Sign out</button></form>':""));
     const sub=path.slice("/managed".length);
     if(req.method==="GET"&&["/admin/list","/admin/audit"].includes(sub))return internal(sub);
     if(req.method==="POST"&&["/admin/create","/admin/change","/admin/disable"].includes(sub)&&req.headers.get("Origin")===url.origin&&req.headers.get("Content-Type")?.startsWith("application/json")){
       const raw=await req.text();if(raw.length>24000)return json({error:"Request too large"},413);
       return internal(sub,"POST",JSON.parse(raw));
     }
     return json({error:"Not found"},404);
   }
   if(path!=="/managed/mcp")return json({error:"Not found"},404);
   const auth=await internal("/auth");if(!auth.ok)return deny();
   const handler=createMcpHandler(()=>{
      const s=new McpServer({name:"erc-managed-readonly",version:"1.0.0"},{instructions:ANALYTICS_INSTRUCTIONS});
      const metadata={readOnlyHint:true,destructiveHint:false,openWorldHint:false};
      s.registerTool(TOOLS[0],{description:"Managed connection status",inputSchema:z.object({}),annotations:metadata},async()=>out({authenticated:true,readOnly:true}));
      s.registerTool(TOOLS[1],{description:"Approved data coverage, query policy and preferred analytics tool. For MIS counts, sums and joins use erp_managed_universal_read; it automatically plans and validates each execution.",inputSchema:z.object({}),annotations:metadata},async()=>{const r=await internal("/capabilities");return {...out(await r.json()),isError:!r.ok};});
      s.registerTool(TOOLS[2],{description:"Read an exact named Camp or Pre Camp record, within approved fields and assigned territory. No arbitrary SQL, listing or writes.",inputSchema:toolInput,annotations:metadata},async(v)=>{const r=await internal("/read","POST",v);return {...out(await r.json()),isError:!r.ok};});
      s.registerTool(TOOLS[3],{description:"Inherited ERP permission mode only: discover safe scalar fields, approved business_links, date_fields, sum_fields, group_fields and distinct_fields for a readable ordinary DocType. No credentials, raw metadata or scripts.",inputSchema:schemaInput,annotations:metadata},async(v)=>{const r=await internal("/inherited/schema","POST",v);return {...out(await r.json()),isError:!r.ok};});
      s.registerTool(TOOLS[4],{description:"Inherited mode only: read any ordinary ERP-permitted DocType using the user's own ERP credentials. Select explicit safe fields, optionally exact approved record name, opaque next_cursor as cursor, optional 1–31 day date range, or up to four safe equality filters; at most 100 rows (default 25, 150 KB response cap). Use the exact ERP DocType name, e.g. Camp Event Details. Contact, bank, government ID, and patient identity fields are blocked; other detected sensitive values masked. No SQL, write methods or linked child tables. For analytics prefer erp_managed_universal_read (mandatory automatic query planning); existing count and aggregate tools remain available.",inputSchema:portableInput(inheritedInput),annotations:metadata},async(v)=>{const r=await internal("/inherited/read","POST",v);return {...out(await r.json()),isError:!r.ok};});
      s.registerTool(TOOLS[5],{description:"Inherited mode only: permission-aware count of ERP records with no identifiers returned. Provide an approved date field and a bounded date range of up to 3 calendar years, with exclusive end date and optional approved equality filters. Ranges over 31 days require an eligible date index. If unavailable, use disjoint windows of at most 31 days, sequentially; sum complete counts only when each record belongs to exactly one window. Overall requested span must not exceed 3 years. all_time is no longer supported. No row data, arbitrary SQL, or writes.",inputSchema:portableInput(countInput),annotations:metadata},async(v)=>{const r=await internal("/inherited/count","POST",v);return {...out(await r.json()),isError:!r.ok};});
      s.registerTool(TOOLS[6],{description:"Server-side permission-aware COUNT, SUM or COUNT_DISTINCT of approved distinct_fields (never add distinct counts across periods), optionally GROUP BY one approved business dimension, over up to 3 calendar years with a maximum of 500 summary groups. Ranges over 31 days require an eligible date index. If unavailable, use disjoint windows of at most 31 days sequentially; merge complete additive totals by group, not raw records. Keep overall span within 3 years and final groups at most 500; report any missing or failed chunk, never claim a partial total is complete. More than 500 groups per request is rejected, never truncated. Use this instead of fetching raw record pages for MIS. Use erp_describe_doctype to discover date_fields, sum_fields and group_fields. No identifiers returned as groups, arbitrary SQL, joins, or writes. For Sales Invoice revenue use posting_date, base_grand_total and submitted docstatus=1 when consistent with the approved metric. For Clinical Procedure use a verified booking_date or end_date according to the actual surgery metric; use docstatus=1 for submitted records if appropriate. Do not equate procedure record count with completed surgery count without verifying the business rules.",inputSchema:portableInput(aggregateInput),annotations:metadata},async(v)=>{const r=await internal("/inherited/aggregate","POST",v);return {...out(await r.json()),isError:!r.ok};});
      s.registerTool(TOOLS[7],{description:"Optional read-only preview for complex managed analytics. Validates live ERP permissions, metadata, date bounds, business links and index eligibility without executing the aggregate. Use erp_describe_doctype first. Execution never trusts this preview; it rebuilds the plan automatically.",inputSchema:portableInput(universalInput),annotations:metadata},async(v)=>{const r=await internal("/inherited/query-plan","POST",v);return {...out(await r.json()),isError:!r.ok};});
      s.registerTool(TOOLS[8],{description:"PREFERRED for managed MIS analytics: COUNT, SUM or COUNT_DISTINCT of approved non-identity dimensions and optional GROUP BY. COUNT_DISTINCT requires distinct_field and no joins; never add distinct counts across periods. Automatically creates and validates a fresh mandatory query plan before execution, using the current ERP user's permissions and mandatory privacy policy. Discover exact field names with erp_describe_doctype. Use joins only for metadata-confirmed business_links, up to two many-to-one hops (three DocTypes); group_by refers to the last DocType, metric and date/filter fields to the source. No arbitrary SQL, console, identity joins, child tables or writes. Up to 3 years indexed; for small unindexed tables use automatic disjoint 31-day partitions (up to 4 for COUNT/SUM without joins) or the exact date_windows returned by the planner; max 500 groups including intermediate groups; narrow failed queries, never present partial results. For multi-window additive summaries combine only complete disjoint windows. For surgery or revenue match the approved MIS business rules; record COUNT and invoice SUM are not automatically official MIS measures. Prefer this tool instead of fetching raw records or using browser fallback. If an error includes retryable:true, follow next_action: discover the approved schema and correct only equivalent fields or use permitted disjoint date windows. Retry a corrected request at most twice; never retry unchanged, substitute a different business metric, drop filters or bypass a policy denial. If retryable:false, stop and explain the blocked request.",inputSchema:portableInput(universalInput),annotations:metadata},async(v)=>{const r=await internal("/inherited/universal","POST",v);return {...out(await r.json()),isError:!r.ok};});
      s.registerTool(TOOLS[9],{description:"Calendar-bucket MIS time series for any ordinary permitted ERP DocType including Camp Event Details and Sales Order. Specify date_grain day, week (Monday start), month, quarter or year, exact approved date_field, exclusive end, count/sum/count_distinct and optional approved business group. Up to 12 clipped calendar buckets per request, 500 groups total, 3 years indexed. For longer trends use disjoint requests; never sum distinct counts across periods. No raw rows or writes.",inputSchema:portableInput(seriesInput),annotations:metadata},async(v)=>{const r=await internal("/inherited/series","POST",v);return {...out(await r.json()),isError:!r.ok};});
      return s;
   });
   return handler.fetch(req);
  }catch{return json({error:"Managed service unavailable"},503);}
 }
} satisfies ExportedHandler<Env>;

