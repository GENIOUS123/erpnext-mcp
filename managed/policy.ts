// Initial pilot deliberately excludes clinical, patient, HR and credential data.
export const catalog = {
  Camp: ["name","creation","modified","territory"],
  "Pre Camp": ["name","creation","modified","territory","status"]
} as const;
export type DocType = keyof typeof catalog;
export type Rule = {doctype:DocType;fields:string[];territories:string[];allTerritories:boolean};
export type Policy = Rule[];
export function validatePolicy(input:unknown):Policy {
  if(!Array.isArray(input)||input.length>Object.keys(catalog).length) throw Error("Invalid policy");
  const used=new Set<string>();
  return input.map(r=>{
    if(!r||!Object.hasOwn(catalog,r.doctype)||used.has(r.doctype))throw Error("Invalid DocType");
    used.add(r.doctype);
    const fields=catalog[r.doctype as DocType] as readonly string[];
    if(!Array.isArray(r.fields)||!r.fields.length||r.fields.some((f:unknown)=>typeof f!=="string"||!fields.includes(f)))throw Error("Invalid fields");
    if(typeof r.allTerritories!=="boolean"||!Array.isArray(r.territories)||r.territories.length>50||
       r.territories.some((v:unknown)=>typeof v!=="string"||!v.trim()||v.length>100)||
       (r.allTerritories?r.territories.length!==0:r.territories.length===0))throw Error("Explicit territory scope required");
    return {doctype:r.doctype,fields:[...new Set<string>(r.fields)],territories:[...new Set<string>(r.territories)],allTerritories:r.allTerritories};
  });
}
export function plan(policy:Policy,doctype:string,fields:string[],name:string) {
  const rule=policy.find(r=>r.doctype===doctype);
  if(!rule||!fields.length||fields.some(f=>!rule.fields.includes(f)))throw Error("Read not permitted");
  if(!rule.fields.includes("name")||!name||sensitiveValue(name)||name.length>140||/[\u0000-\u001f]/.test(name))throw Error("Exact permitted record name required");
  const filters:unknown[][]=[["name","=",name]];
  if(!rule.allTerritories)filters.push(["territory","in",rule.territories]);
  return {fields:[...new Set(fields)],filters};
}

// Inherited access is explicit and never implied by an empty or legacy policy.
export type InheritedPolicy = {mode:"inherit_erp"};
export type ManagedPolicy = Policy | InheritedPolicy;
export function isInherited(p:ManagedPolicy):p is InheritedPolicy {
  return !Array.isArray(p)&&p?.mode==="inherit_erp";
}
export function validateManagedPolicy(value:unknown):ManagedPolicy {
  if(value&&typeof value==="object"&&!Array.isArray(value)&&
      Object.keys(value).length===1&&(value as any).mode==="inherit_erp")return {mode:"inherit_erp"};
  return validatePolicy(value);
}
// Mandatory privacy policy is independent of the account's ERP role and scope.
const privateDocType=/(?:^|\s)(?:bank account|bank account detail|payment card|credit card|debit card|contact|address|identity document|aadhaar|aadhar|adhar|kyc)(?:$|\s)/i;
const identityDocType=/^(?:Patient|Employee|User|Lead|Customer|Supplier|Healthcare Practitioner|Person|Contact|Address|Student|Applicant|Job Applicant|Sales Partner|Guardian|Member|Donor)$/i;
export const privacyPolicyId="managed-patient-identity-exception-v2";
export const REDACTED="[REDACTED]";
export function privateRecordName(doctype:string):boolean{return !/^Patient$/i.test(doctype)&&identityDocType.test(doctype);}
const privateFieldPattern=/(?:phone|mobile|mobileno|mobno|telephone|whatsapp|contact|email|e_mail|fax|address|postal|pincode|zip_code|aadhaar|aadhar|adhar|uidai|national_?id|tax_?id|identity_?number|passport|voter_?id|driving_?licen[cs]e|social_?security|bank|account_?no|account_?number|acc_?no|a_?c_?no|routing_?number|iban|swift|ifsc|micr|upi|virtual_?payment|vpa|(?:credit|debit)_?card|card_?(?:number|no|holder|expiry|expiration)|cvv|cvc|birth|date_?of_?birth|first_?name|middle_?name|last_?name|full_?name|given_?name|surname|(?:patient|employee|customer|supplier|practitioner|person|user|lead|guardian|father|mother|spouse|beneficiary|nominee|holder)_?name|personal_?id|(?:patient|employee|person|user|lead|customer|supplier)_?(?:id|number|no)|medical_?record_?(?:id|no|number)|mrd_?(?:id|no|number)|mrn_?(?:id|no|number)|uhid|(?:^|_)(?:mrd|mrn)(?:$|_)|display_?name|party_?name|remarks?|comments?|notes?|description|narrative|free_?text|medical_?history)/i;
const privateShortField=/(?:^|_)(?:pan|dob|ssn|tin|taxid|gstin|pin|owner|modified_by)(?:$|_)/i;
// Narrow user-approved exception: patient identity, not other individuals or contact data.
export function patientFieldKind(value:string):"name"|"id"|null {
  const compact=value.normalize("NFKC").toLowerCase().replace(/[^a-z0-9]/g,"").replace(/^custom/,"");
  if(["patientname","patientfullname"].includes(compact))return "name";
  if(/^(?:patient(?:id|no|number)?|mrd(?:id|no|number)?|mrn(?:id|no|number)?|uhid(?:id|no|number)?|medicalrecord(?:department)?(?:id|no|number))$/.test(compact))return "id";
  return null;
}
export function privateField(value:string):boolean {
  if(patientFieldKind(value))return false;
  const normalized=value.normalize("NFKC").replace(/([a-z])([A-Z])/g,"$1_$2").toLowerCase().replace(/[^a-z0-9]+/g,"_");
  return /^(?:custom_)?patient$/.test(normalized)||privateFieldPattern.test(normalized)||privateShortField.test(normalized)||privateFieldPattern.test(normalized.replace(/_/g,""))||/(?:^|_)(?:pan|dob|ssn|gstin|cvv|cvc)(?:no|number|id)(?:$|_)/i.test(normalized);
}
export function sensitiveValue(value:unknown):boolean {
  if(typeof value!=="string")return false;
  const v=value.normalize("NFKC").replace(/[\u200B-\u200F\u202A-\u202E\u2060-\u206F\uFEFF]/g,"");
  // Do not mistake normal ISO dates/timestamps for identity numbers.
  if(/^\d{4}-\d{2}-\d{2}(?:[ T]\d{2}:\d{2}:\d{2}(?:\.\d{1,6})?(?:Z|[+-]\d{2}:\d{2})?)?$/.test(v))return false;
  return /@/.test(v)||/\b(?:PTNT|PATIENT|MRD|MRN|UHID)(?:[-_:]+[A-Z0-9][A-Z0-9-]*| +[0-9][A-Z0-9-]*)/i.test(v)||/(?:\p{Nd}[\s().+\-/]*){7,}/u.test(v)||/\b[A-Z]{4}0[A-Z0-9]{6}\b/i.test(v)||/\b[A-Z]{5}\d{4}[A-Z]\b/i.test(v)||/\b[A-Z]{2}\d{2}[A-Z0-9]{10,30}\b/i.test(v)||/\b[A-Z]\d{7}\b/i.test(v)||/(?:aadhaar|aadhar|adhar|account number|bank account|phone number|mobile number|passport number|pan number|email address|password|api key)\s*[:=]/i.test(v);
}
function patientIdentityKind(doctype:string,field:string):"name"|"id"|null {
  return /^Patient$/i.test(doctype)&&field==="name"?"id":patientFieldKind(field);
}
function allowedPatientValue(kind:"name"|"id",value:unknown):boolean {
  if(value===null||value==="")return true;
  if(kind==="name")return typeof value==="string"&&!sensitiveValue(value);
  if(typeof value==="number")return Number.isSafeInteger(value)&&value>=0;
  if(typeof value!=="string")return false;
  // Allow actual numeric and coded patient IDs in explicitly approved fields.
  // Reject email, formatted phone/contact values and distinct PAN/IFSC shapes.
  return /^[A-Za-z0-9][A-Za-z0-9._/-]{0,139}$/.test(value)&&!(/^[A-Z]{4}0[A-Z0-9]{6}$/i.test(value)||/^[A-Z]{5}\d{4}[A-Z]$/i.test(value));
}
function maskValue(doctype:string,field:string,value:unknown):unknown {
  const kind=patientIdentityKind(doctype,field);
  if(kind)return allowedPatientValue(kind,value)?value:REDACTED;
  if(privateField(field)||(field==="name"||field==="title")&&privateRecordName(doctype)||sensitiveValue(value))return REDACTED;
  if(typeof value==="number"&&Number.isInteger(value)&&Math.abs(value)>=1000000&&!/(?:^|_)(?:total|amount|price|rate|qty|quantity|count|cost|balance|tax|discount|revenue|valuation|value)(?:$|_)/i.test(field))return REDACTED;
  return value;
}
export function projectPrivateRecord(doctype:string,fields:string[],row:Record<string,unknown>):Record<string,unknown> {
  return Object.fromEntries(fields.filter(f=>safeField(f)&&Object.hasOwn(row,f)&&(row[f]===null||["string","number","boolean"].includes(typeof row[f]))).map(f=>[f,maskValue(doctype,f,row[f])]));
}
export function safeAgentName(doctype:string,value:string):boolean{return !privateRecordName(doctype)&&(/^Patient$/i.test(doctype)?allowedPatientValue("id",value):!sensitiveValue(value));}
const protectedDoctype=/(?:password|credential|secret|token|oauth|session|authentication|authorization|api.?key|private.?key|access.?key|server.?script|client.?script|webhook|integration.?request|error.?log|activity.?log|communication|email.?account|email.?queue|sms.?settings|system.?settings|global.?defaults|cloud.?storage|backup|payment.?gateway|social.?login)/i;
export function safeDoctype(value:string):string {
  if(!/^[A-Za-z][A-Za-z0-9 _-]{0,79}$/.test(value)||value!==value.trim()||protectedDoctype.test(value)||privateDocType.test(value.replace(/[_-]+/g," "))||sensitiveValue(value))throw Error("Protected or invalid DocType");
  return value;
}
const protectedField=/(?:password|passwd|secret|token|api_?key|private_?key|access_?key|auth|credential|otp|recovery|session|cookie|hash|signature|webhook|encryption|script|payload|headers|attachment|file_url|private_url|(^|_)key($|_))/i;
export function safeField(value:string):boolean {
  return /^[a-zA-Z_][a-zA-Z0-9_]{0,79}$/.test(value)&&!protectedField.test(value)&&!privateField(value)&&(!sensitiveValue(value)||!!patientFieldKind(value));
}
const standardFields=["name","creation","modified","docstatus","idx"];
const scalarTypes=new Set(["Data","Link","Select","Check","Date","Datetime","Time","Duration","Int","Float","Currency","Percent","Rating","Read Only"]);
export function metadataFields(doctype:string,result:any,filterOnly=false):string[] {
  // Frappe's Desk metadata includes custom fields; never return the raw metadata,
  // defaults, field options, settings, or code to a managed client.
  const doc=Array.isArray(result?.docs)?result.docs.find((d:any)=>d?.name===doctype&&Array.isArray(d.fields)):null;
  if(!doc||Number(doc.issingle)||Number(doc.istable)||Number(doc.is_virtual))throw Error("Unsupported or inaccessible DocType metadata");
  return [...new Set([...standardFields,...doc.fields.filter((f:any)=>f&&typeof f.fieldname==="string"&&safeField(f.fieldname)&&!(privateRecordName(doctype)&&f.fieldname==="title")&&!privateField(String(f.label??""))&&scalarTypes.has(f.fieldtype)&&!(f.fieldtype==="Link"&&(identityDocType.test(String(f.options??""))&&!(patientFieldKind(f.fieldname)==="id"&&/^Patient$/i.test(String(f.options??"")))||privateDocType.test(String(f.options??""))))&&!(f.fieldtype==="Data"&&/(?:phone|email|barcode|password)/i.test(String(f.options??"")))&&!Number(f.hidden)&&(!filterOnly||!Number(f.permlevel))).map((f:any)=>f.fieldname)])];
}
// Only metadata-verified date fields and explicitly reviewed business metrics/
 // dimensions may be used in aggregate expressions. No user-supplied SQL.
const aggregateSums=new Set(["base_grand_total","grand_total","base_net_total","net_total","base_total","total","total_qty","qty","quantity","base_rounded_total","rounded_total","outstanding_amount","paid_amount","base_paid_amount","amount","base_amount"]);
const aggregateGroups=new Set(["status","workflow_state","territory","company","branch","department","business_unit","invoice_for","camp_type","procedure","procedure_template","posting_date","date","docstatus","item_code","item_group","payment_method","mode_of_payment"]);
export function analyticsFields(doctype:string,result:any){
 const allowed=metadataFields(doctype,result,true);
 const doc=result.docs.find((d:any)=>d?.name===doctype&&Array.isArray(d.fields));
 const fields=doc.fields.filter((f:any)=>allowed.includes(f.fieldname));
 return {dates:[...new Set<string>(["creation","modified",...fields.filter((f:any)=>["Date","Datetime"].includes(f.fieldtype)).map((f:any)=>f.fieldname)])],sums:fields.filter((f:any)=>aggregateSums.has(f.fieldname)&&["Currency","Int","Float","Percent"].includes(f.fieldtype)).map((f:any)=>f.fieldname) as string[],groups:[...new Set<string>(["docstatus",...fields.filter((f:any)=>aggregateGroups.has(f.fieldname)).map((f:any)=>f.fieldname)])]};
}
export type ListRequest={doctype:string;fields:string[];name?:string;after_name?:string;limit?:number;equals?:[string,string|number|boolean][]};
export function planInherited(input:ListRequest,available:string[],filterable=available) {
  const doctype=safeDoctype(input.doctype);
  if(!input.fields.length||input.fields.length>16||input.fields.some(f=>!safeField(f)||!available.includes(f)))throw Error("Fields not approved by metadata");
  if(input.name&&input.after_name)throw Error("Select exact name or cursor, not both");
  const validName=(v:string)=>v.length>0&&v.length<=140&&!/[\u0000-\u001f]/.test(v);
  if((input.name!==undefined&&!validName(input.name))||(input.after_name!==undefined&&!validName(input.after_name)))throw Error("Invalid record name");
  const limit=input.name?1:(input.limit??25);
  if(!Number.isInteger(limit)||limit<1||limit>100)throw Error("Invalid limit");
  const filters:unknown[][]=[];
  if(input.name)filters.push(["name","=",input.name]);
  if(input.after_name)filters.push(["name",">",input.after_name]);
  if((input.equals?.length??0)>4)throw Error("Too many filters");
  for(const [field,value] of input.equals??[]){
    if(!safeField(field)||!filterable.includes(field)||field==="name"||typeof value==="string"&&(value.length>140||maskValue(doctype,field,value)===REDACTED)||typeof value==="number"&&(!Number.isFinite(value)||maskValue(doctype,field,value)===REDACTED))throw Error("Invalid equality filter");
    filters.push([field,"=",value]);
  }
  return {doctype,fields:[...new Set(input.fields)],fetchFields:[...new Set([...input.fields,"name",...(input.equals??[]).map(([f])=>f)])],filters,limit};
}
