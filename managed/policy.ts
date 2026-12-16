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
  if(!rule.fields.includes("name")||!name||name.length>140||/[\u0000-\u001f]/.test(name))throw Error("Exact permitted record name required");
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
const protectedDoctype=/(?:password|credential|secret|token|oauth|session|authentication|authorization|api.?key|private.?key|access.?key|server.?script|client.?script|webhook|integration.?request|error.?log|activity.?log|communication|email.?account|email.?queue|sms.?settings|system.?settings|global.?defaults|cloud.?storage|backup|payment.?gateway|social.?login)/i;
export function safeDoctype(value:string):string {
  if(!/^[A-Za-z][A-Za-z0-9 _-]{0,79}$/.test(value)||value!==value.trim()||protectedDoctype.test(value))throw Error("Protected or invalid DocType");
  return value;
}
const protectedField=/(?:password|passwd|secret|token|api_?key|private_?key|access_?key|auth|credential|otp|recovery|session|cookie|hash|signature|webhook|encryption|script|payload|headers|attachment|file_url|private_url|(^|_)key($|_))/i;
export function safeField(value:string):boolean {
  return /^[a-zA-Z_][a-zA-Z0-9_]{0,79}$/.test(value)&&!protectedField.test(value);
}
const standardFields=["name","creation","modified","owner","modified_by","docstatus","idx"];
const scalarTypes=new Set(["Data","Link","Dynamic Link","Select","Check","Date","Datetime","Time","Duration","Int","Float","Currency","Percent","Rating","Read Only"]);
export function metadataFields(doctype:string,result:any,filterOnly=false):string[] {
  // Frappe's Desk metadata includes custom fields; never return the raw metadata,
  // defaults, field options, settings, or code to a managed client.
  const doc=Array.isArray(result?.docs)?result.docs.find((d:any)=>d?.name===doctype&&Array.isArray(d.fields)):null;
  if(!doc||Number(doc.issingle)||Number(doc.istable)||Number(doc.is_virtual))throw Error("Unsupported or inaccessible DocType metadata");
  return [...new Set([...standardFields,...doc.fields.filter((f:any)=>f&&typeof f.fieldname==="string"&&safeField(f.fieldname)&&scalarTypes.has(f.fieldtype)&&!Number(f.hidden)&&(!filterOnly||!Number(f.permlevel))).map((f:any)=>f.fieldname)])];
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
    if(!safeField(field)||!filterable.includes(field)||field==="name"||typeof value==="string"&&value.length>140||typeof value==="number"&&!Number.isFinite(value))throw Error("Invalid equality filter");
    filters.push([field,"=",value]);
  }
  return {doctype,fields:[...new Set(input.fields)],fetchFields:[...new Set([...input.fields,"name",...(input.equals??[]).map(([f])=>f)])],filters,limit};
}
