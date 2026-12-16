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
