const enc=new TextEncoder();
const dec=new TextDecoder();
export const randomHex=(n:number)=>Array.from(crypto.getRandomValues(new Uint8Array(n)),x=>x.toString(16).padStart(2,"0")).join("");
export const digest=async(s:string)=>Array.from(new Uint8Array(await crypto.subtle.digest("SHA-256",enc.encode(s))),x=>x.toString(16).padStart(2,"0")).join("");
export function equal(a:string,b:string){if(a.length!==b.length)return false;let d=0;for(let i=0;i<a.length;i++)d|=a.charCodeAt(i)^b.charCodeAt(i);return d===0;}
export function parseKey(header:string|null){const m=/^Bearer erc_mcp_([a-f0-9]{32})\.([a-f0-9]{64})$/i.exec(header||"");return m?{id:m[1],secret:m[2]}:null;}
const to64=(b:Uint8Array)=>btoa(String.fromCharCode(...b));
const from64=(s:string)=>Uint8Array.from(atob(s),x=>x.charCodeAt(0));
async function key(secret:string){const bytes=from64(secret||"");if(bytes.length!==32)throw Error("Managed encryption secret unavailable");return crypto.subtle.importKey("raw",bytes,"AES-GCM",false,["encrypt","decrypt"]);}
export async function seal(secret:string,id:string,value:unknown){const iv=crypto.getRandomValues(new Uint8Array(12));const data=await crypto.subtle.encrypt({name:"AES-GCM",iv,additionalData:enc.encode(id)},await key(secret),enc.encode(JSON.stringify(value)));return to64(iv)+"."+to64(new Uint8Array(data));}
export async function open(secret:string,id:string,value:string){const [iv,data]=value.split(".");return JSON.parse(dec.decode(await crypto.subtle.decrypt({name:"AES-GCM",iv:from64(iv),additionalData:enc.encode(id)},await key(secret),from64(data))));}
const b64url=(v:string)=>from64(v.replace(/-/g,"+").replace(/_/g,"/").padEnd(Math.ceil(v.length/4)*4,"="));
export async function adminIdentity(req:Request,issuer:string,aud:string,email:string):Promise<string|null>{
  try{
    if(!/^https:\/\/[a-z0-9-]+\.cloudflareaccess\.com$/.test(issuer)||!aud||!email)return null;
    const jwt=req.headers.get("Cf-Access-Jwt-Assertion")||"";
    if(jwt.length>12000)return null;const [h,p,s,...rest]=jwt.split(".");if(!h||!p||!s||rest.length)return null;
    const header=JSON.parse(dec.decode(b64url(h))),claims=JSON.parse(dec.decode(b64url(p)));
    const now=Math.floor(Date.now()/1000);
    if(header.alg!=="RS256"||typeof header.kid!=="string"||claims.iss!==issuer||
      !Array.isArray(claims.aud)||!claims.aud.includes(aud)||!Number.isFinite(claims.exp)||claims.exp<=now||
      (claims.nbf!==undefined&&(!Number.isFinite(claims.nbf)||claims.nbf>now))||
      typeof claims.email!=="string"||claims.email.toLowerCase()!==email.toLowerCase())return null;
    const res=await fetch(issuer+"/cdn-cgi/access/certs",{redirect:"error",signal:AbortSignal.timeout(5000)});
    if(!res.ok)return null;
    const jwks=await res.json() as {keys:JsonWebKey[]};
    const jwk=jwks.keys.find(k=>(k as any).kid===header.kid&&k.kty==="RSA");
    if(!jwk)return null;
    const pub=await crypto.subtle.importKey("jwk",jwk,{name:"RSASSA-PKCS1-v1_5",hash:"SHA-256"},false,["verify"]);
    return await crypto.subtle.verify("RSASSA-PKCS1-v1_5",pub,b64url(s),enc.encode(h+"."+p))?claims.email:null;
  }catch{return null;}
}
