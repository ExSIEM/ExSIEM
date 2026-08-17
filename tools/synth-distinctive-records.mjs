// Minimal-distinctive synthesis: build each parser's candidate from its OWN
// keys — those few other parsers read — plus only what its gate demands.
// A 24-key grab-bag legitimately looks like several products at once, which is
// what made the first sweep's 330 cross-claims a mix of signal and artifact.
import { readFileSync, writeFileSync, readdirSync } from "fs";
const src = ["server/logParsers.ts", ...readdirSync("server/parsers").filter(f => f.endsWith(".ts")).sort().map(f => "server/parsers/" + f)]
  .map(f => readFileSync(f, "utf8")).join("\n"); // barrel + mechanically-split packs
const lines = src.split("\n");
const starts = []; lines.forEach((l,i)=>{const m=/^(?:export )?function (parse\w+)\(/.exec(l); if(m) starts.push([i,m[1]]);});

// how many DIFFERENT parsers read each key
const fnAt=[]; { let cur=null; for (const l of lines){const m=/^(?:export )?function (\w+)\(/.exec(l); if(m)cur=m[1]; else if(l==="}")cur=null; fnAt.push(cur);} }
const keyFns=new Map();
lines.forEach((l,i)=>{ if(!fnAt[i])return;
  for(const m of l.matchAll(/obj\??\.(\w+)|obj\??\["([^"]+)"\]/g)){const k=m[1]??m[2];
    if(!keyFns.has(k))keyFns.set(k,new Set()); keyFns.get(k).add(fnAt[i]);}});

const val=(k)=>{const s=k.toLowerCase();
  if(/(^|_)(ip|addr|address)$|ipaddress|srcip|dstip|clientip/.test(s))return"203.0.113.9";
  if(/port$/.test(s))return 443;
  if(/(time|date|ts)$|timestamp|_at$/.test(s))return"2026-08-03T10:00:00Z";
  if(/id$/.test(s))return"id-9001";
  if(/count$|^num|total|bytes$|score$/.test(s))return 42;
  if(/severity|level|priority/.test(s))return"high";
  if(/user|actor|principal|account|owner|login|email/.test(s))return"mallory@corp.com";
  if(/host|device|machine|computer|node|asset|endpoint/.test(s))return"FIN-WS-014";
  if(/file|path|object|resource|artifact|image|repo/.test(s))return"/prod/customers.csv";
  if(/url|uri|domain|fqdn|site/.test(s))return"https://evil.test/a";
  if(/action|verdict|disposition|status|result|outcome|state/.test(s))return"blocked";
  if(/proto/.test(s))return"tcp";
  return"v-"+k;};

const out=[];
for(let i=0;i<starts.length;i++){
  const [ln,name]=starts[i];
  const end=i+1<starts.length?starts[i+1][0]:lines.length;
  const body=lines.slice(ln,end).join("\n");
  if(!body.includes("_parseJsonMemo")&&!body.includes("JSON.parse")&&!/\(obj: any\)/.test(lines[ln])) continue;
  const gate=body.slice(0, body.indexOf("return {")>0?body.indexOf("return {"):body.length);
  const gateKeys=new Set(); for(const m of gate.matchAll(/obj\??\.(\w+)|obj\??\["([^"]+)"\]/g)) gateKeys.add(m[1]??m[2]);
  const eq={}; for(const m of body.matchAll(/obj\??\.(\w+)\s*!==\s*['"]([^'"]+)['"]/g)) eq[m[1]]=m[2];
  // OWN keys: read by <= 3 parsers. Plus gate keys (needed to get in at all).
  const own=[...gateKeys].filter(k=>k&&k.length>1&&(keyFns.get(k)?.size??99)<=3);
  const need=[...gateKeys].filter(k=>k&&k.length>1);
  if(own.length===0) continue;              // no distinctive key of its own: skip
  const rec={};
  for(const k of need.slice(0,10)) rec[k]=eq[k]??val(k);
  Object.assign(rec,eq);
  out.push({parser:name, distinctive:own.slice(0,4), line:JSON.stringify(rec)});
}
writeFileSync(process.argv[2], JSON.stringify(out,null,1));
console.log(`minimal-distinctive candidates: ${out.length}`);
