import { chromium } from 'playwright'; import fs from 'fs';
const SP='/tmp/claude-0/-home-user-ExSIEM-fixed/7092b01a-d117-50ab-bf28-08b760fa79b8/scratchpad';
const BASE='http://127.0.0.1:5055'; const SID=fs.readFileSync(SP+'/sid.txt','utf8').trim();
const routes=fs.readFileSync(SP+'/routes.txt','utf8').split('\n').map(r=>r.trim()).filter(Boolean);
const b=await chromium.launch({executablePath:'/opt/pw-browsers/chromium-1194/chrome-linux/chrome',args:['--no-sandbox']});
const ctx=await b.newContext({viewport:{width:1440,height:900}}); await ctx.addCookies([{name:'connect.sid',value:SID,url:BASE}]);
const counts={};
for(const route of routes){const p=await ctx.newPage();
  try{await p.goto(BASE+route,{waitUntil:'domcontentloaded',timeout:20000});await p.waitForTimeout(1500);
    const n=await p.evaluate(()=>{
      const accName=el=>{const al=el.getAttribute('aria-label');if(al&&al.trim())return true;if(el.getAttribute('aria-labelledby'))return true;if((el.getAttribute('title')||'').trim())return true;if((el.textContent||'').trim().length>0)return true;return false;};
      const vis=el=>{const s=getComputedStyle(el);const r=el.getBoundingClientRect();return s.display!=='none'&&s.visibility!=='hidden'&&r.width>2&&r.height>2;};
      let n=0;const tags={}; document.querySelectorAll('button, a[href], [role=switch], [role=checkbox]').forEach(el=>{if(vis(el)&&!accName(el)){n++;}}); return n;});
    counts[route]=n;
  }catch(e){counts[route]=-1;} await p.close();}
await b.close();
const sorted=Object.entries(counts).filter(([r,n])=>n>0).sort((a,b)=>b[1]-a[1]);
console.log('total unnamed:',Object.values(counts).reduce((a,b)=>a+(b>0?b:0),0));
sorted.slice(0,25).forEach(([r,n])=>console.log('  '+String(n).padStart(4)+'  '+r));
