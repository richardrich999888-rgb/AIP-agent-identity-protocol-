import assert from 'node:assert/strict';
import { mkdir, writeFile } from 'node:fs/promises';
import path from 'node:path';
import os from 'node:os';
import { chromium, firefox, webkit, expect } from '@playwright/test';
import { pages } from '../src/navigation';
import { testSite } from './support/site.mjs';

const engine = process.argv[2] as 'chromium'|'firefox'|'webkit';
const output = path.resolve(process.argv[3]);
await mkdir(output, {recursive:true});
const subject = 'synthetic-recovery-reader';
const tenant = 'synthetic-bank-pilot';
const archiveOrigin = 'https://recovery-archive.invalid';
const gatewayOrigin = 'https://recovery-gateway.invalid';
const gateway: Record<string,string> = {
  'identity-authorization':'decisions', 'evidence-audit':'receipts','mcp-servers':'servers',
  'ai-agents':'agents','agent-inventory':'inventory','policies':'policies','alerts':'alerts',
};
const archive = new Set(['home','security-posture','sniffer-dog','agent-lineage','attribution','runtime-activity','verification']);
const targets = pages.filter(p => ['policies','runtime-activity'].includes(p.slug));
assert.equal(targets.length,2);
type Phase = 'OLD'|'OUTAGE'|'NEW';
type Target = typeof targets[number];
const phase = new Map(targets.map(p=>[p.slug, 'OLD' as Phase]));
const requests = new Map(targets.map(p=>[p.slug, [] as {phase:Phase,status:number,scoped:boolean,resource:string}[]]));
const targetUrl = (p:Target) => gateway[p.slug] ? gatewayOrigin+'/v1/gateway/'+gateway[p.slug] : archiveOrigin+'/v1/'+p.api;
const endpoints = new Map(targets.map(p=>[targetUrl(p),p]));
const token = 'synthetic-read-only-fixture-credential';
const marker = (p:Target, version:Phase) => 'UI-RECOVERY-'+version+'-'+p.slug;

function bundle(p:Target, version:'OLD'|'NEW') {
  const name=marker(p,version);
  const at = version==='OLD' ? '2026-12-09T09:06:00.000Z' : '2026-12-10T15:44:00.000Z';
  const source = gateway[p.slug] ? 'VANIAN Gateway' : 'VANIAN synthetic archive';
  const status = gateway[p.slug] ? 'Verified gateway fixture' : 'Verified archive · live sensor offline';
  // The existing schema and the production gateway layout use this value verbatim.
  const meta = {mode:'live', source, status, asOf:at, processedAt:at, start:'2026-12-08T00:00:00.000Z', end:'2026-12-11T23:59:59.000Z',group:'Engineering',role:'Administrator',days:4};
  const row = {id:name, name, at, source, state:'Verified', group:'Engineering',fields:{agent:name,workload:name,kind:'Process',verification:'Verified',mechanism:'Synthetic recovery exercise',sensorHealth:'Offline',items:1}};
  return {meta,rows:[row],page:1,pageSize:25,total:1,groups:['Engineering'],
    ...(p.slug==='home'||p.slug==='security-posture' ? {summaries:{archiveActivity:[{name:at.slice(0,10),value:1}],recordKinds:[{name:'Observation',value:1}]}}:{})};
}

const site = await testSite({
  bindings:{
    VANIAN_API_ORIGIN:archiveOrigin, VANIAN_API_TOKEN:token, VANIAN_GATEWAY_ORIGIN:gatewayOrigin, VANIAN_GATEWAY_TOKEN:token,
    VANIAN_LIVE_MEMBERS:JSON.stringify({[subject]:{tenant,role:'Administrator'}}),
  },
  outboundService:async (req:Request)=>{
    const url = new URL(req.url);
    const p=endpoints.get(url.origin+url.pathname);
    if(!p) return new Response('Unsupported synthetic source',{status:404});
    const stage=phase.get(p.slug)!;
    const scoped=req.headers.get('Authorization')==='Bearer '+token && req.headers.get('X-Vanian-Tenant')===tenant &&
      req.headers.get('X-Vanian-Role')==='Administrator' && req.headers.get('X-Vanian-Subject')===subject;
    const status=!scoped?403:stage==='OUTAGE'?503:200;
    requests.get(p.slug)!.push({phase:stage,status,scoped,resource:url.pathname});
    if(status!==200) return new Response('Synthetic reader unavailable',{status});
    const body=bundle(p,stage as 'OLD'|'NEW');
    const detail=url.searchParams.has('id');
    return Response.json(detail?{...body,selected:body.rows[0]}:body,{headers:{'X-Vanian-Tenant':tenant}});
  },
});
const browser = await ({chromium,firefox,webkit}[engine]).launch();
const results: Record<string,any>[]=[];
async function run(p:Target){
  const ctx=await browser.newContext({viewport:{width:1440,height:900},extraHTTPHeaders:{'oai-authenticated-user-id':subject}});
  const page=await ctx.newPage();page.setDefaultTimeout(10000);
  const events:Record<string,any>[]=[];
  function match(r:any,status:number,id:boolean){const u=new URL(r.url()); return u.pathname==='/api/'+p.api&&u.searchParams.get('mode')==='live'&&u.searchParams.has('id')===id&&r.status()===status;}
  const wait=(status:number,id:boolean)=>{const z=page.waitForResponse(r=>match(r,status,id),{timeout:23000});void z.catch(()=>{});return z;};
  page.on('response',r=>{if([200,503].some(s=>[true,false].some(id=>match(r,s,id))))events.push({at:Date.now(),status:r.status(),detail:new URL(r.url()).searchParams.has('id')});});
  const result:Record<string,any>={slug:p.slug,reads:events};
  const row=(which:Phase)=>page.locator('main tbody tr').filter({hasText:marker(p,which)});
  const dialog=page.locator('dialog[open]');const stale=/last[- ]known record|stale|cached|previously (verified|loaded)|out.of.date|may be outdated/i;
  try{
    const initial=wait(200,false); await page.goto(site.url+'/'+p.slug+'?mode=live',{waitUntil:'domcontentloaded'}); await initial;
    const initialOrigin=await page.evaluate(()=>performance.timeOrigin); const initialURL=page.url();
    await expect(row('OLD')).toBeVisible();await page.getByRole('button',{name:'Poll every 5 seconds',exact:true}).click();
    const opened=wait(200,true);await row('OLD').click();await opened;
    await expect(dialog.locator('.detail-hero h2')).toHaveText(marker(p,'OLD'));
    const main503=wait(503,false),detail503=wait(503,true);phase.set(p.slug,'OUTAGE');
    const [a,b]=await Promise.all([main503,detail503]);result.listErrorCode=(await a.json()).error.code;result.detailErrorCode=(await b.json()).error.code;
    await expect(page.locator('main .error-panel h2')).toHaveText('Live telemetry unavailable');await expect(dialog.locator('[role="alert"]').first()).toBeVisible();
    const all=await dialog.innerText();
    result.outage={drawerVisible:await dialog.isVisible(),oldHeading:await dialog.locator('.detail-hero h2').innerText(),drawerReadError:await dialog.locator('[role="alert"]').allInnerTexts(),badges:await dialog.locator('.detail-hero').innerText(),oldRowInMain:await row('OLD').count(),allMainRows:await page.locator('main tbody tr').count(),explicitStaleDisclosure:stale.test(all),historicalState:/last recorded state:\s*verified/i.test(all),outageTimestamp:/last verified at/i.test(all),drawerText:all};
    await page.screenshot({path:path.join(output,p.slug+'-outage.png')});
    await dialog.getByRole('button',{name:'Close dialog'}).click();await expect(dialog).toHaveCount(0);
    phase.set(p.slug,'NEW');const main200=wait(200,false);await page.getByRole('button',{name:'Retry',exact:true}).click(); await main200;
    await expect(row('NEW')).toBeVisible();const detail200=wait(200,true);await row('NEW').click();await detail200;
    await expect(dialog.locator('.detail-hero h2')).toHaveText(marker(p,'NEW'));
    result.recovery={newHeading:await dialog.locator('.detail-hero h2').innerText(),historicalLabelCleared:!stale.test(await dialog.innerText()),outageAlerts:await dialog.locator('[role="alert"]').count(),unchangedPage:initialURL===page.url()&&initialOrigin===await page.evaluate(()=>performance.timeOrigin),oldGone:!(await dialog.innerText()).includes(marker(p,'OLD'))};
    result.completed=result.listErrorCode==='SOURCE_UNAVAILABLE'&&result.detailErrorCode==='SOURCE_UNAVAILABLE'&&result.outage.allMainRows===0&&result.outage.explicitStaleDisclosure&&result.outage.historicalState&&result.outage.outageTimestamp&&result.recovery.historicalLabelCleared&&result.recovery.outageAlerts===0&&result.recovery.unchangedPage&&result.recovery.oldGone;
  }catch(e){result.error=String(e).slice(0,2000);}finally{results.push(result);await ctx.close();}
}
try { await Promise.all(targets.map(run)); }
finally{await writeFile(path.join(output,'drawer.json'),JSON.stringify({browser:browser.version(),revision:process.env.VANIAN_CONSOLE_REVISION,scope:'Synthetic authenticated fixture readers behind the real built console Worker, Chromium on Linux, one operator session per workspace',results},null,2)+'\n');await browser.close();await site.mf.dispose();}
console.log(JSON.stringify(results));if(results.some(r=>!r.completed)||results.length!==2)process.exitCode=1;
