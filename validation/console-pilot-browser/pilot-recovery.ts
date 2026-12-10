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
const targets = pages.filter(p => archive.has(p.slug) || Object.hasOwn(gateway,p.slug));
assert.equal(targets.length,14);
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
    return Response.json(bundle(p,stage as 'OLD'|'NEW'),{headers:{'X-Vanian-Tenant':tenant}});
  },
});
const browser = await ({chromium,firefox,webkit}[engine]).launch();
const results:Record<string,any>[] = [];
const check = async (def:Target) => {
  const ctx=await browser.newContext({viewport:{width:1440,height:900},extraHTTPHeaders:{'oai-authenticated-user-id':subject}});
  const page=await ctx.newPage();
  const result:Record<string,any>={slug:def.slug,width:1440,reader:gateway[def.slug]?'gateway':'archive',path:def.api,checks:{}};
  const checks=result.checks;
  page.setDefaultTimeout(9000);
  const matches=(reply:any) => {const u=new URL(reply.url());return u.pathname==='/api/'+def.api && u.searchParams.get('mode')==='live';};
  const next=(status:number) => {
    const waiter=page.waitForResponse(r=>matches(r) && r.status()===status,{timeout:42000});
    // Preserve the original rejection for the assertion while allowing teardown if an earlier UI action fails.
    void waiter.catch(()=>{});
    return waiter;
  };
  const line=page.locator('.mode-row .source-line');
  const snapshot=async()=>await line.count() ? {text:await line.innerText(),title:await line.getAttribute('title'),visible:await line.isVisible()}:null;
  const unavailable=page.getByRole('heading',{name:'Live telemetry unavailable',exact:true});
  const oldRow=page.locator('tbody tr').filter({hasText:marker(def,'OLD')});
  const newRow=page.locator('tbody tr').filter({hasText:marker(def,'NEW')});
  try {
    const oldReply=next(200);
    await page.goto(site.url+'/'+def.slug+'?mode=live',{waitUntil:'domcontentloaded'});
    const oldBody=await (await oldReply).json();
    await expect(oldRow).toBeVisible();
    await page.waitForLoadState('networkidle');
    result.originBefore=await page.evaluate(()=>performance.timeOrigin);
    result.urlBefore=page.url();
    result.healthyProvenance=await snapshot();
    checks.healthyOldRow=oldBody.rows[0].name===marker(def,'OLD') && !!result.healthyProvenance?.visible;
    const failure=next(503);
    if (def.slug==='sniffer-dog') {
      // The source query's 20-second freshness window must expire before normal browser reconnect refetches it.
      result.trigger='browser connectivity restored after the cached query became stale';
      await new Promise(resolve=>setTimeout(resolve,21000));
      phase.set(def.slug,'OUTAGE');
      await ctx.setOffline(true);
      await page.evaluate(()=>window.dispatchEvent(new Event('offline')));
      await ctx.setOffline(false);
      await page.evaluate(()=>window.dispatchEvent(new Event('online')));
    } else {
      result.trigger='operator clicked Poll every 5 seconds';
      phase.set(def.slug,'OUTAGE');
      await page.getByRole('button',{name:'Poll every 5 seconds',exact:true}).click();
    }
    const errorBody=await (await failure).json();
    await expect(unavailable).toBeVisible();
    result.errorCode=errorBody?.error?.code;
    result.outageRows=await page.locator('tbody tr').count();
    result.outageProvenance=await snapshot();
    checks.outageReported=result.errorCode==='SOURCE_UNAVAILABLE';
    checks.outageClearedRows=result.outageRows===0 && await oldRow.count()===0;
    const provenanceReused=result.outageProvenance?.visible && result.outageProvenance?.text===result.healthyProvenance?.text &&
      result.outageProvenance?.title===result.healthyProvenance?.title;
    checks.outageClearedOrQualifiedProvenance=!provenanceReused;
    checks.outageHistoricalStatusLabeled=!result.outageProvenance?.visible || /last[- ](?:known|verified)|previously (?:read|verified|loaded)|stale|cached|historical snapshot/i.test(result.outageProvenance.text);
    phase.set(def.slug,'NEW');
    const recovered=next(200);
    await page.getByRole('button',{name:'Retry',exact:true}).click();
    const newBody=await (await recovered).json();
    await expect(newRow).toBeVisible();
    result.recoveredProvenance=await snapshot();
    checks.retryNewRow=newBody.rows[0].name===marker(def,'NEW') && await oldRow.count()===0 && await unavailable.count()===0;
    checks.recoveredProvenanceUpdated=!!result.recoveredProvenance?.visible && result.recoveredProvenance.title!==result.healthyProvenance.title;
    result.originAfter=await page.evaluate(()=>performance.timeOrigin);
    checks.noReloadOrRouteChange=result.originAfter===result.originBefore && page.url()===result.urlBefore;
    checks.scopedRequests=['OLD','OUTAGE','NEW'].every(stage=>requests.get(def.slug)!.some(row=>row.phase===stage && row.scoped));
  } catch(error) { result.error=String(error).slice(0,1200); }
  finally {
    result.requests=requests.get(def.slug);
    result.functionalPass=!result.error && ['healthyOldRow','outageReported','outageClearedRows','retryNewRow','recoveredProvenanceUpdated','noReloadOrRouteChange','scopedRequests'].every(k=>checks[k]===true);
    result.allChecksPass=result.functionalPass && checks.outageClearedOrQualifiedProvenance===true && checks.outageHistoricalStatusLabeled===true;
    results.push(result);
    await ctx.close();
  }
};
try {
  // Separate browser contexts and reader paths protect each independently controlled sequence.
  for(let i=0;i<targets.length;i+=3) await Promise.all(targets.slice(i,i+3).map(check));
} finally {
  const report={engine,browserVersion:browser.version(),node:process.version,kernel:os.release(),revision:process.env.VANIAN_CONSOLE_REVISION,reader:'Two authenticated outbound reader fixtures behind the actual built Worker; synthetic data',results};
  await writeFile(path.join(output,engine+'-recovery.json'),JSON.stringify(report,null,2)+'\n');
  await browser.close();await site.mf.dispose();
}
console.log(JSON.stringify({engine,sequences:results.length,functionalPass:results.filter(r=>r.functionalPass).length,unchangedVisibleProvenance:results.filter(r=>r.checks.outageClearedOrQualifiedProvenance===false).length,errors:results.filter(r=>r.error).map(r=>[r.slug,r.error])}));
if(results.length!==14 || results.some(r=>!r.allChecksPass))process.exitCode=1;
