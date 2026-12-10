import { chromium, expect } from '@playwright/test';
import { mkdir, writeFile } from 'node:fs/promises';
import path from 'node:path';
import os from 'node:os';
import { testSite } from './support/site.mjs';

const output = path.resolve(process.argv[2]);
await mkdir(output, { recursive: true });
const subject = 'fixture-operator', tenant = 'synthetic-bank', token = 'read-only-test';
const origin = 'https://archive.fixture.invalid';
const marker = (phase:string) => 'STREAM-SNAPSHOT-'+phase;
let phase:'OLD'|'OUTAGE'|'NEW'='OLD';
const readerRequests:Record<string,unknown>[] = [];
const site = await testSite({
  bindings: { VANIAN_LIVE_MEMBERS:JSON.stringify({[subject]:{tenant,role:'Administrator'}}),VANIAN_API_ORIGIN:origin,VANIAN_API_TOKEN:token },
  outboundService:async (request:Request)=>{
    const url=new URL(request.url);
    const scoped=request.headers.get('authorization')==='Bearer '+token && request.headers.get('X-Vanian-Tenant')===tenant && request.headers.get('X-Vanian-Subject')===subject && request.headers.get('X-Vanian-Role')==='Administrator';
    const status=url.origin!==origin||url.pathname!=='/v1/snifferdog/events'?404:!scoped?403:phase==='OUTAGE'?503:200;
    readerRequests.push({phase,status,scoped,path:url.pathname});
    if(status!==200) return new Response('Synthetic archive outage',{status});
    const stamp=phase==='OLD'?'2026-12-09T09:06:00Z':'2026-12-10T15:44:00Z';
    const source='Test archive', statusText='Verified archive · live sensor offline', name=marker(phase);
    const record={id:name,name,at:stamp,source,state:'Verified',group:'Engineering',fields:{agent:name,kind:'Process',mechanism:'Synthetic archive',verification:'Verified'}};
    return Response.json({meta:{mode:'live',source,status:statusText,asOf:stamp,processedAt:stamp,start:'2026-12-07T00:00:00Z',end:'2026-12-11T00:00:00Z',group:'Engineering',role:'Administrator',days:4},rows:[record],total:1,page:1,pageSize:25,groups:['Engineering']},{headers:{'X-Vanian-Tenant':tenant}});
  }
});
const browser=await chromium.launch();
const context=await browser.newContext({viewport:{width:1440,height:900},extraHTTPHeaders:{'oai-authenticated-user-id':subject}});
const page=await context.newPage();
page.setDefaultTimeout(14000);
const cdp=await context.newCDPSession(page);
await cdp.send('Network.enable');
const events:Record<string,unknown>[]=[];
const streams=new Set<string>();
cdp.on('Network.responseReceived',msg=>{if(new URL(msg.response.url).pathname==='/api/snifferdog/stream' && msg.response.mimeType==='text/event-stream')streams.add(msg.requestId);});
cdp.on('Network.eventSourceMessageReceived',msg=>{if(streams.has(msg.requestId))events.push({type:msg.eventName,data:JSON.parse(msg.data)});});
const report:Record<string,any>={revision:process.env.VANIAN_CONSOLE_REVISION,engine:'chromium',version:browser.version(),node:process.version,os:os.release(),mode:'Real built Worker, real EventSource, scoped synthetic upstream',events,readerRequests,checks:{}};
const follow=page.getByRole('button',{name:'Follow archive updates',exact:true});
const pause=page.getByRole('button',{name:'Pause archive updates',exact:true});
const old=page.locator('tbody tr').filter({hasText:marker('OLD')});
const fresh=page.locator('tbody tr').filter({hasText:marker('NEW')});
const line=page.locator('.mode-row .source-line');
async function snapshot() {
  return {url:page.url(),origin:await page.evaluate(()=>performance.timeOrigin),header:await line.innerText(),headerTitle:await line.getAttribute('title'),rows:await page.locator('tbody tr').allInnerTexts(),statuses:await page.getByRole('status').allInnerTexts(),followButton:await follow.isVisible(),pauseButton:await pause.isVisible(),display:await page.locator('main').count() ? (await page.locator('main').first().innerText()).slice(0,12000) : (await page.locator('body').innerText()).slice(-12000)};
}
try {
  await page.goto(site.url+'/sniffer-dog?mode=live',{waitUntil:'domcontentloaded'});
  await expect(old).toBeVisible();
  await follow.click();
  await expect(page.getByText('Following verified archive updates',{exact:true})).toBeVisible();
  await expect.poll(()=>events.some(e=>e.type==='snapshot')).toBe(true);
  // Wait for the initial snapshot-triggered reader refresh before stopping the underlying reader.
  await expect.poll(()=>readerRequests.filter(r=>r.phase==='OLD'&&r.scoped).length).toBeGreaterThanOrEqual(3);
  report.before=await snapshot();
  phase='OUTAGE';
  await expect(page.getByText(/archive source unavailable|archive feed unavailable|archive source (?:is )?offline/i).first()).toBeVisible({timeout:17000});
  await expect.poll(()=>events.some(e=>e.type==='unavailable')).toBe(true);
  report.outage=await snapshot();
  await page.screenshot({path:path.join(output,'stream-outage.png'),fullPage:true});
  phase='NEW';
  await follow.click();
  await expect(fresh).toBeVisible();
  await expect(pause).toBeVisible();
  await expect.poll(()=>events.filter(e=>e.type==='snapshot').length).toBeGreaterThanOrEqual(2);
  report.recovered=await snapshot();
  const checks=report.checks;
  checks.initialFollowReceivedSnapshot=report.before.pauseButton && report.before.rows.some((s:string)=>s.includes(marker('OLD')));
  checks.streamFailureDisclosedAndFollowStopped=report.outage.followButton && !report.outage.pauseButton && report.outage.statuses.some((s:string)=>/archive source unavailable|archive feed unavailable|archive source (?:is )?offline/i.test(s));
  checks.outageOldRowsRetained=report.outage.rows.some((s:string)=>s.includes(marker('OLD')) && /verified/i.test(s));
  checks.outageSourceCardIdentifiesHistoricalSnapshot=/last known archive snapshot/i.test(report.outage.display);
  checks.outageHeaderIdentifiesHistoricalSnapshot=/last[- ](?:known|verified)|previously (?:read|verified|loaded)|stale|cached|historical snapshot/i.test(report.outage.header);
  checks.reFollowReceivedNewRow=report.recovered.rows.some((s:string)=>s.includes(marker('NEW'))) && !report.recovered.rows.some((s:string)=>s.includes(marker('OLD')));
  checks.reFollowUpdatedSourceTime=report.recovered.headerTitle!==report.before.headerTitle;
  checks.sameDocument=report.recovered.origin===report.before.origin && report.recovered.url===report.before.url;
  checks.scopedReaderRequests=readerRequests.length>0 && readerRequests.every(row=>row.scoped);
  await pause.click();
} catch(e){report.error=String(e).slice(0,1700);await page.screenshot({path:path.join(output,'stream-interruption.png'),fullPage:true}).catch(()=>{});}
finally {
  await writeFile(path.join(output,'stream.json'),JSON.stringify(report,null,2)+'\n');
  await browser.close();
  await site.mf.dispose();
}
console.log(JSON.stringify({events,checks:report.checks,error:report.error}));
if(report.error || !report.checks.initialFollowReceivedSnapshot || !report.checks.streamFailureDisclosedAndFollowStopped || !report.checks.outageOldRowsRetained || !report.checks.outageSourceCardIdentifiesHistoricalSnapshot || !report.checks.outageHeaderIdentifiesHistoricalSnapshot || !report.checks.reFollowReceivedNewRow || !report.checks.reFollowUpdatedSourceTime || !report.checks.sameDocument || !report.checks.scopedReaderRequests)process.exitCode=1;
