import { chromium, firefox, webkit, expect, type Page } from '@playwright/test';
import { mkdir, writeFile } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import assert from 'node:assert/strict';
import { pages } from '../src/navigation';
import { testSite } from './support/site.mjs';

const engine = process.argv[2];
const output = path.resolve(process.argv[3]);
const browsers = {chromium, firefox, webkit};
const live = new Set(['home','security-posture','ai-agents','mcp-servers','alerts','policies','sniffer-dog','identity-authorization','agent-lineage','attribution','agent-inventory','runtime-activity','evidence-audit','verification']);
assert.equal(pages.length, 46);
assert.equal(pages.filter(p => live.has(p.slug)).length, 14);
await mkdir(output, {recursive:true});
const browser = await browsers[engine as keyof typeof browsers].launch();
const site = await testSite();
const results: Array<Record<string, unknown>> = [];
const report = {engine, browserVersion:browser.version(), node:process.version, kernel:os.release(), consoleRevision:'971fb77cdcb66abbef397c173d182b7117fa335f', builtWorker:true, reader:'unconfigured, synthetic isolated test Worker', results};
const save = () => writeFile(path.join(output,engine+'.json'),JSON.stringify(report,null,2)+'\n');
const unavailable = (p:Page) => p.getByRole('heading',{name:'Live telemetry unavailable',exact:true});
async function record(width:number, slug:string, scenario:string, run:()=>Promise<object>){
  try { results.push({width,slug,scenario,pass:true,...await run()}); }
  catch(error) { results.push({width,slug,scenario,pass:false,error:String(error).slice(0,700)}); }
}
try {
  for(const viewport of [{width:1440,height:900},{width:390,height:844}]) {
    const context=await browser.newContext({viewport});
    const page=await context.newPage();
    page.setDefaultTimeout(5500);
    for (const def of pages){
      await record(viewport.width,def.slug,'unconfigured-live-reader',async()=>{
        const response=page.waitForResponse(r=>{const u=new URL(r.url());return u.pathname==='/api/'+def.api && u.searchParams.get('mode')==='live';});
        const [reply]=await Promise.all([response,page.goto(`${site.url}/${def.slug}?mode=live`,{waitUntil:'domcontentloaded'})]);
        const body=await reply.json();
        await expect(unavailable(page)).toBeVisible({timeout:5500});
        assert.equal(reply.status(),503);assert.equal(body.error.code,'LIVE_UNCONFIGURED');
        assert.equal(await page.locator('tbody tr').count(),0);
        await expect(page.getByRole('button',{name:'Live environment',exact:true})).toBeVisible();
        return {http:reply.status(),code:body.error.code,renderedRows:0};
      });
    }
    for(const def of pages.filter(p=>live.has(p.slug))){
      await record(viewport.width,def.slug,'dropped-browser-read-and-retry',async()=>{
        let drops=0;const match=(u:URL)=>u.pathname==='/api/'+def.api && u.searchParams.get('mode')==='live';
        await page.route(match,async route=>{drops++;await route.abort('failed')});
        try {
          await page.goto(`${site.url}/${def.slug}?mode=live`,{waitUntil:'domcontentloaded'});
          await expect(unavailable(page)).toBeVisible({timeout:5500});
          assert.ok(drops>0);assert.equal(await page.locator('tbody tr').count(),0);
        }finally{await page.unroute(match)}
        const next=page.waitForResponse(r=>match(new URL(r.url())));
        const [reply]=await Promise.all([next,page.getByRole('button',{name:'Retry',exact:true}).click()]);
        assert.equal(reply.status(),503);assert.equal((await reply.json()).error.code,'LIVE_UNCONFIGURED');
        await expect(page.getByText('This workspace has no authenticated live telemetry connection.',{exact:true})).toBeVisible();
        return {requestDrops:drops,retriedHttp:reply.status(),retryReachedActualWorker:true};
      });
    }
    await record(viewport.width,'home','explicit-switch-to-demo-after-outage',async()=>{
      await page.goto(`${site.url}/home?mode=live`);await expect(unavailable(page)).toBeVisible();
      await page.getByRole('button',{name:'Open demo workspace'}).click();
      await expect(page.getByRole('button',{name:'Demo environment',exact:true})).toBeVisible();
      await expect(page.getByText('AI activity over time',{exact:true})).toBeVisible();
      assert.equal(new URL(page.url()).searchParams.get('mode'),'demo');
      return {mode:'demo',explicitChoice:true};
    });
    await context.close();await save();
  }
} finally { await save();await browser.close();await site.mf.dispose(); }
const failures=results.filter(r=>r.pass===false);console.log(JSON.stringify({engine,checks:results.length,failed:failures.length,firstFailures:failures.slice(0,3)}));
if(failures.length || results.length!==122) process.exitCode=1;
