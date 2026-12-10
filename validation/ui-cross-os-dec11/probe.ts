import assert from 'node:assert/strict';
import { writeFileSync } from 'node:fs';
import os from 'node:os';
import { pages } from './src/navigation';
import { live } from './src/server/live';

async function main() {
  const results: { slug: string, scenario: string, expected: string, observed: string, pass: boolean }[] = [];
  const configured = {VANIAN_API_ORIGIN:'https://fixture.invalid', VANIAN_API_TOKEN:'synthetic', VANIAN_GATEWAY_ORIGIN:'https://fixture.invalid', VANIAN_GATEWAY_TOKEN:'synthetic', VANIAN_LIVE_MEMBERS: JSON.stringify({auditor:{tenant:'lab-synthetic',role:'Auditor'}})};
  const four = ['deployments','sso','rbac','billing'];
  const activities = [
    ['unconfigured','503 LIVE_UNCONFIGURED'], ['no identity','401 SIGN_IN_REQUIRED'], ['unprovisioned','403 ACCESS_DENIED'], ['unavailable source','503 SOURCE_UNAVAILABLE'], ['read-only mode','409 CAPABILITY_UNAVAILABLE'],
  ];
  let fetches=0;
  const orig=globalThis.fetch;
  globalThis.fetch=async()=>{ fetches++; return new Response('',{status:503}) };
  try {
    for(const p of pages) for(const [scenario, initial] of activities) {
      const forbidden=four.includes(p.slug) && ['read-only mode','unavailable source'].includes(scenario);
      const expected=forbidden?'403 ACCESS_DENIED':initial;
      const before=fetches;
      const req = new Request('https://console.invalid/api/'+p.api, {method:scenario==='read-only mode'?'POST':'GET',headers:scenario==='no identity'?{}:{'oai-authenticated-user-id':scenario==='unprovisioned'?'absent':'auditor'}});
      let observed='RETURNED DATA';
      try {await live(req,p.api,new URLSearchParams(),(scenario==='unconfigured'?{}:configured) as never)} catch(err) {observed=`${(err as any).status} ${(err as any).code}`}
      const shouldCall=(!forbidden && scenario==='unavailable source')?1:0;
      const pass=observed===expected && fetches-before===shouldCall;
      results.push({slug:p.slug,scenario,expected,observed,pass});
    }
  } finally {globalThis.fetch=orig}
  const summary={os:os.platform(),release:os.release(),arch:os.arch(),node:process.version,pages:pages.length,passed:results.filter(r=>r.pass).length,failed:results.filter(r=>!r.pass).length,cells:results};
  writeFileSync(process.argv[2],JSON.stringify(summary,null,2)); console.log('READER_RESULT',JSON.stringify({os:summary.os,release:summary.release,node:summary.node,pages:summary.pages,passed:summary.passed,failed:summary.failed}));
  assert.equal(pages.length,46);assert.equal(summary.failed,0);
}
main().catch(e=>{console.error(e);process.exitCode=1});
