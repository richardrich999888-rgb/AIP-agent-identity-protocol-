import { defineConfig } from '@playwright/test';
export default defineConfig({testDir:'./tests/ui',workers:1,retries:0,timeout:180000,outputDir:'.sites-runtime/os-ui-results',reporter:[['list'],['json',{outputFile:'../../cross-evidence/browser.json'}]],use:{browserName:process.env.CHECK_BROWSER as 'chromium'|'webkit',viewport:{width:1440,height:900},headless:true}});
