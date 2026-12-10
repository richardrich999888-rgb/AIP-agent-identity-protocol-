import {writeFile} from 'node:fs/promises';
import {testSite} from './support/site.mjs';
const instance=await testSite();
await writeFile(process.env.TEST_SITE_PORT, new URL(instance.url).port);
await new Promise(resolve => process.on('SIGTERM', resolve));
await instance.mf.dispose();
