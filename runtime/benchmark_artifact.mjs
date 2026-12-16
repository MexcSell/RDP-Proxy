// Run from trace_wan.py --artifact. No downloaded code is executed.
import { createHash } from 'node:crypto';
import { readFile, mkdtemp, rm } from 'node:fs/promises';
import { get } from 'node:https';
import { join, dirname } from 'node:path';
import { tmpdir } from 'node:os';
import { performance } from 'node:perf_hooks';
import { download, publicAddress } from './download.ts';

const port = Number(process.argv[2]);
const ip = process.argv[3];
if (!publicAddress(ip) || !Number.isInteger(port) || port<1024 || port>65535) throw Error('Bad fixture endpoint');
const wheel = process.argv.includes('--wheel');
const url = new URL(wheel ? 'https://files.pythonhosted.org/packages/c9/bc/b7db44f5f39f9d0494071bddae6880eb645970366d0a200022a1a93d57f5/pip-25.0.1-py3-none-any.whl' : 'https://registry.npmjs.org/luxon/-/luxon-3.7.2.tgz');
const expected = wheel ? 'c46efd13b6aa8279f33f2864459c8ce587ea6a1a59ee20de055868d8f7688f7f' : 'vtEhXh/gNjI9Yg1u4jX/0YVPMvxzHuGgCm6tC5kZyb08yjGWGnqAjGJvcXbqQR2P3MyMEFnRbpcdFS6PBcLqew==';
const size = wheel ? 1841526 : 1009319;
const root = await mkdtemp(join(tmpdir(), 'paired-artifact-'));
async function baseline(signal) {
  const response = await new Promise((ok, fail) => {
    get(url,{agent:false,signal, family:4, headers:{'Accept-Encoding':'identity'},
       lookup:(_name,_opts,done)=>done(null,ip,4)},ok).on('error',fail);
  });
  if (response.statusCode!==200 || Number(response.headers['content-length'])!==size) {
    response.destroy();
    throw Error('Unexpected HTTP response');
  }
  const chunks=[];
  let total=0;
  for await (const chunk of response) {
    total+=chunk.length;
    if(total>size) throw Error('Unexpected size');
    chunks.push(chunk);
  }
  return Buffer.concat(chunks);
}
try {
  const repeats = process.argv.includes('--repeat');
  const trials = repeats ? [2,0,2,2,0,0,2] : process.argv.includes('--default') ? [0,2,2,0,0,2,2,0] : [0,2,4,4,2,0];
  let cached;
  for(const [i,workers] of trials.entries()) {
    const start=performance.now(),signal=AbortSignal.timeout(120000);
    let progress, tag;
    const out=join(root,i+'.file');
    const row={path:workers?'proxy':'baseline',workers};
    try {
      const digest = workers && await download(url,out,undefined,signal,{
        routes:()=>[port],workerCount:trials.includes(4) ? workers : undefined,progress:p=>{progress=p;},
        cached,cacheTag:value=>{tag=value;}
      });
      const data=workers?await readFile(out):await baseline(signal);
      if(data.length!==size || createHash(wheel?'sha256':'sha512').update(data).digest(wheel?'hex':'base64')!==expected)
        throw Error('Integrity check failed');
      row.seconds=(performance.now()-start)/1000;
      row.mbps=+(size*8/row.seconds/1000000).toFixed(3);
      row.verified=true;
      if (repeats && workers && tag) cached={path:out,tag,digest};
    } catch(error) {
      row.error=error.message;
    }
    console.log(JSON.stringify({...row,workers:progress?.workers??row.workers,progress}));
  }
} finally {
  if(dirname(root)===tmpdir()) await rm(root,{recursive:true,force:true,maxRetries:3});
}
