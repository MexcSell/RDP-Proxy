import assert from 'node:assert/strict';
import { createHash, randomBytes } from 'node:crypto';
import { execFileSync, spawn } from 'node:child_process';
import { once } from 'node:events';
import { createServer } from 'node:http';
import { createServer as httpsServer } from 'node:https';
import { connect } from 'node:net';
import { mkdtemp, readFile, writeFile, rm } from 'node:fs/promises';
import { dirname, join } from 'node:path';
import { tmpdir } from 'node:os';
import { setTimeout as delay } from 'node:timers/promises';
import { test } from 'node:test';

test('HTTPS via CONNECT with deduplication, revalidation, repair and resume', {timeout:120000}, async t => {
  const root = await mkdtemp(join(tmpdir(), 'paired-local-origin-'));
  execFileSync(join(import.meta.dirname, 'python.exe'), ['-B', join(import.meta.dirname,'fixture_cert.py'), root]);
  const content = randomBytes(24 * 1024 ** 2);
  const small = content.subarray(0,1_009_319);
  const smallDigest = createHash('sha256').update(small).digest('hex');
  const smallRequests: string[] = [];
  const sha256 = createHash('sha256').update(content).digest('hex');
  const ranges: number[] = [];
  let fullGets=0, partialFailure=true, probeAttempts=0, sequentialTries=0;
  let failing = false;
  const origin = httpsServer({
    key: await readFile(join(root,'origin-test.key')), cert: await readFile(join(root,'origin-test.pem')),
  }, (req, res) => {
    const match = /^bytes=(\d+)-(\d+)$/.exec(req.headers.range ?? '');
    if (req.url === '/small') {
      assert.ok(match);
      smallRequests.push(req.headers.range!);
      const start=Number(match[1]),end=Math.min(small.length-1,Number(match[2]));
      res.writeHead(206, {'cache-control':'public',etag:'"small"',
        'content-range':'bytes '+start+'-'+end+'/'+small.length, 'content-length':end-start+1});
      res.end(small.subarray(start,end+1));
      return;
    }
    if (req.url === '/no-range') {
      fullGets++;
      res.writeHead(200,{'content-length':content.length});
      res.end(content);
      return;
    }
    if (req.url === '/sequential-reset') {
      res.writeHead(200,{'content-length':content.length});
      if (++sequentialTries===1) res.write(content.subarray(0,32768),()=>setTimeout(()=>res.destroy(),100));
      else res.end(content);
      return;
    }
    if (req.url === '/reset' && req.headers.range==='bytes=0-2097151' && ++probeAttempts===1) {
      res.writeHead(503,{'retry-after':'0'});
      res.end();
      return;
    }
    if (req.url === '/single' || req.url === '/parallel') {
      const start = match ? Number(match[1]) : 0;
      const end = match ? Number(match[2]) : content.length-1;
      res.writeHead(match ? 206 : 200, {
        ...(match ? {'content-range':'bytes '+start+'-'+end+'/'+content.length} : {}),
        ...(req.url === '/parallel' ? {etag:'"v2"'} : {}),
        'content-length': end-start+1,
      });
      // Simulate an origin with a separate 4 MiB/s limit per connection.
      let pos = start;
      const tick = () => {
        if (res.destroyed) return;
        const next = Math.min(pos+131072,end+1);
        res.write(content.subarray(pos,next));
        pos=next;
        if (pos<=end) setTimeout(tick,31.25);
        else res.end();
      };
      tick();
      return;
    }
    assert.ok(match);
    const start = Number(match[1]), end = Number(match[2]);
    ranges.push(start);
    if (failing && start > 0) {
      res.writeHead(503);
      res.end();
      return;
    }
    res.writeHead(206, {'cache-control':'public', etag:'"v1"',
      'content-range':'bytes '+start+'-'+end+'/'+content.length, 'content-length':end-start+1});
    if(req.url==='/reset' && partialFailure && start===0 && end>0) {
      partialFailure=false;
      res.write(content.subarray(0,262144),()=>setTimeout(()=>res.destroy(),100));
      return;
    }
    res.end(content.subarray(start, end+1));
  });
  origin.listen(0,'127.0.0.1');
  await once(origin,'listening');
  t.after(()=>{origin.closeAllConnections();origin.close();});
  let tunnels = 0;
  const proxy = createServer();
  proxy.on('connect',(req,down) => {
    assert.equal(req.url,'1.1.1.1:443');
    assert.equal(req.headers['x-paired-download'],'1');
    tunnels++;
    const up = connect(origin.address().port,'127.0.0.1', () => {
      down.write('HTTP/1.1 200 Connection Established\r\n\r\n');
      down.pipe(up).pipe(down);
    });
    down.on('error', () => up.destroy());
    up.on('error', () => down.destroy());
  });
  proxy.listen(0,'127.0.0.1');
  await once(proxy,'listening');
  t.after(()=>{proxy.close();});
  let denial = false, attempts=0;
  const firstGateway=createServer();
  firstGateway.on('connect',(_req,socket)=>{
    attempts++;
    socket.on('error',()=>socket.destroy());
    socket.end('HTTP/1.1 '+(denial?'403 Forbidden':'503 Unavailable')+'\r\nContent-Length: 0\r\n\r\n');
  });
  firstGateway.listen(0,'127.0.0.1');
  await once(firstGateway,'listening');
  t.after(()=>{firstGateway.close();});
  // Isolate both ports and the test CA in a child process, leaving running clients alone.
  for (const file of ['download.ts','download-api.ts']) {
    const source = await readFile(join(import.meta.dirname,file),'utf8');
    await writeFile(join(root,file), source
      .replace('?? [18768]', '?? [' + firstGateway.address().port + ',' + proxy.address().port + ']')
      .replace('port: 18769','port: 0')
      .replace("'Download API listening on 127.0.0.1:18769'", 'server.address().port'));
  }
  const token = randomBytes(32).toString('hex');
  const api = spawn(process.execPath, [join(root,'download-api.ts')], {
    env:{...process.env,NODE_EXTRA_CA_CERTS:join(root,'origin-test.pem'), LOCALAPPDATA:root, PAIRED_DOWNLOAD_TOKEN:token},
    stdio:['ignore','pipe','inherit'],
  });
  const exited = once(api, 'exit');
  t.after(async()=>{
    api.kill();
    await exited;
    if (dirname(root) === tmpdir()) await rm(root, {recursive:true, force:true, maxRetries:3});
  });
  const [line] = await Promise.race([once(api.stdout,'data'), exited.then(()=>{throw Error('API exited');})]);
  const url = 'http://127.0.0.1:'+Number(line)+'/api/v1/downloads';
  const headers = {authorization:'Bearer '+token, 'content-type':'application/json'};
  async function submit(name='file') {
    const body = JSON.stringify({url:'https://1.1.1.1/'+name, sha256:name==='small'?smallDigest:sha256, bytesPerSecond:32*1024**2});
    return (await fetch(url,{headers,method:'POST',body})).json();
  }
  async function waitFor(id: string, expected='COMPLETED', digest=sha256) {
    for (let i=0;i<350;i++) {
      const job = await (await fetch(url+'/'+id,{headers})).json();
      if (job.status === expected) {
        if (expected === 'COMPLETED') assert.equal(job.digest,digest);
        return job;
      }
      assert.notEqual(job.status,'FAILED');
      await delay(40);
    }
    throw new Error('Job timeout');
  }
  const start = performance.now();
  const first = await submit();
  assert.equal((await submit()).id,first.id);
  await waitFor(first.id);
  assert.ok(performance.now()-start >= 730);
  assert.equal(tunnels,2);
  assert.equal(attempts,2);
  denial=true;
  await waitFor((await submit('denied')).id,'FAILED');
  assert.equal(tunnels,2);
  denial=false;
  assert.equal(ranges.length,5);
  assert.deepEqual([...ranges].sort((a,b)=>a-b).slice(0,2),[0,2097152]);
  ranges.length=0;
  const hit = await waitFor((await submit()).id);
  assert.equal(hit.progress.reused, content.length);
  assert.deepEqual(ranges,[0]);
  await writeFile(join(root,'PairedAppProxy','downloads',hit.id+'.download'),Buffer.alloc(content.length));
  const repaired = await waitFor((await submit()).id);
  assert.equal(repaired.progress.received,content.length);
  failing=true;
  const interrupted = await submit('different');
  const failed = await waitFor(interrupted.id,'FAILED');
  assert.ok(failed.progress.retries >= 2);
  ranges.length=0;
  failing=false;
  await fetch(url+'/'+interrupted.id+'/retry',{headers,method:'POST'});
  const resumed = await waitFor(interrupted.id);
  assert.equal(resumed.progress.reused,2097152);
  assert.equal(ranges.length,5);
  await waitFor((await submit('no-range')).id);
  assert.equal(fullGets,1,'reuse the full response if the server ignores Range');
  ranges.length=0;
  const recovered=await waitFor((await submit('reset')).id);
  assert.ok(recovered.progress.retries>=2);
  assert.ok(ranges.includes(262144),'restart at the saved byte offset');
  assert.equal(probeAttempts,2);
  await waitFor((await submit('sequential-reset')).id);
  assert.equal(sequentialTries,2);
  const single=await waitFor((await submit('small')).id,'COMPLETED',smallDigest);
  assert.equal(single.progress.workers,1);
  assert.deepEqual(smallRequests,['bytes=0-2097151']);
  const cachedSmall=await waitFor((await submit('small')).id,'COMPLETED',smallDigest);
  assert.equal(cachedSmall.progress.reused,small.length);
  assert.deepEqual(smallRequests,['bytes=0-2097151','bytes=0-0']);
  if (process.env.PAIRED_BENCHMARK === '1') {
    for (const name of ['single','parallel']) {
      const before = performance.now();
      const complete = await waitFor((await submit(name)).id);
      const elapsed = performance.now()-before;
      console.log(name,complete.progress.workers,'workers', Math.round(elapsed),'ms',
        (content.length*8/elapsed/1000).toFixed(2),'Mbps');
    }
  }
});
