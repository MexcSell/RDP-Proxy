import { test } from 'node:test';
import assert from 'node:assert/strict';
import { randomUUID,randomBytes } from 'node:crypto';
import { once } from 'node:events';
import { readFile, writeFile,mkdtemp,rm } from 'node:fs/promises';
import { join } from 'node:path';
import { tmpdir } from 'node:os';
import { WebSocket } from 'ws';
import { seal,unseal,rank,validate,hash } from './core.mjs';
import { buildApi } from './api.mjs';
import { runJob,recover } from './processor.mjs';

const key=randomBytes(32).toString('hex');
test('encrypted URLs are bound to the job and failover excludes cooling nodes',()=>{
  const body=seal(key,'first','secret');
  assert.equal(unseal(key,'first',body),'secret');
  assert.throws(()=>unseal(key,'second',body));
  assert.deepEqual(rank([{port:1,cooldown:new Date(Date.now()+60000)},{port:2}]),[2]);
  const healthy = {latency_ms:1,mbps:10,successes:15,failures:0,consecutive:0};
  assert.deepEqual(rank([{...healthy,port:1},{...healthy,successes:1,port:2,latency_ms:300}]),[2,1]);
  for(const url of ['http://example.org','https://localhost/','https://127.0.0.1','https://example.org:8181','https://other.org']){
    assert.throws(()=>validate({domains:['example.org'],bytes_per_second:65536},{url}));
  }
});

test('PostgreSQL migration, user isolation, job controls, worker events, files and recovery',{timeout:90000},async t=>{
  const {PGlite}=await import(process.env.PGLITE_MODULE||'@electric-sql/pglite');
  const db=new PGlite();
  const sql=await readFile(new URL('./migration.sql',import.meta.url),'utf8');
  await db.exec(sql);
  await db.exec(sql);
  const pool={query:db.query.bind(db),connect:async()=>({query:db.query.bind(db),release(){}})};
  const root=await mkdtemp(join(tmpdir(),'paired-services-'));
  const output=id=>join(root,id+'.download');
  const api=buildApi({pool,key,output});
  const owners=[randomUUID(),randomUUID()];
  const tokens=owners.map(()=>randomBytes(32).toString('hex'));
  for(const [index,id] of owners.entries()){
    await db.query("INSERT INTO users(id,name,token_hash,domains,admin) VALUES($1,$2,$3,'{example.org}',$4)",[id,'user'+index,hash(tokens[index]),!index]);
    await db.query('INSERT INTO bandwidth_policies(user_id,bytes_per_second) VALUES($1,1000000)',[id]);
  }
  await db.exec('INSERT INTO proxy_nodes VALUES(18768,true)');
  api.listen(0,'127.0.0.1');
  await once(api,'listening');
  const base='http://127.0.0.1:'+api.address().port;
  const ws=new WebSocket(base.replace('http:','ws:')+'/events');
  t.after(async()=>{
    ws.terminate();api.closeAllConnections();api.close();
    await db.close();
    await rm(root,{force:true,recursive:true,maxRetries:4});
  });
  await once(ws,'open');
  ws.send(tokens[0]);
  await once(ws,'message');
  const message=once(ws,'message');
  function request(path='',method='GET',user=0,body){
    return fetch(base+'/api/v1/downloads'+path,{method,headers:{Authorization:'Bearer '+tokens[user],'content-type':'application/json'},body:JSON.stringify(body)});
  }
  assert.equal((await request('','GET',2)).status,401);
  const data={url:'https://example.org/file'};
  const record=await request('','POST',0,data);
  assert.equal(record.status,202);
  const {id}=await record.json();
  assert.equal((await (await request('','POST',0,data)).json()).id,id);
  assert.equal((await request('/'+id,'GET',1)).status,404);
  assert.equal((await request('/'+id+'/pause','POST',1)).status,404);
  assert.equal((await (await request('/'+id+'/pause','POST')).json()).status,'PAUSED');
  assert.equal((await (await request('/'+id+'/resume','POST')).json()).status,'QUEUED');
  const transfer=async(url,file,expected,signal,opts)=>{
    assert.equal(url.href,data.url);
    assert.deepEqual(opts.routes(),[18768]);
    opts.health(18768,true,10);
    opts.progress({received:4,reused:0,workers:1,total:4,retries:0});
    await opts.segment(0,0,3,'COMPLETED',hash('test'));
    await opts.beforePublish(hash('test'));
    await writeFile(file,'test');
    opts.cacheTag('"v1"');
    return hash('test');
  };
  await runJob({pool,key,output,transfer},{id,generation:1});
  assert.equal((await (await request('/'+id)).json()).status,'COMPLETED');
  assert.equal(await (await request('/'+id+'/file')).text(),'test');
  assert.equal((await (await request('/'+id+'/segments')).json()).length,1);
  const [payload]=await message;
  assert.equal(JSON.parse(payload)[0].event,'download.created');
  const metrics=await fetch(base+'/api/v1/metrics',{headers:{authorization:'Bearer '+tokens[0]}});
  assert.match(await metrics.text(),/paired_jobs_n\{status="COMPLETED"\} 1/);
  const other=await (await request('','POST',1,data)).json();
  await db.query("UPDATE download_jobs SET status='DOWNLOADING',updated_at=now()-interval '3 minutes' WHERE id=$1",[other.id]);
  await recover(pool);
  assert.equal((await (await request('/'+other.id,'GET',1)).json()).status,'QUEUED');
  assert.equal((await (await request('/'+other.id,'DELETE',1)).json()).status,'CANCELLED');
  // One real HTTP connection and an independent account token per reader.
  // PGlite serializes database calls, so this measures API isolation only.
  const accounts=Array.from({length:100},()=>({id:randomUUID(),job:randomUUID(),token:randomBytes(32).toString('hex')}));
  await db.query(`INSERT INTO users(id,name,token_hash)
    SELECT owner,owner::text,digest FROM json_to_recordset($1::json) AS x(owner uuid,digest text)`,
    [JSON.stringify(accounts.map(a=>({owner:a.id,digest:hash(a.token)})))]);
  await db.exec(`INSERT INTO bandwidth_policies(user_id,bytes_per_second)
    SELECT id,1000000 FROM users WHERE name=id::text`);
  await db.query(`INSERT INTO download_jobs(id,user_id,encrypted_url,fingerprint,origin_hash,rate,priority,status)
    SELECT job,id,'test','test','test',1000000,'normal','PAUSED'
    FROM json_to_recordset($1::json) AS x(id uuid,job uuid)`,
    [JSON.stringify(accounts.map(({id,job})=>({id,job})))]);
  for(const n of [1,10,50,100]){
    const durations=await Promise.all(accounts.slice(0,n).map(async ({token,job})=>{
      const start=performance.now();
      const res=await fetch(base+'/api/v1/downloads',{headers:{Authorization:'Bearer '+token},signal:AbortSignal.timeout(30000)});
      assert.equal(res.status,200);
      assert.deepEqual((await res.json()).map(j=>j.id),[job]);
      return performance.now()-start;
    }));
    durations.sort((a,b)=>a-b);
    t.diagnostic(n+' authenticated job lists, p95 '+Math.round(durations[Math.ceil(.95*n)-1])+' ms');
  }
});
