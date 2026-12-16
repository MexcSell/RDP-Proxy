import { createHash } from 'node:crypto';
import { createReadStream } from 'node:fs';
import { stat } from 'node:fs/promises';
import { download } from '../runtime/download.ts';
import { audit, rank, unseal, transaction, validate } from './core.mjs';

export async function recover(pool) {
  await pool.query("UPDATE download_jobs SET generation=generation+1,updated_at=now(),status=CASE status WHEN 'CANCELLING' THEN 'CANCELLED' WHEN 'PAUSING' THEN 'PAUSED' ELSE 'QUEUED' END WHERE status IN ('DOWNLOADING','PAUSING','CANCELLING') AND updated_at<now()-interval '2 minutes'");
}

export async function runJob({pool,key,output,transfer=download}, {id,generation}) {
  const claim=await pool.query("UPDATE download_jobs SET status='DOWNLOADING',updated_at=now() WHERE id=$1 AND generation=$2 AND status='QUEUED' RETURNING *",[id,generation])
    .catch(e=>{if(e.code==='23505')return {rows:[]};throw e;});
  const job=claim.rows[0];
  if(!job) return;
  const owner=job.user_id;
  const signal=new AbortController();
  let progress={}, validator, digest, size, inflight, updated=0;
  const start=Date.now();
  const note=(event,details)=>audit(pool,owner,id,event,details);
  const save=async()=>{
    const result=await pool.query("UPDATE download_jobs SET updated_at=now(),progress=$3 WHERE id=$1 AND generation=$2 RETURNING status",[id,generation,JSON.stringify(progress)]);
    if(result.rows[0]?.status!=='DOWNLOADING') signal.abort();
    if(Date.now()-updated>=2000 && progress.received!==undefined) {
      updated=Date.now();
      await note('download.progress',progress);
    }
  };
  const timer=setInterval(()=>{
    if (!inflight) inflight=save().catch(()=>signal.abort()).finally(()=>{inflight=null;});
  },1000);
  try {
    const user=(await pool.query('SELECT domains,bytes_per_second FROM users JOIN bandwidth_policies ON users.id=user_id WHERE enabled AND users.id=$1',[owner])).rows[0];
    const {url}=validate(user,{url:unseal(key,id,job.encrypted_url)});
    const path=output(id);
    await note('download.inspecting');
    const exists=await stat(path).catch(e=>{if(e.code!=='ENOENT')throw e;});
    if(exists) {
      if(!job.pending_digest) throw Error('Unexpected file');
      const h=createHash('sha256');
      for await(const chunk of createReadStream(path))h.update(chunk);
      digest=h.digest('hex');
      if(digest!==job.pending_digest || (job.expected && job.expected!==digest)) throw Error('Recovery integrity mismatch');
      size=exists.size;
    } else {
      const nodes=(await pool.query('SELECT port,latency_ms,mbps,successes,failures,consecutive,cooldown FROM proxy_nodes LEFT JOIN proxy_health USING(port) WHERE enabled')).rows;
      const previous=(await pool.query('SELECT c.job_id,c.validator,f.digest FROM cache_entries c JOIN download_files f USING(job_id) JOIN download_jobs j ON j.id=c.job_id WHERE j.user_id=$1 AND j.fingerprint=$2 ORDER BY c.stored_at DESC LIMIT 1',[owner,job.fingerprint])).rows[0];
      const events=[];
      const ports=new Set();
      const routes=()=>rank(nodes);
      const health=(port,ok,ms)=>{
        const n=nodes.find(n=>n.port===port);
        n.latency_ms=ms;
        n.consecutive=ok?0:Number(n.consecutive??0)+1;
        n.cooldown=n.consecutive>=3 ? new Date(Date.now()+30000) : null;
        n.successes=Number(n.successes??0)+Number(ok);
        n.failures=Number(n.failures??0)+Number(!ok);
        if(ok) ports.add(port);
        const event=!ok&&routes().some(p=>p!==port)?'proxy.failover':'proxy.health.changed';
        events.push(pool.query("INSERT INTO proxy_health(port,latency_ms,successes,failures,consecutive,cooldown) VALUES($1,$2,$3,$4,$4,$5) ON CONFLICT(port) DO UPDATE SET latency_ms=.75*proxy_health.latency_ms+.25*excluded.latency_ms, successes=proxy_health.successes+excluded.successes, failures=proxy_health.failures+excluded.failures, consecutive=CASE WHEN excluded.successes=1 THEN 0 ELSE proxy_health.consecutive+1 END,cooldown=excluded.cooldown,updated_at=now()",[port,ms,Number(ok),Number(!ok),n.cooldown])
          .then(()=>note(event,{port,ok,ms})).catch(()=>signal.abort()));
      };
      try {
        digest=await transfer(url,path,job.expected??undefined,signal.signal,{
          routes,health,bytesPerSecond:Math.min(job.rate,user.bytes_per_second),
          progress:p=>{progress={...p,speed_bps:Math.round(p.received*8000/Math.max(1,Date.now()-start))};},
          cached:previous?{path:output(previous.job_id),tag:previous.validator,digest:previous.digest}:undefined,
          cacheTag:tag=>{validator=tag;},
          beforePublish:async hash=>{
            const result=await pool.query("UPDATE download_jobs SET pending_digest=$3 WHERE id=$1 AND generation=$2 AND status='DOWNLOADING' RETURNING id",[id,generation,hash]);
            if(!result.rows.length)throw Error('Lease expired');
          },
          segment:async(slot,first,last,state,hash)=>{
            await pool.query('INSERT INTO download_segments VALUES($1,$2,$3,$4,$5,$6) ON CONFLICT(job_id,slot) DO UPDATE SET start_byte=excluded.start_byte,end_byte=excluded.end_byte,state=excluded.state,digest=excluded.digest',[id,slot,first,last,state,hash??null]);
            await note('download.segment.'+state.toLowerCase(),{slot,first,last});
          }
        });
        size=(await stat(path)).size;
        if(ports.size===1 && progress.speed_bps) await pool.query('UPDATE proxy_health SET mbps=$1 WHERE port=$2',[progress.speed_bps/1e6,[...ports][0]]);
      } finally {await Promise.all(events);}
    }
  } catch {
    digest=null;
  } finally {
    clearInterval(timer);
    await inflight;
  }
  await transaction(pool,async db=>{
    const active=(await db.query('SELECT status FROM download_jobs WHERE id=$1 AND generation=$2 FOR UPDATE',[id,generation])).rows[0];
    if(!active)return;
    const status=digest?'COMPLETED':active.status==='CANCELLING'?'CANCELLED':active.status==='PAUSING'?'PAUSED':'FAILED';
    if(digest) {
      await db.query('INSERT INTO download_files VALUES($1,$2,$3)',[id,digest,size]);
      if(validator) await db.query('INSERT INTO cache_entries(job_id,validator) VALUES($1,$2)',[id,validator]);
    }
    await db.query('UPDATE download_jobs SET status=$2,updated_at=now(),progress=$3 WHERE id=$1',[id,status,JSON.stringify(progress)]);
    await audit(db,owner,id,'download.'+status.toLowerCase(),progress);
  });
}
