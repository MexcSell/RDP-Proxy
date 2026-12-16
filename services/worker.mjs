import { Worker,Queue } from 'bullmq';
import { redis,serviceQueue,pool,key,output } from './config.mjs';
import { weights } from './core.mjs';
import { recover,runJob } from './processor.mjs';

const connection=redis();
const q=new Queue(serviceQueue,{connection});
const worker=new Worker(serviceQueue,job=>runJob({pool,key,output},job.data),
  {connection,concurrency:2,lockDuration:60000});
worker.on('failed',()=>console.error('Worker task failed. The database will reconcile the job.'));
worker.on('error',()=>console.error('Worker connection error'));
q.on('error',()=>console.error('Queue connection error'));
let busy=false, closing=false,cycle=0;
async function dispatch(){
  if(closing||busy)return;
  busy=true;
  try {
    if(cycle++%30===0)await recover(pool);
    const turn=await connection.incr('paired:scheduler');
    const priority=weights[(turn-1)%weights.length];
    const jobs=await pool.query("SELECT j.id,j.generation FROM download_jobs j JOIN users u ON j.user_id=u.id WHERE j.status='QUEUED' AND u.enabled AND NOT EXISTS (SELECT 1 FROM download_jobs a WHERE a.status IN ('DOWNLOADING','PAUSING','CANCELLING') AND (a.user_id=j.user_id OR a.origin_hash=j.origin_hash)) ORDER BY (j.priority=$1) DESC,j.created_at LIMIT 1",[priority]);
    for(const job of jobs.rows) await q.add('download',job,{jobId:job.id+'-'+job.generation,removeOnComplete:true,removeOnFail:true});
  }catch{console.error('Dispatch unavailable. Retrying.');}
  finally{busy=false;}
}
const timer=setInterval(dispatch,1000);
await dispatch();
async function stop(){
  if(closing)return;
  closing=true;
  clearInterval(timer);
  await worker.close();
  await q.close();
  await connection.quit();
  await pool.end();
}
process.once('SIGINT',stop);
process.once('SIGTERM',stop);
