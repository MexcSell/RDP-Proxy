import { createHash, createCipheriv, createDecipheriv, randomBytes, randomUUID } from 'node:crypto';
import { isIP } from 'node:net';
import { publicAddress } from '../runtime/download.ts';

export const hash = input => createHash('sha256').update(input).digest('hex');
export const keyValid = input => typeof input === 'string' && /^[0-9a-f]{64}$/.test(input);
export const idValid = input => /^[a-f0-9]{8}-(?:[a-f0-9]{4}-){3}[a-f0-9]{12}$/.test(input);
export const weights = ['high','normal','high','low','high','normal','high'];

export function seal(key, id, value) {
  const iv = randomBytes(12);
  const c = createCipheriv('aes-256-gcm',Buffer.from(key,'hex'),iv);
  c.setAAD(Buffer.from(id));
  const data = Buffer.concat([c.update(value,'utf8'),c.final()]);
  return Buffer.concat([iv,c.getAuthTag(),data]).toString('base64');
}

export function unseal(key, id, data) {
  const b = Buffer.from(data,'base64');
  const d = createDecipheriv('aes-256-gcm',Buffer.from(key,'hex'),b.subarray(0,12));
  d.setAAD(Buffer.from(id));
  d.setAuthTag(b.subarray(12,28));
  return Buffer.concat([d.update(b.subarray(28)),d.final()]).toString();
}

export class Fault extends Error {
  constructor(status, message) {super(message);this.status=status;}
}

export function validate(user, body) {
  let url;
  try { url=new URL(body.url); } catch {throw new Fault(400,'Invalid URL');}
  if (url.protocol!=='https:' || url.port || url.username || url.password || url.hash ||
      !url.hostname.includes('.') || url.hostname.endsWith('.') || url.href.length>3000 ||
      (isIP(url.hostname) && !publicAddress(url.hostname))) throw new Fault(400,'Use public HTTPS on port 443');
  if (!user.domains.includes(url.hostname)) throw new Fault(403,'Destination outside account policy');
  const expected=body.sha256 ?? null, rate=body.bytesPerSecond ?? user.bytes_per_second;
  const priority=body.priority ?? 'normal';
  if ((expected!==null && !keyValid(expected)) || !Number.isSafeInteger(rate) ||
      rate<65536 || rate>user.bytes_per_second || !weights.includes(priority)) throw new Fault(400,'Invalid transfer options');
  return {url,expected,priority,rate};
}

export async function audit(db, user, job, name, details={}) {
  await db.query('INSERT INTO download_events(user_id,job_id,event,details) VALUES ($1,$2,$3,$4)',
    [user,job,name,JSON.stringify(details)]);
}

export async function createJob(db, key, user, body) {
  const {url,expected,priority,rate}=validate(user,body);
  const id=randomUUID(), fingerprint=hash(JSON.stringify([user.id,url.href,expected,rate]));
  await db.query('SELECT id FROM users WHERE id=$1 FOR UPDATE',[user.id]);
  const duplicate=await db.query("SELECT id,status FROM download_jobs WHERE user_id=$1 AND fingerprint=$2 AND status IN ('QUEUED','DOWNLOADING')",[user.id,fingerprint]);
  if(duplicate.rows.length) return {...duplicate.rows[0],duplicate:true};
  const usage=(await db.query("SELECT count(*) FILTER(WHERE j.status NOT IN ('CANCELLED','COMPLETED')) pending,coalesce(sum(f.size),0) used FROM download_jobs j LEFT JOIN download_files f ON f.job_id=j.id WHERE j.user_id=$1",[user.id])).rows[0];
  if(Number(usage.pending)>=16 || Number(usage.used)+(Number(usage.pending)+1)*5368709120>Number(user.disk_quota))
    throw new Fault(429,'Queue or disk reservation limit reached');
  await db.query("INSERT INTO download_jobs(id,user_id,encrypted_url,fingerprint,origin_hash,expected,rate,priority,status) VALUES($1,$2,$3,$4,$5,$6,$7,$8,'QUEUED')",
    [id,user.id,seal(key,id,url.href),fingerprint,hash(url.origin),expected,rate,priority]);
  await audit(db,user.id,id,'download.created',{priority,rate});
  return {id,status:'QUEUED'};
}

const transitions={
  pause:{QUEUED:'PAUSED',DOWNLOADING:'PAUSING'},
  resume:{PAUSED:'QUEUED'}, retry:{FAILED:'QUEUED'},
  cancel:{PAUSED:'CANCELLED',FAILED:'CANCELLED',QUEUED:'CANCELLED',DOWNLOADING:'CANCELLING',PAUSING:'CANCELLING'},
};
export async function change(db, user, id, action) {
  const row=(await db.query('SELECT status FROM download_jobs WHERE id=$1 AND user_id=$2 FOR UPDATE',[id,user])).rows[0];
  if(!row) throw new Fault(404,'Unknown job');
  const status=transitions[action]?.[row.status];
  if(!status) throw new Fault(409,'Unavailable transition');
  await db.query("UPDATE download_jobs SET status=$2,updated_at=now(),generation=generation+$3 WHERE id=$1",
    [id,status,status==='QUEUED'?1:0]);
  await audit(db,user,id,({resume:'download.resumed',retry:'download.retrying'})[action]??'download.'+status.toLowerCase());
  return {id,status};
}

export function rank(nodes, now=Date.now()) {
  const available=nodes.filter(n=>!n.cooldown || new Date(n.cooldown).getTime()<=now);
  const score=n=>{
    const total=Number(n.successes)+Number(n.failures);
    if (!total) return 1.01;
    return .30/(1+n.latency_ms/300)+.35*(n.mbps/(n.mbps+10))+
      .20*Number(n.successes)/total+.15/(1+Number(n.consecutive));
  };
  available.sort((a,b)=>score(b)-score(a));
  const opens=available.reduce((sum,n)=>sum+Number(n.successes??0),0);
  if(opens && opens%16===0 && available[0].successes>0){
    const alternatives=available.slice(1).filter(n=>n.successes>0 && !Number(n.consecutive));
    if(alternatives.length){
      const sample=alternatives[(opens/16-1)%alternatives.length];
      available.splice(available.indexOf(sample),1);
      available.unshift(sample);
    }
  }
  return available.map(n=>n.port);
}

export async function transaction(pool, fn) {
  const db=await pool.connect();
  try {
    await db.query('BEGIN');
    const result=await fn(db);
    await db.query('COMMIT');
    return result;
  } catch(error) {
    await db.query('ROLLBACK');
    throw error;
  } finally { db.release(); }
}
