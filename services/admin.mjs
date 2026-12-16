import { randomBytes,randomUUID } from 'node:crypto';
import { pool,migrate } from './config.mjs';
import { transaction,hash,audit } from './core.mjs';

const [cmd,name,allowed,limit]=process.argv.slice(2);
try {
  if(cmd==='migrate')await migrate();
  if(cmd!=='migrate') {
    if(!/^[a-z0-9_-]{1,48}$/.test(name??'')) throw Error('Invalid account name');
    const token=randomBytes(32).toString('hex');
    await transaction(pool,async db=>{
      if(cmd==='add' || cmd==='add-admin') {
        const domains=(allowed??'').toLowerCase().split(',');
        const rate=Number(limit??10485760);
        if(!domains.length || domains.some(d=>!/^[a-z0-9.-]+\.[a-z0-9-]+$/.test(d))) throw Error('Supply exact approved domains');
        const id=randomUUID();
        await db.query('INSERT INTO users(id,name,token_hash,domains,admin) VALUES($1,$2,$3,$4,$5)',[id,name,hash(token),domains,cmd==='add-admin']);
        await db.query('INSERT INTO bandwidth_policies(user_id,bytes_per_second) VALUES($1,$2)',[id,rate]);
        await audit(db,id,null,'account.created',{admin:cmd==='add-admin',rate,domains});
      } else {
        const id=(await db.query('SELECT id FROM users WHERE name=$1 FOR UPDATE',[name])).rows[0]?.id;
        if(!id) throw Error('Unknown user');
        if(cmd==='disable') {
          await db.query('UPDATE users SET enabled=false WHERE id=$1',[id]);
          await db.query("UPDATE download_jobs SET status=CASE WHEN status='QUEUED' THEN 'PAUSED' ELSE 'PAUSING' END WHERE user_id=$1 AND status IN ('DOWNLOADING','QUEUED')",[id]);
        } else if(cmd==='rotate') {
          await db.query('UPDATE users SET token_hash=$2 WHERE id=$1',[id,hash(token)]);
        } else if(cmd==='limit') {
          await db.query('UPDATE bandwidth_policies SET bytes_per_second=$2 WHERE user_id=$1',[id,Number(allowed)]);
        } else throw Error('Use migrate, add, add-admin, disable, rotate or limit');
        await audit(db,id,null,cmd==='limit'?'bandwidth.changed':'account.'+cmd,cmd==='limit'?{rate:Number(allowed)}:{});
      }
    });
    if(['add','add-admin','rotate'].includes(cmd)) console.log(token);
  }
} finally {await pool.end();}
