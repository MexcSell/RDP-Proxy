import pg from 'pg';
import Redis from 'ioredis';
import { resolve, join } from 'node:path';
import { mkdir, readFile } from 'node:fs/promises';
import { keyValid, idValid } from './core.mjs';

const env=process.env;
export const key=env.PAIRED_DATA_KEY;
if(!keyValid(key) || !env.DATABASE_URL || !env.REDIS_URL || !env.PAIRED_STORAGE)
  throw Error('Configure PAIRED_DATA_KEY, DATABASE_URL, REDIS_URL and PAIRED_STORAGE');
export const storage=resolve(env.PAIRED_STORAGE);
await mkdir(storage,{recursive:true,mode:0o700});
export function output(id) {
  if(!idValid(id)) throw Error('Invalid file identifier');
  return join(storage,id+'.download');
}
export const pool=new pg.Pool({connectionString:env.DATABASE_URL,max:10,connectionTimeoutMillis:5000,statement_timeout:15000});
pool.on('error',()=>console.error('PostgreSQL connection unavailable'));
export function redis() {
  const connection=new Redis(env.REDIS_URL,{maxRetriesPerRequest:null,enableReadyCheck:true});
  connection.on('error',()=>console.error('Redis unavailable'));
  return connection;
}
export async function migrate() {
  await pool.query(await readFile(new URL('./migration.sql',import.meta.url),'utf8'));
  const ports=(env.PAIRED_GATEWAYS??'18768').split(',').map(Number);
  if(!ports.length || ports.length>8 || ports.some(p=>!Number.isInteger(p)||p<1024||p>65535))
    throw Error('Expected one to eight approved loopback proxy ports');
  await pool.query('UPDATE proxy_nodes SET enabled=false WHERE NOT (port=ANY($1::int[]))',[ports]);
  await pool.query('INSERT INTO proxy_nodes(port) SELECT DISTINCT unnest($1::int[]) ON CONFLICT(port) DO UPDATE SET enabled=true',[ports]);
}
export const serviceQueue='paired-downloads-v1';
