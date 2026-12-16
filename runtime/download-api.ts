import { randomUUID, timingSafeEqual } from 'node:crypto';
import { createReadStream } from 'node:fs';
import { mkdir, stat } from 'node:fs/promises';
import { createServer } from 'node:http';
import type { IncomingMessage, ServerResponse } from 'node:http';
import { join, resolve } from 'node:path';
import { pipeline } from 'node:stream/promises';
import { DatabaseSync } from 'node:sqlite';
import { download } from './download.ts';
import type { Progress } from './download.ts';

type Job = {
  id: string;
  url: string;
  status: string;
  digest: string | null;
  created: number;
  priority: string;
  bytesPerSecond: number;
  expected: string | null;
  validator: string | null;
  progress: string | null;
};

const token = process.env.PAIRED_DOWNLOAD_TOKEN ?? '';
const embedded = process.argv[2] === '--panel';
let closing = false;
const localAppData = process.env.LOCALAPPDATA;
if (!/^[a-f0-9]{64}$/i.test(token) || !localAppData) {
  throw new Error('Configure PAIRED_DOWNLOAD_TOKEN as 32 random bytes in hexadecimal.');
}
const authorization = Buffer.from('Bearer ' + token);
const directory = resolve(localAppData, 'PairedAppProxy', 'downloads');
await mkdir(directory, { recursive: true });
const database = new DatabaseSync(join(directory, 'jobs.db'));
database.exec("PRAGMA busy_timeout=3000; PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL; CREATE TABLE IF NOT EXISTS jobs (id TEXT PRIMARY KEY, url TEXT NOT NULL, status TEXT NOT NULL, digest TEXT, created INTEGER NOT NULL)");
const columns = new Set(database.prepare('PRAGMA table_info(jobs)').all().map(c => c.name));
for (const [name, type] of Object.entries({
  priority: "TEXT NOT NULL DEFAULT 'normal'", bytesPerSecond: 'INTEGER NOT NULL DEFAULT 0',
  expected: 'TEXT', validator: 'TEXT', progress: 'TEXT',
})) {
  if (!columns.has(name)) database.exec('ALTER TABLE jobs ADD COLUMN ' + name + ' ' + type);
}
database.exec('CREATE INDEX IF NOT EXISTS jobs_url ON jobs(url, status)');
const list = database.prepare('SELECT * FROM jobs ORDER BY created DESC LIMIT 100');
const find = database.prepare('SELECT * FROM jobs WHERE id = ?');
const next = database.prepare("SELECT * FROM jobs WHERE status = 'QUEUED' AND priority = ? ORDER BY created, id LIMIT 1");
const duplicate = database.prepare("SELECT * FROM jobs WHERE url = ? AND expected IS ? AND bytesPerSecond = ? AND status IN ('QUEUED','DOWNLOADING') LIMIT 1");
const recent = database.prepare("SELECT * FROM jobs WHERE url = ? AND status = 'COMPLETED' AND validator IS NOT NULL ORDER BY created DESC LIMIT 1");
const history = database.prepare('UPDATE jobs SET progress = ?, validator = ? WHERE id = ?');
const turns = ['high', 'normal', 'high', 'low', 'high', 'normal', 'high'];
let turn = 0;
const status = database.prepare('UPDATE jobs SET status = ?, digest = ? WHERE id = ?');
const pending = database.prepare("SELECT COUNT(*) AS count FROM jobs WHERE status IN ('QUEUED','DOWNLOADING','PAUSING','PAUSED','FAILED')");
const create = database.prepare("INSERT INTO jobs (id,url,status,created,priority,bytesPerSecond,expected) VALUES (?, ?, 'QUEUED', ?, ?, ?, ?)");
type Active = { id: string; stop: AbortController; target: 'PAUSED' | 'CANCELLED'; progress: Progress | null };
let active: Active | undefined;

function output(id: string) {
  return join(directory, id + '.download');
}

function runNext() {
  if (active || closing) return;
  let candidate: Job | undefined;
  for (let i = 0; i < turns.length && !candidate; i++) {
    candidate = next.get(turns[turn]) as Job | undefined;
    turn = (turn + 1) % turns.length;
  }
  if (!candidate) return;
  const job = candidate;
  const previous = recent.get(job.url) as Job | undefined;
  const running: Active = { id: job.id, stop: new AbortController(), target: 'PAUSED', progress: null };
  active = running;
  status.run('DOWNLOADING', null, job.id);
  let validator: string | null = null;
  void download(new URL(job.url), output(job.id), job.expected ?? undefined, running.stop.signal, {
    bytesPerSecond: job.bytesPerSecond,
    progress: info => { running.progress = info; },
    cached: previous?.validator && previous.digest ?
      {path: output(previous.id), tag: previous.validator, digest: previous.digest} : undefined,
    cacheTag: tag => { validator = tag; },
  }).then(
    digest => status.run('COMPLETED', digest, job.id),
    () => status.run(running.stop.signal.aborted ? running.target : 'FAILED', null, job.id),
  ).finally(() => {
    history.run(JSON.stringify(running.progress), validator, job.id);
    active = undefined;
    runNext();
  });
}

function send(response: ServerResponse, code: number, payload: unknown) {
  response.writeHead(code, { 'content-type': 'application/json', 'cache-control': 'no-store' });
  response.end(JSON.stringify(payload));
}

function visible({ id, status, digest, created, priority, bytesPerSecond, progress }: Job) {
  return { id, status, digest, created, priority, bytesPerSecond,
    progress: active?.id === id ? active.progress : JSON.parse(progress ?? 'null') };
}

async function body(request: IncomingMessage) {
  let size = 0;
  const chunks: Buffer[] = [];
  for await (const chunk of request) {
    size += chunk.length;
    if (size > 4096) throw new Error('Body too large');
    chunks.push(chunk);
  }
  return JSON.parse(Buffer.concat(chunks).toString('utf8'));
}

async function handle(request: IncomingMessage, response: ServerResponse) {
  const supplied = Buffer.from(request.headers.authorization ?? '');
  if (supplied.length !== authorization.length || !timingSafeEqual(supplied, authorization)) {
    send(response, 401, { error: 'Authentication required' });
    return;
  }
  if (request.url === '/api/v1/metrics' && request.method === 'GET') {
    const rows = database.prepare('SELECT status, COUNT(*) AS count FROM jobs GROUP BY status').all();
    response.writeHead(200, { 'content-type': 'text/plain; version=0.0.4', 'cache-control': 'no-store' });
    response.write(rows.map(row => 'download_jobs_total{state="' + row.status + '"} ' + row.count + '\n').join(''));
    for (const key of ['received', 'reused', 'workers', 'retries'] as const) {
      response.write('download_active_' + key + ' ' + (active?.progress?.[key] ?? 0) + '\n');
    }
    response.end();
    return;
  }
  if (request.url === '/api/v1/downloads') {
    if (request.method === 'GET') {
      send(response, 200, (list.all() as Job[]).map(visible));
      return;
    }
    if (request.method === 'POST') {
      if (!request.headers['content-type']?.startsWith('application/json')) {
        send(response, 415, { error: 'Use application/json' });
        return;
      }
      let url: URL;
      let priority: string, rate: number, expected: string | null;
      try {
        const value = await body(request);
        priority = value.priority ?? 'normal';
        rate = value.bytesPerSecond ?? 0;
        expected = value.sha256 ?? null;
        if (!['high','normal','low'].includes(priority) || !Number.isSafeInteger(rate) ||
          (rate !== 0 && (rate < 65536 || rate > 1_000_000_000)) ||
          (expected !== null && (typeof expected !== 'string' || !/^[0-9a-f]{64}$/i.test(expected)))) {
          throw new Error('Invalid download options');
        }
        expected = expected?.toLowerCase() ?? null;
        if (typeof value.url !== 'string') throw new Error('Invalid URL');
        url = new URL(value.url);
        if (url.protocol !== 'https:' || url.username || url.password || url.port || url.hash) throw new Error('Invalid URL');
      } catch {
        send(response, 400, { error: 'Check the HTTPS URL, priority, bandwidth limit and SHA-256.' });
        return;
      }
      const existing = duplicate.get(url.href, expected, rate) as Job | undefined;
      if (existing) {
        send(response, 202, { ...visible(existing), duplicate: true });
        return;
      }
      if (Number(pending.get()?.count) >= 16) {
        send(response, 429, { error: 'The download queue is full' });
        return;
      }
      const id = randomUUID();
      create.run(id, url.href, Date.now(), priority, rate, expected);
      send(response, 202, { id, status: 'QUEUED' });
      runNext();
      return;
    }
  }
  const match = /^\/api\/v1\/downloads\/([a-f0-9-]{36})(?:\/(file|pause|resume|retry))?$/.exec(request.url ?? '');
  const job = match && find.get(match[1]) as Job | undefined;
  if (!job || !match) {
    send(response, 404, { error: 'Download not found' });
    return;
  }
  const action = match[2];
  if (!action && request.method === 'GET') {
    send(response, 200, visible(job));
  } else if (action === 'file' && request.method === 'GET' && job.status === 'COMPLETED') {
    const path = output(job.id);
    const info = await stat(path);
    response.writeHead(200, {
      'content-type': 'application/octet-stream', 'content-length': info.size,
      'content-disposition': 'attachment; filename="' + job.id + '.download"', 'cache-control': 'no-store',
    });
    await pipeline(createReadStream(path), response);
  } else if ((action === 'pause' && request.method === 'POST' && ['QUEUED', 'DOWNLOADING'].includes(job.status)) ||
    (!action && request.method === 'DELETE' && ['QUEUED', 'DOWNLOADING', 'PAUSED', 'FAILED'].includes(job.status))) {
    const target = action === 'pause' ? 'PAUSED' : 'CANCELLED';
    if (active?.id === job.id) {
      active.target = target;
      status.run('PAUSING', null, job.id);
      active.stop.abort();
      send(response, 202, { id: job.id, status: 'PAUSING' });
    } else {
      status.run(target, null, job.id);
      send(response, 200, { id: job.id, status: target });
    }
  } else if (request.method === 'POST' && ((action === 'resume' && job.status === 'PAUSED') ||
    (action === 'retry' && job.status === 'FAILED'))) {
    status.run('QUEUED', null, job.id);
    send(response, 202, { id: job.id, status: 'QUEUED' });
    runNext();
  } else {
    send(response, 409, { error: 'Action unavailable for this download' });
  }
}

const server = createServer({ requestTimeout: 15_000, headersTimeout: 10_000 }, (request, response) => {
  void handle(request, response).catch(() => {
    if (response.headersSent) response.destroy();
    else send(response, 500, { error: 'Download service error' });
  });
});
server.maxConnections = 32;
server.listen({ host: '127.0.0.1', port: 18769, exclusive: true }, () => {
  database.exec("UPDATE jobs SET status = 'PAUSED' WHERE status IN ('DOWNLOADING', 'PAUSING')");
  runNext();
  console.log('Download API listening on 127.0.0.1:18769');
  if (embedded) {
    process.stdin.once('end', () => {
      closing = true;
      server.close();
      active?.stop.abort();
    });
    process.stdin.resume();
  }
});
