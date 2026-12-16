import { lookup } from 'node:dns/promises';
import { createHash } from 'node:crypto';
import { createReadStream, createWriteStream } from 'node:fs';
import { link, mkdir, open, readdir, rename, rm, stat, statfs } from 'node:fs/promises';
import { Agent, request } from 'node:http';
import type { IncomingHttpHeaders, IncomingMessage } from 'node:http';
import { BlockList, isIPv4 } from 'node:net';
import { dirname, join, resolve } from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { Transform } from 'node:stream';
import { pipeline } from 'node:stream/promises';
import { setTimeout as delay } from 'node:timers/promises';
import { connect } from 'node:tls';

type Range = [number, number];
const MAX_BYTES = 5 * 1024 ** 3;
// The fixed-worker benchmark needs multiple ranges even for a 1 MB artifact.
const firstRange = (override?: number) => override ? 512 * 1024 : 2 * 1024 ** 2;
const blocked = new BlockList();
for (const [network, prefix] of [
  ['0.0.0.0', 8], ['10.0.0.0', 8], ['100.64.0.0', 10], ['127.0.0.0', 8],
  ['169.254.0.0', 16], ['172.16.0.0', 12], ['192.0.0.0', 24], ['192.0.2.0', 24],
  ['192.88.99.0', 24], ['192.168.0.0', 16], ['198.18.0.0', 15],
  ['198.51.100.0', 24], ['203.0.113.0', 24], ['224.0.0.0', 3],
] as const) {
  blocked.addSubnet(network, prefix);
}

export function publicAddress(address: string) {
  return isIPv4(address) && !blocked.check(address);
}

export function planRanges(size: number, workers: number): Range[] {
  const count = Math.min(size, workers);
  return Array.from({ length: count }, (_, i) => [
    Math.floor(size * i / count), Math.floor(size * (i + 1) / count) - 1,
  ]);
}

export function schedule(size: number, limit?: number) {
  const workers = limit ?? (size < 100_000_000 ? 2 : size < 500_000_000 ? 4 : 8);
  if (![1,2,4,8,16].includes(workers)) throw new Error('Invalid worker count');
  // Keep the first allocation balanced even when all connections are equally fast.
  const waves = Math.max(1, Math.min(8, Math.ceil(size / (workers * 8 * 1024 ** 2))));
  const slots = Math.min(64,workers * waves);
  return { workers, ranges: planRanges(size, slots) };
}

// Keep the same boundaries on retry, including when a cached file fails verification.
export function transferPlan(size: number, limit?: number) {
  const first = firstRange(limit);
  if (size <= first) return {workers:1, ranges:[[0,size - 1] as Range]};
  const { workers, ranges } = schedule(size, limit);
  const remaining = size < 3 * first ? Math.max(1, workers - 1)
    : Math.min(63, ranges.length);
  const prefix: Range = [0, first - 1];
  return { workers, ranges: [prefix, ...planRanges(size - first, remaining)
    .map(([a,b]):Range => [a + first, b + first])] };
}

// An origin can reduce concurrency for the whole job. Never abandon healthy
// in-flight responses or change the persisted range layout to do so.
export class TransferWindow {
  maximum: number;
  limit: number;
  rate?: number;
  until = 0;
  active = 0;
  successes = 0;
  waiting = new Set<() => void>();

  constructor(maximum: number, rate?: number) {
    this.limit = this.maximum = maximum;
    this.rate = rate;
  }

  backoff(ms: number, now = performance.now()) {
    this.until = Math.max(this.until, now + ms);
    this.limit = Math.max(1, Math.floor(this.limit / 2));
    this.successes = 0;
  }

  completed(bytes: number, elapsedMs: number, now = performance.now()) {
    if (now < this.until) return;
    // A single stream already filling the configured budget needs no competitors.
    if (this.rate && elapsedMs >= 250 && 1000 * bytes >= .95 * this.rate * elapsedMs) {
      this.limit = Math.max(1, this.limit - 1);
      this.successes = 0;
    } else if (++this.successes >= this.limit) {
      this.limit = Math.min(this.maximum, this.limit + 1);
      this.successes = 0;
    }
  }

  async enter(signal: AbortSignal) {
    for (;;) {
      signal.throwIfAborted();
      const wait = this.until - performance.now();
      if (wait > 0) await delay(Math.ceil(wait), undefined, {signal});
      else if (this.active < this.limit) {
        this.active++;
        return;
      } else {
        await new Promise<void>(resolve => {
          const wake = () => {
            this.waiting.delete(wake);
            signal.removeEventListener('abort', wake);
            resolve();
          };
          this.waiting.add(wake);
          signal.addEventListener('abort', wake, {once:true});
        });
      }
    }
  }

  leave() {
    this.active--;
    for (const wake of this.waiting) wake();
  }
}

export function validRange(
  status: number | undefined, headers: IncomingHttpHeaders, [start, end]: Range,
  total: number, validator: string,
) {
  return status === 206 && headers['content-range'] === 'bytes ' + start + '-' + end + '/' + total
    && headers.etag === validator && identityEncoding(headers);
}

function identityEncoding(headers: IncomingHttpHeaders) {
  return !headers['content-encoding'] || headers['content-encoding'] === 'identity';
}

async function origin(url: URL) {
  if (url.protocol !== 'https:' || url.username || url.password || url.port || url.hash) {
    throw new Error('Use an HTTPS URL on port 443, without embedded credentials or a fragment.');
  }
  const addresses = await lookup(url.hostname, { all: true });
  if (!addresses.length || addresses.some(({ family, address }) =>
    family === 4 ? !publicAddress(address) : !/^[23][0-9a-f]{3}:/i.test(address))) {
    throw new Error('The origin has a non-public address.');
  }
  const ipv4 = addresses.find(({ family }) => family === 4);
  if (!ipv4) throw new Error('The origin must offer a public IPv4 address.');
  return ipv4.address;
}

class GatewayDenied extends Error {}

// An agent belongs to exactly one validated origin and one pinned address.
// There is no fallback to an ordinary TCP connection on CONNECT failure.
function tunnelPool(url: URL, ip: string, signal: AbortSignal, options: Options) {
  const sockets=options.workerCount===16?16:8;
  const agent = new Agent({ keepAlive: true, maxSockets: sockets, maxFreeSockets: sockets, timeout: 30_000 });
  agent.createConnection = (_options, callback) => {
    const gateways = options.routes?.() ?? [18768];
    let index = 0;
    const dial = () => {
      const port = gateways[index++];
      if (!Number.isInteger(port) || port < 1 || port > 65535 || signal.aborted) {
        callback(new Error('No authorized download gateway.'));
        return;
      }
      const started = performance.now();
      let handled = false;
      const failure = (error: Error, retry = true) => {
        if (handled) return;
        handled = true;
        if (!signal.aborted) options.health?.(port, false, performance.now()-started);
        if (retry && !signal.aborted && index < gateways.length) dial();
        else callback(error);
      };
      const tunnel = request({
        host: '127.0.0.1', port, method: 'CONNECT', path: ip + ':443',
        headers: { Host: ip + ':443', 'X-Paired-Download': '1' }, agent: false, signal,
      });
      tunnel.setTimeout(30_000, () => tunnel.destroy(new Error('CONNECT timed out.')));
      tunnel.on('error', failure);
      tunnel.once('connect', (reply, raw, head) => {
        if (handled) { raw.destroy(); return; }
        if (reply.statusCode !== 200 || head.length) {
          raw.destroy();
          const retry = [502,503,504].includes(reply.statusCode ?? 0);
          failure(retry ? new Error('Start Local or Proxy server mode and check the upstream connection.')
            : new GatewayDenied('The selected gateway refused this download.'), retry);
          return;
        }
        handled = true;
        options.health?.(port, true, performance.now()-started);
        const socket = connect({
          socket: raw,
          signal,
          host: url.hostname,
          servername: isIPv4(url.hostname) ? undefined : url.hostname,
          minVersion: 'TLSv1.2',
          rejectUnauthorized: true,
        });
        const failed = (error: Error) => callback(error);
        socket.once('error', failed);
        socket.once('secureConnect', () => {
          socket.removeListener('error', failed);
          callback(null, socket);
        });
        socket.setTimeout(30_000, () => socket.destroy(new Error('TLS connection timed out.')));
      });
      tunnel.end();
    };
    dial();
    return undefined;
  };
  return agent;
}

function get(url: URL, agent: Agent, headers: Record<string, string>, signal: AbortSignal) {
  return new Promise<IncomingMessage>((accept, reject) => {
    const transfer = request({
      agent, host: url.hostname, path: url.pathname + url.search, signal,
      headers: { ...headers, 'Accept-Encoding': 'identity' },
    }, accept);
    transfer.once('error', reject);
    transfer.setTimeout(30_000, () => transfer.destroy(new Error('Origin connection timed out.')));
    transfer.end();
  });
}

export type Progress = { received: number; reused: number; total: number | null; retries: number; workers: number };
type Options = {
  workerCount?: number;
  beforePublish?: (digest: string) => Promise<void>;
  routes?: () => number[];
  health?: (port: number, ok: boolean, ms: number) => void;
  segment?: (slot: number, start: number, end: number, state: string, digest?: string) => Promise<void>;
  bytesPerSecond?: number; progress?: (info: Progress) => void;
  cached?: { path: string; tag: string; digest: string };
  cacheTag?: (tag: string) => void;
};

export function cacheAllowed(headers: IncomingHttpHeaders) {
  const control = (headers['cache-control'] ?? '').toLowerCase();
  return !headers['set-cookie'] && !headers.vary && !headers.pragma &&
    control.split(',').some(d => d.trim() === 'public') &&
    !/private|no-store|no-cache|"/.test(control);
}
type Meter = (bytes: number, signal: AbortSignal) => Promise<void>;

async function writeBody(response: IncomingMessage, file: string, expected: number | null, signal: AbortSignal, meter: Meter, offset=0) {
  let received = 0;
  const count = new Transform({
    transform(chunk: Buffer, _encoding, done) {
      received += chunk.length;
      if (received > (expected ?? MAX_BYTES)) done(new Error('Response exceeded the permitted size.'));
      else meter(chunk.length, signal).then(() => done(null, chunk), done);
    },
  });
  await pipeline(response, count, createWriteStream(file, offset ? { flags:'r+', start:offset } : { flags:'wx' }), { signal });
  if (expected !== null && received !== expected) throw new Error('Response ended before the expected size.');
}

class SequentialRequired extends Error {}

class TemporaryOriginFailure extends Error {
  delayMs: number;

  constructor(retryAfter: string | undefined) {
    super('The origin temporarily refused a segment.');
    const seconds = retryAfter && /^\d+$/.test(retryAfter) ? Number(retryAfter) : undefined;
    const delay = seconds === undefined ? Date.parse(retryAfter ?? '') - Date.now() : seconds * 1000;
    this.delayMs = Number.isNaN(delay) ? 0 : Math.max(0, delay);
  }
}

async function fileDigest(path: string, signal: AbortSignal) {
  const hash = createHash('sha256');
  for await (const chunk of createReadStream(path, { signal })) hash.update(chunk);
  return hash.digest('hex');
}

async function syncFile(path: string) {
  const file = await open(path, 'r+');
  try { await file.sync(); } finally { await file.close(); }
}

export async function download(url: URL, output: string, expectedDigest?: string, cancel?: AbortSignal, options: Options = {}) {
  const ip = await origin(url);
  const rate = options.bytesPerSecond;
  const allowance = rate ? Math.ceil(MAX_BYTES * 1000 / rate) : 0;
  const timeout = AbortSignal.timeout(60 * 60 * 1000 + allowance);
  const deadline = cancel ? AbortSignal.any([timeout, cancel]) : timeout;
  const key = createHash('sha256').update(output.toLowerCase()).digest('hex');
  const work = join(dirname(output), '.paired-download-' + key);
  await mkdir(work, { recursive: true });
  const staged = join(work, 'complete');
  const state = new DatabaseSync(join(work, 'state.db'));
  const lease = new DatabaseSync(join(work, 'lease.db'));
  const agent = tunnelPool(url, ip, deadline, options);
  const info: Progress = { received: 0, reused: 0, total: null, retries: 0, workers: 1 };
  let available = 0;
  const meter: Meter = async (bytes, signal) => {
    info.received += bytes;
    options.progress?.({ ...info });
    if (options.bytesPerSecond) {
      const now = performance.now();
      available = Math.max(available, now) + bytes * 1000 / options.bytesPerSecond;
      await delay(available - now, undefined, { signal });
    }
  };
  try {
    // SQLite releases the per-output writer lock when the process exits, including a crash.
    lease.exec('BEGIN EXCLUSIVE');
    state.exec('PRAGMA synchronous=FULL; CREATE TABLE IF NOT EXISTS parts (slot INTEGER PRIMARY KEY, version TEXT NOT NULL, digest TEXT NOT NULL)');
    const previous = state.prepare('SELECT version, digest FROM parts WHERE slot = ?');
    const save = state.prepare('INSERT OR REPLACE INTO parts VALUES (?, ?, ?)');
    const forget = state.prepare('DELETE FROM parts WHERE slot = ?');
    const existing = await stat(output).catch((error: NodeJS.ErrnoException) => {
      if (error.code !== 'ENOENT') throw error;
      return null;
    });
    if (existing) throw new Error('The output file already exists.');
    await rm(staged, { force: true });
    // Retry only explicit download GETs. Arbitrary requests crossing CONNECT
    // stay opaque and are never replayed.
    const probeEnd = options.cached || previous.get(0) ? 0 : firstRange(options.workerCount) - 1;
    async function inspect() {
      for (let attempt=0; ; attempt++) {
        try {
          const result=await get(url,agent,{ Range:'bytes=0-'+probeEnd },deadline);
          if (![429,500,502,503,504].includes(result.statusCode ?? 0)) return result;
          result.destroy();
          throw new TemporaryOriginFailure(result.headers['retry-after']);
        } catch (error) {
          if (deadline.aborted || attempt>=2 || error instanceof GatewayDenied) throw error;
          const wait=error instanceof TemporaryOriginFailure ? error.delayMs : 0;
          if(wait>60_000)throw error;
          info.retries++;
          options.progress?.({...info});
          await delay(Math.max(wait,500 * 2 ** attempt),undefined,{signal:deadline});
        }
      }
    }
    const volume = await statfs(work);
    const probe = await inspect();
    const total = Number(/^bytes 0-\d+\/(\d+)$/.exec(probe.headers['content-range'] ?? '')?.[1]);
    const reserve = 256 * 1024 ** 2;
    const free = volume.bavail * volume.bsize;
    if (free < reserve + (Number.isSafeInteger(total) ? 2 * total : 0)) {
      probe.destroy();
      throw new Error('Insufficient free space for a verified download.');
    }
    const tag = probe.headers.etag;
    let canSegment = Number.isSafeInteger(total) && total >= 1_000_000 && total <= MAX_BYTES
      && typeof tag === 'string' && /^"[\x21\x23-\x7e]*"$/.test(tag)
      && validRange(probe.statusCode, probe.headers, [0, Math.min(probeEnd, total-1)], total, tag);
    const whole = Number.isSafeInteger(total) && total > 0 && total <= probeEnd + 1
      && probe.statusCode === 206 && identityEncoding(probe.headers)
      && probe.headers['content-range'] === 'bytes 0-' + (total-1) + '/' + total;
    if (canSegment && !probeEnd) {
      let bytes = 0;
      for await (const chunk of probe) {
        bytes += chunk.length;
        if (bytes > 1) break;
      }
      canSegment = bytes === 1;
    } else if (!canSegment && !whole && probe.statusCode !== 200) {
      probe.destroy();
      if (probe.statusCode !== 206 && probe.statusCode !== 416) {
        throw new Error('The origin refused the download inspection.');
      }
    }
    let segmented = false;
    let cacheable = canSegment && cacheAllowed(probe.headers) && !url.search;
    const cached = options.cached;
    // Validate against a fresh one-byte GET through today's proxy route, then
    // hash a separate local copy before publication. Never trust a filename.
    if (cacheable && cached && cached.tag === tag && (!expectedDigest || cached.digest === expectedDigest.toLowerCase())) {
      try {
        if ((await stat(cached.path)).size === total) {
          await pipeline(createReadStream(cached.path), createWriteStream(staged, { flags: 'wx' }), { signal: deadline });
          if (await fileDigest(staged, deadline) === cached.digest) {
            info.total = info.reused = total;
            info.workers = 0;
            options.progress?.({ ...info });
            segmented = true;
          }
        }
      } catch {
        deadline.throwIfAborted();
      }
      if (!segmented) await rm(staged, { force: true });
    }
    if (canSegment && !segmented) {
      const { workers, ranges } = transferPlan(total, options.workerCount);
      const window = new TransferWindow(workers, rate);
      info.total = total;
      info.workers = workers;
      const group = new AbortController();
      const paths = ranges.map((_, index) => join(work, String(index)));
      const version = createHash('sha256').update(JSON.stringify([url.href, tag, total, ranges])).digest('hex');
      let failure: unknown;
      async function fetchPart(index: number) {
        const [start, end] = ranges[index];
        try {
          const saved = previous.get(index);
          if (saved?.version === version) {
            const size = await stat(paths[index]).then(info => info.size, () => -1);
            if (size === end - start + 1 && await fileDigest(paths[index], deadline) === saved.digest) {
              cacheable = false;
              info.reused += size;
              await options.segment?.(index, start, end, 'REUSED', String(saved.digest));
              options.progress?.({ ...info });
              return;
            }
          }
          forget.run(index);
          const temporary = paths[index] + '.part';
          await rm(paths[index], { force: true });
          await rm(temporary, { force: true });
          let offset = 0;
          for (let attempt = 0; ; attempt++) {
            const rateTime = rate ? Math.ceil((end - start + 1) * workers * 1000 / rate) : 0;
            const signal = AbortSignal.any([deadline, group.signal, AbortSignal.timeout(15 * 60 * 1000 + rateTime)]);
            let writing = false;
            let entered = false;
            try {
              await window.enter(signal);
              entered = true;
              info.workers = window.limit;
              const began = performance.now();
              const next = start + offset;
              const response = index === 0 && attempt === 0 && probeEnd ? probe : await get(url, agent, {
                Range: 'bytes=' + next + '-' + end, 'If-Range': tag,
              }, signal);
              if (!validRange(response.statusCode, response.headers, [next, end], total, tag)) {
                response.destroy();
                if (response.statusCode === 200 || response.statusCode === 206) throw new SequentialRequired();
                if ([412, 416].includes(response.statusCode ?? 0)) throw new SequentialRequired();
                if (![429, 500, 502, 503, 504].includes(response.statusCode ?? 0)) throw new GatewayDenied('The origin refused a range.');
                throw new TemporaryOriginFailure(response.headers['retry-after']);
              }
              if (!cacheAllowed(response.headers)) cacheable = false;
              writing = true;
              await writeBody(response, temporary, end - next + 1, signal, meter, offset);
              writing = false;
              offset = 0;
              window.completed(end - next + 1, performance.now() - began);
              window.leave();
              entered = false;
              const digest = await fileDigest(temporary, signal);
              await syncFile(temporary);
              await rename(temporary, paths[index]);
              save.run(index, version, digest);
              await options.segment?.(index, start, end, 'COMPLETED', digest);
              return;
            } catch (error) {
              if (entered) {
                if (error instanceof TemporaryOriginFailure) {
                  window.backoff(Math.min(60_000, Math.max(500 * 2 ** attempt, error.delayMs)));
                }
                window.leave();
              }
              if (!group.signal.aborted && !deadline.aborted) await options.segment?.(index, start, end, 'FAILED');
              if (error instanceof SequentialRequired || error instanceof GatewayDenied ||
                  attempt === 2 || group.signal.aborted || deadline.aborted) throw error;
              // Only continue the current job's partial after an exact 206
              // with the same strong validator. Recheck the remaining range
              // and the entire chunk digest before committing it.
              if (writing) {
                const length = await stat(temporary).then(s=>s.size,()=>0);
                offset = length > 0 && length <= end-start ? length : 0;
              }
              if (!offset) await rm(temporary, { force: true });
              await rm(paths[index], { force: true });
              const wait = error instanceof TemporaryOriginFailure ? error.delayMs : 0;
              if (wait > 60_000) throw error;
              info.retries++;
              options.progress?.({ ...info });
              await delay(Math.max(wait, 500 * 2 ** attempt) + Math.random() * 250,
                undefined, { signal: AbortSignal.any([deadline, group.signal]) });
            }
          }
        } catch (error) {
          failure ??= error;
          group.abort();
        }
      }
      let cursor = 0;
      await Promise.all(Array.from({ length: workers }, async () => {
        while (!group.signal.aborted && cursor < ranges.length) await fetchPart(cursor++);
      }));
      if (failure && !(failure instanceof SequentialRequired)) throw failure;
      if (!failure) {
        async function* parts() {
          for (const path of paths) yield* createReadStream(path);
        }
        await pipeline(parts(), createWriteStream(staged, { flags: 'wx' }), { signal: deadline });
        segmented = true;
      }
    }
    if (!segmented) {
      info.workers = 1;
      info.reused = 0;
      for (let attempt=0; ; attempt++) {
        try {
          const response = !attempt && (probe.statusCode === 200 || whole) ? probe : await get(url, agent, {}, deadline);
          const length = response.headers['content-length'];
          const expected = whole && response === probe ? total : length === undefined ? null : Number(length);
          if ([429,500,502,503,504].includes(response.statusCode ?? 0)) {
            response.destroy();
            throw new TemporaryOriginFailure(response.headers['retry-after']);
          }
          if ((response.statusCode !== 200 && !(response === probe && whole)) || !identityEncoding(response.headers)
            || (expected !== null && (!Number.isSafeInteger(expected) || expected < 0 || expected > MAX_BYTES))) {
            response.destroy();
            throw new Error('The origin did not return a supported file response within the size limit.');
          }
          info.total = expected;
          if (free < reserve + (expected ?? MAX_BYTES)) {
            response.destroy();
            throw new Error('Insufficient space for sequential transfer.');
          }
          await writeBody(response, staged, expected, deadline, meter);
          break;
        } catch (error) {
          const wait = error instanceof TemporaryOriginFailure ? error.delayMs : 0;
          if (attempt >= 2 || deadline.aborted || wait > 60_000 || (!(error instanceof TemporaryOriginFailure)
            && !['ECONNRESET','EPIPE','ETIMEDOUT','ERR_STREAM_PREMATURE_CLOSE'].includes((error as NodeJS.ErrnoException).code ?? ''))) throw error;
          await rm(staged, {force:true});
          info.retries++;
          options.progress?.({...info});
          await delay(Math.max(wait,500 * 2 ** attempt), undefined, {signal:deadline});
        }
      }
    }
    const digest = await fileDigest(staged, deadline);
    if (expectedDigest && digest !== expectedDigest.toLowerCase()) throw new Error('SHA-256 did not match.');
    await syncFile(staged);
    await options.beforePublish?.(digest);
    deadline.throwIfAborted();
    await link(staged, output);
    if (segmented && cacheable && tag) options.cacheTag?.(tag);
    state.exec('DELETE FROM parts');
    for (const file of await readdir(work)) {
      if (/^\d{1,2}(?:\.part)?$/.test(file)) await rm(join(work, file), { force: true });
    }
    if (import.meta.main) console.log((info.workers > 1 ? 'Parallel transfer' : 'Single stream') + ' completed. SHA-256 ' + digest);
    return digest;
  } finally {
    agent.destroy();
    // Only the lease owner may alter staging files.
    try {
      if (lease.isTransaction) await rm(staged, { force: true });
    } finally {
      state.close();
      lease.close();
    }
  }
}

if (import.meta.main) {
  const [, , url, output, digest, extra] = process.argv;
  if (!url || !output || extra || (digest && !/^[a-f0-9]{64}$/i.test(digest))) {
    console.error('Usage: node runtime/download.ts HTTPS_URL OUTPUT_FILE [SHA256]');
    process.exitCode = 2;
  } else {
    const pause = new AbortController();
    process.once('SIGINT', () => pause.abort(new Error('Paused. Repeat the command to resume verified segments.')));
    try {
      await download(new URL(url), resolve(output), digest, pause.signal);
    } catch (error) {
      console.error(pause.signal.aborted ? pause.signal.reason.message
        : error instanceof Error ? error.message : 'Download failed.');
      process.exitCode = 1;
    }
  }
}
