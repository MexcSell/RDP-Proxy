import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { randomBytes } from 'node:crypto';
import { once } from 'node:events';
import { mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';

test('loopback job API authenticates, persists a job, and reports terminal failure', { timeout: 15000 }, async () => {
  const root = await mkdtemp(join(tmpdir(), 'paired-download-api-'));
  const token = randomBytes(32).toString('hex');
  const url = 'http://127.0.0.1:18769/api/v1/downloads';
  const headers = { authorization: 'Bearer ' + token, 'content-type': 'application/json' };
  let id: string | undefined;
  try {
    for (const restart of [false, true]) {
      const server = spawn(process.execPath, [fileURLToPath(new URL('./download-api.ts', import.meta.url))], {
        env: { ...process.env, LOCALAPPDATA: root, PAIRED_DOWNLOAD_TOKEN: token },
        stdio: ['ignore', 'pipe', 'pipe'],
      });
      const exited = once(server, 'exit');
      try {
        await Promise.race([
          once(server.stdout, 'data'),
          exited.then(([code]) => { throw new Error('API exited with status ' + code); }),
        ]);
        assert.equal((await fetch(url)).status, 401);
        if (!restart) {
          for (const invalid of [{priority:'admin'}, {bytesPerSecond:-1}, {sha256:'short'}]) {
            const res = await fetch(url, {method:'POST', headers,
              body: JSON.stringify({url:'https://127.0.0.1/file', ...invalid})});
            assert.equal(res.status, 400);
          }
          const response = await fetch(url, {
            method: 'POST', headers, body: JSON.stringify({ url: 'https://127.0.0.1/file', priority:'low', bytesPerSecond:1048576 }),
          });
          assert.equal(response.status, 202);
          id = (await response.json()).id;
          const limit = Date.now() + 4000;
          while (Date.now() < limit) {
            const status = (await (await fetch(url + '/' + id, { headers })).json()).status;
            if (status === 'FAILED') break;
            await new Promise(resolve => setTimeout(resolve, 25));
          }
        }
        const response = await fetch(url + '/' + id, { headers });
        const record = await response.json();
        assert.equal(record.status, 'FAILED');
        assert.equal(record.priority, 'low');
        assert.equal(record.bytesPerSecond, 1048576);
        assert.equal(record.url, undefined);
        const metrics = await fetch('http://127.0.0.1:18769/api/v1/metrics', { headers });
        assert.match(await metrics.text(), /download_jobs_total\{state="FAILED"\} 1/);
      } finally {
        server.kill();
        await exited;
      }
    }
  } finally {
    await rm(root, { force: true, recursive: true });
  }
});
