import assert from 'node:assert/strict';
import { test } from 'node:test';
import { planRanges, validRange, publicAddress, schedule, cacheAllowed, transferPlan, TransferWindow } from './download.ts';

test('congestion reduces new requests, shares retry-after and recovers gradually', () => {
  const control = new TransferWindow(8);
  control.backoff(2000, 100);
  assert.equal(control.limit,4);
  assert.equal(control.until,2100);
  control.backoff(500, 200);
  assert.equal(control.limit,2);
  assert.equal(control.until,2100);
  control.completed(400000,500,1000);
  assert.equal(control.limit,2);
  for(let i=0;i<2;i++) control.completed(400000,500,2200);
  assert.equal(control.limit,3);
  const capped = new TransferWindow(4,100000);
  capped.completed(120000,1000,2000);
  assert.equal(capped.limit,3);
  for(let i=0;i<10;i++) capped.backoff(100,3000);
  assert.equal(capped.limit,1);
});

test('waiting workers cannot overrun the window and cancellation releases them', async () => {
  const control = new TransferWindow(1);
  const cancel = new AbortController();
  await control.enter(cancel.signal);
  const blocked = control.enter(cancel.signal);
  cancel.abort();
  await assert.rejects(blocked, {name:'AbortError'});
  assert.equal(control.waiting.size,0);
  const retry = control.enter(new AbortController().signal);
  assert.equal(control.active,1);
  control.leave();
  await retry;
  assert.equal(control.active,1);
  control.leave();
});

test('prefix and remaining slots cover each file once within the database slot limit', () => {
  for (const size of [1_000_000, 1_009_319, 3*524288, 10_000_000, 500_000_000, 5*1024**3]) {
    for (const count of [undefined,1,2,4,8,16]) {
      const {ranges} = transferPlan(size, count);
      assert.deepEqual(ranges[0],[0,Math.min(size,count ? 524288 : 2097152)-1]);
      if (!count && size <= 2097152) {
        assert.equal(transferPlan(size).workers,1);
        assert.equal(ranges.length,1);
      }
      assert.ok(ranges.length <= 64);
      let next=0;
      for (const [start,end] of ranges) {
        assert.equal(start,next);
        assert.ok(end>=start);
        next=end+1;
      }
      assert.equal(next,size);
    }
  }
});

test('only explicitly public, unvarying responses qualify for revalidation', () => {
  assert.equal(cacheAllowed({'cache-control':'public, max-age=60'}), true);
  for (const control of ['public, private', 'public, no-store', 'max-age=3600', 'public, no-cache']) {
    assert.equal(cacheAllowed({'cache-control':control}), false);
  }
  assert.equal(cacheAllowed({'cache-control':'public',vary:'Accept'}), false);
  assert.equal(cacheAllowed({'cache-control':'public','set-cookie':['session=foo']}), false);
});

test('bounded workers take additional chunks on large downloads', () => {
  const size = 256 * 1024 ** 2;
  const { workers, ranges } = schedule(size);
  assert.equal(workers, 4);
  assert.equal(ranges.length, 32);
  assert.equal(ranges.at(-1)?.[1], size - 1);
  assert.equal(schedule(5 * 1024 ** 3).ranges.length, 64);
  assert.equal(schedule(12 * 1024 ** 2).ranges.length, 2);
  assert.equal(schedule(24 * 1024 ** 2).ranges.length, 4);
});

test('ranges cover the representation exactly', () => {
  assert.deepEqual(planRanges(11, 4), [[0, 1], [2, 4], [5, 7], [8, 10]]);
});

test('only exact, identity-encoded ranges of the probed version are accepted', () => {
  const headers = { 'content-range': 'bytes 2-4/11', etag: '"version"' };
  assert.equal(validRange(206, headers, [2, 4], 11, '"version"'), true);
  assert.equal(validRange(200, headers, [2, 4], 11, '"version"'), false);
  assert.equal(validRange(206, headers, [2, 5], 11, '"version"'), false);
  assert.equal(validRange(206, headers, [2, 4], 11, '"old"'), false);
  assert.equal(validRange(206, { ...headers, 'content-encoding': 'gzip' }, [2, 4], 11, '"version"'), false);
});

test('download policy rejects non-public and non-IPv4 endpoints', () => {
  for (const ip of ['0.0.0.0', '127.0.0.1', '10.0.0.1', '100.64.0.1', '169.254.169.254',
                    '192.0.2.1', '198.18.0.1', '224.0.0.1', '::ffff:127.0.0.1']) {
    assert.equal(publicAddress(ip), false, ip);
  }
  assert.equal(publicAddress('1.1.1.1'), true);
});
