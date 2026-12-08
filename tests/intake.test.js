import assert from 'node:assert/strict';
import { test } from 'node:test';
import { writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { canonical, digest, readJson } from '../lib/format.js';
import { estimateRequest } from '../lib/intake/profile.js';
import { normalizeRequest } from '../lib/intake/batch.js';
import { activatePolicy, initialize } from '../lib/policy/activate.js';
import { previewPolicy } from '../lib/policy/preview.js';
import { readPolicy } from '../lib/policy/contract.js';
import { stage, cancel, sweep } from '../lib/dispatch/stage.js';
import { dispatch } from '../lib/dispatch/handoff.js';
import { quotaStatus, requestStatus } from '../lib/journal/inspect.js';
import { code, request, setup, signedProof, start, tms } from './setup.js';

test('预检显示字段减量与占用上限，正式预留才持久改变额度', t => {
  const ctx = setup(t);
  const preview = estimateRequest(ctx.db, request(), tms(100));
  assert.equal(preview.disposition, 'fits');
  assert.deepEqual(preview.removed, ['local']);
  assert.equal(quotaStatus(ctx.db, tms(100)).routes[0].used, 0);
  assert.throws(() => requestStatus(ctx.db, 'batch-a', tms(100)), code('unknown_request'));
  const result = stage(ctx.db, request(), tms(100));
  assert.equal(preview.payloadHash, result.payloadHash);
  assert.equal(preview.bytes, result.bytes);
  const envelope = dispatch(ctx.db, result.id, signedProof(ctx, result, tms(101)), ctx.keys.desk.privateKey, tms(102));
  assert.deepEqual(envelope.payload.samples[0].metrics, { heat: 86.8, pressure: 18.5 });
  assert.equal(Buffer.byteLength(canonical(envelope.payload)), result.bytes);
  assert.equal(digest(envelope.payload), result.payloadHash);
  assert.equal(quotaStatus(ctx.db, tms(103)).routes[0].used, result.bytes);
});

test('必需字段缺失、未获准、目的不同或采样越界时保持额度为空', t => {
  const { db } = setup(t);
  assert.throws(() => stage(db, request('batch-a', { required: ['local'] }), tms(100)), code('required_forbidden'));
  assert.throws(() => stage(db, request('batch-a', { required: ['pressure'], measurements: [
    { sensor: 'furnace-a', at: start, metrics: { heat: 8 } }
  ] }), tms(100)), code('required_missing'));
  assert.throws(() => stage(db, request('batch-a', { purpose: 'resale' }), tms(100)), code('wrong_scope'));
  assert.throws(() => stage(db, request('batch-a', { route: 'unset' }), tms(100)), code('blocked_route'));
  assert.throws(() => stage(db, request('batch-a', { measurements: [
    { sensor: 'furnace-a', at: tms(101), metrics: { heat: 8 } }
  ] }), tms(100)), code('stale_sample'));
  assert.equal(quotaStatus(db, tms(101)).routes[0].available, 10000);
  assert.equal(stage(db, request(), tms(102)).state, 'reserved');
});

test('样本排序和必需字段排序不改变原请求，任何原始数据变化仍冲突', t => {
  const { db } = setup(t);
  const input = request('batch-a', { required: ['pressure','heat'] });
  input.measurements.push({ sensor: 'furnace-b', at: start, metrics: { heat: 70, pressure: 20 } });
  const reordered = { ...input, measurements: [...input.measurements].reverse(), required: [...input.required].reverse() };
  const first = stage(db, input, tms(100));
  const again = stage(db, reordered, tms(110));
  assert.equal(again.replayed, true);
  assert.equal(again.createdAt, first.createdAt);
  assert.equal(again.payloadHash, first.payloadHash);
  assert.equal(estimateRequest(db, reordered, tms(120)).disposition, 'existing');
  const changed = structuredClone(reordered);
  changed.measurements[1].metrics.local = 160;
  assert.throws(() => stage(db, changed, tms(120)), code('request_conflict'));
  assert.equal(estimateRequest(db, changed, tms(120)).disposition, 'conflict');
  const duplicate = { ...input, measurements: [input.measurements[0], input.measurements[0]] };
  assert.throws(() => normalizeRequest(duplicate), code('bad_input'));
});

test('额度拒绝没有业务记录，撤销后可办理同日新请求', t => {
  const { db } = setup(t, { options: { dailyBytes: 170 } });
  const first = stage(db, request(), tms(100));
  const other = request('batch-b');
  assert.equal(estimateRequest(db, other, tms(101)).disposition, 'over_budget');
  assert.throws(() => stage(db, other, tms(101)), code('quota_exceeded'));
  assert.throws(() => requestStatus(db, other.id, tms(102)), code('unknown_request'));
  assert.equal(cancel(db, first.id, tms(110)).charged, 0);
  assert.equal(cancel(db, first.id, tms(111)).replayed, true);
  assert.equal(stage(db, other, tms(112)).state, 'reserved');
});

test('过期未用预留自动释放，截止受采样年龄及策略窗口约束', t => {
  const { db } = setup(t, { options: { permitMinutes: 20, maxSampleAgeMinutes: 1, dailyBytes: 170 } });
  const first = stage(db, request(), tms(59000));
  assert.equal(first.expiresAt, tms(60001));
  assert.equal(requestStatus(db, first.id, tms(60001)).effectiveState, 'expired_pending_sweep');
  assert.equal(quotaStatus(db, tms(60001)).routes[0].used, 0);
  assert.deepEqual(sweep(db, tms(60001)).expired, [first.id]);
  assert.equal(requestStatus(db, first.id, tms(60001)).state, 'expired');
  assert.throws(() => stage(db, request('batch-b'), tms(60001)), code('stale_sample'));
  const noon = start + 3 * 3600000;
  const input = request('batch-c', { measurements: [{ sensor:'furnace-a',at:noon-1000,metrics:{heat:42} }] });
  assert.equal(stage(db, input, noon - 1).expiresAt, noon);
  assert.throws(() => stage(db, { ...input, id:'batch-d' }, noon), code('closed_window'));
});

test('策略预览比较字段、对端和历史占用，重复版本不会重新激活', t => {
  const ctx = setup(t);
  const first = stage(ctx.db, request(), tms(1));
  dispatch(ctx.db, first.id, signedProof(ctx, first), ctx.keys.desk.privateKey, tms(200));
  stage(ctx.db, request('batch-b'), tms(201));
  const policy = { version: 2, routes: [{ ...ctx.line, dailyBytes: first.bytes - 1,
    endpoint: 'alternative.example.invalid', fields: [{ name:'heat', use:'rounded', places:0 }] }] };
  const impact = previewPolicy(ctx.db, policy, tms(300));
  const [line] = impact.routes;
  assert.equal(line.targetChanged, true);
  assert.deepEqual(line.fieldChanges, { added: [], removed: ['pressure'], transformed: ['heat'] });
  assert.equal(line.willCancel, 1);
  assert.equal(line.awaitingResult, 1);
  assert.equal(line.retainedBytesToday, first.bytes);
  assert.equal(line.proposedHeadroom, 0);
  assert.equal(activatePolicy(ctx.db, policy, tms(300)).invalidated, 1);
  assert.equal(activatePolicy(ctx.db, policy, tms(500)).replayed, true);
  assert.throws(() => activatePolicy(ctx.db, { ...policy, version: 4 }, tms(501)), code('wrong_version'));
  assert.throws(() => activatePolicy(ctx.db, { ...policy, routes: [ctx.line] }, tms(501)), code('policy_conflict'));
  assert.equal(requestStatus(ctx.db, 'batch-b', tms(501)).state, 'cancelled');
  assert.equal(requestStatus(ctx.db, first.id, tms(501)).state, 'departed');
  assert.throws(() => initialize(ctx.db, { issuerKey: ctx.keys.extra.publicKey }, tms(502)), code('configuration_conflict'));
});

test('只接收合成端点且拒绝重复路由、输入歧义和超大文件', t => {
  const ctx = setup(t, { durable: true });
  assert.throws(() => readPolicy({ version: 2, routes: [{ ...ctx.line, endpoint:'public.example.net' }] }), code('bad_policy'));
  assert.throws(() => readPolicy({ version: 2, routes: [ctx.line, ctx.line] }), code('bad_input'));
  assert.throws(() => readPolicy({ version: 2, routes: [{ ...ctx.line, startMinute:1200,endMinute:600 }] }), code('bad_policy'));
  const path = join(ctx.root, 'test.json');
  writeFileSync(path, '{"x":1,"\\u0078":2}');
  assert.throws(() => readJson(path), code('bad_json'));
  writeFileSync(path, Buffer.from([255, 128]));
  assert.throws(() => readJson(path), code('bad_json'));
  writeFileSync(path, ' '.repeat(32));
  assert.throws(() => readJson(path, 20), code('bad_file'));
  writeFileSync(path, '{"a":[{"x":1},{"x":2}]}');
  assert.deepEqual(readJson(path).a.map(row => row.x), [1,2]);
});

test('预览同一路线的缩额不会在未激活前覆盖实际可用额度', t => {
  const ctx = setup(t);
  const hold = stage(ctx.db, request(), tms(1));
  const next = { version:2,routes:[{...ctx.line,dailyBytes:1}] };
  const preview = previewPolicy(ctx.db,next,tms(2));
  assert.equal(preview.routes[0].proposedHeadroom,1);
  assert.equal(quotaStatus(ctx.db,tms(2)).routes[0].capacity,10000);
  assert.equal(requestStatus(ctx.db,hold.id,tms(2)).state,'reserved');
  const old = estimateRequest(ctx.db,request('batch-b'),tms(3));
  assert.equal(old.disposition,'fits');
  const actual = activatePolicy(ctx.db,next,tms(3));
  assert.equal(actual.invalidated,1);
  assert.equal(estimateRequest(ctx.db,request('batch-b'),tms(4)).disposition,'over_budget');
  assert.equal(requestStatus(ctx.db,hold.id,tms(4)).charged,0);
});
