import assert from 'node:assert/strict';
import { test } from 'node:test';
import { spawn } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { openDesk } from '../lib/database.js';
import { stage, cancel } from '../lib/dispatch/stage.js';
import { dispatch } from '../lib/dispatch/handoff.js';
import { flagUncertain, settle } from '../lib/dispatch/closeout.js';
import { assertChannel, readPermit } from '../lib/dispatch/protocol.js';
import { ingestResults } from '../lib/dispatch/import-results.js';
import { operationsQueue } from '../lib/dispatch/worklist.js';
import { quotaStatus, requestStatus, readEventPage } from '../lib/journal/inspect.js';
import { activatePolicy } from '../lib/policy/activate.js';
import { verifyDocument } from '../lib/signature.js';
import { code, request, setup, send, signedProof, signedResult, tms } from './setup.js';

test('TLS 见证须匹配对端、载荷、连接、新鲜度和可信采集者', t => {
  const ctx = setup(t);
  const hold = stage(ctx.db, request(), tms(50));
  const sendWith = (proof, now = tms(200), privateKey = ctx.keys.desk.privateKey) => dispatch(ctx.db, hold.id, proof, privateKey, now);
  const matching = signedProof(ctx, hold);
  assert.throws(() => sendWith(signedProof(ctx, hold, tms(100), { port:8443 })), code('peer_mismatch'));
  assert.throws(() => sendWith(signedProof(ctx, hold, tms(100), { verified:false })), code('peer_mismatch'));
  assert.throws(() => sendWith(signedProof(ctx, hold, tms(100), { id:'batch-b' })), code('wrong_binding'));
  assert.throws(() => sendWith(signedProof(ctx, hold, tms(100), {}, ctx.keys.extra)), code('bad_signature'));
  assert.throws(() => sendWith(signedProof(ctx, hold, tms(40))), code('stale_channel'));
  assert.throws(() => sendWith(matching, tms(40000)), code('stale_channel'));
  assert.throws(() => sendWith(matching, tms(200), ctx.keys.extra.privateKey), code('wrong_key'));
  assert.equal(requestStatus(ctx.db, hold.id, tms(200)).state, 'reserved');
  const first = sendWith(matching);
  assert.equal(first.replayed, false);
  assert.equal(verifyDocument('permit', first.permit, ctx.keys.desk.publicKey, readPermit).id, hold.id);
  assertChannel(ctx.line, matching.body);
  assert.deepEqual(sendWith(matching, tms(201)), { ...first, replayed: true });
  assert.throws(() => sendWith(signedProof(ctx, hold, tms(101)), tms(202)), code('departure_conflict'));
  assert.throws(() => sendWith(matching, tms(121000)), code('expired_permit'));
});

test('归账验证原始连接、签发窗口和字节，晚到结果只释放有证据的占用', t => {
  const ctx = setup(t);
  const { reservation, packet } = send(ctx);
  const id = reservation.id;
  assert.throws(() => flagUncertain(ctx.db, id, tms(500)), code('still_in_window'));
  assert.throws(() => cancel(ctx.db, id, tms(500)), code('wrong_state'));
  const unknown = flagUncertain(ctx.db, id, tms(121000));
  assert.equal(unknown.charged, reservation.bytes);
  assert.equal(flagUncertain(ctx.db, id, tms(121001)).replayed, true);
  assert.throws(() => settle(ctx.db, id, signedResult(ctx, packet, 'absent', tms(121002), { bytes:1 }), tms(121003)),
    code('wrong_delivery'));
  assert.throws(() => settle(ctx.db, id, signedResult(ctx, packet, 'delivered', tms(300), { channel: 'f'.repeat(64) }), tms(121003)),
    code('wrong_binding'));
  assert.throws(() => settle(ctx.db, id, signedResult(ctx, packet, 'delivered', tms(121003)), tms(121003)),
    code('wrong_delivery'));
  const confirmation = signedResult(ctx, packet, 'absent', tms(121005));
  const cleared = settle(ctx.db, id, confirmation, tms(121010));
  assert.equal(cleared.state, 'absent');
  assert.equal(cleared.charged, 0);
  assert.deepEqual(settle(ctx.db, id, confirmation, tms(121020)), { ...cleared, replayed: true });
  assert.throws(() => settle(ctx.db, id, signedResult(ctx, packet, 'delivered'), tms(121021)), code('receipt_conflict'));
  assert.equal(quotaStatus(ctx.db, tms(121022)).routes[0].used, 0);
});

test('新策略撤回未发旧许可，已发结果在重启后按原见证资格归账', t => {
  const ctx = setup(t, { durable: true });
  const outgoing = send(ctx);
  const pending = stage(ctx.db, request('batch-b'), tms(250));
  const next = { version: 2, routes: [{ ...ctx.line, witness: ctx.keys.extra.publicKey }] };
  assert.equal(activatePolicy(ctx.db, next, tms(300)).invalidated, 1);
  assert.throws(() => dispatch(ctx.db, pending.id, signedProof(ctx, pending, tms(301)), ctx.keys.desk.privateKey, tms(302)), code('wrong_state'));
  ctx.close(ctx.db);
  ctx.db = ctx.add(openDesk(ctx.path));
  const signedByWrongWitness = signedResult(ctx, outgoing.packet, 'delivered', tms(400), {}, ctx.keys.extra);
  const signedByOriginal = signedResult(ctx, outgoing.packet, 'delivered', tms(400));
  const batch = ingestResults(ctx.db, { observations: [signedByWrongWitness, signedByOriginal, signedByOriginal] }, tms(450));
  assert.deepEqual(batch.rejected.map(item => [item.index,item.code]), [[0,'bad_signature']]);
  assert.deepEqual(batch.applied.map(item => [item.index,item.replayed]), [[1,false],[2,true]]);
  assert.equal(requestStatus(ctx.db, outgoing.reservation.id, tms(451)).state, 'delivered');
  assert.equal(requestStatus(ctx.db, pending.id, tms(451)).state, 'cancelled');
  assert.equal(quotaStatus(ctx.db, tms(451)).routes[0].used, outgoing.reservation.bytes);
});

test('台账写失败时一并回滚签发和时间，后续重试可继续', t => {
  const ctx = setup(t);
  const hold = stage(ctx.db, request(), tms(50));
  const proof = signedProof(ctx, hold);
  ctx.db.exec(`
    CREATE TRIGGER interrupt_depart BEFORE INSERT ON events
    WHEN NEW.kind='departed' BEGIN SELECT raise(ABORT,'test interruption'); END
  `);
  assert.throws(() => dispatch(ctx.db, hold.id, proof, ctx.keys.desk.privateKey, tms(500)), /test interruption/u);
  assert.equal(requestStatus(ctx.db, hold.id, tms(100)).state, 'reserved');
  assert.deepEqual(readEventPage(ctx.db,{id:hold.id}).entries.map(e=>e.kind), ['reserved']);
  ctx.db.exec('DROP TRIGGER interrupt_depart');
  assert.equal(dispatch(ctx.db, hold.id, proof, ctx.keys.desk.privateKey, tms(200)).permit.body.issuedAt, tms(200));
});

test('逾期已发与过期未发是不同待办，未确认结果不会凭超时释放', t => {
  const ctx = setup(t);
  const sent = send(ctx);
  const held = stage(ctx.db, request('batch-b'), tms(300));
  const urgent = operationsQueue(ctx.db, tms(121000), { limit:1 });
  assert.equal(urgent.truncated, true);
  assert.deepEqual(urgent.tasks.map(item=>[item.id,item.action]), [[sent.reservation.id,'flag-uncertain']]);
  assert.equal(flagUncertain(ctx.db, sent.reservation.id, tms(121001)).state, 'uncertain');
  const all = operationsQueue(ctx.db, tms(121002));
  assert.deepEqual(all.tasks.map(item=>[item.id,item.action,item.heldBytes]),
    [[sent.reservation.id,'investigate',sent.reservation.bytes],[held.id,'sweep',0]]);
  assert.equal(quotaStatus(ctx.db, tms(121003)).routes[0].used, sent.reservation.bytes);
});

function cli(...args) {
  const source = fileURLToPath(new URL('../bin/egress.js', import.meta.url));
  return new Promise((resolve, reject) => {
    const child = spawn(process.execPath, [source, ...args]);
    const chunks = { stdout:'', stderr:'' };
    for (const key of Object.keys(chunks)) {
      child[key].setEncoding('utf8').on('data', chunk => { chunks[key] += chunk; });
    }
    child.on('error', reject);
    child.on('close', status => resolve({ status, ...chunks }));
  });
}

test('两个并发进程争抢末份可用额度只能成功一次', async t => {
  const ctx = setup(t, { durable: true, options: { dailyBytes:170 } });
  const files = [join(ctx.root,'a.json'),join(ctx.root,'b.json')];
  writeFileSync(files[0], JSON.stringify(request('batch-a')));
  writeFileSync(files[1], JSON.stringify(request('batch-b')));
  const responses = await Promise.all(files.map(file => cli('reserve','--db',ctx.path,'--input',file,'--now',String(tms(50)))));
  assert.deepEqual(responses.map(result => result.status).sort(), [0,1], JSON.stringify(responses));
  const success = JSON.parse(responses.find(r=>r.status===0).stdout);
  const failure = responses.find(r=>r.status===1).stderr.split('\n').find(line=>line.startsWith('{'));
  assert.equal(JSON.parse(failure).code, 'quota_exceeded');
  assert.equal(quotaStatus(ctx.db,tms(51)).routes[0].used, success.bytes);
  assert.equal(readEventPage(ctx.db).entries.filter(item=>item.kind==='reserved').length, 1);
});

test('同一最终结果重复入账保持原事件，未外发请求不能伪结算', t => {
  const ctx = setup(t);
  const out = send(ctx);
  const reserved = stage(ctx.db,request('batch-b'),tms(210));
  const receipt = signedResult(ctx,out.packet,'delivered',tms(250));
  assert.throws(() => settle(ctx.db,reserved.id,receipt,tms(300)),code('no_departure'));
  assert.throws(() => settle(ctx.db,out.reservation.id,receipt,tms(220)),code('wrong_time'));
  const valid = settle(ctx.db,out.reservation.id,receipt,tms(300));
  assert.equal(valid.state,'delivered');
  const again = settle(ctx.db,out.reservation.id,receipt,tms(400));
  assert.deepEqual(again,{...valid,replayed:true});
  const trail = readEventPage(ctx.db,{id:out.reservation.id});
  assert.deepEqual(trail.entries.map(e=>e.kind),['reserved','departed','delivered']);
  assert.equal(trail.entries.at(-1).time,tms(300));
  assert.equal(trail.entries.at(-1).detail.observedAt,tms(250));
  assert.equal(requestStatus(ctx.db,reserved.id,tms(401)).state,'reserved');
});
