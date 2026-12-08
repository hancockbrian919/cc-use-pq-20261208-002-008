import assert from 'node:assert/strict';
import { test } from 'node:test';
import { copyFileSync } from 'node:fs';
import { join } from 'node:path';
import { openDesk } from '../lib/database.js';
import { stage, cancel } from '../lib/dispatch/stage.js';
import { settle } from '../lib/dispatch/closeout.js';
import { dailyReconciliation, explainRequest } from '../lib/dispatch/recover.js';
import { compareJournal, sealJournal } from '../lib/journal/checkpoint.js';
import { auditDesk } from '../lib/journal/audit.js';
import { examineEvidence, exportEvidence } from '../lib/journal/evidence.js';
import { listRequests, policyIdentity, readEventPage } from '../lib/journal/inspect.js';
import { claimPacket, installRelay, openRelay, recordRelayResult } from '../lib/relay/hub.js';
import { code, request, setup, send, signedResult, tms } from './setup.js';

test('本地搬运独立保存领取，重启后不再次释放载荷并能补发原收据', t => {
  const ctx = setup(t,{ durable:true });
  const { reservation, packet } = send(ctx);
  const channel = packet.permit.body.channel;
  assert.throws(() => claimPacket(ctx.relay, packet, 'f'.repeat(64), tms(210)), code('wrong_binding'));
  const tampered = structuredClone(packet);
  tampered.payload.samples[0].metrics.heat = 50;
  assert.throws(() => claimPacket(ctx.relay, tampered, channel, tms(210)), code('wrong_binding'));
  assert.throws(() => claimPacket(ctx.relay, packet, channel, tms(199)), code('expired_permit'));
  const initial = claimPacket(ctx.relay, packet, channel, tms(210));
  assert.deepEqual(initial.payload, packet.payload);
  assert.equal(initial.claimedAt, tms(210));
  ctx.close(ctx.relay);
  ctx.relay = ctx.add(openRelay(ctx.relayPath));
  const repeat = claimPacket(ctx.relay, packet, channel, tms(220));
  assert.deepEqual(repeat, { id:reservation.id, claimedAt:tms(210),hasReceipt:false,replayed:true });
  const input = { result:'delivered', observedAt:tms(230) };
  assert.throws(() => recordRelayResult(ctx.relay,reservation.id,input,ctx.keys.extra.privateKey,tms(240)), code('wrong_key'));
  const receipt = recordRelayResult(ctx.relay,reservation.id,input,ctx.keys.witness.privateKey,tms(240));
  ctx.close(ctx.relay);
  ctx.relay = ctx.add(openRelay(ctx.relayPath));
  assert.deepEqual(recordRelayResult(ctx.relay,reservation.id,input,ctx.keys.witness.privateKey,tms(260)), receipt);
  assert.throws(() => recordRelayResult(ctx.relay,reservation.id,{...input,result:'absent'},ctx.keys.witness.privateKey,tms(260)), code('receipt_conflict'));
  assert.equal(settle(ctx.db,reservation.id,receipt,tms(270)).state, 'delivered');
});

test('传输结果可独立验证，但需通过单独可信渠道保留原策略身份', t => {
  const ctx = setup(t);
  const { reservation, packet } = send(ctx);
  const trust = policyIdentity(ctx.db, 1);
  const early = exportEvidence(ctx.db,reservation.id);
  assert.equal(examineEvidence(early,trust).observation,'departed');
  const receipt = signedResult(ctx,packet,'delivered');
  const result = settle(ctx.db,reservation.id,receipt,tms(500));
  assert.equal(result.charged,reservation.bytes);
  const proven = exportEvidence(ctx.db,reservation.id);
  assert.deepEqual(examineEvidence(proven,trust),
    { id:reservation.id,observation:'delivered',charged:reservation.bytes,observedAt:tms(400) });
  assert.throws(() => examineEvidence(proven,{...trust,policyHash:'b'.repeat(64)}),code('wrong_trust'));
  const wrongManifest = structuredClone(proven);
  wrongManifest.manifest.payloadHash = 'b'.repeat(64);
  assert.throws(() => examineEvidence(wrongManifest,trust),code('wrong_binding'));
  const wrongReceipt = { ...proven, result:signedResult(ctx,packet,'delivered',tms(400),{permitHash:'b'.repeat(64)}) };
  assert.throws(() => examineEvidence(wrongReceipt,trust),code('wrong_binding'));
  assert.equal(Object.hasOwn(proven,'payload'),false);
  assert.equal(auditDesk(ctx.db).ok,true);
});

test('审计发现载荷不一致、索引投影错位及台账链修改', t => {
  const ctx = setup(t);
  const { reservation, packet } = send(ctx);
  settle(ctx.db,reservation.id,signedResult(ctx,packet,'delivered'),tms(450));
  assert.equal(auditDesk(ctx.db).issues.length,0);
  ctx.db.prepare('UPDATE requests SET charged=0,payload=? WHERE id=?').run('{"changed":true}',reservation.id);
  const result = auditDesk(ctx.db);
  assert.equal(result.ok,false);
  assert.deepEqual(result.issues.map(issue=>issue.code).sort(),['payload_mismatch','quota_projection']);
  ctx.db.prepare('UPDATE events SET detail=? WHERE ordinal=3').run('{"false":true}');
  assert.ok(auditDesk(ctx.db).issues.some(issue=>issue.code==='chain_mismatch'));
});

test('外部封存根可识别断尾，追加真实事件后仍能核对旧前缀', t => {
  const ctx = setup(t,{ durable:true });
  const first = stage(ctx.db,request(),tms(10));
  const backup = join(ctx.root,'earlier.sqlite');
  copyFileSync(ctx.path,backup);
  cancel(ctx.db,first.id,tms(20));
  const signed = sealJournal(ctx.db,ctx.keys.desk.privateKey,tms(21));
  stage(ctx.db,request('batch-b'),tms(22));
  const report = compareJournal(ctx.db,signed,ctx.keys.desk.publicKey);
  assert.deepEqual(report,{status:'prefix_matches',sealedCount:4,localCount:5,additional:1});
  const stale = ctx.add(openDesk(backup));
  assert.deepEqual(compareJournal(stale,signed,ctx.keys.desk.publicKey),
    {status:'missing_tail',sealedCount:4,localCount:3});
  ctx.db.exec("UPDATE events SET hash='different' WHERE ordinal=4");
  assert.equal(compareJournal(ctx.db,signed,ctx.keys.desk.publicKey).status,'forked');
  assert.throws(() => compareJournal(ctx.db,signed,ctx.keys.extra.publicKey),code('bad_signature'));
});

test('按历史时点查询与最近状态读数分开，分页不丢同日其他事项', t => {
  const { db } = setup(t);
  const first = stage(db,request(),tms(10));
  const second = stage(db,request('batch-b'),tms(15));
  assert.equal(explainRequest(db,first.id,tms(5)).state,'not_recorded');
  cancel(db,first.id,tms(20));
  assert.equal(explainRequest(db,first.id,tms(15)).charged,first.bytes);
  assert.equal(explainRequest(db,first.id,tms(20)).state,'cancelled');
  const page = dailyReconciliation(db,first.day,{limit:1});
  assert.equal(page.next,first.id);
  assert.equal(page.entries[0].charged,0);
  assert.equal(page.totals.find(row=>row.state==='reserved').charged,second.bytes);
  const following = dailyReconciliation(db,first.day,{after:page.next});
  assert.equal(following.entries[0].id,second.id);
  assert.equal(following.next,null);
  const list = listRequests(db,{state:'reserved'});
  assert.deepEqual(list.entries.map(row=>row.id),[second.id]);
  const events = readEventPage(db,{id:first.id,limit:1});
  assert.equal(events.entries[0].kind,'reserved');
  assert.equal(readEventPage(db,{id:first.id,after:events.next}).entries[0].kind,'cancelled');
});

test('台账和搬运数据库角色必须隔离，时钟回跳不能续用请求', t => {
  const ctx = setup(t,{ durable:true });
  assert.throws(() => openRelay(ctx.path),code('wrong_database'));
  assert.throws(() => openDesk(ctx.relayPath),code('wrong_database'));
  assert.throws(() => installRelay(ctx.relay,{issuerKey:ctx.keys.desk.publicKey,witnessKey:ctx.keys.desk.publicKey}),code('key_reuse'));
  const first = stage(ctx.db,request(),tms(100));
  assert.throws(() => cancel(ctx.db,first.id,tms(99)),code('clock_backwards'));
  assert.throws(() => stage(ctx.db,request('batch-b'),tms(99)),code('clock_backwards'));
  assert.equal(auditDesk(ctx.db).ok,true);
});

test('政策撤回与跨日额度保留旧账，晚报无权消耗其他线路', t => {
  const ctx = setup(t);
  const { reservation, packet } = send(ctx);
  const nextDay = Date.UTC(2026,11,9,9);
  const before = dailyReconciliation(ctx.db,reservation.day);
  assert.equal(before.totals[0].state,'departed');
  assert.equal(before.totals[0].charged,reservation.bytes);
  const confirmed = settle(ctx.db,reservation.id,signedResult(ctx,packet,'delivered',tms(300)),nextDay);
  assert.equal(confirmed.day,reservation.day);
  assert.equal(confirmed.state,'delivered');
  const previous = dailyReconciliation(ctx.db,reservation.day);
  assert.equal(previous.totals[0].charged,reservation.bytes);
  assert.equal(previous.entries[0].observedAt,tms(300));
  const tomorrow = dailyReconciliation(ctx.db,reservation.day+1);
  assert.deepEqual(tomorrow.totals,[]);
  const recent = request('batch-next',{measurements:[{sensor:'furnace-a',at:nextDay,metrics:{heat:80}}]});
  const newReservation = stage(ctx.db,recent,nextDay);
  assert.equal(newReservation.day,reservation.day+1);
  assert.equal(dailyReconciliation(ctx.db,reservation.day+1).totals[0].charged,newReservation.bytes);
  const unrelated = dailyReconciliation(ctx.db,reservation.day,{route:'other'});
  assert.deepEqual(unrelated.entries,[]);
  assert.equal(auditDesk(ctx.db).ok,true);
});
