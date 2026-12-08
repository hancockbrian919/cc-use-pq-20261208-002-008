import assert from 'node:assert/strict';
import { test } from 'node:test';
import { spawn } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { openDesk } from '../lib/database.js';
import { stage } from '../lib/dispatch/stage.js';
import { estimateRequest } from '../lib/intake/profile.js';
import { dispatch } from '../lib/dispatch/handoff.js';
import { activatePolicy } from '../lib/policy/activate.js';
import {
  deliveryTrust, investigationTrust, pendingTrust, resumeRoute, resumedTrust, suspendRoute, trustStatus
} from '../lib/policy/trust.js';
import { operationsQueue } from '../lib/dispatch/worklist.js';
import { quotaStatus, readEventPage, requestStatus } from '../lib/journal/inspect.js';
import { auditDesk } from '../lib/journal/audit.js';
import { signDocument, verifyDocument } from '../lib/signature.js';
import { readPermit } from '../lib/dispatch/protocol.js';
import { settle } from '../lib/dispatch/closeout.js';
import { digest } from '../lib/format.js';
import { code, identities, request, route as buildRoute, setup, signedProof, tms } from './setup.js';

const evidence = (at, reference = digest('verified-receiver-profile')) =>
  ({ source: 'peer-review-desk', reference, observedAt: at });

function setupTwo(t) {
  const keys = identities();
  const second = buildRoute(keys.witness, {
    id: 'backup', zone: 'plant-b', purpose: 'diagnostic',
    endpoint: 'backup.example.invalid', pin: digest('backup-spki')
  });
  const ctx = setup(t, { extraRoutes: [second], keys });
  const requestB = (id = 'batch-b', changes = {}) => request(id, {
    route: 'backup', zone: 'plant-b', purpose: 'diagnostic',
    measurements: [{ sensor: 'pump', at: tms(0), metrics: { heat: 42, pressure: 3 } }], ...changes
  });
  return { ...ctx, second, requestB };
}

test('暂停按线路生效：受影响线路不能新预留和取件，其他线路预留照常', t => {
  const ctx = setupTwo(t);
  const held = stage(ctx.db, request('hold-a'), tms(50));
  const spare = stage(ctx.db, ctx.requestB('spare-b'), tms(60));
  const suspension = suspendRoute(ctx.db, { route: 'analysis', reason: 'origin-unclear' }, tms(100));
  assert.equal(suspension.openedAt, tms(100));
  assert.equal(suspension.pin, ctx.line.pin);
  assert.deepEqual(suspension.scopes, []);
  assert.equal(suspension.replayed, false);
  assert.throws(() => stage(ctx.db, request('new-a'), tms(110)), code('route_suspended'));
  // 预检不写库，但如实标出该线路已被信任挂起。
  const previewBlocked = estimateRequest(ctx.db, request('new-a'), tms(111));
  assert.equal(previewBlocked.trustBlocked, true);
  assert.equal(previewBlocked.resumptionOrdinal, null);
  assert.throws(() => dispatch(ctx.db, held.id, signedProof(ctx, held, tms(120)), ctx.keys.desk.privateKey, tms(121)),
    code('route_suspended'));
  // 另一条资料齐全的线路不受影响。
  const other = stage(ctx.db, ctx.requestB('later-b'), tms(130));
  assert.equal(other.state, 'reserved');
  assert.equal(estimateRequest(ctx.db, ctx.requestB('preview-b'), tms(131)).trustBlocked, false);
  const proofB = signedProof({ ...ctx, line: ctx.second }, other, tms(140),
    { endpoint: ctx.second.endpoint, pin: ctx.second.pin, route: 'backup' });
  const outB = dispatch(ctx.db, other.id, proofB, ctx.keys.desk.privateKey, tms(141));
  assert.equal(outB.permit.body.reviewScope, null);
  // 暂停前的预留仍保留，待办以信任挂起标识。
  assert.equal(requestStatus(ctx.db, held.id, tms(150)).state, 'reserved');
  const quota = quotaStatus(ctx.db, tms(150)).routes;
  const suspendedLine = quota.find(item => item.id === 'analysis');
  const backupLine = quota.find(item => item.id === 'backup');
  assert.equal(suspendedLine.trustSuspended, true);
  assert.equal(suspendedLine.resumptionOrdinal, null);
  assert.equal(backupLine.trustSuspended, false);
  const queue = operationsQueue(ctx.db, tms(150));
  const task = queue.tasks.find(item => item.id === held.id);
  assert.equal(task.action, 'trust-hold');
  assert.equal(task.trustHeld, true);
  assert.equal(queue.tasks.find(item => item.id === spare.id).trustHeld, false);
});

test('同一事由重放暂停保持原记录，不同事由冲突；未复核线路不能恢复', t => {
  const ctx = setup(t);
  suspendRoute(ctx.db, { route: 'analysis', reason: 'origin-unclear' }, tms(100));
  const again = suspendRoute(ctx.db, { route: 'analysis', reason: 'origin-unclear' }, tms(101));
  assert.equal(again.replayed, true);
  assert.equal(again.openedAt, tms(100));
  assert.throws(() => suspendRoute(ctx.db, { route: 'analysis', reason: 'other-reason' }, tms(102)), code('review_conflict'));
  assert.throws(() => resumeRoute(ctx.db,
    { route: 'backup', zone: 'plant-b', purpose: 'diagnostic', evidence: evidence(tms(200)) }, tms(201)),
    code('review_missing'));
});

test('有限恢复只放行匹配范围的取件，授权带可核对的生效范围', t => {
  const ctx = setup(t);
  const held = stage(ctx.db, request('hold-a'), tms(50));
  suspendRoute(ctx.db, { route: 'analysis', reason: 'origin-unclear' }, tms(100));
  const resumed = resumeRoute(ctx.db,
    { route: 'analysis', zone: 'plant-a', purpose: 'forecast', evidence: evidence(tms(150)) }, tms(160));
  assert.equal(resumed.replayed, false);
  assert.equal(resumed.ordinal, 1);
  assert.equal(resumed.pin, ctx.line.pin);
  assert.equal(resumed.evidence.reference, evidence(tms(150)).reference);
  const replay = resumeRoute(ctx.db,
    { route: 'analysis', zone: 'plant-a', purpose: 'forecast', evidence: evidence(tms(150)) }, tms(161));
  assert.equal(replay.replayed, true);
  // 新预留与取件恢复。
  const fresh = stage(ctx.db, request('fresh-a'), tms(170));
  assert.equal(fresh.state, 'reserved');
  const quota = quotaStatus(ctx.db, tms(171)).routes.find(item => item.id === 'analysis');
  assert.equal(quota.trustSuspended, false);
  assert.equal(quota.resumptionOrdinal, 1);
  const out = dispatch(ctx.db, fresh.id, signedProof(ctx, fresh, tms(180)), ctx.keys.desk.privateKey, tms(181));
  assert.deepEqual(out.permit.body.reviewScope, {
    zone: 'plant-a', purpose: 'forecast', resumeOrdinal: 1,
    evidenceReference: digest('verified-receiver-profile')
  });
  assert.equal(verifyDocument('permit', out.permit, ctx.keys.desk.publicKey, readPermit).id, fresh.id);
  // 挂起前的旧预留同样在恢复范围内可取件。
  const oldOut = dispatch(ctx.db, held.id, signedProof(ctx, held, tms(190)), ctx.keys.desk.privateKey, tms(191));
  assert.equal(oldOut.permit.body.reviewScope.resumeOrdinal, 1);
  // 范围外的分区/用途仍被线路规则拒绝。
  assert.throws(() => stage(ctx.db, request('foreign-a', { zone: 'plant-x', purpose: 'resale' }), tms(200)),
    code('wrong_scope'));
});

test('恢复范围必须与现行线路分区用途一致，不同依据不可覆盖', t => {
  const ctx = setup(t);
  suspendRoute(ctx.db, { route: 'analysis', reason: 'origin-unclear' }, tms(100));
  assert.throws(() => resumeRoute(ctx.db,
    { route: 'analysis', zone: 'plant-x', purpose: 'forecast', evidence: evidence(tms(150)) }, tms(160)),
    code('wrong_scope'));
  resumeRoute(ctx.db,
    { route: 'analysis', zone: 'plant-a', purpose: 'forecast', evidence: evidence(tms(150)) }, tms(160));
  const other = evidence(tms(151), digest('different-profile'));
  assert.throws(() => resumeRoute(ctx.db,
    { route: 'analysis', zone: 'plant-a', purpose: 'forecast', evidence: other }, tms(161)),
    code('review_conflict'));
});

test('策略更换对端后，旧恢复不再授权，需按新接收端重新取得依据', t => {
  const ctx = setup(t);
  const held = stage(ctx.db, request('hold-a'), tms(50));
  suspendRoute(ctx.db, { route: 'analysis', reason: 'origin-unclear' }, tms(100));
  resumeRoute(ctx.db,
    { route: 'analysis', zone: 'plant-a', purpose: 'forecast', evidence: evidence(tms(150)) }, tms(160));
  const replacement = { ...ctx.line, pin: digest('new-spki'), endpoint: 'rebuilt.example.invalid' };
  activatePolicy(ctx.db, { version: 2, routes: [replacement] }, tms(200));
  // 换策略撤回旧预留，且按新对端的新预留仍被信任闸门拦截。
  assert.equal(requestStatus(ctx.db, held.id, tms(205)).state, 'cancelled');
  assert.throws(() => stage(ctx.db, request('new-a'), tms(212)), code('route_suspended'));
  // 暂停在换策略后仍归属同一线路并保留暂停时的接收端快照。
  assert.equal(trustStatus(ctx.db, { route: 'analysis' }).reviews[0].pin, ctx.line.pin);
  resumeRoute(ctx.db,
    { route: 'analysis', zone: 'plant-a', purpose: 'forecast', evidence: evidence(tms(250), digest('new-profile')) },
    tms(260));
  const fresh = stage(ctx.db, request('new-a'), tms(270));
  const out = dispatch(ctx.db, fresh.id,
    signedProof({ ...ctx, line: replacement }, fresh, tms(280),
      { pin: replacement.pin, endpoint: replacement.endpoint }),
    ctx.keys.desk.privateKey, tms(281));
  assert.equal(out.permit.body.reviewScope.resumeOrdinal, 2);
  assert.equal(out.permit.body.pin, replacement.pin);
  // 同一范围两次恢复都留痕，但只有最新一次仍在授权。
  const view = resumedTrust(ctx.db, { route: 'analysis' });
  assert.deepEqual(view.entries.map(item => [item.ordinal, item.active]), [[1, false], [2, true]]);
  assert.deepEqual(view.entries[0].eligible, []);
  assert.deepEqual(view.entries[1].issued.map(item => item.id), [fresh.id]);
  // 再预留一笔未取件，应计入最新恢复的可发范围。
  const queued = stage(ctx.db, request('queued-a'), tms(290));
  const refreshed = resumedTrust(ctx.db, { route: 'analysis' });
  assert.deepEqual(refreshed.entries[1].eligible.map(item => item.id), [queued.id]);
});

function signedDeliver(ctxLocal, packet, at) {
  const pen = packet.permit.body;
  return signDocument('result', {
    id: pen.id, route: pen.route, version: pen.version, payloadHash: pen.payloadHash,
    permitHash: digest(packet.permit), channel: pen.channel, result: 'delivered',
    bytes: pen.bytes, observedAt: at
  }, ctxLocal.keys.witness.privateKey);
}

test('四类查询分别给出受影响待发、恢复资格、交付事实和待调查历史', t => {
  const ctx = setupTwo(t);
  const pending = stage(ctx.db, request('hold-a'), tms(40));
  const sentReservation = stage(ctx.db, request('sent-a'), tms(45));
  dispatch(ctx.db, sentReservation.id, signedProof(ctx, sentReservation, tms(46)),
    ctx.keys.desk.privateKey, tms(47));
  suspendRoute(ctx.db, { route: 'analysis', reason: 'origin-unclear' }, tms(100));
  // 另一条线路的同类事实不应出现在 analysis 的复核视图。
  const b = stage(ctx.db, ctx.requestB('sent-b'), tms(110));
  dispatch(ctx.db, b.id,
    signedProof({ ...ctx, line: ctx.second }, b, tms(111),
      { endpoint: ctx.second.endpoint, pin: ctx.second.pin, route: 'backup' }),
    ctx.keys.desk.privateKey, tms(112));

  const blockedList = pendingTrust(ctx.db, { route: 'analysis' });
  assert.deepEqual(blockedList.entries.map(item => item.id), [pending.id]);
  assert.equal(blockedList.entries[0].blocked, true);

  resumeRoute(ctx.db,
    { route: 'analysis', zone: 'plant-a', purpose: 'forecast', evidence: evidence(tms(150)) }, tms(160));
  const after = pendingTrust(ctx.db, { route: 'analysis' });
  assert.equal(after.entries[0].blocked, false);
  assert.equal(after.entries[0].resumptionOrdinal, 1);

  const resumedView = resumedTrust(ctx.db, { route: 'analysis' });
  const scope = resumedView.entries[0];
  assert.equal(scope.zone, 'plant-a');
  assert.deepEqual(scope.eligible.map(item => item.id), [pending.id]);
  assert.deepEqual(scope.issued, []);

  // 恢复后取件并归账，交付事实独立留存。
  const packet = dispatch(ctx.db, pending.id, signedProof(ctx, pending, tms(170)),
    ctx.keys.desk.privateKey, tms(171));
  settle(ctx.db, pending.id, signedDeliver(ctx, packet, tms(180)), tms(181));
  const updated = resumedTrust(ctx.db, { route: 'analysis' }).entries[0];
  assert.deepEqual(updated.issued.map(item => item.id), [pending.id]);
  const deliveries = deliveryTrust(ctx.db, { route: 'analysis' });
  assert.ok(deliveries.entries.some(item => item.id === pending.id && item.state === 'delivered'));
  assert.equal(deliveryTrust(ctx.db, { route: 'backup' }).entries.length, 0);

  // sent-a 已外发但未归账，进入待调查历史。
  const history = investigationTrust(ctx.db, { route: 'analysis' });
  assert.deepEqual(history.entries.map(item => item.id), [sentReservation.id]);
  assert.equal(history.entries[0].awaiting, 'await-result');
  assert.equal(investigationTrust(ctx.db, { route: 'backup' }).entries.length, 0);
});

test('复核事件独立留痕，历史许可与结果按原记录留存且审计一致', t => {
  const ctx = setup(t);
  const reservation = stage(ctx.db, request('hist-a'), tms(40));
  const packet = dispatch(ctx.db, reservation.id, signedProof(ctx, reservation, tms(41)),
    ctx.keys.desk.privateKey, tms(42));
  suspendRoute(ctx.db, { route: 'analysis', reason: 'origin-unclear' }, tms(100));
  resumeRoute(ctx.db,
    { route: 'analysis', zone: 'plant-a', purpose: 'forecast', evidence: evidence(tms(150)) }, tms(160));
  const kinds = readEventPage(ctx.db, {}).entries.map(event => event.kind);
  assert.ok(kinds.includes('trust-suspended'));
  assert.ok(kinds.includes('trust-resumed'));
  // 暂停前签发的许可内容不被改写，仍无 reviewScope。
  assert.equal(packet.permit.body.reviewScope, null);
  assert.equal(auditDesk(ctx.db).ok, true);
  // 篡改复核台账会被审计发现，但事件链本身不受影响。
  ctx.db.prepare("UPDATE route_reviews SET reason='backfilled' WHERE route='analysis'").run();
  const tampered = auditDesk(ctx.db);
  assert.equal(tampered.ok, false);
  assert.ok(tampered.issues.some(issue => issue.code === 'review_projection'));
});

function cli(...args) {
  const source = fileURLToPath(new URL('../bin/egress.js', import.meta.url));
  return new Promise((resolve, reject) => {
    const child = spawn(process.execPath, [source, ...args]);
    const chunks = { stdout: '', stderr: '' };
    for (const key of Object.keys(chunks)) {
      child[key].setEncoding('utf8').on('data', chunk => { chunks[key] += chunk; });
    }
    child.on('error', reject);
    child.on('close', status => resolve({
      status,
      stdout: chunks.stdout.split('\n').find(line => line.startsWith('{')),
      stderr: chunks.stderr.split('\n').find(line => line.startsWith('{')) ?? ''
    }));
  });
}

test('外发台 CLI 可办理暂停恢复并查询五类信任视图', async t => {
  const ctx = setup(t, { durable: true });
  const input = (name, body) => {
    const path = join(ctx.root, name + '.json');
    writeFileSync(path, JSON.stringify(body));
    return path;
  };
  const control = ['--db', ctx.path];
  stage(ctx.db, request('cli-a'), tms(50));
  const suspend = await cli('trust-suspend', ...control, '--now', String(tms(100)),
    '--input', input('sus', { route: 'analysis', reason: 'origin-unclear' }));
  assert.equal(suspend.status, 0, suspend.stderr);
  assert.equal(JSON.parse(suspend.stdout).openedAt, tms(100));
  const blocked = await cli('reserve', ...control, '--now', String(tms(110)),
    '--input', input('req', request('cli-b')));
  assert.equal(blocked.status, 1);
  assert.equal(JSON.parse(blocked.stderr).code, 'route_suspended');
  const resume = await cli('trust-resume', ...control, '--now', String(tms(160)),
    '--input', input('res', {
      route: 'analysis', zone: 'plant-a', purpose: 'forecast', evidence: evidence(tms(150))
    }));
  assert.equal(resume.status, 0, resume.stderr);
  const allowed = await cli('reserve', ...control, '--now', String(tms(170)),
    '--input', input('req2', request('cli-c')));
  assert.equal(allowed.status, 0, allowed.stderr);
  for (const command of ['trust-status', 'trust-pending', 'trust-resumed', 'trust-deliveries', 'trust-history']) {
    const page = await cli(command, ...control, '--route', 'analysis');
    assert.equal(page.status, 0, command + ' ' + page.stderr);
    assert.match(page.stdout, /"entries"|"reviews"/u);
  }
});

test('旧版台账升级后回填分区用途并保留历史，复核功能与审计均正常', t => {
  const ctx = setup(t, { durable: true });
  stage(ctx.db, request('legacy-a'), tms(50));
  ctx.close(ctx.db);
  // 模拟升级前的 v901 结构：移除新列与新表并回退版本号。
  const raw = new DatabaseSync(ctx.path);
  raw.exec('ALTER TABLE requests DROP COLUMN zone');
  raw.exec('ALTER TABLE requests DROP COLUMN purpose');
  raw.exec('DROP TABLE route_reviews');
  raw.exec('DROP TABLE resumptions');
  raw.exec('PRAGMA user_version=901');
  raw.close();

  const db = ctx.add(openDesk(ctx.path));
  assert.equal(db.prepare('PRAGMA user_version').get().user_version, 903);
  const backfill = db.prepare('SELECT zone,purpose FROM requests WHERE id=?').get('legacy-a');
  assert.equal(backfill.zone, 'plant-a');
  assert.equal(backfill.purpose, 'forecast');
  assert.equal(auditDesk(db).ok, true);
  // 升级后可正常办理暂停、恢复与新预留。
  suspendRoute(db, { route: 'analysis', reason: 'origin-unclear' }, tms(100));
  assert.throws(() => stage(db, request('upgraded-a'), tms(110)), code('route_suspended'));
  resumeRoute(db,
    { route: 'analysis', zone: 'plant-a', purpose: 'forecast', evidence: evidence(tms(150)) }, tms(160));
  const fresh = stage(db, request('upgraded-a'), tms(170));
  assert.equal(fresh.zone, 'plant-a');
  assert.equal(auditDesk(db).ok, true);
});
