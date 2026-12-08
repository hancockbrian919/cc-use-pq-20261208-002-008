import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { digest } from '../lib/format.js';

const root = mkdtempSync(join(tmpdir(), 'egress-demo-'));
const file = fileURLToPath(new URL('../bin/egress.js', import.meta.url));
const source = JSON.parse(readFileSync(new URL('../examples/sample.json', import.meta.url), 'utf8'));
const baseline = source.measurements[0].at;

function jsonFile(name, content) {
  const path = join(root, name + '.json');
  writeFileSync(path, JSON.stringify(content));
  return path;
}

function run(command, ...args) {
  const result = spawnSync(process.execPath, [file, command, ...args], { encoding: 'utf8' });
  if (result.error) throw result.error;
  assert.equal(result.status, 0, result.stderr);
  return JSON.parse(result.stdout.split('\n').find(line => line.startsWith('{')));
}

function runFail(command, ...args) {
  const result = spawnSync(process.execPath, [file, command, ...args], { encoding: 'utf8' });
  if (result.error) throw result.error;
  assert.notEqual(result.status, 0);
  return JSON.parse(result.stderr.split('\n').find(line => line.startsWith('{')));
}

function key(name) {
  const paths = run('keygen', '--path', join(root, name));
  return {
    publicKey: JSON.parse(readFileSync(paths.publicPath)).publicKey,
    path: paths.privatePath
  };
}

function sample() {
  const deskKey = key('desk');
  const witness = key('relay');
  const control = ['--db', join(root, 'desk.sqlite')];
  const local = ['--db', join(root, 'relay.sqlite')];
  const now = offset => ['--now', String(baseline + offset)];
  const route = {
    id: 'analysis', zone: 'line-a', purpose: 'forecast', endpoint: 'predictor.example.invalid',
    port: 443, pin: digest('forecast-host'), witness: witness.publicKey,
    fields: [{ name: 'heat', use: 'rounded', places: 1 }, { name: 'pressure', use: 'copy', places: 0 }],
    startMinute: 0, endMinute: 1440, dailyBytes: 50000, permitMinutes: 2, maxSampleAgeMinutes: 30
  };
  const backup = {
    ...route, id: 'backup', zone: 'line-b', purpose: 'diagnostic',
    endpoint: 'backup.example.invalid', pin: digest('backup-host')
  };
  run('init', ...control, ...now(0), '--input', jsonFile('desk-profile', { issuerKey: deskKey.publicKey }));
  run('relay-init', ...local, '--input',
    jsonFile('relay-profile', { issuerKey: deskKey.publicKey, witnessKey: witness.publicKey }));
  run('activate', ...control, ...now(0),
    '--input', jsonFile('policy-one', { version: 1, routes: [route, backup] }));
  const trust = run('policy-identity', ...control, '--version', '1');
  const reserved = run('reserve', ...control, ...now(10), '--input', jsonFile('batch', source));
  assert.deepEqual(reserved.removed, ['internal']);
  const pending = run('reserve', ...control, ...now(20), '--input', jsonFile('other', { ...source, id: 'trend-batch-b' }));
  const channel = digest('single-connection');
  const witnessBody = {
    id: reserved.id, route: route.id, version: 1, payloadHash: reserved.payloadHash,
    endpoint: route.endpoint, port: route.port, pin: route.pin, tls: '1.3', verified: true,
    observedAt: baseline + 25, channel
  };
  const proof = run('relay-attest', ...local, ...now(26), '--input', jsonFile('observed', witnessBody), '--key', witness.path);
  const { permit, payload } = run('depart', ...control, ...now(26), '--id', reserved.id, '--key', deskKey.path,
    '--input', jsonFile('channel', proof));
  assert.equal(payload.samples[0].metrics.heat, 10.1);
  assert.equal(Object.hasOwn(payload.samples[0].metrics, 'internal'), false);
  const packet = jsonFile('packet', { permit, payload });
  const claim = run('relay-claim', ...local, ...now(30), '--input', packet, '--channel', channel);
  assert.deepEqual(claim.payload, payload);
  const repeat = run('relay-claim', ...local, ...now(35), '--input', packet, '--channel', channel);
  assert.equal(repeat.replayed, true);
  assert.equal(Object.hasOwn(repeat, 'payload'), false);

  // 按线路信任暂停与有限恢复：不替换整份策略、不影响其他线路。
  const hold = run('reserve', ...control, ...now(36),
    '--input', jsonFile('trust-hold', { ...source, id: 'trust-hold' }));
  const backupRequest = { ...source, id: 'trust-backup', route: 'backup', zone: 'line-b', purpose: 'diagnostic' };
  const backupHold = run('reserve', ...control, ...now(37), '--input', jsonFile('trust-backup', backupRequest));
  run('trust-suspend', ...control, ...now(38),
    '--input', jsonFile('suspension', { route: 'analysis', reason: 'peer-origin-unclear' }));
  const blocked = runFail('reserve', ...control, ...now(39),
    '--input', jsonFile('trust-blocked', { ...source, id: 'trust-blocked' }));
  assert.equal(blocked.code, 'route_suspended');
  const pendingView = run('trust-pending', ...control, '--route', 'analysis');
  assert.equal(pendingView.entries.some(item => item.id === hold.id && item.blocked), true);
  // 资料齐全的备用线路现行预留照常可取。
  const backupChannel = digest('backup-connection');
  const backupObserved = {
    id: backupHold.id, route: 'backup', version: backupHold.version, payloadHash: backupHold.payloadHash,
    endpoint: backup.endpoint, port: backup.port, pin: backup.pin, tls: '1.3', verified: true,
    observedAt: baseline + 40, channel: backupChannel
  };
  const backupProof = run('relay-attest', ...local, ...now(41),
    '--input', jsonFile('backup-observed', backupObserved), '--key', witness.path);
  const backupOut = run('depart', ...control, ...now(42), '--id', backupHold.id,
    '--key', deskKey.path, '--input', jsonFile('backup-proof', backupProof));
  assert.equal(backupOut.permit.body.reviewScope, null);
  // 仅取得该范围接收端资料后有限恢复。
  run('trust-resume', ...control, ...now(43), '--input', jsonFile('resumption', {
    route: 'analysis', zone: 'line-a', purpose: 'forecast',
    evidence: { source: 'peer-review', reference: digest('verified-receiver'), observedAt: baseline + 42 }
  }));
  const reopened = run('reserve', ...control, ...now(44),
    '--input', jsonFile('trust-resumed-req', { ...source, id: 'trust-resumed' }));
  const resumedChannel = digest('resumed-connection');
  const resumedObserved = {
    id: reopened.id, route: route.id, version: reopened.version, payloadHash: reopened.payloadHash,
    endpoint: route.endpoint, port: route.port, pin: route.pin, tls: '1.3', verified: true,
    observedAt: baseline + 45, channel: resumedChannel
  };
  const resumedProof = run('relay-attest', ...local, ...now(46),
    '--input', jsonFile('resumed-observed', resumedObserved), '--key', witness.path);
  const resumedOut = run('depart', ...control, ...now(47), '--id', reopened.id,
    '--key', deskKey.path, '--input', jsonFile('resumed-proof', resumedProof));
  assert.equal(resumedOut.permit.body.reviewScope.zone, 'line-a');
  assert.equal(resumedOut.permit.body.reviewScope.purpose, 'forecast');
  const resumedView = run('trust-resumed', ...control, '--route', 'analysis');
  assert.equal(resumedView.entries[0].eligible.some(item => item.id === hold.id), true);
  const trustSummary = { resumedScope: resumedOut.permit.body.reviewScope };

  const next = jsonFile('policy-two', { version: 2, routes: [{ ...route, dailyBytes: reserved.bytes }] });
  const preview = run('preview', ...control, ...now(48), '--input', next);
  const analysisPreview = preview.routes.find(item => item.id === 'analysis');
  assert.ok(analysisPreview.willCancel >= 1);
  assert.equal(analysisPreview.proposedHeadroom, 0);
  run('activate', ...control, ...now(48), '--input', next);
  const removed = run('status', ...control, ...now(50), '--id', pending.id);
  assert.equal(removed.state, 'cancelled');
  const unknown = run('uncertain', ...control, ...now(130000), '--id', reserved.id);
  assert.equal(unknown.charged, reserved.bytes);
  const body = jsonFile('observation', { result: 'delivered', observedAt: baseline + 60 });
  const result = run('relay-record', ...local, ...now(131000), '--id', reserved.id, '--input', body, '--key', witness.path);
  const settled = run('collect', ...control, ...now(131000), '--input', jsonFile('result', { observations: [result] }));
  assert.equal(settled.applied[0].state, 'delivered');
  const evidence = run('evidence', ...control, '--id', reserved.id);
  const verified = run('verify', '--input', jsonFile('evidence', evidence), '--trust', jsonFile('trust', trust));
  assert.equal(verified.observation, 'delivered');
  const audit = run('audit', ...control);
  assert.equal(audit.ok, true);

  process.stdout.write(JSON.stringify({
    removed: reserved.removed, olderReservation: removed.state, heldDuringUncertainty: unknown.charged,
    lateOutcome: verified.observation, audit: audit.ok,
    resumedScope: trustSummary.resumedScope
  }) + '\n');
}

try {
  sample();
} finally {
  rmSync(root, { recursive: true, force: true });
}
