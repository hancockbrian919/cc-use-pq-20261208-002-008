import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { openDesk } from '../lib/database.js';
import { initialize, activatePolicy } from '../lib/policy/activate.js';
import { generateIdentity, signDocument } from '../lib/signature.js';
import { digest } from '../lib/format.js';
import { dispatch } from '../lib/dispatch/handoff.js';
import { stage } from '../lib/dispatch/stage.js';
import { installRelay, openRelay } from '../lib/relay/hub.js';

export const start = Date.UTC(2026, 11, 8, 9);
export const tms = ms => start + ms;
export const code = expected => error => expected === error.code;

export function identities() {
  return { desk: generateIdentity(), witness: generateIdentity(), extra: generateIdentity() };
}

export function route(witness, changes = {}) {
  return {
    id: 'analysis', zone: 'plant-a', purpose: 'forecast',
    endpoint: 'trend.example.invalid', port: 443, pin: digest('test-spki'),
    witness: witness.publicKey, fields: [
      { name: 'heat', use: 'rounded', places: 1 },
      { name: 'pressure', use: 'copy', places: 0 }
    ],
    startMinute: 8 * 60, endMinute: 12 * 60, dailyBytes: 10000,
    permitMinutes: 2, maxSampleAgeMinutes: 20, ...changes
  };
}

export function request(id = 'batch-a', changes = {}) {
  return {
    id, route: 'analysis', zone: 'plant-a', purpose: 'forecast', required: ['heat'], measurements: [
      { sensor: 'furnace-a', at: start, metrics: { heat: 86.78, pressure: 18.5, local: 120 } }
    ], ...changes
  };
}

export function setup(t, { options, durable = false, extraRoutes = [], keys: provided = null } = {}) {
  const keys = provided ?? identities();
  const root = durable ? mkdtempSync(join(tmpdir(), 'egress-tests-')) : null;
  const path = root ? join(root, 'desk.sqlite') : ':memory:';
  const relayPath = root ? join(root, 'relay.sqlite') : ':memory:';
  const active = new Set();
  const add = db => { active.add(db); return db; };
  const close = db => { active.delete(db); db.close(); };
  t.after(() => {
    for (const db of active) db.close();
    if (root) rmSync(root, { recursive: true, force: true });
  });
  const db = add(openDesk(path));
  const relay = add(openRelay(relayPath));
  const line = route(keys.witness, options);
  initialize(db, { issuerKey: keys.desk.publicKey }, start);
  activatePolicy(db, { version: 1, routes: [line, ...extraRoutes] }, start);
  installRelay(relay, { issuerKey: keys.desk.publicKey, witnessKey: keys.witness.publicKey });
  return { db, relay, root, path, relayPath, keys, line, add, close };
}

export function signedProof(ctx, reservation, observedAt = tms(100), changes = {}, key = ctx.keys.witness) {
  return signDocument('channel', {
    id: reservation.id, route: reservation.route, version: reservation.version,
    payloadHash: reservation.payloadHash, endpoint: ctx.line.endpoint, port: ctx.line.port,
    pin: ctx.line.pin, tls: '1.3', verified: true, channel: digest(reservation.id),
    observedAt, ...changes
  }, key.privateKey);
}

export function send(ctx, id = 'batch-a') {
  const reservation = stage(ctx.db, request(id), tms(50));
  const proof = signedProof(ctx, reservation);
  const { permit, payload } = dispatch(ctx.db, id, proof, ctx.keys.desk.privateKey, tms(200));
  return { reservation, proof, packet: { permit, payload } };
}

export function signedResult(ctx, packet, result, at = tms(400), changes = {}, key = ctx.keys.witness) {
  const pen = packet.permit.body;
  return signDocument('result', {
    id: pen.id, route: pen.route, version: pen.version, payloadHash: pen.payloadHash,
    permitHash: digest(packet.permit), channel: pen.channel, result,
    bytes: result === 'delivered' ? pen.bytes : 0, observedAt: at, ...changes
  }, key.privateKey);
}
