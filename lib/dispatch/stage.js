import { atomic, moveClock, policyRow, requestRow } from '../database.js';
import { check, digest, ident } from '../format.js';
import { normalizeRequest } from '../intake/batch.js';
import { append } from '../journal/events.js';
import { nextPayload } from '../intake/profile.js';
import { ensureQuota, releaseExpired } from './quota.js';
import { assertRouteOpen } from '../policy/trust.js';

export function summary(row) {
  return {
    id: row.id,
    route: row.route,
    version: row.version,
    zone: row.zone,
    purpose: row.purpose,
    day: row.budget_day,
    createdAt: row.created,
    expiresAt: row.expires,
    bytes: row.bytes,
    charged: row.charged,
    payloadHash: row.payload_hash,
    state: row.state
  };
}

export function stage(db, input, now) {
  const request = normalizeRequest(input);
  const fingerprint = digest(request);
  return atomic(db, () => {
    const existing = db.prepare('SELECT * FROM requests WHERE id=?').get(request.id);
    if (existing) {
      check(existing.fingerprint === fingerprint, 'request_conflict', '请求编号已用于不同内容');
      return { ...summary(existing), replayed: true };
    }
    moveClock(db, now);
    releaseExpired(db, now, append);
    const { body } = policyRow(db);
    const { route, day, expiresAt: expiry, removed, encoded, bytes, payloadHash } = nextPayload(request, body, now);
    assertRouteOpen(db, route, request.zone, request.purpose);
    ensureQuota(db, route, day, now, bytes);
    db.prepare(`
      INSERT INTO requests
        (id,fingerprint,version,route,budget_day,bytes,payload_hash,payload,created,expires,charged,state,departure,result,zone,purpose)
      VALUES (?,?,?,?,?,?,?,?,?,?,?, 'reserved', NULL, NULL, ?,?)
    `).run(request.id, fingerprint, body.version, route.id, day, bytes, payloadHash, encoded,
      now, expiry, bytes, request.zone, request.purpose);
    append(db, now, 'reserved', {
      version: body.version, route: route.id, zone: request.zone, purpose: request.purpose,
      day, expiry, bytes, payloadHash, fingerprint, removed
    }, request.id);
    return { ...summary(requestRow(db, request.id)), removed, replayed: false };
  });
}

export function cancel(db, id, now) {
  ident(id, '请求编号');
  return atomic(db, () => {
    const row = requestRow(db, id);
    if (row.state === 'cancelled') return { ...summary(row), replayed: true };
    check(row.state === 'reserved', 'wrong_state', '只能撤销尚未发出的预留');
    moveClock(db, now);
    releaseExpired(db, now, append);
    const refreshed = requestRow(db, id);
    if (refreshed.state === 'expired') return { ...summary(refreshed), replayed: false };
    db.prepare("UPDATE requests SET state='cancelled',charged=0 WHERE id=?").run(id);
    append(db, now, 'cancelled', { reason: 'operator' }, id);
    return { ...summary(requestRow(db, id)), replayed: false };
  });
}

export function sweep(db, now) {
  return atomic(db, () => {
    moveClock(db, now);
    return { expired: releaseExpired(db, now, append) };
  });
}
