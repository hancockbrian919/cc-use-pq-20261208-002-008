import { atomic, desk, policyRow } from '../database.js';
import { canonical, check, digest, instant } from '../format.js';
import { normalizeRequest, selectPayload } from './batch.js';
import { prepareWindow, routeFor } from '../policy/contract.js';
import { usedByRoute } from '../dispatch/quota.js';
import { coveringScope } from '../policy/trust.js';

export function nextPayload(request, policy, now) {
  const route = routeFor(policy, request.route);
  const { day, expiry } = prepareWindow(route, now);
  const { payload, removed, sampleDeadline } = selectPayload(request, route, now);
  const expiresAt = Math.min(expiry, sampleDeadline);
  check(expiresAt > now, 'stale_sample', '批次已无剩余有效外发时间');
  const encoded = canonical(payload);
  return {
    route, day, expiresAt, encoded, removed, bytes: Buffer.byteLength(encoded, 'utf8'), payloadHash: digest(payload)
  };
}

export function estimateRequest(db, input, now) {
  instant(now, '当前时间');
  const request = normalizeRequest(input);
  const fingerprint = digest(request);
  return atomic(db, () => {
    check(desk(db).written_at <= now, 'clock_backwards', '预检时间不能早于当前业务时间');
    const old = db.prepare('SELECT fingerprint, state, version FROM requests WHERE id=?').get(request.id);
    if (old) {
      return {
        id: request.id,
        state: old.state,
        version: old.version,
        disposition: old.fingerprint === fingerprint ? 'existing' : 'conflict'
      };
    }
    const { body } = policyRow(db);
    const result = nextPayload(request, body, now);
    const used = usedByRoute(db, result.route.id, result.day, now);
    const available = Math.max(0, result.route.dailyBytes - used);
    const trust = coveringScope(db, result.route, request.zone, request.purpose);
    return {
      id: input.id, version: body.version, day: result.day, expiresAt: result.expiresAt,
      bytes: result.bytes, payloadHash: result.payloadHash, removed: result.removed,
      available,
      trustBlocked: trust.suspended && !trust.resume,
      resumptionOrdinal: trust.resume?.ordinal ?? null,
      disposition: result.bytes <= available ? 'fits' : 'over_budget'
    };
  }, true);
}
