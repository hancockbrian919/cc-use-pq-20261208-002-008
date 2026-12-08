import { atomic, desk, policyRow, requestRow } from '../database.js';
import { check, hex, ident, instant, integer } from '../format.js';
import { dayMs } from '../policy/contract.js';
import { summary } from '../dispatch/stage.js';
import { usedByRoute } from '../dispatch/quota.js';
import { timeline } from './events.js';

export function requestStatus(db, id, now) {
  ident(id, '请求编号');
  instant(now, '查看时间');
  const row = requestRow(db, id);
  check(now >= desk(db).written_at, 'bad_query_time', '当前状态不能使用早于中心最后写入的时刻');
  const effectiveState = row.state === 'reserved' && now >= row.expires ? 'expired_pending_sweep' : row.state;
  return { ...summary(row), effectiveState, hasProof: Boolean(row.departure), hasReceipt: Boolean(row.result) };
}

export function listRequests(db, { state = null, route = null, after = '', limit = 50 } = {}) {
  desk(db);
  if (after) ident(after, '起点请求');
  if (route !== null) ident(route, '线路');
  integer(limit, '每页数量', 1, 250);
  const rows = db.prepare(`
    SELECT * FROM requests WHERE id > ?
      AND (? IS NULL OR state=?)
      AND (? IS NULL OR route=?)
    ORDER BY id LIMIT ?
  `).all(after, state, state, route, route, limit + 1);
  const entries = rows.slice(0, limit).map(summary);
  return { entries, next: rows.length > limit ? entries.at(-1).id : null };
}

export function quotaStatus(db, now) {
  instant(now, '查看时间');
  return atomic(db, () => {
    check(now >= desk(db).written_at, 'bad_query_time', '当前状态不能使用早于中心最后写入的时刻');
    const { body } = policyRow(db);
    const day = Math.floor(now / dayMs);
    const reviewed = new Set(db.prepare('SELECT route FROM route_reviews').all().map(row => row.route));
    return { day, version: body.version, routes: body.routes.map(route => {
      const used = usedByRoute(db, route.id, day, now);
      const latest = db.prepare(`
        SELECT ordinal FROM resumptions WHERE route=? AND zone=? AND purpose=?
          AND pin=? AND endpoint=? ORDER BY ordinal DESC LIMIT 1
      `).get(route.id, route.zone, route.purpose, route.pin, route.endpoint);
      const trustSuspended = reviewed.has(route.id) && !latest;
      return {
        id: route.id, used, capacity: route.dailyBytes, available: Math.max(0, route.dailyBytes - used),
        trustSuspended, resumptionOrdinal: latest?.ordinal ?? null
      };
    }) };
  }, true);
}

export function readEventPage(db, { id = null, after = 0, limit = 100 } = {}) {
  desk(db);
  if (id !== null) {
    ident(id, '请求编号');
    requestRow(db, id);
  }
  integer(after, '起点记录', 0);
  integer(limit, '每页数量', 1, 250);
  return timeline(db, id, { after, limit });
}

export function policyIdentity(db, version) {
  integer(version, '策略版本', 1);
  const policy = policyRow(db, version);
  return { issuerKey: desk(db).issuer_key, policyHash: hex(policy.hash, '策略摘要') };
}
