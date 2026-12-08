import { atomic, desk, policyRow } from '../database.js';
import { check, ident, instant, integer } from '../format.js';
import { dayMs } from '../policy/contract.js';
import { readEventPage } from '../journal/inspect.js';

export function dailyReconciliation(db, day, { route = null, limit = 50, after = '' } = {}) {
  integer(day, 'UTC 日编号', 18262, Math.floor(4102444799999 / dayMs));
  integer(limit, '页大小', 1, 250);
  if (route !== null) ident(route, '线路');
  if (after) ident(after, '起点请求');
  return atomic(db, () => {
    const now = desk(db).written_at;
    const { version } = policyRow(db);
    const params = [day, route, route];
    const totals = db.prepare(`
      SELECT state, COUNT(*) AS jobs, SUM(charged) AS charged, SUM(bytes) AS planned
      FROM requests WHERE budget_day=? AND (? IS NULL OR route=?)
      GROUP BY state ORDER BY state
    `).all(...params);
    const rows = db.prepare(`
      SELECT id,route,state,version,bytes,charged,result
      FROM requests WHERE budget_day=? AND (? IS NULL OR route=?)
        AND id>? ORDER BY id LIMIT ?
    `).all(...params, after, limit + 1);
    const entries = rows.slice(0, limit).map(row => ({
      id: row.id, route: row.route, state: row.state, version: row.version, planned: row.bytes,
      charged: row.charged, observedAt: row.result ? JSON.parse(row.result).body.observedAt : null
    }));
    return {
      day, asOf: now, policyVersion: version, totals: totals.map(row => ({ ...row })),
      entries, next: rows.length > limit ? entries.at(-1).id : null
    };
  }, true);
}

export function explainRequest(db, id, observedAt) {
  ident(id, '请求编号');
  instant(observedAt, '截止时间');
  return atomic(db, () => {
    const rows = readEventPage(db, { id }).entries;
    const stateChanges = rows.filter(event => event.time <= observedAt);
    const last = stateChanges.at(-1);
    if (!last) return { id, asOf: observedAt, state: 'not_recorded', charged: 0 };
    const first = stateChanges[0];
    check(first.kind === 'reserved', 'invalid_history', '请求缺少原始预留凭证');
    const charged = ['expired','cancelled','absent'].includes(last.kind) ? 0 : first.detail.bytes;
    return { id, asOf: observedAt, state: last.kind, charged, record: last.hash };
  }, true);
}
