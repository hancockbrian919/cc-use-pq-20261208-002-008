import { check } from '../format.js';

export function releaseExpired(db, now, append) {
  const rows = db.prepare(`
    SELECT id FROM requests WHERE state='reserved' AND expires<=? ORDER BY expires,id
  `).all(now);
  const update = db.prepare("UPDATE requests SET charged=0,state='expired' WHERE id=?");
  for (const row of rows) {
    update.run(row.id);
    append(db, now, 'expired', { reason: 'unused_permit' }, row.id);
  }
  return rows.map(row => row.id);
}

export function usedByRoute(db, route, day, now) {
  const row = db.prepare(`
    SELECT COALESCE(SUM(charged),0) AS total
    FROM requests WHERE route=? AND budget_day=?
      AND (state<>'reserved' OR expires>?)
  `).get(route, day, now);
  return row.total;
}

export function ensureQuota(db, route, day, now, bytes) {
  const used = usedByRoute(db, route.id, day, now);
  check(bytes <= route.dailyBytes - used, 'quota_exceeded', '新预留超过线路当日可用额度');
}
