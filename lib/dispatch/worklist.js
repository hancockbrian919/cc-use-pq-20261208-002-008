import { atomic, desk, policyRow } from '../database.js';
import { check, ident, instant, integer } from '../format.js';

const division = {
  departed: 'collect',
  uncertain: 'investigate',
  reserved: 'stage'
};

export function operationsQueue(db, now, { route = null, limit = 50 } = {}) {
  instant(now, '查看时间');
  integer(limit, '每页数量', 1, 250);
  if (route !== null) ident(route, '线路');
  return atomic(db, () => {
    check(now >= desk(db).written_at, 'bad_query_time', '待办以当前业务时间为准');
    const rows = db.prepare(`
      SELECT id,route,version,expires,charged,state,zone,purpose
      FROM requests WHERE state IN ('reserved','departed','uncertain')
        AND (? IS NULL OR route=?)
      ORDER BY CASE
        WHEN state='departed' AND expires<=? THEN 0
        WHEN state='uncertain' THEN 1
        WHEN state='departed' THEN 2
        WHEN expires<=? THEN 3
        ELSE 4 END,
        expires,id LIMIT ?
    `).all(route, route, now, now, limit + 1);
    const reviewed = new Set(db.prepare('SELECT route FROM route_reviews').all().map(item => item.route));
    const current = new Map(policyRow(db).body.routes.map(item => [item.id, item]));
    const resumed = db.prepare('SELECT * FROM resumptions').all();
    const blocked = row => {
      if (!reviewed.has(row.route)) return false;
      const matches = resumed.filter(scope => scope.route === row.route && scope.zone === row.zone
        && scope.purpose === row.purpose).sort((a, b) => b.ordinal - a.ordinal);
      const match = matches[0];
      const active = current.get(row.route);
      return !(match && active && match.pin === active.pin && match.endpoint === active.endpoint);
    };
    return {
      at: now,
      truncated: rows.length > limit,
      tasks: rows.slice(0, limit).map(row => {
        const trustHeld = row.state === 'reserved' && blocked(row);
        const action = trustHeld ? 'trust-hold'
          : row.expires > now || row.state === 'uncertain' ? division[row.state]
          : row.state === 'departed' ? 'flag-uncertain' : 'sweep';
        return {
          id: row.id, route: row.route, version: row.version, action, expiresAt: row.expires,
          heldBytes: row.state === 'reserved' && row.expires <= now ? 0 : row.charged,
          trustHeld
        };
      })
    };
  }, true);
}
