import { atomic, desk, policyRow } from '../database.js';
import { canonical, check, digest, instant } from '../format.js';
import { readPolicy, dayMs } from './contract.js';

function fieldEffects(previous, proposed) {
  const prior = new Map(previous.map(field => [field.name, field]));
  const next = new Map(proposed.map(field => [field.name, field]));
  return {
    added: [...next.keys()].filter(key => !prior.has(key)).sort(),
    removed: [...prior.keys()].filter(key => !next.has(key)).sort(),
    transformed: [...next.keys()]
      .filter(key => prior.has(key) && canonical(prior.get(key)) !== canonical(next.get(key))).sort()
  };
}

function routeEffects(before, after) {
  if (!before) return { disposition: 'new', fieldChanges: fieldEffects([], after.fields) };
  if (!after) return { disposition: 'removed', fieldChanges: fieldEffects(before.fields, []) };
  const fields = fieldEffects(before.fields, after.fields);
  const targetChanged = before.endpoint !== after.endpoint || before.port !== after.port || before.pin !== after.pin;
  const trustChanged = before.witness !== after.witness;
  const scopeChanged = before.zone !== after.zone || before.purpose !== after.purpose;
  const windowChanged = before.startMinute !== after.startMinute || before.endMinute !== after.endMinute
    || before.maxSampleAgeMinutes !== after.maxSampleAgeMinutes || before.permitMinutes !== after.permitMinutes;
  const changed = targetChanged || trustChanged || scopeChanged || windowChanged
    || before.dailyBytes !== after.dailyBytes || Object.values(fields).some(value => value.length);
  return {
    disposition: changed ? 'changed' : 'retained',
    fieldChanges: fields,
    targetChanged,
    trustChanged,
    scopeChanged,
    windowChanged
  };
}

function computePending(db, now) {
  const rows = db.prepare(`
    SELECT route,
      SUM(CASE WHEN state='reserved' AND expires>? THEN 1 ELSE 0 END) AS cancelling,
      SUM(CASE WHEN state IN ('departed','uncertain') THEN 1 ELSE 0 END) AS outstanding,
      SUM(CASE WHEN state IN ('departed','uncertain','delivered') AND budget_day=?
        THEN charged ELSE 0 END) AS carry
    FROM requests GROUP BY route
  `).all(now, Math.floor(now / dayMs));
  return new Map(rows.map(row => [row.route, row]));
}

export function previewPolicy(db, value, now) {
  const next = readPolicy(value);
  instant(now, '当前时间');
  return atomic(db, () => {
    check(desk(db).written_at <= now, 'clock_backwards', '预览时间早于最后业务写入');
    const current = policyRow(db);
    check(next.version === current.version + 1, 'wrong_version', '仅能预览顺接版本');
    const indexed = new Map(current.body.routes.map(route => [route.id, route]));
    const incoming = new Map(next.routes.map(route => [route.id, route]));
    const ids = [...new Set([...indexed.keys(), ...incoming.keys()])].sort();
    const staged = computePending(db, now);
    const routes = ids.map(id => {
      const nextRoute = incoming.get(id);
      const pending = staged.get(id);
      const carrying = pending?.carry ?? 0;
      return {
        id, ...routeEffects(indexed.get(id), nextRoute),
        willCancel: pending?.cancelling ?? 0,
        awaitingResult: pending?.outstanding ?? 0,
        retainedBytesToday: carrying,
        proposedCapacity: nextRoute?.dailyBytes ?? null,
        proposedHeadroom: nextRoute ? Math.max(0, nextRoute.dailyBytes - carrying) : null
      };
    });
    return { baseVersion: current.version, version: next.version, policyHash: digest(next), routes };
  }, true);
}
