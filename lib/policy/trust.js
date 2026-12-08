import { atomic, desk, moveClock, policyRow } from '../database.js';
import { canonical, check, hex, ident, instant, integer, object } from '../format.js';
import { append } from '../journal/events.js';
import { routeFor } from './contract.js';
import { summary } from '../dispatch/stage.js';

function resumeView(row) {
  return {
    ordinal: row.ordinal,
    route: row.route,
    zone: row.zone,
    purpose: row.purpose,
    endpoint: row.endpoint,
    pin: row.pin,
    evidence: JSON.parse(row.evidence),
    resumedAt: row.resumed_at
  };
}

function reviewView(db, row, replayed) {
  const scopes = db.prepare('SELECT * FROM resumptions WHERE route=? ORDER BY ordinal')
    .all(row.route).map(resumeView);
  return {
    route: row.route,
    reason: row.reason,
    endpoint: row.endpoint,
    pin: row.pin,
    openedAt: row.opened_at,
    scopes,
    replayed
  };
}

function readEvidence(value) {
  object(value, ['source', 'reference', 'observedAt'], '恢复依据');
  ident(value.source, '依据来源');
  hex(value.reference, '接收端资料摘要');
  instant(value.observedAt, '依据观察时刻');
  return value;
}

export function suspendRoute(db, input, now) {
  object(input, ['route', 'reason'], '信任暂停');
  ident(input.route, '线路');
  ident(input.reason, '暂停事由');
  instant(now, '当前时间');
  return atomic(db, () => {
    const existing = db.prepare('SELECT * FROM route_reviews WHERE route=?').get(input.route);
    if (existing) {
      check(existing.reason === input.reason, 'review_conflict', '该线路已存在不同事由的信任复核');
      return reviewView(db, existing, true);
    }
    const { body } = policyRow(db);
    const route = routeFor(body, input.route);
    moveClock(db, now);
    db.prepare('INSERT INTO route_reviews VALUES (?,?,?,?,?)')
      .run(route.id, input.reason, route.endpoint, route.pin, now);
    append(db, now, 'trust-suspended', {
      route: route.id, reason: input.reason, endpoint: route.endpoint, pin: route.pin
    });
    return reviewView(db, db.prepare('SELECT * FROM route_reviews WHERE route=?').get(route.id), false);
  });
}

export function resumeRoute(db, input, now) {
  object(input, ['route', 'zone', 'purpose', 'evidence'], '信任恢复');
  ident(input.route, '线路');
  ident(input.zone, '分区');
  ident(input.purpose, '用途');
  instant(now, '当前时间');
  const evidence = readEvidence(input.evidence);
  check(evidence.observedAt <= now, 'bad_input', '恢复依据的观察时刻不能晚于办理时间');
  return atomic(db, () => {
    const review = db.prepare('SELECT * FROM route_reviews WHERE route=?').get(input.route);
    check(review, 'review_missing', '该线路没有进行中的信任复核，不能办理恢复');
    const { body } = policyRow(db);
    const route = routeFor(body, input.route);
    check(route.zone === input.zone && route.purpose === input.purpose,
      'wrong_scope', '恢复范围与现行线路的分区或用途不符');
    const duplicate = db.prepare('SELECT * FROM resumptions WHERE route=? AND zone=? AND purpose=?')
      .get(input.route, input.zone, input.purpose);
    if (duplicate) {
      const sameReceiver = duplicate.pin === route.pin && duplicate.endpoint === route.endpoint;
      check(!sameReceiver || duplicate.evidence === canonical(evidence),
        'review_conflict', '该范围已按不同接收端依据恢复');
      if (sameReceiver) return { ...resumeView(duplicate), replayed: true };
    }
    moveClock(db, now);
    const ordinal = db.prepare('SELECT COALESCE(MAX(ordinal),0)+1 AS next FROM resumptions').get().next;
    db.prepare('INSERT INTO resumptions VALUES (?,?,?,?,?,?,?,?)')
      .run(ordinal, route.id, input.zone, input.purpose, route.endpoint, route.pin, canonical(evidence), now);
    append(db, now, 'trust-resumed', {
      ordinal, route: route.id, zone: input.zone, purpose: input.purpose,
      endpoint: route.endpoint, pin: route.pin, evidence
    });
    return {
      ...resumeView(db.prepare('SELECT * FROM resumptions WHERE ordinal=?').get(ordinal)),
      replayed: false
    };
  });
}

function coveringResumption(db, route, zone, purpose) {
  const review = db.prepare('SELECT 1 FROM route_reviews WHERE route=?').get(route.id);
  if (!review) return null;
  const resume = db.prepare(`
    SELECT * FROM resumptions WHERE route=? AND zone=? AND purpose=?
    ORDER BY ordinal DESC LIMIT 1
  `).get(route.id, zone, purpose);
  check(resume && resume.pin === route.pin && resume.endpoint === route.endpoint,
    'route_suspended', '线路信任复核未完成，该范围尚未恢复取件');
  return resume;
}

export function assertRouteOpen(db, route, zone, purpose) {
  coveringResumption(db, route, zone, purpose);
}

export function coveringScope(db, route, zone, purpose) {
  const review = db.prepare('SELECT 1 FROM route_reviews WHERE route=?').get(route.id);
  if (!review) return { suspended: false, resume: null };
  const resume = db.prepare(`
    SELECT * FROM resumptions WHERE route=? AND zone=? AND purpose=?
    ORDER BY ordinal DESC LIMIT 1
  `).get(route.id, zone, purpose);
  const covered = Boolean(resume && resume.pin === route.pin && resume.endpoint === route.endpoint);
  return { suspended: true, resume: covered ? resume : null };
}

export function departureReviewScope(db, row, route) {
  const resume = coveringResumption(db, route, row.zone, row.purpose);
  if (!resume) return null;
  return {
    zone: resume.zone,
    purpose: resume.purpose,
    resumeOrdinal: resume.ordinal,
    evidenceReference: JSON.parse(resume.evidence).reference
  };
}

export function trustStatus(db, { route = null } = {}) {
  desk(db);
  if (route !== null) ident(route, '线路');
  const rows = db.prepare('SELECT * FROM route_reviews WHERE (? IS NULL OR route=?) ORDER BY route')
    .all(route, route);
  return { reviews: rows.map(row => reviewView(db, row, false)) };
}

export function pendingTrust(db, options = {}) {
  const { route = null, after = '', limit = 50 } = options;
  desk(db);
  if (route !== null) ident(route, '线路');
  if (after) ident(after, '起点请求');
  integer(limit, '每页数量', 1, 250);
  const routes = new Map(policyRow(db).body.routes.map(item => [item.id, item]));
  const rows = db.prepare(`
    SELECT q.* FROM requests q JOIN route_reviews v ON v.route = q.route
    WHERE q.state='reserved' AND q.id > ? AND (? IS NULL OR q.route=?)
    ORDER BY q.id LIMIT ?
  `).all(after, route, route, limit + 1);
  const entries = rows.slice(0, limit).map(row => {
    const resume = db.prepare(`
      SELECT * FROM resumptions WHERE route=? AND zone=? AND purpose=?
      ORDER BY ordinal DESC LIMIT 1
    `).get(row.route, row.zone, row.purpose);
    const active = routes.get(row.route);
    const covered = Boolean(resume && active && resume.pin === active.pin && resume.endpoint === active.endpoint);
    return { ...summary(row), blocked: !covered, resumptionOrdinal: resume?.ordinal ?? null };
  });
  return { entries, next: rows.length > limit ? entries.at(-1).id : null };
}

export function resumedTrust(db, options = {}) {
  const { route = null, after = 0, limit = 50 } = options;
  desk(db);
  if (route !== null) ident(route, '线路');
  integer(after, '起点序号', 0);
  integer(limit, '每页数量', 1, 250);
  const rows = db.prepare(`
    SELECT * FROM resumptions WHERE ordinal > ? AND (? IS NULL OR route=?)
    ORDER BY ordinal LIMIT ?
  `).all(after, route, route, limit + 1);
  const page = rows.slice(0, limit);
  const entries = page.map(scope => {
    // 同一范围只有最新一次恢复仍在授权；更早的恢复仅作历史留痕。
    const latest = db.prepare(`
      SELECT MAX(ordinal) AS ordinal FROM resumptions WHERE route=? AND zone=? AND purpose=?
    `).get(scope.route, scope.zone, scope.purpose).ordinal;
    const active = latest === scope.ordinal;
    if (!active) return { ...resumeView(scope), active: false, eligible: [], issued: [] };
    const eligible = db.prepare(`
      SELECT * FROM requests WHERE route=? AND zone=? AND purpose=? AND state='reserved' ORDER BY id
    `).all(scope.route, scope.zone, scope.purpose).map(summary);
    const issued = db.prepare(`
      SELECT * FROM requests WHERE route=? AND departure IS NOT NULL
        AND state IN ('departed','delivered','absent','uncertain') ORDER BY id
    `).all(scope.route)
      .filter(row => JSON.parse(row.departure).permit.body.reviewScope?.resumeOrdinal === scope.ordinal)
      .map(summary);
    return { ...resumeView(scope), active: true, eligible, issued };
  });
  return { entries, next: rows.length > limit ? page.at(-1).ordinal : null };
}

export function deliveryTrust(db, options = {}) {
  const { route = null, after = '', limit = 50 } = options;
  desk(db);
  if (route !== null) ident(route, '线路');
  if (after) ident(after, '起点请求');
  integer(limit, '每页数量', 1, 250);
  const rows = db.prepare(`
    SELECT q.* FROM requests q JOIN route_reviews v ON v.route = q.route
    WHERE q.state IN ('delivered','absent') AND q.id > ? AND (? IS NULL OR q.route=?)
    ORDER BY q.id LIMIT ?
  `).all(after, route, route, limit + 1);
  const entries = rows.slice(0, limit).map(row => ({
    ...summary(row),
    observedAt: row.result ? JSON.parse(row.result).body.observedAt : null
  }));
  return { entries, next: rows.length > limit ? entries.at(-1).id : null };
}

export function investigationTrust(db, options = {}) {
  const { route = null, after = '', limit = 50 } = options;
  desk(db);
  if (route !== null) ident(route, '线路');
  if (after) ident(after, '起点请求');
  integer(limit, '每页数量', 1, 250);
  const rows = db.prepare(`
    SELECT q.* FROM requests q JOIN route_reviews v ON v.route = q.route
    WHERE q.state IN ('departed','uncertain') AND q.id > ? AND (? IS NULL OR q.route=?)
    ORDER BY q.id LIMIT ?
  `).all(after, route, route, limit + 1);
  const entries = rows.slice(0, limit).map(row => ({
    ...summary(row),
    awaiting: row.state === 'uncertain' ? 'investigate' : 'await-result'
  }));
  return { entries, next: rows.length > limit ? entries.at(-1).id : null };
}
