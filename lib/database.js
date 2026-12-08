import { DatabaseSync } from 'node:sqlite';
import { check, instant } from './format.js';

const schema = `
  CREATE TABLE desk (
    singleton INTEGER PRIMARY KEY CHECK(singleton=1),
    issuer_key TEXT NOT NULL,
    written_at INTEGER NOT NULL
  ) STRICT;
  CREATE TABLE policies (
    version INTEGER PRIMARY KEY,
    hash TEXT NOT NULL,
    body TEXT NOT NULL,
    activated INTEGER NOT NULL
  ) STRICT;
  CREATE TABLE requests (
    id TEXT PRIMARY KEY,
    fingerprint TEXT NOT NULL,
    version INTEGER NOT NULL REFERENCES policies(version),
    route TEXT NOT NULL,
    budget_day INTEGER NOT NULL,
    bytes INTEGER NOT NULL CHECK(bytes>0),
    payload_hash TEXT NOT NULL,
    payload TEXT NOT NULL,
    created INTEGER NOT NULL,
    expires INTEGER NOT NULL,
    charged INTEGER NOT NULL CHECK(charged>=0 AND charged<=bytes),
    state TEXT NOT NULL CHECK(state IN ('reserved','departed','delivered','absent','uncertain','cancelled','expired')),
    departure TEXT,
    result TEXT,
    zone TEXT NOT NULL,
    purpose TEXT NOT NULL
  ) STRICT;
  CREATE INDEX requests_budget ON requests(route,budget_day);
  CREATE INDEX requests_state ON requests(state, expires, id);
  CREATE TABLE events (
    ordinal INTEGER PRIMARY KEY,
    request_id TEXT REFERENCES requests(id),
    time INTEGER NOT NULL,
    kind TEXT NOT NULL,
    detail TEXT NOT NULL,
    predecessor TEXT NOT NULL,
    hash TEXT NOT NULL
  ) STRICT;
  CREATE INDEX events_request ON events(request_id,ordinal);
  CREATE TABLE route_reviews (
    route TEXT PRIMARY KEY,
    reason TEXT NOT NULL,
    endpoint TEXT NOT NULL,
    pin TEXT NOT NULL,
    opened_at INTEGER NOT NULL
  ) STRICT;
  CREATE TABLE resumptions (
    ordinal INTEGER PRIMARY KEY,
    route TEXT NOT NULL,
    zone TEXT NOT NULL,
    purpose TEXT NOT NULL,
    endpoint TEXT NOT NULL,
    pin TEXT NOT NULL,
    evidence TEXT NOT NULL,
    resumed_at INTEGER NOT NULL
  ) STRICT;
  CREATE INDEX resumptions_route ON resumptions(route, ordinal);
  CREATE INDEX resumptions_scope ON resumptions(route, zone, purpose, ordinal);
`;

const reviewTables = `
  CREATE TABLE route_reviews (
    route TEXT PRIMARY KEY,
    reason TEXT NOT NULL,
    endpoint TEXT NOT NULL,
    pin TEXT NOT NULL,
    opened_at INTEGER NOT NULL
  ) STRICT;
  CREATE TABLE resumptions (
    ordinal INTEGER PRIMARY KEY,
    route TEXT NOT NULL,
    zone TEXT NOT NULL,
    purpose TEXT NOT NULL,
    endpoint TEXT NOT NULL,
    pin TEXT NOT NULL,
    evidence TEXT NOT NULL,
    resumed_at INTEGER NOT NULL
  ) STRICT;
  CREATE INDEX resumptions_route ON resumptions(route, ordinal);
  CREATE INDEX resumptions_scope ON resumptions(route, zone, purpose, ordinal);
`;

function migrateTrustReview(db) {
  const columns = new Set(db.prepare('PRAGMA table_info(requests)').all().map(row => row.name));
  if (!columns.has('zone')) db.exec('ALTER TABLE requests ADD COLUMN zone TEXT');
  if (!columns.has('purpose')) db.exec('ALTER TABLE requests ADD COLUMN purpose TEXT');
  const backfill = db.prepare('SELECT id,payload FROM requests WHERE zone IS NULL OR purpose IS NULL').all();
  const update = db.prepare('UPDATE requests SET zone=?,purpose=? WHERE id=?');
  for (const row of backfill) {
    const payload = JSON.parse(row.payload);
    update.run(payload.zone, payload.purpose, row.id);
  }
  const names = new Set(db.prepare("SELECT name FROM sqlite_schema WHERE name NOT LIKE 'sqlite_%'").all().map(row => row.name));
  if (!names.has('route_reviews') || !names.has('resumptions')) {
    check(!names.has('route_reviews') && !names.has('resumptions'), 'wrong_database', '信任复核台账不完整');
    db.exec(reviewTables);
  }
  db.exec('PRAGMA user_version=903');
}

export function atomic(db, fn, readonly = false) {
  db.exec(readonly ? 'BEGIN' : 'BEGIN IMMEDIATE');
  try {
    const output = fn();
    db.exec('COMMIT');
    return output;
  } catch (error) {
    if (db.isTransaction) db.exec('ROLLBACK');
    throw error;
  }
}

export function openDesk(path) {
  const db = new DatabaseSync(path);
  try {
    db.exec('PRAGMA foreign_keys=ON; PRAGMA busy_timeout=5000; PRAGMA trusted_schema=OFF');
    atomic(db, () => {
      const { user_version: v } = db.prepare('PRAGMA user_version').get();
      check(v === 0 || v === 901 || v === 903, 'wrong_database', '数据库版本不属于外发台账');
      if (v === 0) {
        const { n } = db.prepare("SELECT COUNT(*) n FROM sqlite_schema WHERE name NOT LIKE 'sqlite_%'").get();
        check(n === 0, 'wrong_database', '不能初始化非空数据库');
        db.exec(schema);
        db.exec('PRAGMA user_version=903');
      } else {
        const tables = new Set(db.prepare("SELECT name FROM sqlite_schema WHERE type='table'").all().map(row => row.name));
        check(tables.has('policies') && tables.has('requests') && tables.has('events'),
          'wrong_database', '该数据库不是外发台账');
        if (v === 901) migrateTrustReview(db);
      }
    });
    return db;
  } catch (error) {
    db.close();
    throw error;
  }
}

export function desk(db) {
  const row = db.prepare('SELECT * FROM desk WHERE singleton=1').get();
  check(row, 'not_initialized', '需先初始化值守端');
  return row;
}

export function moveClock(db, now) {
  instant(now, '当前时间');
  const row = desk(db);
  check(row.written_at <= now, 'clock_backwards', '写入时钟早于最后的业务事务');
  db.prepare('UPDATE desk SET written_at=? WHERE singleton=1').run(now);
  return row;
}

export function requestRow(db, id) {
  const row = db.prepare('SELECT * FROM requests WHERE id=?').get(id);
  check(row, 'unknown_request', '没有此外发请求');
  return row;
}

export function policyRow(db, version) {
  const row = version === undefined
    ? db.prepare('SELECT * FROM policies ORDER BY version DESC LIMIT 1').get()
    : db.prepare('SELECT * FROM policies WHERE version=?').get(version);
  check(row, 'unknown_policy', '没有可使用的策略版本');
  return { ...row, body: JSON.parse(row.body) };
}
