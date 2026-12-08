import { canonical, digest } from '../format.js';

export const genesis = '0'.repeat(64);

export function eventHash(ordinal, request, time, kind, detail, previous) {
  return digest({ ordinal, request, time, kind, detail, previous });
}

export function append(db, time, kind, detail, request = null) {
  const last = db.prepare('SELECT ordinal,hash FROM events ORDER BY ordinal DESC LIMIT 1').get();
  const ordinal = (last?.ordinal ?? 0) + 1;
  const previous = last?.hash ?? genesis;
  const hash = eventHash(ordinal, request, time, kind, detail, previous);
  db.prepare('INSERT INTO events VALUES (?,?,?,?,?,?,?)')
    .run(ordinal, request, time, kind, canonical(detail), previous, hash);
  return hash;
}

export function timeline(db, request, { after = 0, limit = 100 } = {}) {
  const rows = db.prepare(`
    SELECT * FROM events WHERE ordinal > ? AND (? IS NULL OR request_id = ?)
    ORDER BY ordinal LIMIT ?
  `).all(after, request, request, limit + 1);
  const entries = rows.slice(0, limit).map(row => ({
    ordinal: row.ordinal,
    request: row.request_id,
    time: row.time,
    kind: row.kind,
    detail: JSON.parse(row.detail),
    previous: row.predecessor,
    hash: row.hash
  }));
  return { entries, next: rows.length > limit ? entries.at(-1).ordinal : null };
}
