import { atomic, desk } from '../database.js';
import { canonical, digest } from '../format.js';
import { eventHash, genesis } from './events.js';
import { examineEvidence, exportEvidence, payloadIntegrity } from './evidence.js';
import { readPolicy } from '../policy/contract.js';

const transitions = {
  reserved: ['departed', 'expired', 'cancelled'],
  departed: ['uncertain', 'delivered', 'absent'],
  uncertain: ['delivered', 'absent']
};

function checkEvents(db, issues) {
  let ordinal = 0;
  let time = 0;
  let root = genesis;
  const index = new Map();
  const policies = new Map();
  const reviews = new Map();
  const resumptions = new Map();
  for (const row of db.prepare('SELECT * FROM events ORDER BY ordinal').iterate()) {
    let detail;
    try {
      detail = JSON.parse(row.detail);
      const expected = eventHash(row.ordinal, row.request_id, row.time, row.kind, detail, root);
      if (expected !== row.hash || row.predecessor !== root || row.ordinal !== ordinal + 1 || row.time < time) {
        issues.push({ code: 'chain_mismatch', ordinal: row.ordinal });
      }
    } catch {
      issues.push({ code: 'unreadable_event', ordinal: row.ordinal });
    }
    if (row.request_id !== null) {
      const old = index.get(row.request_id);
      if (!old ? row.kind !== 'reserved' : !transitions[old.kind]?.includes(row.kind)) {
        issues.push({ code: 'wrong_history', id: row.request_id, ordinal: row.ordinal });
      }
      index.set(row.request_id, { kind: row.kind, detail, first: old?.first ?? detail });
    } else if (row.kind === 'policy' && detail) {
      policies.set(detail.version, detail.hash);
    } else if (row.kind === 'trust-suspended' && detail) {
      reviews.set(detail.route, { detail, time: row.time });
    } else if (row.kind === 'trust-resumed' && detail) {
      resumptions.set(detail.ordinal, { detail, time: row.time });
    }
    ordinal = row.ordinal;
    root = row.hash;
    time = row.time;
  }
  return { ordinal, root, index, policies, reviews, resumptions };
}

function checkTrustReviews(db, history, issues) {
  const reviews = db.prepare('SELECT * FROM route_reviews ORDER BY route').all();
  if (reviews.length !== history.reviews.size) {
    issues.push({ code: 'review_projection' });
    return;
  }
  for (const row of reviews) {
    const entry = history.reviews.get(row.route);
    const detail = entry?.detail;
    if (!entry || detail.reason !== row.reason || detail.endpoint !== row.endpoint
      || detail.pin !== row.pin || entry.time !== row.opened_at) {
      issues.push({ code: 'review_projection', route: row.route });
    }
  }
  const scopes = db.prepare('SELECT * FROM resumptions ORDER BY ordinal').all();
  if (scopes.length !== history.resumptions.size) {
    issues.push({ code: 'review_projection' });
    return;
  }
  for (const row of scopes) {
    const entry = history.resumptions.get(row.ordinal);
    const detail = entry?.detail;
    if (!entry || detail.route !== row.route || detail.zone !== row.zone || detail.purpose !== row.purpose
      || detail.endpoint !== row.endpoint || detail.pin !== row.pin
      || canonical(detail.evidence) !== row.evidence || entry.time !== row.resumed_at) {
      issues.push({ code: 'review_projection', ordinal: row.ordinal });
    }
  }
}

function checkPolicyHistory(db, history, issues) {
  const known = new Map();
  for (const row of db.prepare('SELECT * FROM policies ORDER BY version').iterate()) {
    try {
      const policy = readPolicy(JSON.parse(row.body));
      const valid = policy.version === row.version && digest(policy) === row.hash
        && history.policies.get(row.version) === row.hash;
      if (!valid) issues.push({ code: 'policy_mismatch', version: row.version });
      known.set(row.version, row.hash);
    } catch {
      issues.push({ code: 'bad_policy_record', version: row.version });
    }
  }
  if (known.size !== history.policies.size) issues.push({ code: 'missing_policy' });
  return known;
}

function checkRequestHistory(db, history, known, issuerKey, issues) {
  let count = 0;
  for (const row of db.prepare('SELECT * FROM requests ORDER BY id').iterate()) {
    count += 1;
    const event = history.index.get(row.id);
    const initial = event?.first;
    if (event?.kind !== row.state || initial?.route !== row.route || initial?.expiry !== row.expires
      || initial?.payloadHash !== row.payload_hash || initial?.day !== row.budget_day
      || initial?.version !== row.version || initial?.bytes !== row.bytes || initial?.fingerprint !== row.fingerprint) {
      issues.push({ code: 'request_projection', id: row.id });
    }
    if (initial && Object.hasOwn(initial, 'zone')
      && (initial.zone !== row.zone || initial.purpose !== row.purpose)) {
      issues.push({ code: 'request_projection', id: row.id });
    }
    const shouldCharge = ['reserved','departed','uncertain','delivered'].includes(row.state);
    if (row.charged !== (shouldCharge ? row.bytes : 0)) {
      issues.push({ code: 'quota_projection', id: row.id });
    }
    try {
      if (!payloadIntegrity(row)) issues.push({ code: 'payload_mismatch', id: row.id });
      const proof = examineEvidence(exportEvidence(db, row.id), { issuerKey, policyHash: known.get(row.version) });
      const expected = ['delivered','absent'].includes(row.state) ? row.state
        : ['departed','uncertain'].includes(row.state) ? 'departed' : 'unproven';
      if (proof.observation !== expected) issues.push({ code: 'receipt_projection', id: row.id });
      if (row.result && digest(JSON.parse(row.result)) !== event?.detail?.hash) {
        issues.push({ code: 'receipt_fingerprint', id: row.id });
      }
    } catch (error) {
      issues.push({ code: error.code ?? 'bad_evidence_record', id: row.id });
    }
  }
  if (count !== history.index.size) issues.push({ code: 'missing_request' });
  return count;
}

export function auditDesk(db) {
  return atomic(db, () => {
    const { issuer_key } = desk(db);
    const issues = [];
    const history = checkEvents(db, issues);
    const known = checkPolicyHistory(db, history, issues);
    checkTrustReviews(db, history, issues);
    const count = checkRequestHistory(db, history, known, issuer_key, issues);
    return { ok: issues.length === 0, events: history.ordinal, root: history.root, requests: count, issues };
  }, true);
}
