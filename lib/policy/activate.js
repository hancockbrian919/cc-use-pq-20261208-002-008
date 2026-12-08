import { atomic, desk, moveClock } from '../database.js';
import { canonical, check, digest, instant, object } from '../format.js';
import { append } from '../journal/events.js';
import { parsePublic } from '../signature.js';
import { releaseExpired } from '../dispatch/quota.js';
import { readPolicy } from './contract.js';

export function initialize(db, input, now) {
  object(input, ['issuerKey'], '签发配置');
  parsePublic(input.issuerKey);
  instant(now, '当前时间');
  return atomic(db, () => {
    const existing = db.prepare('SELECT issuer_key FROM desk').get();
    if (existing) {
      check(existing.issuer_key === input.issuerKey, 'configuration_conflict', '值守端签发身份已固定');
      return { initialized: false };
    }
    db.prepare('INSERT INTO desk VALUES (1,?,?)').run(input.issuerKey, now);
    append(db, now, 'initialized', { issuerKey: input.issuerKey });
    return { initialized: true };
  });
}

export function activatePolicy(db, input, now) {
  const policy = readPolicy(input);
  const hash = digest(policy);
  return atomic(db, () => {
    const { issuer_key } = desk(db);
    check(policy.routes.every(route => route.witness !== issuer_key), 'key_reuse', '签发端和线路见证端必须使用不同身份');
    const existing = db.prepare('SELECT hash,activated FROM policies WHERE version=?').get(policy.version);
    if (existing) {
      check(existing.hash === hash, 'policy_conflict', '同一策略版本已绑定不同内容');
      return { version: policy.version, activeSince: existing.activated, replayed: true };
    }
    moveClock(db, now);
    const { last } = db.prepare('SELECT MAX(version) last FROM policies').get();
    check(policy.version === (last ?? 0) + 1, 'wrong_version', '新策略必须使用连续版本号');
    if (last !== null) releaseExpired(db, now, append);
    db.prepare('INSERT INTO policies VALUES (?,?,?,?)').run(policy.version, hash, canonical(policy), now);
    append(db, now, 'policy', { version: policy.version, hash });
    const staged = db.prepare("SELECT id FROM requests WHERE version<>? AND state='reserved' ORDER BY id")
      .all(policy.version);
    const cancel = db.prepare("UPDATE requests SET state='cancelled',charged=0 WHERE id=?");
    for (const request of staged) {
      cancel.run(request.id);
      append(db, now, 'cancelled', { reason: 'policy_replaced' }, request.id);
    }
    return { version: policy.version, activeSince: now, invalidated: staged.length, replayed: false };
  });
}
