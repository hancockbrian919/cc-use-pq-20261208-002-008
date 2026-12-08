import { atomic, moveClock, policyRow, requestRow } from '../database.js';
import { canonical, check, digest, ident, instant, object } from '../format.js';
import { append } from '../journal/events.js';
import { routeFor } from '../policy/contract.js';
import { verifyDocument } from '../signature.js';
import { assertMatch, readOutcome } from './protocol.js';
import { summary } from './stage.js';

export function compareOutcome(row, permit, body, now) {
  assertMatch(row, body);
  check(body.channel === permit.body.channel && body.permitHash === digest(permit),
    'wrong_binding', '结果需绑定原授权及连接');
  check(body.observedAt >= permit.body.issuedAt && body.observedAt <= now,
    'wrong_time', '见证时刻早于签发或晚于归账');
  if (body.result === 'delivered') {
    check(body.observedAt < permit.body.expiresAt && body.bytes === row.bytes,
      'wrong_delivery', '交付需在许可期并完整覆盖载荷');
    return row.bytes;
  }
  check(body.bytes === 0, 'wrong_delivery', '未交付证明的字节数应为零');
  return 0;
}

export function settle(db, id, signed, now) {
  ident(id, '请求编号');
  instant(now, '当前时间');
  object(signed, ['body', 'signature'], '结果证据');
  return atomic(db, () => {
    const row = requestRow(db, id);
    check(row.departure, 'no_departure', '请求从未签发外发授权');
    const route = routeFor(policyRow(db, row.version).body, row.route);
    const body = verifyDocument('result', signed, route.witness, readOutcome);
    const { permit } = JSON.parse(row.departure);
    const hash = digest(signed);
    if (row.result) {
      check(digest(JSON.parse(row.result)) === hash, 'receipt_conflict', '请求已收到不同的终局证据');
      return { ...summary(row), replayed: true };
    }
    const charged = compareOutcome(row, permit, body, now);
    moveClock(db, now);
    db.prepare('UPDATE requests SET state=?, charged=?, result=? WHERE id=?')
      .run(body.result, charged, canonical(signed), id);
    append(db, now, body.result, { charged, hash, observedAt: body.observedAt }, id);
    return { ...summary(requestRow(db, id)), replayed: false };
  });
}

export function flagUncertain(db, id, now) {
  ident(id, '请求编号');
  return atomic(db, () => {
    const row = requestRow(db, id);
    if (row.state === 'uncertain') return { ...summary(row), replayed: true };
    check(row.state === 'departed', 'wrong_state', '只可登记已外发请求的结果不确定');
    moveClock(db, now);
    check(now >= row.expires, 'still_in_window', '许可尚未到期');
    db.prepare("UPDATE requests SET state='uncertain' WHERE id=?").run(id);
    append(db, now, 'uncertain', { retained: row.charged }, id);
    return { ...summary(requestRow(db, id)), replayed: false };
  });
}
