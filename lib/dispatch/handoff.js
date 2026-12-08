import { atomic, desk, moveClock, policyRow, requestRow } from '../database.js';
import { canonical, check, digest, ident, instant, object } from '../format.js';
import { append } from '../journal/events.js';
import { allowedAt, routeFor } from '../policy/contract.js';
import { departureReviewScope } from '../policy/trust.js';
import { signDocument, verifyDocument } from '../signature.js';
import { assertChannel, assertMatch, readChannel } from './protocol.js';

const maxChannelAge = 30000;

export function envelope(row) {
  const departure = JSON.parse(row.departure);
  return { permit: departure.permit, payload: JSON.parse(row.payload) };
}

export function dispatch(db, id, proof, privateKey, now) {
  ident(id, '请求编号');
  instant(now, '当前时间');
  object(proof, ['body', 'signature'], '握手材料');
  return atomic(db, () => {
    const row = requestRow(db, id);
    const original = policyRow(db, row.version);
    const route = routeFor(original.body, row.route);
    const body = verifyDocument('channel', proof, route.witness, readChannel);
    assertMatch(row, body);
    assertChannel(route, body);
    const proofHash = digest(proof);
    if (row.state === 'departed') {
      const { permit } = envelope(row);
      check(permit.body.proofHash === proofHash, 'departure_conflict', '本请求已绑定其他连接');
      const { written_at } = desk(db);
      check(now >= written_at && now < row.expires, 'expired_permit', '当前不能重取外发授权');
      return { ...envelope(row), replayed: true };
    }
    check(row.state === 'reserved', 'wrong_state', '当前请求不能外发');
    const { issuer_key } = moveClock(db, now);
    check(policyRow(db).version === row.version, 'retired_policy', '预留的策略已被替换');
    check(now < row.expires && allowedAt(route, now), 'expired_permit', '许可时间窗已关闭');
    check(body.observedAt >= row.created && body.observedAt <= now && now - body.observedAt <= maxChannelAge,
      'stale_channel', '握手证明超过本预留允许的新鲜度');
    const reviewScope = departureReviewScope(db, row, route);
    const permit = signDocument('permit', {
      id, route: row.route, version: row.version, payloadHash: row.payload_hash,
      endpoint: route.endpoint, port: route.port, pin: route.pin, channel: body.channel,
      proofHash, bytes: row.bytes, issuedAt: now, expiresAt: row.expires, reviewScope
    }, privateKey, issuer_key);
    db.prepare("UPDATE requests SET departure=?,state='departed' WHERE id=?")
      .run(canonical({ permit, proof }), id);
    append(db, now, 'departed', {
      permitHash: digest(permit), proofHash, channel: body.channel,
      reviewScope: reviewScope ? reviewScope.resumeOrdinal : null
    }, id);
    return { ...envelope(requestRow(db, id)), replayed: false };
  });
}
