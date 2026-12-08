import { desk, policyRow, requestRow } from '../database.js';
import { canonical, check, digest, hex, ident, instant, integer, object } from '../format.js';
import { compareOutcome } from '../dispatch/closeout.js';
import { assertChannel, assertMatch, readChannel, readOutcome, readPermit } from '../dispatch/protocol.js';
import { readPolicy, routeFor } from '../policy/contract.js';
import { verifyDocument } from '../signature.js';

export function exportEvidence(db, id) {
  ident(id, '请求编号');
  const row = requestRow(db, id);
  const policy = policyRow(db, row.version);
  const departure = row.departure ? JSON.parse(row.departure) : null;
  return {
    issuerKey: desk(db).issuer_key,
    policy: policy.body,
    manifest: {
      id, route: row.route, version: row.version, payloadHash: row.payload_hash, bytes: row.bytes,
      created: row.created, expires: row.expires
    },
    departure,
    result: row.result ? JSON.parse(row.result) : null
  };
}

export function examineEvidence(bundle, trust) {
  object(bundle, ['issuerKey', 'policy', 'manifest', 'departure', 'result'], '归档材料');
  object(trust, ['issuerKey', 'policyHash'], '可信根');
  hex(trust.policyHash, '策略摘要');
  check(trust.issuerKey === bundle.issuerKey && trust.policyHash === digest(readPolicy(bundle.policy)),
    'wrong_trust', '凭证不匹配独立取得的签发钥和原策略摘要');
  const row = bundle.manifest;
  object(row, ['id','route','version','payloadHash','bytes','created','expires'], '归档清单');
  ident(row.id, '请求编号');
  ident(row.route, '线路');
  hex(row.payloadHash, '载荷摘要');
  integer(row.bytes, '字节数', 1, 1000000000);
  instant(row.created, '预留时刻');
  instant(row.expires, '截止时刻');
  check(row.version === bundle.policy.version && row.created < row.expires,
    'bad_evidence', '清单策略版本或时间窗无效');
  if (!bundle.departure) {
    check(bundle.departure === null && bundle.result === null, 'bad_evidence', '缺少外发证据');
    return { id: row.id, observation: 'unproven' };
  }
  const { permit, proof } = object(bundle.departure, ['permit','proof'], '外发证据');
  const permitted = verifyDocument('permit', permit, trust.issuerKey, readPermit);
  const route = routeFor(bundle.policy, row.route);
  const channel = verifyDocument('channel', proof, route.witness, readChannel);
  const match = { ...row, payload_hash: row.payloadHash };
  assertMatch(match, permitted);
  assertMatch(match, channel);
  assertChannel(route, channel);
  check(permitted.proofHash === digest(proof) && permitted.channel === channel.channel
    && permitted.endpoint === channel.endpoint && permitted.port === channel.port && permitted.pin === channel.pin
    && permitted.bytes === row.bytes && permitted.expiresAt === row.expires && channel.observedAt >= row.created
    && channel.observedAt <= permitted.issuedAt && permitted.issuedAt - channel.observedAt <= 30000,
  'bad_evidence', '签发和见证未指向同一持有材料');
  if (bundle.result === null) return { id: row.id, observation: 'departed' };
  const received = verifyDocument('result', bundle.result, route.witness, readOutcome);
  const charged = compareOutcome(match, permit, received, received.observedAt);
  return { id: row.id, observation: received.result, charged, observedAt: received.observedAt };
}

export function payloadIntegrity(row) {
  const body = JSON.parse(row.payload);
  return digest(body) === row.payload_hash && Buffer.byteLength(canonical(body)) === row.bytes;
}
