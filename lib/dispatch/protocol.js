import { check, hex, ident, instant, integer, object, option } from '../format.js';

function parent(body, fields, label) {
  object(body, fields, label);
  ident(body.id, '请求编号');
  ident(body.route, '线路');
  integer(body.version, '策略版本', 1);
  hex(body.payloadHash, '载荷摘要');
}

export function readChannel(body) {
  parent(body, ['id','route','version','payloadHash','endpoint','port','pin','tls','verified','observedAt','channel'], 'TLS 见证');
  check(typeof body.endpoint === 'string' && body.endpoint.length <= 80, 'bad_input', '需要对端名');
  integer(body.port, '端口', 1, 65535);
  hex(body.pin, '对端 SPKI 摘要');
  option(body.tls, ['1.2', '1.3'], 'TLS 版本');
  check(typeof body.verified === 'boolean', 'bad_input', '需要主机名校验结果');
  instant(body.observedAt, '握手时刻');
  hex(body.channel, '连接标签');
}

export function readPermit(body) {
  const keys = ['id','route','version','payloadHash','endpoint','port','pin','channel','proofHash','bytes','issuedAt','expiresAt'];
  const legacy = !Object.hasOwn(body, 'reviewScope');
  parent(body, legacy ? keys : [...keys, 'reviewScope'], '外发授权');
  check(typeof body.endpoint === 'string' && body.endpoint.length <= 80, 'bad_input', '需要对端名');
  integer(body.port, '端口', 1, 65535);
  hex(body.pin, '对端摘要');
  hex(body.channel, '连接标签');
  hex(body.proofHash, '握手证明摘要');
  integer(body.bytes, '字节数', 1, 1000000000);
  instant(body.issuedAt, '签发时间');
  instant(body.expiresAt, '截止时刻');
  check(body.issuedAt < body.expiresAt, 'bad_input', '授权窗口为空');
  if (!legacy) readReviewScope(body.reviewScope);
}

export function readReviewScope(body) {
  if (body === null) return null;
  object(body, ['zone', 'purpose', 'resumeOrdinal', 'evidenceReference'], '授权恢复范围');
  ident(body.zone, '恢复分区');
  ident(body.purpose, '恢复用途');
  integer(body.resumeOrdinal, '恢复序号', 1);
  hex(body.evidenceReference, '恢复依据摘要');
  return body;
}

export function readOutcome(body) {
  parent(body, ['id','route','version','payloadHash','permitHash','channel','result','bytes','observedAt'], '传输结果');
  hex(body.permitHash, '授权摘要');
  hex(body.channel, '连接标签');
  option(body.result, ['delivered','absent'], '结果');
  integer(body.bytes, '已交付字节', 0, 1000000000);
  instant(body.observedAt, '结果时刻');
}

export function assertMatch(row, body) {
  check(row.id === body.id && row.route === body.route && row.version === body.version
    && row.payload_hash === body.payloadHash, 'wrong_binding', '证据不属于此请求、策略或载荷');
}

export function assertChannel(route, body) {
  check(body.verified && body.pin === route.pin && body.endpoint === route.endpoint && body.port === route.port,
    'peer_mismatch', '对端身份、端口或主机名校验未与策略匹配');
}
