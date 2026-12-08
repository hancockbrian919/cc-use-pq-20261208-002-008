import { DatabaseSync } from 'node:sqlite';
import { canonical, check, digest, hex, ident, instant, object } from '../format.js';
import { atomic } from '../database.js';
import { parsePublic, signDocument, verifyDocument } from '../signature.js';
import { readPermit } from '../dispatch/protocol.js';

const tables = `
  CREATE TABLE identity (singleton INTEGER PRIMARY KEY CHECK(singleton=1), issuer TEXT NOT NULL, witness TEXT NOT NULL) STRICT;
  CREATE TABLE jobs (id TEXT PRIMARY KEY, permit_hash TEXT NOT NULL, packet TEXT NOT NULL,
    claimed INTEGER NOT NULL, result TEXT) STRICT;
`;

export function openRelay(path) {
  const db = new DatabaseSync(path);
  try {
    db.exec('PRAGMA busy_timeout=5000; PRAGMA trusted_schema=OFF');
    atomic(db, () => {
      const { user_version: v } = db.prepare('PRAGMA user_version').get();
      check(v === 0 || v === 902, 'wrong_database', '数据库版本不属于本地搬运登记');
      if (!v) {
        const { n } = db.prepare("SELECT COUNT(*) n FROM sqlite_schema WHERE name NOT LIKE 'sqlite_%'").get();
        check(n === 0, 'wrong_database', '不能初始化非空数据库');
        db.exec(tables);
        db.exec('PRAGMA user_version=902');
      } else {
        const names = new Set(db.prepare("SELECT name FROM sqlite_schema WHERE type='table'").all().map(row => row.name));
        check(names.has('identity') && names.has('jobs'), 'wrong_database', '该数据库不是本地搬运登记');
      }
    });
    return db;
  } catch (error) {
    db.close();
    throw error;
  }
}

export function installRelay(db, input) {
  object(input, ['issuerKey', 'witnessKey'], '搬运配置');
  parsePublic(input.issuerKey);
  parsePublic(input.witnessKey);
  check(input.issuerKey !== input.witnessKey, 'key_reuse', '签发端和搬运端必须使用不同身份');
  return atomic(db, () => {
    const row = db.prepare('SELECT * FROM identity').get();
    if (row) {
      check(row.issuer === input.issuerKey && row.witness === input.witnessKey,
        'configuration_conflict', '搬运端已有不同信任配置');
      return { initialized: false };
    }
    db.prepare('INSERT INTO identity VALUES (1,?,?)').run(input.issuerKey, input.witnessKey);
    return { initialized: true };
  });
}

function relayIdentity(db) {
  const row = db.prepare('SELECT * FROM identity').get();
  check(row, 'not_initialized', '本地搬运登记尚未安装信任配置');
  return row;
}

function verifyPacket(db, packet) {
  object(packet, ['permit','payload'], '外发材料');
  const { issuer } = relayIdentity(db);
  const permit = verifyDocument('permit', packet.permit, issuer, readPermit);
  check(digest(packet.payload) === permit.payloadHash && Buffer.byteLength(canonical(packet.payload)) === permit.bytes,
    'wrong_binding', '外发材料载荷长度或摘要不匹配');
  return permit;
}

export function claimPacket(db, packet, channel, now) {
  hex(channel, '连接标签');
  instant(now, '当前时间');
  const permit = verifyPacket(db, packet);
  check(channel === permit.channel, 'wrong_binding', '外发材料不能换用其他连接');
  const hash = digest(packet.permit);
  return atomic(db, () => {
    const existing = db.prepare('SELECT permit_hash,claimed,result FROM jobs WHERE id=?').get(permit.id);
    if (existing) {
      check(existing.permit_hash === hash, 'claim_conflict', '同请求已有不同外发授权');
      return { id: permit.id, claimedAt: existing.claimed, hasReceipt: Boolean(existing.result), replayed: true };
    }
    check(now >= permit.issuedAt && now < permit.expiresAt, 'expired_permit', '授权尚未生效或已关闭');
    db.prepare('INSERT INTO jobs VALUES (?,?,?,?,NULL)').run(permit.id, hash, canonical(packet), now);
    return { id: permit.id, claimedAt: now, payload: packet.payload, replayed: false };
  });
}

export function recordRelayResult(db, id, input, privateKey, now) {
  ident(id, '请求编号');
  instant(now, '当前时间');
  object(input, ['result','observedAt'], '搬运观察');
  instant(input.observedAt, '观察时刻');
  check(['absent','delivered'].includes(input.result), 'bad_input', '结果必须确认完全送达或完全未送达');
  return atomic(db, () => {
    const { witness } = relayIdentity(db);
    const row = db.prepare('SELECT * FROM jobs WHERE id=?').get(id);
    check(row, 'unknown_claim', '没有本地外发占用');
    const packet = JSON.parse(row.packet);
    const body = packet.permit.body;
    if (row.result) {
      const old = JSON.parse(row.result);
      check(old.body.result === input.result && old.body.observedAt === input.observedAt,
        'receipt_conflict', '本地已有不同的终局证明');
      return old;
    }
    check(input.observedAt >= row.claimed && input.observedAt <= now,
      'wrong_time', '观察必须发生于占用之后且不晚于当前时间');
    check(input.result !== 'delivered' || input.observedAt < body.expiresAt,
      'wrong_delivery', '超过授权窗口不能确认正常交付');
    const receipt = signDocument('result', {
      id, route: body.route, version: body.version, payloadHash: body.payloadHash,
      permitHash: row.permit_hash, channel: body.channel,
      result: input.result, observedAt: input.observedAt, bytes: input.result === 'delivered' ? body.bytes : 0
    }, privateKey, witness);
    db.prepare('UPDATE jobs SET result=? WHERE id=?').run(canonical(receipt), id);
    return receipt;
  });
}
