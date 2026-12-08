import { atomic, desk } from '../database.js';
import { check, hex, instant, integer, object } from '../format.js';
import { signDocument, verifyDocument } from '../signature.js';
import { genesis } from './events.js';

function actualRoot(db) {
  return db.prepare('SELECT ordinal,hash,time FROM events ORDER BY ordinal DESC LIMIT 1').get()
    ?? { ordinal: 0, hash: genesis, time: null };
}

function readCheckpoint(body) {
  object(body, ['ordinal','hash','latestAt','sealedAt'], '台账封存');
  integer(body.ordinal, '封存条数', 1);
  hex(body.hash, '封存摘要');
  instant(body.latestAt, '最后记录时间');
  instant(body.sealedAt, '封存时间');
  check(body.latestAt <= body.sealedAt, 'bad_checkpoint', '封存不能早于其最后记录');
}

export function sealJournal(db, privateKey, now) {
  instant(now, '当前时间');
  return atomic(db, () => {
    const identity = desk(db);
    check(now >= identity.written_at, 'clock_backwards', '时钟早于台账最后写入');
    const root = actualRoot(db);
    return signDocument('checkpoint', {
      ordinal: root.ordinal, hash: root.hash, latestAt: root.time, sealedAt: now
    }, privateKey, identity.issuer_key);
  }, true);
}

export function compareJournal(db, document, trustedKey) {
  const checkpoint = verifyDocument('checkpoint', document, trustedKey, readCheckpoint);
  return atomic(db, () => {
    check(desk(db).issuer_key === trustedKey, 'wrong_trust', '台账与封存签发身份不符');
    const tail = actualRoot(db);
    if (tail.ordinal < checkpoint.ordinal) {
      return { status: 'missing_tail', sealedCount: checkpoint.ordinal, localCount: tail.ordinal };
    }
    const row = db.prepare('SELECT hash,time FROM events WHERE ordinal=?').get(checkpoint.ordinal);
    const matches = row?.hash === checkpoint.hash && row.time === checkpoint.latestAt;
    return {
      status: matches ? 'prefix_matches' : 'forked',
      sealedCount: checkpoint.ordinal,
      localCount: tail.ordinal,
      additional: tail.ordinal - checkpoint.ordinal
    };
  }, true);
}
