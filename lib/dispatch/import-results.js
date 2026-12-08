import { check, ident, instant, object, RuleError } from '../format.js';
import { desk } from '../database.js';
import { settle } from './closeout.js';

export function ingestResults(db, input, now) {
  object(input, ['observations'], '回收批次');
  instant(now, '当前时间');
  check(Array.isArray(input.observations) && input.observations.length > 0 && input.observations.length <= 100,
    'bad_input', '每批需要 1 至 100 份结果证据');
  check(desk(db).written_at <= now, 'clock_backwards', '归账时间早于最后业务写入');
  const applied = [];
  const rejected = [];
  for (const [index, document] of input.observations.entries()) {
    try {
      object(document, ['body','signature'], '结果证据');
      const id = ident(document.body?.id, '请求编号');
      const { state, charged, replayed } = settle(db, id, document, now);
      applied.push({ index, id, state, charged, replayed });
    } catch (error) {
      if (!(error instanceof RuleError)) throw error;
      rejected.push({ index, code: error.code, message: error.message });
    }
  }
  return { applied, rejected };
}
