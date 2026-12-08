import { check, ident, instant, integer, object, unique } from '../format.js';
import { minuteMs } from '../policy/contract.js';

function readMeasurement(row) {
  object(row, ['sensor', 'at', 'metrics'], '样本');
  ident(row.sensor, '传感器');
  instant(row.at, '采样时刻');
  check(row.metrics && typeof row.metrics === 'object' && Object.getPrototypeOf(row.metrics) === Object.prototype,
    'bad_input', '指标必须是对象');
  const metrics = Object.entries(row.metrics);
  check(metrics.length > 0 && metrics.length <= 80, 'bad_input', '指标需要 1 至 80 项');
  for (const [key, number] of metrics) {
    ident(key, '指标名');
    check(typeof number === 'number' && Number.isFinite(number) && Math.abs(number) <= 1e8,
      'bad_input', '指标必须为有限数值且绝对值不超过一亿');
  }
  return row.sensor + ':' + row.at;
}

export function readRequest(value) {
  object(value, ['id', 'route', 'zone', 'purpose', 'measurements', 'required'], '外发请求');
  for (const key of ['id', 'route', 'zone', 'purpose']) ident(value[key], key);
  unique(value.measurements, 1000, readMeasurement, '遥测样本');
  unique(value.required, 40, key => ident(key, '预测必需指标'), '必需指标');
  return value;
}

export function normalizeRequest(input) {
  readRequest(input);
  const measurements = [...input.measurements].sort((a, b) => a.at - b.at || (a.sensor < b.sensor ? -1 : a.sensor > b.sensor ? 1 : 0));
  return { ...input, measurements, required: [...input.required].sort() };
}

export function selectPayload(request, route, now) {
  check(request.zone === route.zone && request.purpose === route.purpose,
    'wrong_scope', '外发分区或用途与线路规则不符');
  const fields = new Map(route.fields.map(field => [field.name, field]));
  for (const key of request.required) {
    check(fields.has(key), 'required_forbidden', `必需指标 ${key} 未获准外发`);
  }
  const dropped = new Set();
  const data = request.measurements.map(sample => {
    check(sample.at <= now && now - sample.at <= route.maxSampleAgeMinutes * minuteMs,
      'stale_sample', '采样时间位于获准年龄范围之外');
    for (const needed of request.required) {
      check(Object.hasOwn(sample.metrics, needed), 'required_missing', `样本缺少必需指标 ${needed}`);
    }
    const metrics = {};
    for (const [name, value] of Object.entries(sample.metrics)) {
      const rule = fields.get(name);
      if (!rule) {
        dropped.add(name);
        continue;
      }
      metrics[name] = rule.use === 'copy' ? value : Number(value.toFixed(rule.places));
    }
    return { sensor: sample.sensor, at: sample.at, metrics };
  });
  return {
    payload: { schema: 1, zone: request.zone, purpose: request.purpose, samples: data },
    removed: [...dropped].sort(),
    sampleDeadline: request.measurements[0].at + route.maxSampleAgeMinutes * minuteMs + 1
  };
}
