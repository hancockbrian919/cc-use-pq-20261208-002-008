import { check, hex, ident, integer, object, option, unique } from '../format.js';
import { parsePublic } from '../signature.js';

export const dayMs = 86400000;
export const minuteMs = 60000;

function formatField(value) {
  object(value, ['name', 'use', 'places'], '字段');
  ident(value.name, '字段名');
  option(value.use, ['copy', 'rounded'], '字段使用方式');
  integer(value.places, '小数位数', 0, 6);
  check(value.use === 'rounded' || value.places === 0, 'bad_policy', '原样字段不使用小数位数');
  return value.name;
}

function formatRoute(value) {
  object(value, ['id', 'zone', 'purpose', 'endpoint', 'port', 'pin', 'witness', 'fields',
    'startMinute', 'endMinute', 'dailyBytes', 'permitMinutes', 'maxSampleAgeMinutes'], '线路');
  ident(value.id, '线路');
  ident(value.zone, '分区');
  ident(value.purpose, '用途');
  check(typeof value.endpoint === 'string' && /^[a-z0-9-]{1,48}\.example\.invalid$/u.test(value.endpoint),
    'bad_policy', '此离线外发台只接受专用合成域名');
  integer(value.port, '端口', 1, 65535);
  hex(value.pin, '对端密钥 SPKI 摘要');
  parsePublic(value.witness);
  unique(value.fields, 40, formatField, '线路字段');
  integer(value.startMinute, '开始分钟', 0, 1439);
  integer(value.endMinute, '结束分钟', 1, 1440);
  check(value.startMinute < value.endMinute, 'bad_policy', '线路时段须位于同一 UTC 日');
  integer(value.dailyBytes, '每日额度', 1, 1000000000);
  integer(value.permitMinutes, '许可分钟数', 1, 120);
  integer(value.maxSampleAgeMinutes, '采样最大年龄', 1, 1440);
  return value.id;
}

export function readPolicy(value) {
  object(value, ['version', 'routes'], '外发策略');
  integer(value.version, '策略版本', 1);
  unique(value.routes, 80, formatRoute, '线路');
  return value;
}

export function routeFor(policy, id) {
  const selected = policy.routes.find(route => route.id === id);
  check(selected, 'blocked_route', '策略未列出该线路');
  return selected;
}

export function allowedAt(route, now) {
  const minute = Math.floor((now % dayMs) / minuteMs);
  return minute >= route.startMinute && minute < route.endMinute;
}

export function prepareWindow(route, now) {
  check(allowedAt(route, now), 'closed_window', '当前时间不在外发窗口');
  const day = Math.floor(now / dayMs);
  const expiry = Math.min(now + route.permitMinutes * minuteMs, day * dayMs + route.endMinute * minuteMs);
  return { day, expiry };
}
