import { createHash } from 'node:crypto';
import { constants, openSync, fstatSync, readSync, closeSync } from 'node:fs';

export class RuleError extends Error {
  constructor(code, message) {
    super(message);
    this.code = code;
  }
}

export function check(condition, code, message) {
  if (!condition) {
    throw new RuleError(code, message);
  }
}

export function object(value, keys, label) {
  check(value && typeof value === 'object' && Object.getPrototypeOf(value) === Object.prototype,
    'bad_input', `${label} 必须为 JSON 对象`);
  check(Object.keys(value).length === keys.length && keys.every(k => Object.hasOwn(value, k)),
    'bad_input', `${label} 的字段与契约不符`);
  return value;
}

export function ident(value, label) {
  check(typeof value === 'string' && /^[a-z][a-z0-9-]{0,47}$/u.test(value),
    'bad_input', `${label} 需要小写标识`);
  return value;
}

export function integer(value, label, min = 0, max = Number.MAX_SAFE_INTEGER) {
  check(Number.isSafeInteger(value) && value >= min && value <= max,
    'bad_input', `${label} 超出整数范围`);
  return value;
}

export function option(value, choices, label) {
  check(choices.includes(value), 'bad_input', `${label} 必须取值 ${choices.join('、')}`);
  return value;
}

export function instant(value, label) {
  return integer(value, label, 1577836800000, 4102444799999);
}

export function unique(value, limit, project, label) {
  check(Array.isArray(value) && value.length > 0 && value.length <= limit,
    'bad_input', `${label} 需要 1 至 ${limit} 项`);
  const found = new Set();
  for (const item of value) {
    const k = project(item);
    check(!found.has(k), 'bad_input', `${label} 含重复项 ${k}`);
    found.add(k);
  }
  return value;
}

export function hex(value, label) {
  check(typeof value === 'string' && /^[0-9a-f]{64}$/u.test(value),
    'bad_input', `${label} 需要小写 SHA-256 摘要`);
  return value;
}

export function canonical(value) {
  if (Array.isArray(value)) {
    return '[' + value.map(canonical).join(',') + ']';
  }
  if (value !== null && typeof value === 'object') {
    return '{' + Object.keys(value).sort().map(key => JSON.stringify(key) + ':' + canonical(value[key])).join(',') + '}';
  }
  check(value === null || typeof value === 'boolean' || typeof value === 'string'
    || (typeof value === 'number' && Number.isFinite(value)), 'bad_input', '值无法规范编码');
  return JSON.stringify(value);
}

export function digest(value) {
  return createHash('sha256').update(canonical(value), 'utf8').digest('hex');
}

export function readJson(path, maximum = 2 * 1024 * 1024) {
  const descriptor = openSync(path, constants.O_RDONLY | constants.O_NONBLOCK);
  try {
    const stat = fstatSync(descriptor);
    check(stat.isFile() && stat.size <= maximum, 'bad_file', '输入必须为未超限的常规文件');
    const buffer = Buffer.allocUnsafe(stat.size + 1);
    let offset = 0;
    while (offset < buffer.length) {
      const bytes = readSync(descriptor, buffer, offset, buffer.length - offset, null);
      if (!bytes) break;
      offset += bytes;
    }
    check(offset <= stat.size, 'bad_file', '读取期间文件增长');
    let source;
    let parsed;
    try {
      source = new TextDecoder('utf-8', { fatal: true }).decode(buffer.subarray(0, offset));
      parsed = JSON.parse(source);
    } catch {
      throw new RuleError('bad_json', '输入必须为 UTF-8 JSON');
    }
    const stack = [];
    for (const token of source.matchAll(/"(?:[^"\\]|\\.)*"|[{}\[\]]/gsu)) {
      const [value] = token;
      switch (value) {
        case '{':
        case '[':
          stack.push(value === '{' ? new Set() : null);
          check(stack.length <= 32, 'bad_json', 'JSON 嵌套超限');
          break;
        case '}':
        case ']':
          stack.pop();
          break;
        default: {
          const keys = stack.at(-1);
          if (keys && /^\s*:/u.test(source.slice(token.index + value.length))) {
            const key = JSON.parse(value);
            check(!keys.has(key), 'bad_json', 'JSON 含重复对象键');
            keys.add(key);
          }
        }
      }
    }
    return parsed;
  } finally {
    closeSync(descriptor);
  }
}
