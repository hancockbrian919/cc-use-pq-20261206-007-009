import { createHash, createPublicKey } from 'node:crypto';

export class RequestProblem extends Error {
  constructor(status, code, message, details) {
    super(message);
    this.status = status;
    this.code = code;
    this.details = details;
  }
}

export function refuse(status, code, message, details) {
  throw new RequestProblem(status, code, message, details);
}

export function invalid(message) {
  refuse(400, 'invalid_input', message);
}

export function fields(value, keys, name) {
  if (!value || typeof value !== 'object' || Array.isArray(value) ||
      Object.keys(value).length !== keys.length || keys.some((key) => !Object.hasOwn(value, key))) {
    invalid(name + ' requires exactly these fields: ' + keys.join(', '));
  }
  return value;
}

export function pattern(value, regex, name) {
  if (typeof value !== 'string' || !regex.test(value)) invalid('invalid ' + name);
  return value;
}

export function identifier(value, name) {
  return pattern(value, /^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$/, name);
}

export function hex(value, name) {
  return pattern(value, /^[0-9a-f]{64}$/, name);
}

export function integer(value, minimum, maximum, name) {
  if (!Number.isSafeInteger(value) || Object.is(value, -0) || value < minimum || value > maximum) {
    invalid(name + ' must be an integer in [' + minimum + ', ' + maximum + ']');
  }
  return value;
}

export function enumValue(value, valid, name) {
  if (!valid.includes(value)) invalid('unsupported ' + name);
  return value;
}

export function list(value, min, max, name) {
  if (!Array.isArray(value) || value.length < min || value.length > max) invalid('invalid size of ' + name);
  return value;
}

export function indexed(value, by, name) {
  const map = new Map();
  for (const item of value) {
    const key = by(item);
    if (map.has(key)) invalid('duplicate ' + name + ': ' + key);
    map.set(key, item);
  }
  return map;
}

export function sortedIds(value, max, name) {
  const all = list(value, 1, max, name).map((item) => identifier(item, name));
  indexed(all, (item) => item, name);
  return all.sort();
}

export function hash(bytes) {
  return createHash('sha256').update(bytes).digest('hex');
}

export function canonical(value) {
  if (Array.isArray(value)) return '[' + value.map(canonical).join(',') + ']';
  if (value !== null && typeof value === 'object') {
    return '{' + Object.keys(value).sort().map((key) => JSON.stringify(key) + ':' + canonical(value[key])).join(',') + '}';
  }
  return JSON.stringify(value);
}

export function fixedBytes(value, size, name) {
  pattern(value, /^[A-Za-z0-9_-]+$/, name);
  if (value.length !== Math.ceil(size * 4 / 3)) invalid('incorrect size of ' + name);
  const bytes = Buffer.from(value, 'base64url');
  if (bytes.length !== size || bytes.toString('base64url') !== value) invalid('noncanonical ' + name);
  return bytes;
}

export function edPublic(value) {
  const bytes = fixedBytes(value, 44, 'SPKI public key');
  let key;
  try {
    key = createPublicKey({ key: bytes, format: 'der', type: 'spki' });
  } catch {
    invalid('invalid SPKI public key');
  }
  if (key.asymmetricKeyType !== 'ed25519' || !key.export({ format: 'der', type: 'spki' }).equals(bytes)) {
    invalid('public key must be canonical Ed25519 SPKI');
  }
  return key;
}

export function readJson(bytes) {
  let value;
  let source;
  try {
    source = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(bytes);
    value = JSON.parse(source);
  } catch {
    invalid('invalid UTF-8 JSON');
  }
  const stack = [];
  for (const [token] of source.matchAll(/"(?:[^"\\]|\\.)*"|[{}\[\],]/gu)) {
    const parent = stack.at(-1);
    if (token === '{' || token === '[') {
      if (stack.length >= 24) invalid('excessive JSON nesting');
      stack.push(token === '{' ? { keys: new Set(), next: true } : null);
    } else if (token === '}' || token === ']') {
      stack.pop();
    } else if (parent && token === ',') {
      parent.next = true;
    } else if (parent?.next) {
      const key = JSON.parse(token);
      if (parent.keys.has(key)) invalid('duplicate JSON field');
      parent.keys.add(key);
      parent.next = false;
    }
  }
  return value;
}
