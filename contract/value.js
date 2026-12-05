import { createHash } from 'node:crypto';

export class ContractError extends Error {
  constructor(code, message) {
    super(message);
    this.name = 'ContractError';
    this.code = code;
  }
}

export function requireThat(condition, code, message) {
  if (!condition) throw new ContractError(code, message);
}

export function shape(value, fields, label) {
  requireThat(value !== null && typeof value === 'object' && !Array.isArray(value),
    'invalid-object', `${label} must be an object`);
  const actual = Object.keys(value);
  requireThat(actual.length === fields.length && fields.every(field => Object.hasOwn(value, field)),
    'invalid-fields', `${label} has missing or unexpected fields`);
  return value;
}

export function text(value, label, maximum = 160) {
  requireThat(typeof value === 'string' && value.length > 0 && Buffer.byteLength(value) <= maximum &&
    value === value.trim() && !/[\u0000-\u001f\u007f]/u.test(value), 'invalid-text', `${label} is invalid`);
  return value;
}

export function identifier(value, label) {
  requireThat(typeof value === 'string' && /^[a-z][a-z0-9-]{0,47}$/u.test(value),
    'invalid-id', `${label} must be a lowercase identifier`);
  return value;
}

export function int(value, label, minimum = 0, maximum = Number.MAX_SAFE_INTEGER) {
  requireThat(Number.isSafeInteger(value) && value >= minimum && value <= maximum,
    'invalid-number', `${label} is out of range`);
  return value;
}

export function choose(value, choices, label) {
  requireThat(choices.includes(value), 'invalid-choice', `${label} is unsupported`);
  return value;
}

export function list(value, label, minimum, maximum) {
  requireThat(Array.isArray(value) && value.length >= minimum && value.length <= maximum,
    'invalid-list', `${label} has invalid length`);
  return value;
}

export function unique(values, key, label) {
  requireThat(new Set(values.map(key)).size === values.length, 'duplicate-entry', `${label} must be unique`);
  return values;
}

export function binary(value, length, label, maximum = length) {
  requireThat(typeof value === 'string' && value.length <= Math.ceil(maximum * 4 / 3) &&
    /^[A-Za-z0-9_-]+$/u.test(value), 'invalid-encoding', `${label} must use base64url`);
  const bytes = Buffer.from(value, 'base64url');
  requireThat(bytes.length >= length && bytes.length <= maximum && bytes.toString('base64url') === value,
    'invalid-encoding', `${label} has non-canonical encoding or invalid length`);
  return bytes;
}

export function digestId(value, label = 'digest') {
  requireThat(typeof value === 'string' && /^[0-9a-f]{64}$/u.test(value),
    'invalid-digest', `${label} must be a SHA-256 digest`);
  return value;
}

// All callers pass normalized JSON values. Object insertion order is irrelevant.
export function serialize(value) {
  if (Array.isArray(value)) return `[${value.map(serialize).join(',')}]`;
  if (value !== null && typeof value === 'object') {
    return `{${Object.keys(value).sort().map(key => `${JSON.stringify(key)}:${serialize(value[key])}`).join(',')}}`;
  }
  return JSON.stringify(value);
}

export function digest(value) {
  return createHash('sha256').update(serialize(value)).digest('hex');
}

export function parse(raw, label, maximum) {
  requireThat(typeof raw === 'string' && Buffer.byteLength(raw) <= maximum,
    'document-size', `${label} exceeds the size limit`);
  try {
    return JSON.parse(raw);
  } catch {
    throw new ContractError('invalid-json', `${label} is invalid JSON`);
  }
}

export function boundedTime(value, label) {
  return int(value, label, 0, 8_640_000_000_000_000);
}

export const GENESIS = '0'.repeat(64);
export const MAX_INPUT = 2_000_000;
