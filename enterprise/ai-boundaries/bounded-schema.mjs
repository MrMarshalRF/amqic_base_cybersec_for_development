import { exact, fail, isId, isRecord } from './data.mjs';

const supported = Object.freeze({
  boolean: Object.freeze(['type', 'enum']),
  integer: Object.freeze(['type', 'enum', 'minimum', 'maximum']),
  string: Object.freeze(['type', 'enum', 'minLength', 'maxLength'])
});

function matchesType(type, value) {
  return type === 'integer' ? Number.isSafeInteger(value) : typeof value === type;
}

function matchesBounds(rule, value) {
  if (rule.type === 'integer') {
    return value >= (rule.minimum ?? Number.MIN_SAFE_INTEGER) && value <= (rule.maximum ?? Number.MAX_SAFE_INTEGER);
  }
  if (rule.type === 'string') {
    const length = Array.from(value).length;
    return length >= (rule.minLength ?? 0) && length <= (rule.maxLength ?? 8192);
  }
  return true;
}

function readField(rule) {
  if (!isRecord(rule) || typeof rule.type !== 'string' || !Object.hasOwn(supported, rule.type)
    || Object.keys(rule).some(key => !supported[rule.type].includes(key))) fail('unsupported_schema');
  if (rule.type === 'integer') {
    for (const key of ['minimum', 'maximum']) {
      if (Object.hasOwn(rule, key) && !Number.isSafeInteger(rule[key])) fail('invalid_schema_bound');
    }
    if (rule.minimum > rule.maximum) fail('invalid_schema_bound');
  }
  if (rule.type === 'string') {
    for (const key of ['minLength', 'maxLength']) {
      if (Object.hasOwn(rule, key) && (!Number.isSafeInteger(rule[key]) || rule[key] < 0 || rule[key] > 8192)) {
        fail('invalid_schema_bound');
      }
    }
    if (rule.minLength > rule.maxLength) fail('invalid_schema_bound');
  }
  if (Object.hasOwn(rule, 'enum') && (!Array.isArray(rule.enum) || !rule.enum.length || rule.enum.length > 64
    || new Set(rule.enum).size !== rule.enum.length || rule.enum.some(value => !matchesType(rule.type, value)
      || !matchesBounds(rule, value)))) fail('invalid_schema_enum');
}

// Internal helpers receive only bounded, detached snapshots.
export function checkMcpInputSchema(schema) {
  exact(schema, ['type', 'properties', 'required', 'additionalProperties']);
  if (schema.type !== 'object' || schema.additionalProperties !== false || !isRecord(schema.properties)
    || Object.keys(schema.properties).length > 32 || !Array.isArray(schema.required)
    || new Set(schema.required).size !== schema.required.length
    || schema.required.some(key => !isId(key) || !Object.hasOwn(schema.properties, key))) fail('unsupported_schema');
  for (const [key, rule] of Object.entries(schema.properties)) {
    if (!isId(key)) fail('unsupported_schema');
    readField(rule);
  }
}

export function checkMcpArgs(schema, args) {
  if (schema.required.some(key => !Object.hasOwn(args, key))) fail('invalid_mcp_args');
  for (const [key, value] of Object.entries(args)) {
    if (!Object.hasOwn(schema.properties, key)) fail('invalid_mcp_args');
    const rule = schema.properties[key];
    if (!matchesType(rule.type, value) || !matchesBounds(rule, value)
      || (Object.hasOwn(rule, 'enum') && !rule.enum.includes(value))) fail('invalid_mcp_args');
  }
}
