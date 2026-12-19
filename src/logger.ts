const SENSITIVE_KEY_PATTERN =
  /secret|token|authorization|password|passwd|cookie|code_verifier|encryption_key|api_key|credential|(?:^|[_-])(?:u|t)at(?:$|[_-])|(?:Uat|Tat)$|x-lark-mcp-(?:uat|tat)/i;

const SENSITIVE_VALUE_PATTERNS: RegExp[] = [
  /\bBearer\s+[A-Za-z0-9._~+/=-]+/gi,
  /\bBasic\s+[A-Za-z0-9+/=]+/gi,
  /\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/g,
  /\b(?:u|ur|t)-[A-Za-z0-9._~+/=-]{8,}/g,
  /\bfmp_(?:at|rt|cs|code)_[A-Za-z0-9._~+/=-]{8,}/g,
];

function sanitizeString(value: string): string {
  let sanitized = value;
  for (const pattern of SENSITIVE_VALUE_PATTERNS) {
    sanitized = sanitized.replace(pattern, '[REDACTED]');
  }
  return sanitized;
}

export function redactForLog(value: unknown, depth = 0): unknown {
  if (depth > 5) {
    return '[TRUNCATED]';
  }
  if (value === null || value === undefined) {
    return value;
  }
  if (typeof value === 'string') {
    return sanitizeString(value);
  }
  if (typeof value === 'number' || typeof value === 'boolean') {
    return value;
  }
  if (value instanceof Error) {
    return {
      name: value.name,
      message: sanitizeString(value.message),
    };
  }
  if (Array.isArray(value)) {
    return value.map((item) => redactForLog(item, depth + 1));
  }
  if (typeof value === 'object') {
    const output: Record<string, unknown> = {};
    for (const [key, entry] of Object.entries(value as Record<string, unknown>)) {
      if (SENSITIVE_KEY_PATTERN.test(key)) {
        output[key] = '[REDACTED]';
      } else {
        output[key] = redactForLog(entry, depth + 1);
      }
    }
    return output;
  }
  return String(value);
}

type LogLevel = 'info' | 'warn' | 'error';

function emit(
  level: LogLevel,
  event: string,
  meta?: Record<string, unknown>
): void {
  const payload = {
    ts: new Date().toISOString(),
    level,
    event,
    ...(meta ? (redactForLog(meta) as Record<string, unknown>) : {}),
  };
  const line = JSON.stringify(payload);
  if (level === 'error') {
    console.error(line);
  } else if (level === 'warn') {
    console.warn(line);
  } else {
    console.log(line);
  }
}

export const logger = {
  info: (event: string, meta?: Record<string, unknown>) =>
    emit('info', event, meta),
  warn: (event: string, meta?: Record<string, unknown>) =>
    emit('warn', event, meta),
  error: (event: string, meta?: Record<string, unknown>) =>
    emit('error', event, meta),
};
