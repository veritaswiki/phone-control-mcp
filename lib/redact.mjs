const SECRET_RULES = [
  {
    id: 'PEM_PRIVATE_KEY',
    redactRe: /-----BEGIN\s+(?:[A-Z0-9 ]+\s+)?PRIVATE KEY-----[\s\S]*?-----END\s+(?:[A-Z0-9 ]+\s+)?PRIVATE KEY-----|-----BEGIN\s+(?:[A-Z0-9 ]+\s+)?PRIVATE KEY-----/g,
    replace: () => '[REDACTED:PEM_PRIVATE_KEY]',
  },
  {
    id: 'GITHUB_TOKEN',
    redactRe: /(?<![A-Za-z0-9_])(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})(?![A-Za-z0-9_])/g,
    replace: () => '[REDACTED:GITHUB_TOKEN]',
  },
  {
    id: 'AWS_ACCESS_KEY',
    redactRe: /(?<![A-Za-z0-9_])(?:AKIA|ASIA)[0-9A-Z]{16}(?![A-Za-z0-9_])/g,
    replace: () => '[REDACTED:AWS_ACCESS_KEY]',
  },
  {
    id: 'JWT_TOKEN',
    redactRe: /(?<![A-Za-z0-9_-])eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}(?![A-Za-z0-9_-])/g,
    replace: () => '[REDACTED:JWT_TOKEN]',
  },
  {
    id: 'SK_SECRET_KEY',
    redactRe: /(?<![A-Za-z0-9_-])sk-(?:proj-|ant-|live-|test-)?[A-Za-z0-9_-]{16,}(?![A-Za-z0-9_-])/g,
    replace: () => '[REDACTED:SK_SECRET_KEY]',
  },
  {
    id: 'GOOGLE_API_KEY',
    redactRe: /(?<![A-Za-z0-9_-])AIza[0-9A-Za-z_-]{20,}(?![A-Za-z0-9_-])/g,
    replace: () => '[REDACTED:GOOGLE_API_KEY]',
  },
  {
    id: 'SLACK_TOKEN',
    redactRe: /(?<![A-Za-z0-9_-])xox[baprs]-[0-9A-Za-z-]{10,}(?![A-Za-z0-9_-])/g,
    replace: () => '[REDACTED:SLACK_TOKEN]',
  },
  {
    id: 'CREDENTIAL_URI',
    redactRe: /\b((?:postgres|postgresql|mysql|mongodb(?:\+srv)?|redis|rediss|amqp|amqps|https?):\/\/[^:\s/@]+:)([^@\s/]{6,})@/gi,
    replace: (_m, prefix, secret) =>
      String(secret || '').startsWith('[REDACTED') ? `${prefix}${secret}@` : `${prefix}[REDACTED:CREDENTIAL_URI]@`,
  },
  {
    id: 'BEARER_TOKEN',
    redactRe: /(\bBearer\s+)([A-Za-z0-9._~+/=-]{20,})/gi,
    replace: (_m, prefix, token) =>
      String(token || '').startsWith('[REDACTED') ? `${prefix}${token}` : `${prefix}[REDACTED:BEARER_TOKEN]`,
  },
  {
    id: 'HARDCODED_SECRET_KV',
    redactRe: /\b((?:api[_-]?key|secret[_-]?key|access[_-]?token|auth[_-]?token|refresh[_-]?token|client[_-]?secret|private[_-]?key|db[_-]?password|passwd|password|bot[_-]?token|internal[_-]?token)\s*[:=]\s*)(["'])([^"'\r\n]{10,})\2/gi,
    replace: (_m, prefix, quote, value) => {
      const trimmed = String(value || '').trim();
      if (trimmed.startsWith('[REDACTED') || trimmed.startsWith('<') || trimmed.startsWith('${')) {
        return `${prefix}${quote}${value}${quote}`;
      }
      return `${prefix}${quote}[REDACTED:HARDCODED_SECRET_KV]${quote}`;
    },
  },
];

export function redactText(input) {
  if (input === null || input === undefined) return '';
  let text = String(input);
  for (const rule of SECRET_RULES) {
    text = text.replace(rule.redactRe, rule.replace);
  }
  return text;
}

export function stripAnsi(input) {
  if (!input) return '';
  return String(input).replace(/\x1b\[[0-9;?]*[ -/]*[@-~]/g, '').replace(/\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)/g, '');
}

export function truncateRedacted(input, maxChars = 24000) {
  const cleaned = redactText(stripAnsi(input));
  if (cleaned.length <= maxChars) {
    return { text: cleaned, truncated: false, totalChars: cleaned.length };
  }
  const headChars = Math.max(256, Math.floor(maxChars * 0.3));
  const tailChars = Math.max(256, maxChars - headChars - 80);
  const omitted = cleaned.length - headChars - tailChars;
  const text = `${cleaned.slice(0, headChars)}\n...[truncated ${omitted} chars]...\n${cleaned.slice(-tailChars)}`;
  return { text, truncated: true, totalChars: cleaned.length };
}
