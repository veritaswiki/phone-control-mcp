import fs from 'node:fs';
import path from 'node:path';
import { redactText } from './redact.mjs';

export function ensurePrivateDir(dirPath) {
  fs.mkdirSync(dirPath, { recursive: true, mode: 0o700 });
  try {
    fs.chmodSync(dirPath, 0o700);
  } catch {}
}

export function appendAuditEvent(auditPath, event) {
  if (!auditPath) return;
  try {
    ensurePrivateDir(path.dirname(auditPath));
    const entry = {
      ts: new Date().toISOString(),
      ...event,
    };
    const serialized = redactText(JSON.stringify(entry));
    fs.appendFileSync(auditPath, `${serialized}\n`, { mode: 0o600 });
    try {
      fs.chmodSync(auditPath, 0o600);
    } catch {}
  } catch {}
}
