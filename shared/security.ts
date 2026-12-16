import crypto from 'node:crypto';
import type { Request } from 'express';
import type { SecurityLevel } from './types.ts';

export const SHARED_HMAC_SECRET = crypto.randomBytes(32).toString('hex');
export const WEAK_JWT_SECRET = 'secret123';
export const STRONG_JWT_SECRET = crypto.randomBytes(32).toString('hex');

export function normalizeLevel(raw: unknown): SecurityLevel {
  if (raw === 'low' || raw === 'vulnerable') return 'low';
  if (raw === 'medium') return 'medium';
  if (raw === 'high') return 'high';
  return 'impossible';
}

export function getRequestLevel(req: Request): SecurityLevel {
  const headerVal = req.headers['x-security-level'];
  if (typeof headerVal === 'string' && headerVal.trim()) {
    return normalizeLevel(headerVal.trim());
  }
  if (typeof req.query?.level === 'string' && req.query.level.trim()) {
    return normalizeLevel(req.query.level.trim());
  }
  if (typeof req.cookies?.vulnlab_level === 'string' && req.cookies.vulnlab_level.trim()) {
    return normalizeLevel(req.cookies.vulnlab_level.trim());
  }
  return 'low';
}

export function escapeHtml(input: string): string {
  return input
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#x27;');
}

export function signValue(value: string, secret: string = SHARED_HMAC_SECRET): string {
  const sig = crypto.createHmac('sha256', secret).update(value).digest('hex');
  return `${value}.${sig}`;
}

export function verifySignedValue(
  signed: string | undefined,
  secret: string = SHARED_HMAC_SECRET,
): string | null {
  if (!signed || !signed.includes('.')) return null;
  const idx = signed.lastIndexOf('.');
  const value = signed.slice(0, idx);
  const sig = signed.slice(idx + 1);
  if (!value || !sig) return null;

  const expected = crypto.createHmac('sha256', secret).update(value).digest('hex');
  const a = Buffer.from(sig, 'utf8');
  const b = Buffer.from(expected, 'utf8');
  if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) {
    return null;
  }
  return value;
}

export function b64urlEncode(input: string | Buffer): string {
  return Buffer.from(input).toString('base64url');
}

export function b64urlDecode(input: string): string {
  return Buffer.from(input, 'base64url').toString('utf8');
}

export function signJwtHs256(
  headerObj: object,
  payloadObj: object,
  secret: string,
): string {
  const h = b64urlEncode(JSON.stringify(headerObj));
  const p = b64urlEncode(JSON.stringify(payloadObj));
  const sig = crypto.createHmac('sha256', secret).update(`${h}.${p}`).digest('base64url');
  return `${h}.${p}.${sig}`;
}

export function detectMagicBytes(buffer: Buffer): { mime: string; ext: string } | null {
  if (buffer.length >= 8) {
    const pngSig = Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]);
    if (buffer.subarray(0, 8).equals(pngSig)) {
      return { mime: 'image/png', ext: '.png' };
    }
  }
  if (buffer.length >= 3 && buffer[0] === 0xff && buffer[1] === 0xd8 && buffer[2] === 0xff) {
    return { mime: 'image/jpeg', ext: '.jpg' };
  }
  if (buffer.length >= 5 && buffer.subarray(0, 5).toString('ascii') === '%PDF-') {
    return { mime: 'application/pdf', ext: '.pdf' };
  }
  return null;
}

export function escapeLdapFilter(input: string): string {
  return input
    .replace(/\\/g, '\\5c')
    .replace(/\*/g, '\\2a')
    .replace(/\(/g, '\\28')
    .replace(/\)/g, '\\29')
    .replace(/\0/g, '\\00');
}
