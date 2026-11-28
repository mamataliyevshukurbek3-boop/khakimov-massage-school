// Shared auth & HMAC-SHA256 session token utilities for Cloudflare Pages Functions
const DEFAULT_LOGIN = '12qwas';
const DEFAULT_PASS = '32ewds';
const AUTH_KV_KEY = 'admin_auth_v1';
const TOKEN_TTL_MS = 7 * 24 * 60 * 60 * 1000; // 7 days

export function jsonResponse(data, status = 200) {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      'Content-Type': 'application/json; charset=utf-8',
      'Cache-Control': 'no-store, no-cache, must-revalidate'
    }
  });
}

export async function getStoredAuth(env) {
  if (env.SITE_DATA) {
    const saved = await env.SITE_DATA.get(AUTH_KV_KEY, 'json');
    if (saved && saved.login && saved.pass) {
      return saved;
    }
  }
  return {
    login: env.ADMIN_LOGIN || DEFAULT_LOGIN,
    pass: env.ADMIN_PASSWORD || DEFAULT_PASS
  };
}

export async function saveStoredAuth(env, auth) {
  if (!env.SITE_DATA) {
    throw new Error('KV namespace SITE_DATA is not bound');
  }
  await env.SITE_DATA.put(AUTH_KV_KEY, JSON.stringify(auth));
}

function getSecret(env) {
  return env.SESSION_SECRET || env.ADMIN_PASSWORD || 'khakimov-school-cf-secret-v1';
}

async function signPayload(payloadStr, secret) {
  const enc = new TextEncoder();
  const key = await crypto.subtle.importKey(
    'raw',
    enc.encode(secret),
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['sign']
  );
  const sig = await crypto.subtle.sign('HMAC', key, enc.encode(payloadStr));
  return btoa(String.fromCharCode(...new Uint8Array(sig)))
    .replace(/\+/g, '-')
    .replace(/\//g, '_')
    .replace(/=+$/, '');
}

export async function createSessionToken(env, login) {
  const payload = JSON.stringify({ login, exp: Date.now() + TOKEN_TTL_MS });
  const encoded = btoa(unescape(encodeURIComponent(payload)))
    .replace(/\+/g, '-')
    .replace(/\//g, '_')
    .replace(/=+$/, '');
  const sig = await signPayload(encoded, getSecret(env));
  return `${encoded}.${sig}`;
}

export async function verifySessionToken(request, env) {
  const authHeader = request.headers.get('Authorization') || '';
  if (!authHeader.startsWith('Bearer ')) return null;
  const token = authHeader.slice(7).trim();
  const parts = token.split('.');
  if (parts.length !== 2) return null;
  const [encoded, sig] = parts;
  const expectedSig = await signPayload(encoded, getSecret(env));
  if (sig !== expectedSig) return null;
  try {
    const b64 = encoded.replace(/-/g, '+').replace(/_/g, '/');
    const pad = b64.length % 4 ? '='.repeat(4 - (b64.length % 4)) : '';
    const jsonStr = decodeURIComponent(escape(atob(b64 + pad)));
    const payload = JSON.parse(jsonStr);
    if (!payload.exp || Date.now() > payload.exp) return null;
    return payload;
  } catch (e) {
    return null;
  }
}
