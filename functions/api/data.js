import { jsonResponse, verifySessionToken } from './_auth.js';

const DATA_KV_KEY = 'site_data_v1';

// GET /api/data -> Publicly returns the latest saved certificates, posts, and settings
export async function onRequestGet({ env }) {
  if (!env.SITE_DATA) {
    return jsonResponse(
      { error: 'KV хранилище SITE_DATA не подключено в настройках Cloudflare Pages.' },
      500
    );
  }
  try {
    const stored = await env.SITE_DATA.get(DATA_KV_KEY, 'json');
    if (!stored) {
      return jsonResponse({ initialized: false });
    }
    return jsonResponse({
      initialized: true,
      certs: Array.isArray(stored.certs) ? stored.certs : [],
      posts: Array.isArray(stored.posts) ? stored.posts : [],
      settings: stored.settings || null,
      updatedAt: stored.updatedAt || null
    });
  } catch (err) {
    return jsonResponse({ error: 'Ошибка чтения базы данных' }, 500);
  }
}

// PUT /api/data -> Authenticated admin update (immediately visible to all visitors)
export async function onRequestPut({ request, env }) {
  if (!env.SITE_DATA) {
    return jsonResponse(
      { error: 'KV хранилище SITE_DATA не подключено в настройках Cloudflare Pages.' },
      500
    );
  }
  const session = await verifySessionToken(request, env);
  if (!session) {
    return jsonResponse({ error: 'Требуется повторный вход в админ-панель' }, 401);
  }
  try {
    const body = await request.json();
    if (!body || !Array.isArray(body.certs) || !Array.isArray(body.posts) || typeof body.settings !== 'object') {
      return jsonResponse({ error: 'Некорректная структура данных' }, 400);
    }
    const payload = {
      certs: body.certs,
      posts: body.posts,
      settings: body.settings,
      updatedAt: new Date().toISOString()
    };
    await env.SITE_DATA.put(DATA_KV_KEY, JSON.stringify(payload));
    return jsonResponse({ ok: true, updatedAt: payload.updatedAt });
  } catch (err) {
    return jsonResponse({ error: 'Ошибка сохранения данных в Cloudflare KV' }, 500);
  }
}
