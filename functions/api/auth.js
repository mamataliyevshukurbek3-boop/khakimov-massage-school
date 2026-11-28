import {
  jsonResponse,
  getStoredAuth,
  saveStoredAuth,
  createSessionToken,
  verifySessionToken
} from './_auth.js';

// POST /api/auth -> Admin login
export async function onRequestPost({ request, env }) {
  try {
    const body = await request.json();
    const login = (body.login || '').trim();
    const pass = body.pass || '';
    const stored = await getStoredAuth(env);

    if (login === stored.login && pass === stored.pass) {
      const token = await createSessionToken(env, login);
      return jsonResponse({ ok: true, token });
    }
    return jsonResponse({ ok: false, error: 'Неверный логин или пароль!' }, 401);
  } catch (err) {
    return jsonResponse({ ok: false, error: 'Ошибка авторизации' }, 400);
  }
}

// PUT /api/auth -> Change admin login & password in Cloudflare KV
export async function onRequestPut({ request, env }) {
  const session = await verifySessionToken(request, env);
  if (!session) {
    return jsonResponse({ ok: false, error: 'Сессия истекла, войдите снова' }, 401);
  }
  try {
    const body = await request.json();
    const currentPass = body.currentPass || '';
    const newLogin = (body.newLogin || '').trim();
    const newPass = body.newPass || '';

    if (!newLogin || newPass.length < 4) {
      return jsonResponse({ ok: false, error: 'Логин обязателен, пароль минимум 4 символа' }, 400);
    }
    const stored = await getStoredAuth(env);
    if (currentPass !== stored.pass) {
      return jsonResponse({ ok: false, error: 'Неверный текущий пароль!' }, 403);
    }
    await saveStoredAuth(env, { login: newLogin, pass: newPass });
    const token = await createSessionToken(env, newLogin);
    return jsonResponse({ ok: true, token });
  } catch (err) {
    return jsonResponse({ ok: false, error: 'Не удалось обновить пароль в Cloudflare KV' }, 500);
  }
}
