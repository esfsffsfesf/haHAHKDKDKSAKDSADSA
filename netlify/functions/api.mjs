// DVZ PREMIUM XIT - Key System API (Netlify Functions v2 + Netlify Blobs)
// Rotas: /api/<action>  (POST JSON)
// Público:  validate
// Admin (header x-admin-token ou Authorization: Bearer <ADMIN_TOKEN>):
//   create, list, pause, unpause, block, unblock, delete, addtime, removetime,
//   set_hwid_limit, reset_hwids, info
//
// Variáveis de ambiente (Netlify > Site settings > Environment variables):
//   ADMIN_TOKEN = senha do painel admin (obrigatória)

import { getStore } from "@netlify/blobs";

const STORE_NAME = "dvz-xit-keys";
const MS = { seconds: 1000, minutes: 60000, hours: 3600000, days: 86400000, years: 31536000000 };

const json = (status, body) =>
  new Response(JSON.stringify(body), {
    status,
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      "Access-Control-Allow-Origin": "*",
      "Access-Control-Allow-Headers": "Content-Type, Authorization, x-admin-token",
      "Access-Control-Allow-Methods": "POST, GET, OPTIONS",
      "Cache-Control": "no-store",
    },
  });

function store() {
  return getStore({ name: STORE_NAME, consistency: "strong" });
}

function checkAdmin(req) {
  const expected = process.env.ADMIN_TOKEN || "";
  if (!expected) return false;
  const h1 = req.headers.get("x-admin-token") || "";
  const auth = req.headers.get("authorization") || "";
  const h2 = auth.toLowerCase().startsWith("bearer ") ? auth.slice(7) : "";
  return h1 === expected || h2 === expected;
}

function genKey() {
  const part = () => Math.random().toString(36).slice(2, 6).toUpperCase();
  return `DVZ-${part()}-${part()}-${part()}`;
}

function toMs(amount, unit) {
  const n = Number(amount);
  if (!Number.isFinite(n) || n <= 0) return 0;
  const mult = MS[unit] ?? MS.seconds;
  return Math.round(n * mult);
}

function normalizeKey(key) {
  return String(key || "").trim().toUpperCase();
}

// Blob key = "k_" + code; devolve objeto da key
async function readKey(code) {
  const s = store();
  const rec = await s.get(`k_${normalizeKey(code)}`, { type: "json" });
  return rec || null;
}

async function writeKey(code, rec) {
  const s = store();
  await s.setJSON(`k_${normalizeKey(code)}`, rec);
}

async function deleteKey(code) {
  const s = store();
  await s.delete(`k_${normalizeKey(code)}`);
}

function publicView(rec) {
  const now = Date.now();
  const expired = rec.expiresAt !== 0 && now > rec.expiresAt;
  return {
    key: rec.key,
    note: rec.note || "",
    createdAt: rec.createdAt,
    expiresAt: rec.expiresAt, // 0 = infinito
    infinite: rec.expiresAt === 0,
    paused: !!rec.paused,
    blocked: !!rec.blocked,
    expired,
    hwidLimit: rec.hwidLimit || 0,
    hwidCount: Object.keys(rec.hwids || {}).length,
    hwids: Object.keys(rec.hwids || {}),
    active: !rec.paused && !rec.blocked && !expired,
  };
}

function validateRecord(rec, hwid) {
  if (!rec) return { ok: false, code: "invalid", message: "Key invalida" };
  if (rec.blocked) return { ok: false, code: "blocked", message: "Key bloqueada" };
  if (rec.paused) return { ok: false, code: "paused", message: "Key pausada" };
  const now = Date.now();
  if (rec.expiresAt !== 0 && now > rec.expiresAt) {
    return { ok: false, code: "expired", message: "Key expirada" };
  }
  rec.hwids = rec.hwids || {};
  const known = Object.prototype.hasOwnProperty.call(rec.hwids, hwid);
  if (!known) {
    if (rec.hwidLimit > 0 && Object.keys(rec.hwids).length >= rec.hwidLimit) {
      return { ok: false, code: "hwid_limit", message: "Limite de usuarios desta key atingido" };
    }
  }
  rec.hwids[hwid] = { first: known ? rec.hwids[hwid].first : now, last: now };
  rec.lastUsed = now;
  return { ok: true, code: "ok", message: "Key valida", rec };
}

export default async (req) => {
  if (req.method === "OPTIONS") return json(204, {});

  const url = new URL(req.url);
  const action = (url.pathname.split("/").filter(Boolean).pop() || "").toLowerCase();

  let body = {};
  try {
    if (req.method === "POST") body = await req.json();
    else body = Object.fromEntries(url.searchParams.entries());
  } catch {
    return json(400, { ok: false, message: "JSON invalido" });
  }

  // ---------- PUBLIC ----------
  if (action === "validate") {
    const code = normalizeKey(body.key);
    const hwid = String(body.hwid || "").trim();
    if (!code || !hwid) return json(400, { ok: false, code: "bad_request", message: "key e hwid obrigatorios" });

    const rec = await readKey(code);
    const v = validateRecord(rec, hwid);
    if (!v.ok) return json(200, { ok: false, code: v.code, message: v.message });

    await writeKey(code, v.rec);
    const r = v.rec;
    return json(200, {
      ok: true,
      code: "ok",
      message: "Key valida",
      key: r.key,
      expiresAt: r.expiresAt,
      infinite: r.expiresAt === 0,
      hwidLimit: r.hwidLimit || 0,
      hwidCount: Object.keys(r.hwids || {}).length,
      note: r.note || "",
    });
  }

  if (action === "ping") return json(200, { ok: true, service: "DVZ PREMIUM XIT key system" });

  // ---------- ADMIN ----------
  if (!checkAdmin(req)) return json(401, { ok: false, code: "unauthorized", message: "Token admin invalido" });

  if (action === "list") {
    const s = store();
    const { blobs } = await s.list({ prefix: "k_" });
    const items = [];
    for (const b of blobs) {
      const rec = await s.get(b.key, { type: "json" });
      if (rec) items.push(publicView(rec));
    }
    items.sort((a, b) => (b.createdAt || 0) - (a.createdAt || 0));
    return json(200, { ok: true, keys: items });
  }

  if (action === "create") {
    let code = normalizeKey(body.key);
    if (!code) code = genKey();
    if (!/^[A-Z0-9_-]{3,64}$/.test(code)) return json(400, { ok: false, message: "Key invalida (use letras/numeros/-/_)" });
    if (await readKey(code)) return json(409, { ok: false, message: "Essa key ja existe" });

    const infinite = !!body.infinite;
    const ms = infinite ? 0 : toMs(body.amount, (body.unit || "hours").toLowerCase());
    if (!infinite && ms <= 0) return json(400, { ok: false, message: "Duracao invalida" });

    const now = Date.now();
    const rec = {
      key: code,
      note: String(body.note || "").slice(0, 200),
      createdAt: now,
      expiresAt: infinite ? 0 : now + ms,
      paused: false,
      blocked: false,
      hwidLimit: Math.max(0, Math.floor(Number(body.hwidLimit) || 0)), // 0 = ilimitado
      hwids: {},
      lastUsed: 0,
    };
    await writeKey(code, rec);
    return json(201, { ok: true, message: "Key criada", key: code, item: publicView(rec) });
  }

  const code = normalizeKey(body.key);
  if (!code) return json(400, { ok: false, message: "key obrigatoria" });
  const rec = await readKey(code);
  if (!rec) return json(404, { ok: false, message: "Key nao encontrada" });

  if (action === "pause") {
    rec.paused = true;
    await writeKey(code, rec);
    return json(200, { ok: true, message: "Key pausada", item: publicView(rec) });
  }
  if (action === "unpause") {
    rec.paused = false;
    await writeKey(code, rec);
    return json(200, { ok: true, message: "Key despausada", item: publicView(rec) });
  }
  if (action === "block") {
    rec.blocked = true;
    await writeKey(code, rec);
    return json(200, { ok: true, message: "Key bloqueada", item: publicView(rec) });
  }
  if (action === "unblock") {
    rec.blocked = false;
    await writeKey(code, rec);
    return json(200, { ok: true, message: "Key desbloqueada", item: publicView(rec) });
  }
  if (action === "delete") {
    await deleteKey(code);
    return json(200, { ok: true, message: "Key apagada" });
  }
  if (action === "addtime" || action === "removetime") {
    const ms = toMs(body.amount, (body.unit || "hours").toLowerCase());
    if (ms <= 0) return json(400, { ok: false, message: "Tempo invalido" });

    if (rec.expiresAt === 0) {
      // key infinita: nada a alterar, continua infinita
      await writeKey(code, rec);
      return json(200, { ok: true, message: "Key infinita - tempo inalterado", item: publicView(rec) });
    }

    if (action === "addtime") rec.expiresAt += ms;
    else rec.expiresAt -= ms;

    await writeKey(code, rec);
    return json(200, {
      ok: true,
      message: action === "addtime" ? "Tempo adicionado" : "Tempo removido",
      item: publicView(rec),
    });
  }
  if (action === "set_hwid_limit") {
    rec.hwidLimit = Math.max(0, Math.floor(Number(body.limit) || 0));
    await writeKey(code, rec);
    return json(200, { ok: true, message: "Limite de HWID atualizado", item: publicView(rec) });
  }
  if (action === "reset_hwids") {
    rec.hwids = {};
    await writeKey(code, rec);
    return json(200, { ok: true, message: "HWIDs resetados", item: publicView(rec) });
  }
  if (action === "info") {
    return json(200, { ok: true, item: publicView(rec) });
  }

  return json(404, { ok: false, message: "Acao desconhecida: " + action });
};

export const config = { path: "/api/*" };