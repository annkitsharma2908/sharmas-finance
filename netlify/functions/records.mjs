// Online database for the Trading Profit Tracker — all entries in one Netlify Blobs record.
// Full-access users see and change everything; "expenses only" users see expenses, fixed expenses and
// expense categories, and can add / edit / delete expenses only.
import { openStore, ok, whoIs, envUsers } from "../lib/auth.mjs";

const validId = (id) => typeof id === "string" && /^[A-Za-z0-9_-]{1,80}$/.test(id);
const validRec = (r) => r && typeof r === "object" && !Array.isArray(r) && validId(r.id) && JSON.stringify(r).length < 20000;
const FAMILY_READ = new Set(["exp", "rec", "rinst", "ecat"]);

export default async (req) => {
  const store = openStore();
  const users = (await store.get("users", { type: "json" })) || [];
  if (!envUsers().length && !users.length) return ok({ error: "No login set — add OWNER_PASSCODE in Netlify" }, 500);
  const me = await whoIs(req.headers.get("x-passcode") || "", store);
  if (!me) { await new Promise((r) => setTimeout(r, 800)); return ok({ error: "wrong password" }, 401); }
  const family = me.role === "family";
  const all = (await store.get("records", { type: "json" })) || {};

  if (req.method === "GET") {
    const records = Object.values(all).filter((r) => !family || FAMILY_READ.has(r.kind));
    return ok({ role: me.role, name: me.name, records });
  }
  if (req.method === "PUT") {
    const rec = await req.json().catch(() => null);
    if (!validRec(rec)) return ok({ error: "bad entry" }, 400);
    if (family) { const ex = all[rec.id]; if (rec.kind !== "exp" || (ex && ex.kind !== "exp")) return ok({ error: "not allowed" }, 403); }
    all[rec.id] = rec;
    await store.setJSON("records", all);
    return ok({ saved: rec.id });
  }
  if (req.method === "POST") {
    if (family) return ok({ error: "not allowed" }, 403);
    const list = await req.json().catch(() => null);
    if (!Array.isArray(list) || list.length > 20000 || !list.every(validRec)) return ok({ error: "bad backup" }, 400);
    for (const rec of list) all[rec.id] = rec;
    await store.setJSON("records", all);
    return ok({ saved: list.length });
  }
  if (req.method === "DELETE") {
    const id = new URL(req.url).searchParams.get("id");
    if (!validId(id)) return ok({ error: "bad id" }, 400);
    if (family && all[id] && all[id].kind !== "exp") return ok({ error: "not allowed" }, 403);
    delete all[id];
    await store.setJSON("records", all);
    return ok({ deleted: id });
  }
  return ok({ error: "method not allowed" }, 405);
};

export const config = { path: "/api/records" };
