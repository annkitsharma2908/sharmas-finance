// Settings › Users: full-access users can list users, add one, change a name / access / password, or remove one.
// Passwords are never stored or returned in readable form — only a salted scrypt hash is kept.
import { openStore, ok, whoIs, envUsers, hashPw, newSalt } from "../lib/auth.mjs";

const clean = (s) => String(s || "").trim().replace(/\s+/g, " ").slice(0, 30);

export default async (req) => {
  const store = openStore();
  const me = await whoIs(req.headers.get("x-passcode") || "", store);
  if (!me) { await new Promise((r) => setTimeout(r, 800)); return ok({ error: "Wrong password" }, 401); }
  if (me.role !== "owner") return ok({ error: "Only a full-access user can manage users" }, 403);
  let users = (await store.get("users", { type: "json" })) || [];
  const list = () => [
    ...envUsers().map(({ pw, ...u }) => ({ ...u, me: u.id === me.id })),
    ...users.map(({ salt, hash, ...u }) => ({ ...u, me: u.id === me.id })),
  ];

  if (req.method === "GET") return ok({ users: list() });

  if (req.method === "POST") {
    const b = await req.json().catch(() => ({}));
    const name = clean(b.name), role = b.role === "family" ? "family" : "owner", pw = b.password == null ? "" : String(b.password);
    if (!name) return ok({ error: "Enter a name" }, 400);
    if (b.id && String(b.id).startsWith("env-")) return ok({ error: "This main login is set in Netlify — change it there" }, 400);
    if (pw && (pw.length < 6 || pw.length > 64)) return ok({ error: "Password must be 6 to 64 characters" }, 400);
    if (pw) { const other = await whoIs(pw, store); if (other && other.id !== b.id) return ok({ error: "That password is already used by someone else — pick another" }, 400); }
    const d = new Date(), stamp = d.toISOString().slice(0, 10);
    if (b.id) {
      const u = users.find((x) => x.id === b.id);
      if (!u) return ok({ error: "User not found" }, 404);
      if (u.id === me.id && role !== "owner") return ok({ error: "You can't remove your own full access" }, 400);
      u.name = name; u.role = role; u.updated = stamp;
      if (pw) { u.salt = newSalt(); u.hash = hashPw(pw, u.salt); }
    } else {
      if (!pw) return ok({ error: "Set a password for the new user" }, 400);
      const salt = newSalt();
      users.push({ id: "u" + Date.now().toString(36) + Math.random().toString(36).slice(2, 6), name, role, salt, hash: hashPw(pw, salt), updated: stamp });
    }
    await store.setJSON("users", users);
    return ok({ users: list() });
  }

  if (req.method === "DELETE") {
    const id = new URL(req.url).searchParams.get("id");
    if (!id || id.startsWith("env-")) return ok({ error: "This main login is set in Netlify" }, 400);
    if (id === me.id) return ok({ error: "You can't remove yourself" }, 400);
    users = users.filter((u) => u.id !== id);
    await store.setJSON("users", users);
    return ok({ users: list() });
  }
  return ok({ error: "method not allowed" }, 405);
};

export const config = { path: "/api/users" };
