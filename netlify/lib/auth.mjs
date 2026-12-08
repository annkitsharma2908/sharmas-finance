// Shared login check for the tracker's functions.
// A login is either a user saved from Settings › Users (password stored only as a salted scrypt hash)
// or one of the main passwords set in Netlify > Environment variables:
//   OWNER_PASSCODE (full access, name OWNER_NAME or "Ankit") and FAMILY_PASSCODE (expenses only, name FAMILY_NAME or "Shweta").
import crypto from "node:crypto";
import { getStore } from "@netlify/blobs";

export const openStore = () => getStore({ name: "trading-tracker", consistency: "strong" });
export const ok = (data, status = 200) =>
  new Response(JSON.stringify(data), { status, headers: { "content-type": "application/json", "cache-control": "no-store" } });
export const hashPw = (pw, salt) => crypto.scryptSync(String(pw), salt, 32).toString("hex");
export const newSalt = () => crypto.randomBytes(16).toString("hex");
const same = (a, b) => { const x = Buffer.from(String(a)), y = Buffer.from(String(b)); return x.length === y.length && crypto.timingSafeEqual(x, y); };

export function envUsers() {
  const list = [];
  const owner = process.env.OWNER_PASSCODE || process.env.APP_PASSCODE;
  if (owner) list.push({ id: "env-owner", name: process.env.OWNER_NAME || "Ankit", role: "owner", builtin: true, pw: owner });
  if (process.env.FAMILY_PASSCODE) list.push({ id: "env-family", name: process.env.FAMILY_NAME || "Shweta", role: "family", builtin: true, pw: process.env.FAMILY_PASSCODE });
  return list;
}

// Returns {id, name, role} for the password given, or null.
export async function whoIs(given, store) {
  if (!given) return null;
  const users = (await store.get("users", { type: "json" })) || [];
  for (const u of users) if (u.salt && u.hash && same(hashPw(given, u.salt), u.hash)) return { id: u.id, name: u.name, role: u.role };
  for (const u of envUsers()) if (same(given, u.pw)) return { id: u.id, name: u.name, role: u.role };
  return null;
}
