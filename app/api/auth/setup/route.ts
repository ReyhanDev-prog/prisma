import { randomBytes, randomUUID, timingSafeEqual } from "node:crypto";
import { db, withTransaction } from "@/lib/db";
import { createSession, hashPassword, isSameOrigin, jsonResponse, readJson, setSessionCookie } from "@/lib/security";

export const runtime = "nodejs";

function sameSecret(input: string, expected: string) {
  const a = Buffer.from(input);
  const b = Buffer.from(expected);
  return a.length === b.length && timingSafeEqual(a, b);
}

export async function POST(request: Request) {
  if (!isSameOrigin(request)) return jsonResponse({ error: "Permintaan ditolak." }, 403);
  const setupKey = process.env.PRISMA_SETUP_KEY;
  if (!setupKey || setupKey.length < 32) return jsonResponse({ error: "Setup admin belum dikonfigurasi di server." }, 503);

  const body = await readJson(request, 16_000);
  if (!body || typeof body !== "object") return jsonResponse({ error: "Data formulir tidak valid." }, 400);
  const data = body as Record<string, unknown>;
  const name = typeof data.name === "string" ? data.name.trim().replace(/[<>\u0000-\u001f\u007f]/g, "").slice(0, 80) : "";
  const providedKey = typeof data.setupKey === "string" ? data.setupKey : "";
  if (!sameSecret(providedKey, setupKey)) return jsonResponse({ error: "Kunci setup tidak sesuai." }, 403);
  if (name.length < 2) return jsonResponse({ error: "Nama admin minimal 2 karakter." }, 400);

  const bootstrap = [
    { username: "admin", name, role: "ADMIN" as const, password: randomBytes(18).toString("base64url") },
    { username: "pembina", name: "Pembina PRISMA", role: "PEMBINA" as const, password: randomBytes(18).toString("base64url") },
    { username: "ketua", name: "Ketua PRISMA", role: "KETUA" as const, password: randomBytes(18).toString("base64url") },
    { username: "wakil", name: "Wakil Ketua PRISMA", role: "WAKIL" as const, password: randomBytes(18).toString("base64url") },
  ];
  const accounts = await Promise.all(bootstrap.map(async (account) => ({ ...account, id: randomUUID(), ...(await hashPassword(account.password)) })));
  const createAdmin = () => withTransaction(() => {
    const count = db.prepare("SELECT COUNT(*) AS count FROM users").get() as { count: number };
    if (count.count > 0) return false;
    const insert = db.prepare("INSERT INTO users (id, username, name, role, password_salt, password_hash, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)");
    accounts.forEach((account) => insert.run(account.id, account.username, account.name, account.role, account.salt, account.hash, Date.now()));
    return true;
  });

  try {
    if (!createAdmin()) return jsonResponse({ error: "Akun admin sudah dibuat." }, 409);
  } catch {
    return jsonResponse({ error: "Akun tidak dapat dibuat. Periksa konfigurasi server dan coba lagi." }, 409);
  }

  const admin = accounts[0];
  const token = await createSession(admin.id);
  const credentials = accounts.map(({ username, name, role, password: initialPassword }) => ({ username, name, role, password: initialPassword }));
  return jsonResponse({ user: { id: admin.id, username: admin.username, name: admin.name, role: admin.role }, credentials }, 201, { "Set-Cookie": setSessionCookie(token) });
}
