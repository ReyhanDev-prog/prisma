import { db } from "@/lib/db";
import { createSession, dummyPasswordCheck, effectiveUserRole, isSameOrigin, jsonResponse, readJson, setSessionCookie, verifyPassword, type User } from "@/lib/security";

export const runtime = "nodejs";

type LoginRow = Omit<User, "role"> & { role: string; position: string; password_salt: string; password_hash: string; failed_attempts: number; locked_until: number; active: number };

export async function POST(request: Request) {
  if (!isSameOrigin(request)) return jsonResponse({ error: "Permintaan ditolak." }, 403);
  const body = await readJson(request, 16_000);
  if (!body || typeof body !== "object") return jsonResponse({ error: "Data login tidak valid." }, 400);
  const data = body as Record<string, unknown>;
  const username = typeof data.username === "string" ? data.username.trim().toLowerCase().slice(0, 40) : "";
  const password = typeof data.password === "string" ? data.password : "";
  if (!/^[a-z0-9_.-]{3,40}$/.test(username) || password.length < 1 || password.length > 128) {
    return jsonResponse({ error: "Username atau kata sandi salah." }, 401);
  }

  const user = db.prepare("SELECT id, username, name, role, position, password_salt, password_hash, failed_attempts, locked_until, active FROM users WHERE username = ? COLLATE NOCASE")
    .get(username) as LoginRow | undefined;
  if (!user) {
    await dummyPasswordCheck(password);
    return jsonResponse({ error: "Username atau kata sandi salah." }, 401);
  }
  if (!user.active) {
    await dummyPasswordCheck(password);
    return jsonResponse({ error: "Akun tidak aktif." }, 403);
  }
  if (user.locked_until > Date.now()) return jsonResponse({ error: "Terlalu banyak percobaan. Coba lagi beberapa menit." }, 429);
  const matches = await verifyPassword(password, user.password_salt, user.password_hash);
  if (!matches) {
    const attempts = user.failed_attempts + 1;
    const lockedUntil = attempts >= 5 ? Date.now() + 15 * 60 * 1000 : 0;
    db.prepare("UPDATE users SET failed_attempts = ?, locked_until = ? WHERE id = ?").run(attempts >= 5 ? 0 : attempts, lockedUntil, user.id);
    return jsonResponse({ error: "Username atau kata sandi salah." }, lockedUntil ? 429 : 401);
  }

  db.prepare("UPDATE users SET failed_attempts = 0, locked_until = 0 WHERE id = ?").run(user.id);
  const token = await createSession(user.id);
  return jsonResponse({ user: { id: user.id, username: user.username, name: user.name, role: effectiveUserRole(user.role, user.position) } }, 200, { "Set-Cookie": setSessionCookie(token) });
}
