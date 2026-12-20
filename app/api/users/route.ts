import { randomUUID } from "node:crypto";
import { db, withTransaction } from "@/lib/db";
import { currentUser, hashPassword, isSameOrigin, jsonResponse, readJson } from "@/lib/security";

export const runtime = "nodejs";

export async function GET() {
  const user = await currentUser();
  if (!user || user.role !== "ADMIN") return jsonResponse({ error: "Tidak memiliki izin." }, 403);
  const users = db.prepare("SELECT id, username, name, role, position, division, active, created_at AS createdAt FROM users ORDER BY created_at ASC")
    .all() as Array<{ id: string; username: string; name: string; role: string; position: string; division: string; active: number; createdAt: number }>;
  return jsonResponse({ users });
}

export async function POST(request: Request) {
  if (!isSameOrigin(request)) return jsonResponse({ error: "Permintaan ditolak." }, 403);
  const admin = await currentUser();
  if (!admin || admin.role !== "ADMIN") return jsonResponse({ error: "Hanya admin yang dapat membuat akun." }, 403);
  const body = await readJson(request, 16_000);
  if (!body || typeof body !== "object") return jsonResponse({ error: "Data akun tidak valid." }, 400);
  const data = body as Record<string, unknown>;
  const username = typeof data.username === "string" ? data.username.trim().toLowerCase() : "";
  const name = typeof data.name === "string" ? data.name.trim().replace(/[<>\u0000-\u001f\u007f]/g, "").slice(0, 80) : "";
  const password = typeof data.password === "string" ? data.password : "";
  const role = data.role === "PESERTA" ? "PESERTA" : data.role === "ANGGOTA" ? "ANGGOTA" : "";
  const position = typeof data.position === "string" ? data.position : "";
  const division = typeof data.division === "string" ? data.division.trim().replace(/[<>\u0000-\u001f\u007f]/g, "").slice(0, 80) : "";
  const validPositions = ["KETUA", "WAKIL", "SEKRETARIS", "BENDAHARA", "ANGGOTA", "KOORDINATOR", "KADER"];
  if (!/^[a-z0-9_.-]{3,40}$/.test(username) || name.length < 2 || password.length < 12 || password.length > 128 || !role || !validPositions.includes(position) || (position === "KOORDINATOR" && !division)) {
    return jsonResponse({ error: "Lengkapi username, nama, status, jabatan, dan kata sandi minimal 12 karakter. Koordinator wajib memilih bidang." }, 400);
  }
  const { salt, hash } = await hashPassword(password);
  const id = randomUUID();
  try {
    db.prepare("INSERT INTO users (id, username, name, role, position, division, password_salt, password_hash, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)")
      .run(id, username, name, role, position, division, salt, hash, Date.now());
  } catch {
    return jsonResponse({ error: "Username sudah dipakai atau akun tidak dapat dibuat." }, 409);
  }
  return jsonResponse({ user: { id, username, name, role, position, division, active: 1 } }, 201);
}

export async function PATCH(request: Request) {
  if (!isSameOrigin(request)) return jsonResponse({ error: "Permintaan ditolak." }, 403);
  const admin = await currentUser();
  if (!admin || admin.role !== "ADMIN") return jsonResponse({ error: "Hanya admin yang dapat mengubah akun." }, 403);
  const body = await readJson(request, 16_000);
  if (!body || typeof body !== "object") return jsonResponse({ error: "Data akun tidak valid." }, 400);
  const data = body as Record<string, unknown>;
  const id = typeof data.id === "string" && /^[a-f0-9-]{36}$/.test(data.id) ? data.id : "";
  if (!id) return jsonResponse({ error: "Akun tidak ditemukan." }, 404);
  const target = db.prepare("SELECT id, role FROM users WHERE id = ?").get(id) as { id: string; role: string } | undefined;
  if (!target) return jsonResponse({ error: "Akun tidak ditemukan." }, 404);

  if (typeof data.password === "string") {
    if (data.password.length < 12 || data.password.length > 128) return jsonResponse({ error: "Kata sandi minimal 12 karakter." }, 400);
    const { salt, hash } = await hashPassword(data.password);
    db.prepare("UPDATE users SET password_salt = ?, password_hash = ?, failed_attempts = 0, locked_until = 0 WHERE id = ?").run(salt, hash, id);
    db.prepare("DELETE FROM sessions WHERE user_id = ?").run(id);
  }
  if (data.role !== undefined || data.position !== undefined || data.division !== undefined) {
    if (!["ANGGOTA", "PESERTA"].includes(target.role)) return jsonResponse({ error: "Jabatan akun pengurus awal tidak dapat diubah dari sini." }, 400);
    const role = data.role === undefined ? target.role : data.role === "PESERTA" ? "PESERTA" : data.role === "ANGGOTA" ? "ANGGOTA" : "";
    const position = typeof data.position === "string" ? data.position : "";
    const division = typeof data.division === "string" ? data.division.trim().replace(/[<>\u0000-\u001f\u007f]/g, "").slice(0, 80) : "";
    const validPositions = ["KETUA", "WAKIL", "SEKRETARIS", "BENDAHARA", "ANGGOTA", "KOORDINATOR", "KADER"];
    if (!role || !validPositions.includes(position) || (position === "KOORDINATOR" && !division)) {
      return jsonResponse({ error: "Status, jabatan, atau bidang tidak valid." }, 400);
    }
    db.prepare("UPDATE users SET role = ?, position = ?, division = ? WHERE id = ?").run(role, position, division, id);
    db.prepare("DELETE FROM sessions WHERE user_id = ?").run(id);
  }
  if (typeof data.active === "boolean") {
    if (!data.active && target.role === "ADMIN") {
      const count = db.prepare("SELECT COUNT(*) AS count FROM users WHERE role = 'ADMIN' AND active = 1").get() as { count: number };
      if (count.count <= 1) return jsonResponse({ error: "Admin aktif terakhir tidak dapat dinonaktifkan." }, 400);
    }
    db.prepare("UPDATE users SET active = ? WHERE id = ?").run(data.active ? 1 : 0, id);
    db.prepare("DELETE FROM sessions WHERE user_id = ? AND ? = 0").run(id, data.active ? 1 : 0);
  }
  return jsonResponse({ ok: true });
}

export async function DELETE(request: Request) {
  if (!isSameOrigin(request)) return jsonResponse({ error: "Permintaan ditolak." }, 403);
  const admin = await currentUser();
  if (!admin || admin.role !== "ADMIN") return jsonResponse({ error: "Hanya admin yang dapat menghapus akun." }, 403);
  const body = await readJson(request, 4_000);
  if (!body || typeof body !== "object") return jsonResponse({ error: "Data akun tidak valid." }, 400);
  const id = typeof (body as Record<string, unknown>).id === "string" ? (body as Record<string, string>).id : "";
  if (!/^[a-f0-9-]{36}$/.test(id)) return jsonResponse({ error: "Akun tidak ditemukan." }, 404);
  const target = db.prepare("SELECT role FROM users WHERE id = ?").get(id) as { role: string } | undefined;
  if (!target || !["ANGGOTA", "PESERTA"].includes(target.role)) {
    return jsonResponse({ error: "Hanya akun anggota/peserta yang dapat dihapus dari daftar ini." }, 400);
  }
  withTransaction(() => {
    db.prepare("DELETE FROM member_profiles WHERE member_id = ?").run(id);
    db.prepare("DELETE FROM users WHERE id = ?").run(id);
  });
  return jsonResponse({ ok: true });
}
