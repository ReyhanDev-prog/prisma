import { createHash, randomUUID } from "node:crypto";
import { db, withTransaction } from "@/lib/db";
import { currentUser, isSameOrigin, jsonResponse, readJson } from "@/lib/security";

export const runtime = "nodejs";
const REVIEW_ROLES = ["ADMIN", "KETUA", "WAKIL", "KADER"];
const ACTIVITIES = ["Kuliah", "Sekolah", "Pekerja", "Umum"];
const INTEREST_ROLES = ["Pengurus Bidang", "Desain & Media", "Sekretaris", "Bendahara", "Acara", "Humas", "Kaderisasi", "Sosial"];

function clean(value: unknown, max: number) {
  return typeof value === "string" ? value.trim().replace(/[<>\u0000-\u001f\u007f]/g, "").slice(0, max) : "";
}

export async function GET() {
  const user = await currentUser();
  if (!user || !REVIEW_ROLES.includes(user.role)) return jsonResponse({ error: "Tidak memiliki izin untuk melihat antrean pendaftaran." }, 403);
  const applicants = db.prepare(`
    SELECT id, name, email, phone, address, activity, semester, major,
      division, interest_role AS interestRole, experience, status,
      submitted_at AS submittedAt
    FROM public_applicants WHERE status = 'MENUNGGU_REVIEW'
    ORDER BY submitted_at ASC LIMIT 500
  `).all();
  return jsonResponse({ applicants });
}

export async function POST(request: Request) {
  if (!isSameOrigin(request)) return jsonResponse({ error: "Permintaan ditolak." }, 403);
  const body = await readJson(request, 16_000);
  if (!body || typeof body !== "object") return jsonResponse({ error: "Data pendaftaran tidak valid." }, 400);
  const input = body as Record<string, unknown>;
  const name = clean(input.name, 100);
  const email = clean(input.email, 120).toLowerCase();
  const phone = clean(input.phone, 24);
  const address = clean(input.address, 300);
  const activity = clean(input.activity, 20);
  const semester = clean(input.semester, 2);
  const major = clean(input.major, 100);
  const division = clean(input.division, 100);
  const interestRole = clean(input.interestRole, 40);
  const experience = clean(input.experience, 1200);
  const inviteToken = clean(input.inviteToken, 80);
  const digits = phone.replace(/\D/g, "").length;

  if (name.length < 2 || !/^[^\s@]+@gmail\.com$/i.test(email) || !/^[+0-9() .-]{8,24}$/.test(phone) || digits < 8 || digits > 15 || address.length < 5 || !ACTIVITIES.includes(activity) || !INTEREST_ROLES.includes(interestRole) || experience.length < 10) {
    return jsonResponse({ error: "Periksa nama, Gmail, nomor HP, alamat, kesibukan, minat, dan pengalaman." }, 400);
  }
  if (activity === "Kuliah") {
    if (!/^(?:[1-9]|1[0-4])$/.test(semester) || major.length < 2) return jsonResponse({ error: "Isi semester dan jurusan untuk kesibukan kuliah." }, 400);
  } else if (semester || major) {
    return jsonResponse({ error: "Data semester dan jurusan hanya boleh diisi untuk kesibukan kuliah." }, 400);
  }

  const stateRow = db.prepare("SELECT data_json FROM app_state WHERE id = 1").get() as { data_json: string } | undefined;
  if (!stateRow) return jsonResponse({ error: "Pendaftaran belum dapat dibuka. Silakan coba lagi nanti." }, 503);
  let divisions: unknown;
  try {
    const state = JSON.parse(stateRow.data_json) as { settings?: { divisions?: unknown; registrationMode?: string }; inviteLinks?: Array<{ token?: unknown; active?: unknown; used?: unknown; quota?: unknown; expires?: unknown }> };
    divisions = state.settings?.divisions;
    const invite = state.inviteLinks?.find((link) => link.token === inviteToken && link.active === true && Number(link.used) < Number(link.quota) && typeof link.expires === "string" && link.expires >= new Date().toISOString().slice(0, 10));
    if (state.settings?.registrationMode !== "OPEN_PUBLIC" && !invite) return jsonResponse({ error: "Pendaftaran umum sedang ditutup." }, 403);
    if (inviteToken && !invite) return jsonResponse({ error: "Link undangan tidak aktif, kedaluwarsa, atau kuotanya habis." }, 400);
  } catch {
    return jsonResponse({ error: "Data pendaftaran belum dapat dibaca." }, 503);
  }
  if (!Array.isArray(divisions) || !divisions.includes(division)) return jsonResponse({ error: "Divisi yang dipilih tidak tersedia." }, 400);

  const source = request.headers.get("x-real-ip")?.trim() || request.headers.get("x-forwarded-for")?.split(",")[0]?.trim() || "local";
  const sourceHash = createHash("sha256").update(source).digest("hex");
  const now = Date.now();
  const id = `APP-${randomUUID()}`;
  let responseVersion: number | undefined;
  try {
    const submitted = withTransaction(() => {
      const currentRow = db.prepare("SELECT version, data_json FROM app_state WHERE id = 1").get() as { version: number; data_json: string } | undefined;
      if (!currentRow) return "closed";
      const currentState = JSON.parse(currentRow.data_json) as { settings?: { divisions?: unknown; registrationMode?: string }; inviteLinks?: Array<{ token?: unknown; active?: unknown; used?: unknown; quota?: unknown; expires?: unknown }> };
      const currentDivisions = currentState.settings?.divisions;
      if (!Array.isArray(currentDivisions) || !currentDivisions.includes(division)) return "division";
      const invite = inviteToken ? currentState.inviteLinks?.find((link) => link.token === inviteToken && link.active === true && Number(link.used) < Number(link.quota) && typeof link.expires === "string" && link.expires >= new Date().toISOString().slice(0, 10)) : undefined;
      if (inviteToken && !invite) return "invalid-invite";
      if (currentState.settings?.registrationMode !== "OPEN_PUBLIC" && !invite) return "closed";
      const limit = db.prepare("SELECT window_started AS windowStarted, request_count AS requestCount FROM public_applicant_limits WHERE source_hash = ?")
        .get(sourceHash) as { windowStarted: number; requestCount: number } | undefined;
      if (limit && now - limit.windowStarted < 60 * 60 * 1000 && limit.requestCount >= 5) return "limited";
      if (!limit || now - limit.windowStarted >= 60 * 60 * 1000) {
        db.prepare("INSERT INTO public_applicant_limits (source_hash, window_started, request_count) VALUES (?, ?, 1) ON CONFLICT(source_hash) DO UPDATE SET window_started = excluded.window_started, request_count = 1").run(sourceHash, now);
      } else {
        db.prepare("UPDATE public_applicant_limits SET request_count = request_count + 1 WHERE source_hash = ?").run(sourceHash);
      }
      db.prepare(`INSERT INTO public_applicants
        (id, name, email, phone, address, activity, semester, major, division, interest_role, experience, status, submitted_at)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'MENUNGGU_REVIEW', ?)`)
        .run(id, name, email, phone, address, activity, semester, major, division, interestRole, experience, now);
      if (invite && currentRow) {
        const links = currentState.inviteLinks || [];
        const selected = links.find((link) => link.token === inviteToken);
        if (selected) selected.used = Number(selected.used) + 1;
        const updated = db.prepare("UPDATE app_state SET version = version + 1, data_json = ?, updated_at = ? WHERE id = 1 AND version = ?")
          .run(JSON.stringify(currentState), now, currentRow.version);
        if (updated.changes !== 1) throw new Error("State changed during invitation submission.");
        responseVersion = currentRow.version + 1;
      }
      return "created";
    });
    if (submitted === "limited") return jsonResponse({ error: "Batas pendaftaran dari perangkat ini tercapai. Coba lagi satu jam lagi." }, 429);
    if (submitted === "closed") return jsonResponse({ error: "Pendaftaran umum sedang ditutup." }, 403);
    if (submitted === "invalid-invite") return jsonResponse({ error: "Link undangan tidak aktif, kedaluwarsa, atau kuotanya habis." }, 400);
    if (submitted === "division") return jsonResponse({ error: "Divisi yang dipilih tidak tersedia." }, 400);
  } catch {
    return jsonResponse({ error: "Gmail ini sudah memiliki pendaftaran yang menunggu review." }, 409);
  }
  return jsonResponse({ ok: true, version: responseVersion }, 201);
}
