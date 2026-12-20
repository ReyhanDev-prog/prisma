import { randomUUID } from "node:crypto";
import { db, withTransaction } from "@/lib/db";
import { currentUser, isSameOrigin, jsonResponse, readJson } from "@/lib/security";

export const runtime = "nodejs";
const REVIEW_ROLES = ["ADMIN", "KETUA", "WAKIL", "KADER"];

export async function POST(request: Request) {
  if (!isSameOrigin(request)) return jsonResponse({ error: "Permintaan ditolak." }, 403);
  const user = await currentUser();
  if (!user || !REVIEW_ROLES.includes(user.role)) return jsonResponse({ error: "Tidak memiliki izin untuk meninjau pendaftar." }, 403);
  const body = await readJson(request, 12_000);
  if (!body || typeof body !== "object") return jsonResponse({ error: "Data review tidak valid." }, 400);
  const input = body as Record<string, unknown>;
  const id = typeof input.id === "string" && /^APP-[a-f0-9-]{36}$/.test(input.id) ? input.id : "";
  const accept = input.accept === true;
  const tier = input.tier === "Kader" ? "Kader" : input.tier === "Anggota Aktif" ? "Anggota Aktif" : input.tier === "Peserta" ? "Peserta" : "";
  const division = typeof input.division === "string" ? input.division.trim().replace(/[<>\u0000-\u001f\u007f]/g, "").slice(0, 100) : "";
  const note = typeof input.note === "string" ? input.note.trim().replace(/[<>\u0000-\u001f\u007f]/g, "").slice(0, 500) : "";
  if (!id || (accept && !tier)) return jsonResponse({ error: "Pilihan hasil review tidak valid." }, 400);

  try {
    const result = withTransaction(() => {
      const applicant = db.prepare("SELECT id, name, status, division FROM public_applicants WHERE id = ?").get(id) as { id: string; name: string; status: string; division: string } | undefined;
      if (!applicant || applicant.status !== "MENUNGGU_REVIEW") return { error: "not_found" as const };
      if (accept) {
        const row = db.prepare("SELECT version, data_json FROM app_state WHERE id = 1").get() as { version: number; data_json: string } | undefined;
        if (!row) return { error: "state" as const };
        const state = JSON.parse(row.data_json) as Record<string, unknown> & { members?: Array<Record<string, unknown>>; auditLog?: Array<Record<string, unknown>>; settings?: { divisions?: string[] } };
        if (!Array.isArray(state.members) || !Array.isArray(state.auditLog) || !state.settings?.divisions?.includes(division || applicant.division)) return { error: "division" as const };
        const assignedDivision = division || applicant.division;
        const memberId = `M-${randomUUID()}`;
        state.members.push({ id: memberId, name: applicant.name, role: tier, division: assignedDivision, tier, attendanceCount: 0, eventCount: 0, joinedAt: new Date().toISOString().slice(0, 10), dues: { Okt: false, Nov: false, Des: false } });
        state.auditLog.unshift({ id: `AUD-${randomUUID()}`, module: "Onboarding", action: `Menerima pendaftar ${applicant.name} sebagai ${tier} di ${assignedDivision}`, actor: user.name, at: Date.now() });
        const version = row.version + 1;
        db.prepare("UPDATE app_state SET version = ?, data_json = ?, updated_by = ?, updated_at = ? WHERE id = 1 AND version = ?")
          .run(version, JSON.stringify(state), user.id, Date.now(), row.version);
        db.prepare("UPDATE public_applicants SET status = 'DITERIMA', reviewed_by = ?, review_note = ? WHERE id = ? AND status = 'MENUNGGU_REVIEW'")
          .run(user.id, note, id);
        return { version, state };
      }
      db.prepare("UPDATE public_applicants SET status = 'DITOLAK', reviewed_by = ?, review_note = ? WHERE id = ? AND status = 'MENUNGGU_REVIEW'")
        .run(user.id, note, id);
      return { rejected: true as const };
    });
    if ("error" in result) {
      if (result.error === "not_found") return jsonResponse({ error: "Pendaftar tidak ditemukan atau sudah ditinjau." }, 404);
      if (result.error === "division") return jsonResponse({ error: "Divisi penempatan tidak tersedia." }, 400);
      return jsonResponse({ error: "Data anggota belum siap diperbarui." }, 503);
    }
    return jsonResponse(result);
  } catch {
    return jsonResponse({ error: "Review tidak dapat disimpan." }, 500);
  }
}
