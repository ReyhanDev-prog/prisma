import { Buffer } from "node:buffer";
import { db, withTransaction } from "@/lib/db";
import { currentUser, isSameOrigin, jsonResponse, readJson } from "@/lib/security";

export const runtime = "nodejs";

const MAX_PHOTO_BYTES = 2 * 1024 * 1024;
const MAX_BODY_BYTES = 3_000_000;
const MEMBER_ID_PATTERN = /^[A-Za-z0-9_-]{1,120}$/;

function validJpeg(buffer: Buffer) {
  if (buffer.length < 12 || buffer[0] !== 0xff || buffer[1] !== 0xd8 || buffer[buffer.length - 2] !== 0xff || buffer[buffer.length - 1] !== 0xd9) return false;
  const frameMarkers = new Set([0xc0, 0xc1, 0xc2, 0xc3, 0xc5, 0xc6, 0xc7, 0xc9, 0xca, 0xcb, 0xcd, 0xce, 0xcf]);
  let offset = 2;
  while (offset + 4 < buffer.length) {
    if (buffer[offset] !== 0xff) return false;
    while (buffer[offset] === 0xff) offset += 1;
    const marker = buffer[offset++];
    if (marker === 0xda || marker === 0xd9) return false;
    if (marker === 0x01 || (marker >= 0xd0 && marker <= 0xd7)) continue;
    if (offset + 2 > buffer.length) return false;
    const segmentLength = buffer.readUInt16BE(offset);
    if (segmentLength < 2 || offset + segmentLength > buffer.length) return false;
    if (frameMarkers.has(marker)) {
      if (segmentLength < 7) return false;
      const height = buffer.readUInt16BE(offset + 3);
      const width = buffer.readUInt16BE(offset + 5);
      return width > 0 && height > 0 && width <= 4096 && height <= 4096 && width * height <= 16_000_000;
    }
    offset += segmentLength;
  }
  return false;
}

function parsePhoto(value: unknown) {
  if (typeof value !== "string") return null;
  const match = /^data:image\/jpeg;base64,([A-Za-z0-9+/]+={0,2})$/.exec(value);
  if (!match || value.length > MAX_BODY_BYTES) return null;
  const bytes = Buffer.from(match[1], "base64");
  if (!bytes.length || bytes.length > MAX_PHOTO_BYTES || bytes.toString("base64") !== match[1] || !validJpeg(bytes)) return null;
  return bytes;
}

function isAdminRole(role: string) {
  return role === "ADMIN";
}

export async function GET(request: Request) {
  const user = await currentUser();
  if (!user || !isAdminRole(user.role)) return jsonResponse({ error: "Hanya admin yang dapat membuka data pribadi anggota." }, 403);

  const memberId = new URL(request.url).searchParams.get("memberId");
  if (memberId) {
    if (!MEMBER_ID_PATTERN.test(memberId)) return jsonResponse({ error: "ID anggota tidak valid." }, 400);
    const profile = db.prepare(`
      SELECT member_id AS memberId, full_name AS fullName, phone, address, status, selfie, selfie_mime AS selfieMime
      FROM member_profiles WHERE member_id = ?
    `).get(memberId) as { memberId: string; fullName: string; phone: string; address: string; status: string; selfie: Uint8Array | null; selfieMime: string | null } | undefined;
    if (!profile) return jsonResponse({ profile: null });
    const { selfie, selfieMime, ...fields } = profile;
    return jsonResponse({ profile: { ...fields, selfieDataUrl: selfie && selfieMime ? `data:${selfieMime};base64,${Buffer.from(selfie).toString("base64")}` : null } });
  }

  const profiles = db.prepare(`
    SELECT member_id AS memberId, full_name AS fullName, phone, address, status,
      CASE WHEN selfie IS NULL THEN 0 ELSE 1 END AS hasSelfie
    FROM member_profiles ORDER BY full_name COLLATE NOCASE
  `).all();
  return jsonResponse({ profiles });
}

export async function PUT(request: Request) {
  if (!isSameOrigin(request)) return jsonResponse({ error: "Permintaan ditolak." }, 403);
  const user = await currentUser();
  if (!user || !isAdminRole(user.role)) return jsonResponse({ error: "Hanya admin yang dapat mengubah data pribadi anggota." }, 403);

  const body = await readJson(request, MAX_BODY_BYTES);
  if (!body || typeof body !== "object") return jsonResponse({ error: "Data profil tidak valid atau terlalu besar." }, 400);
  const data = body as Record<string, unknown>;
  const memberId = typeof data.memberId === "string" ? data.memberId : "";
  const fullName = typeof data.fullName === "string" ? data.fullName.trim().replace(/[<>\u0000-\u001f\u007f]/g, "").slice(0, 120) : "";
  const phone = typeof data.phone === "string" ? data.phone.trim().slice(0, 24) : "";
  const address = typeof data.address === "string" ? data.address.trim().replace(/[<>\u0000-\u001f\u007f]/g, "").slice(0, 300) : "";
  const status = typeof data.status === "string" ? data.status.trim().replace(/[<>\u0000-\u001f\u007f]/g, "").slice(0, 60) : "";
  const phoneDigits = phone.replace(/\D/g, "").length;
  if (!MEMBER_ID_PATTERN.test(memberId) || fullName.length < 2 || !/^[+0-9() .-]{8,24}$/.test(phone) || phoneDigits < 8 || phoneDigits > 15 || address.length < 5 || status.length < 2) {
    return jsonResponse({ error: "Isi nama lengkap, nomor HP, alamat, dan status dengan benar." }, 400);
  }

  const stateRow = db.prepare("SELECT data_json FROM app_state WHERE id = 1").get() as { data_json: string } | undefined;
  let memberExists = false;
  if (stateRow) {
    try {
      const appState = JSON.parse(stateRow.data_json) as { members?: Array<{ id?: unknown }> };
      memberExists = Array.isArray(appState.members) && appState.members.some((member) => member?.id === memberId);
    } catch {
      return jsonResponse({ error: "Daftar anggota tidak dapat dibaca." }, 500);
    }
  }
  if (!memberExists) {
    memberExists = Boolean(db.prepare("SELECT 1 AS found FROM users WHERE id = ?").get(memberId));
  }
  if (!memberExists) return jsonResponse({ error: "Anggota tidak ditemukan." }, 404);

  let selfie: Buffer | null | undefined;
  if (typeof data.selfieDataUrl === "string") {
    selfie = parsePhoto(data.selfieDataUrl);
    if (!selfie) return jsonResponse({ error: "Swafoto harus JPEG yang valid, maksimal 2 MB dan 16 megapiksel." }, 400);
  }
  const removeSelfie = data.removeSelfie === true;
  const existing = db.prepare("SELECT selfie, selfie_mime FROM member_profiles WHERE member_id = ?")
    .get(memberId) as { selfie: Uint8Array | null; selfie_mime: string | null } | undefined;
  const nextSelfie = removeSelfie ? null : selfie ?? existing?.selfie ?? null;
  const nextMime = removeSelfie ? null : selfie ? "image/jpeg" : existing?.selfie_mime ?? null;

  withTransaction(() => {
    db.prepare(`
      INSERT INTO member_profiles (member_id, full_name, phone, address, status, selfie, selfie_mime, updated_by, updated_at)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
      ON CONFLICT(member_id) DO UPDATE SET
        full_name = excluded.full_name, phone = excluded.phone, address = excluded.address,
        status = excluded.status, selfie = excluded.selfie, selfie_mime = excluded.selfie_mime,
        updated_by = excluded.updated_by, updated_at = excluded.updated_at
    `).run(memberId, fullName, phone, address, status, nextSelfie, nextMime, user.id, Date.now());
    db.prepare("UPDATE users SET name = ? WHERE id = ?").run(fullName, memberId);
  });

  return jsonResponse({ ok: true });
}
