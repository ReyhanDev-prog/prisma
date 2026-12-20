import { currentUser, isSameOrigin, jsonResponse, readJson } from "@/lib/security";
import { MAX_STATE_BYTES, readStoredState, saveState } from "@/lib/state";

export const runtime = "nodejs";
const STAFF_ROLES = ["ADMIN", "PEMBINA", "KETUA", "WAKIL", "SEKRETARIS", "BENDAHARA", "KOORDINATOR", "KADER"];

export async function GET() {
  const user = await currentUser();
  if (!user) return jsonResponse({ error: "Perlu login." }, 401);
  if (!STAFF_ROLES.includes(user.role)) return jsonResponse({ error: "Akun anggota hanya dapat mengakses mading publik." }, 403);
  try {
    return jsonResponse(readStoredState());
  } catch {
    return jsonResponse({ error: "Data server tidak dapat dibaca." }, 500);
  }
}

export async function PUT(request: Request) {
  if (!isSameOrigin(request)) return jsonResponse({ error: "Permintaan ditolak." }, 403);
  const user = await currentUser();
  if (!user || !STAFF_ROLES.includes(user.role)) return jsonResponse({ error: "Tidak memiliki izin." }, 403);
  const body = await readJson(request, MAX_STATE_BYTES + 16_000);
  if (!body || typeof body !== "object") return jsonResponse({ error: "Data state tidak valid atau terlalu besar." }, 400);
  const data = body as Record<string, unknown>;
  const version = data.version;
  if (!Number.isSafeInteger(version) || Number(version) < 0 || !("state" in data)) return jsonResponse({ error: "Versi atau isi state tidak valid." }, 400);
  const result = saveState(data.state, Number(version), user.id, user.role, user.division);
  if (result.error === "forbidden") return jsonResponse({ error: "Peran ini tidak memiliki izin untuk perubahan tersebut." }, 403);
  if (result.error === "conflict") return jsonResponse({ error: "Data telah berubah di perangkat lain. Muat ulang sebelum menyimpan lagi.", version: result.version }, 409);
  if (result.error === "large") return jsonResponse({ error: "Ukuran data melebihi batas server." }, 413);
  if (result.error === "invalid") return jsonResponse({ error: "Struktur data tidak valid." }, 400);
  return jsonResponse({ version: result.version });
}
