import { currentUser, jsonResponse } from "@/lib/security";
import { readPublicSuggestions } from "@/lib/state";

export const runtime = "nodejs";

const STAFF_ROLES = ["ADMIN", "PEMBINA", "KETUA", "WAKIL", "SEKRETARIS", "BENDAHARA", "KOORDINATOR", "KADER"];

export async function GET() {
  const user = await currentUser();
  if (!user || !STAFF_ROLES.includes(user.role)) {
    return jsonResponse({ error: "Hanya pengurus yang dapat melihat saran." }, 403);
  }

  return jsonResponse({ suggestions: readPublicSuggestions() });
}
