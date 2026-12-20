import { db } from "@/lib/db";
import { clearSessionCookie, hashSession, isSameOrigin, jsonResponse, SESSION_COOKIE } from "@/lib/security";

export const runtime = "nodejs";

export async function POST(request: Request) {
  if (!isSameOrigin(request)) return jsonResponse({ error: "Permintaan ditolak." }, 403);
  const token = request.headers.get("cookie")?.split(";").map((part) => part.trim())
    .find((part) => part.startsWith(`${SESSION_COOKIE}=`))?.slice(SESSION_COOKIE.length + 1);
  if (token && /^[a-f0-9]{64}$/.test(token)) db.prepare("DELETE FROM sessions WHERE token_hash = ?").run(hashSession(token));
  return jsonResponse({ ok: true }, 200, { "Set-Cookie": clearSessionCookie() });
}
