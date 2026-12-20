import { createHash, randomUUID } from "node:crypto";
import { db, withTransaction } from "@/lib/db";
import { isSameOrigin, jsonResponse, readJson } from "@/lib/security";
import { publicData } from "@/lib/state";

export const runtime = "nodejs";

export async function GET() {
  try {
    return jsonResponse({ data: publicData() });
  } catch {
    return jsonResponse({ error: "Data mading belum dapat dibaca." }, 500);
  }
}

export async function POST(request: Request) {
  if (!isSameOrigin(request)) return jsonResponse({ error: "Permintaan ditolak." }, 403);
  const body = await readJson(request, 8_000);
  if (!body || typeof body !== "object") return jsonResponse({ error: "Data saran tidak valid." }, 400);
  const input = body as Record<string, unknown>;
  const message = typeof input.message === "string" ? input.message.replace(/[<>\u0000-\u001f\u007f]/g, "").trim().slice(0, 500) : "";
  const name = typeof input.name === "string" ? input.name.replace(/[<>\u0000-\u001f\u007f]/g, "").trim().slice(0, 60) || "Anonim" : "Anonim";
  if (message.length < 3) return jsonResponse({ error: "Saran minimal 3 karakter." }, 400);

  const forwarded = request.headers.get("x-forwarded-for")?.split(",")[0]?.trim() || "local";
  const sourceHash = createHash("sha256").update(forwarded).digest("hex");
  const now = Date.now();
  const limit = withTransaction(() => {
    const row = db.prepare("SELECT window_started AS windowStarted, request_count AS requestCount FROM public_suggestion_limits WHERE source_hash = ?")
      .get(sourceHash) as { windowStarted: number; requestCount: number } | undefined;
    if (!row || now - row.windowStarted >= 60 * 60 * 1000) {
      db.prepare("INSERT INTO public_suggestion_limits (source_hash, window_started, request_count) VALUES (?, ?, 1) ON CONFLICT(source_hash) DO UPDATE SET window_started = excluded.window_started, request_count = 1")
        .run(sourceHash, now);
      return true;
    }
    if (row.requestCount >= 5) return false;
    db.prepare("UPDATE public_suggestion_limits SET request_count = request_count + 1 WHERE source_hash = ?").run(sourceHash);
    return true;
  });
  if (!limit) return jsonResponse({ error: "Batas saran tercapai. Coba lagi satu jam lagi." }, 429);

  db.prepare("INSERT INTO public_suggestions (id, name, message, created_at) VALUES (?, ?, ?, ?)")
    .run(randomUUID(), name, message, now);
  return jsonResponse({ ok: true }, 201);
}
