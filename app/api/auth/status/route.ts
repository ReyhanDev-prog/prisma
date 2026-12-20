import { db } from "@/lib/db";
import { currentUser, jsonResponse } from "@/lib/security";

export const runtime = "nodejs";

export async function GET() {
  const user = await currentUser();
  const count = db.prepare("SELECT COUNT(*) AS count FROM users").get() as { count: number };
  return jsonResponse({
    user,
    setupRequired: count.count === 0,
    setupEnabled: (process.env.PRISMA_SETUP_KEY?.length ?? 0) >= 32,
  });
}
