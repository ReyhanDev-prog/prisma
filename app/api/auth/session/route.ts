import { currentUser, jsonResponse } from "@/lib/security";

export const runtime = "nodejs";

export async function GET() {
  const user = await currentUser();
  return user ? jsonResponse({ user }) : jsonResponse({ error: "Sesi tidak aktif." }, 401);
}
