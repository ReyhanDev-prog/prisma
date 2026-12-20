import { createHash, randomBytes, scrypt as scryptCallback, timingSafeEqual } from "node:crypto";
import { promisify } from "node:util";
import { cookies } from "next/headers";
import { db } from "@/lib/db";

const scrypt = promisify(scryptCallback);
export const SESSION_COOKIE = "prisma_session";
export const SESSION_TTL_SECONDS = 60 * 60 * 8;
const PASSWORD_BYTES = 64;
const DUMMY_SALT = "prisma-dummy-login-salt";
const DUMMY_HASH = Buffer.alloc(PASSWORD_BYTES).toString("hex");

export type UserRole = "ADMIN" | "PEMBINA" | "KETUA" | "WAKIL" | "SEKRETARIS" | "BENDAHARA" | "KOORDINATOR" | "KADER" | "ANGGOTA" | "PESERTA";
export type User = { id: string; username: string; name: string; role: UserRole; position?: string; division?: string };

export function effectiveUserRole(role: string, position: string): UserRole {
  if (position === "KADER" && ["ANGGOTA", "PESERTA"].includes(role)) return "KADER";
  if (role === "ANGGOTA" && ["KETUA", "WAKIL", "SEKRETARIS", "BENDAHARA", "KOORDINATOR"].includes(position)) {
    return position as UserRole;
  }
  return role as UserRole;
}

export async function hashPassword(password: string, salt = randomBytes(16).toString("hex")) {
  const result = (await scrypt(password, salt, PASSWORD_BYTES)) as Buffer;
  return { salt, hash: result.toString("hex") };
}

export async function verifyPassword(password: string, salt: string, expectedHex: string) {
  const expected = Buffer.from(expectedHex, "hex");
  const result = (await scrypt(password, salt, PASSWORD_BYTES)) as Buffer;
  return expected.length === result.length && timingSafeEqual(expected, result);
}

export function hashSession(token: string) {
  return createHash("sha256").update(token).digest("hex");
}

export function isSameOrigin(request: Request) {
  const origin = request.headers.get("origin");
  if (!origin) return false;
  try {
    const parsedOrigin = new URL(origin);
    const requestUrl = new URL(request.url);
    const host = request.headers.get("host") || requestUrl.host;
    const forwardedProto = request.headers.get("x-forwarded-proto")?.split(",")[0]?.trim();
    const protocol = forwardedProto || requestUrl.protocol.slice(0, -1);
    const fetchSite = request.headers.get("sec-fetch-site");
    if (fetchSite && fetchSite !== "same-origin") return false;
    const expectedHost = new URL(`${protocol}://${host}`).host;
    return parsedOrigin.host.toLowerCase() === expectedHost.toLowerCase() && parsedOrigin.protocol === `${protocol}:`;
  } catch {
    return false;
  }
}

export function setSessionCookie(token: string) {
  const secure = process.env.NODE_ENV === "production" ? "; Secure" : "";
  return `${SESSION_COOKIE}=${token}; Path=/; HttpOnly; SameSite=Strict; Max-Age=${SESSION_TTL_SECONDS}${secure}`;
}

export function clearSessionCookie() {
  const secure = process.env.NODE_ENV === "production" ? "; Secure" : "";
  return `${SESSION_COOKIE}=; Path=/; HttpOnly; SameSite=Strict; Max-Age=0${secure}`;
}

export async function currentUser(): Promise<User | null> {
  const cookieStore = await cookies();
  const token = cookieStore.get(SESSION_COOKIE)?.value;
  if (!token || !/^[a-f0-9]{64}$/.test(token)) return null;

  const row = db.prepare(`
    SELECT users.id, users.username, users.name, users.role, users.position, users.division, sessions.expires_at AS expiresAt
    FROM sessions JOIN users ON users.id = sessions.user_id
    WHERE sessions.token_hash = ? AND users.active = 1
  `).get(hashSession(token)) as (Omit<User, "role"> & { role: string; position: string; division?: string; expiresAt: number }) | undefined;
  if (!row || row.expiresAt <= Date.now()) {
    db.prepare("DELETE FROM sessions WHERE token_hash = ?").run(hashSession(token));
    return null;
  }
  return { id: row.id, username: row.username, name: row.name, role: effectiveUserRole(row.role, row.position), position: row.position, division: row.division };
}

export async function createSession(userId: string) {
  const token = randomBytes(32).toString("hex");
  const now = Date.now();
  db.prepare("DELETE FROM sessions WHERE expires_at <= ?").run(now);
  db.prepare("INSERT INTO sessions (token_hash, user_id, expires_at, created_at) VALUES (?, ?, ?, ?)")
    .run(hashSession(token), userId, now + SESSION_TTL_SECONDS * 1000, now);
  return token;
}

export function jsonResponse(data: unknown, status = 200, headers: HeadersInit = {}) {
  const responseHeaders = new Headers(headers);
  responseHeaders.set("Content-Type", "application/json; charset=utf-8");
  responseHeaders.set("Cache-Control", "no-store");
  return new Response(JSON.stringify(data), { status, headers: responseHeaders });
}

export async function readJson(request: Request, maxBytes = 64_000): Promise<unknown | null> {
  const length = Number(request.headers.get("content-length") || 0);
  if (length > maxBytes) return null;
  try {
    const text = await request.text();
    if (new TextEncoder().encode(text).byteLength > maxBytes) return null;
    return JSON.parse(text);
  } catch {
    return null;
  }
}

export async function dummyPasswordCheck(password: string) {
  await verifyPassword(password, DUMMY_SALT, DUMMY_HASH);
}
