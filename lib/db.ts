import { chmodSync, existsSync, mkdirSync } from "node:fs";
import { randomUUID } from "node:crypto";
import { dirname, resolve } from "node:path";
import { DatabaseSync } from "node:sqlite";

const defaultDatabasePath = process.env.VERCEL ? "/tmp/prisma.sqlite" : "data/prisma.sqlite";
const databasePath = resolve(process.env.DATABASE_PATH || defaultDatabasePath);
mkdirSync(dirname(databasePath), { recursive: true });
const dbDir = dirname(databasePath);
if (!process.env.DATABASE_PATH && process.platform !== "win32" && !process.env.VERCEL && dbDir !== "/tmp") {
  chmodSync(dbDir, 0o700);
}


const globalDatabase = globalThis as typeof globalThis & { prismaDatabase?: DatabaseSync };

export const db = globalDatabase.prismaDatabase ?? new DatabaseSync(databasePath);
globalDatabase.prismaDatabase = db;

export function withTransaction<T>(callback: () => T): T {
  db.exec("BEGIN IMMEDIATE");
  try {
    const result = callback();
    db.exec("COMMIT");
    return result;
  } catch (error) {
    db.exec("ROLLBACK");
    throw error;
  }
}

db.exec("PRAGMA journal_mode = WAL; PRAGMA foreign_keys = ON; PRAGMA busy_timeout = 5000; PRAGMA secure_delete = ON;");
db.exec(`
  CREATE TABLE IF NOT EXISTS users (
    id TEXT PRIMARY KEY,
    username TEXT NOT NULL UNIQUE COLLATE NOCASE,
    name TEXT NOT NULL,
    role TEXT NOT NULL CHECK (role IN ('ADMIN', 'PEMBINA', 'KETUA', 'WAKIL', 'ANGGOTA', 'PESERTA')),
    password_salt TEXT NOT NULL,
    password_hash TEXT NOT NULL,
    active INTEGER NOT NULL DEFAULT 1 CHECK (active IN (0, 1)),
    failed_attempts INTEGER NOT NULL DEFAULT 0,
    locked_until INTEGER NOT NULL DEFAULT 0,
    created_at INTEGER NOT NULL
  ) STRICT;

  CREATE TABLE IF NOT EXISTS sessions (
    token_hash TEXT PRIMARY KEY,
    user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    expires_at INTEGER NOT NULL,
    created_at INTEGER NOT NULL
  ) STRICT;

  CREATE TABLE IF NOT EXISTS app_state (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    version INTEGER NOT NULL,
    data_json TEXT NOT NULL,
    updated_by TEXT NOT NULL,
    updated_at INTEGER NOT NULL
  ) STRICT;

  CREATE TABLE IF NOT EXISTS public_suggestions (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    message TEXT NOT NULL,
    created_at INTEGER NOT NULL
  ) STRICT;

  CREATE TABLE IF NOT EXISTS public_suggestion_limits (
    source_hash TEXT PRIMARY KEY,
    window_started INTEGER NOT NULL,
    request_count INTEGER NOT NULL
  ) STRICT;

  CREATE TABLE IF NOT EXISTS public_applicants (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    email TEXT NOT NULL COLLATE NOCASE,
    phone TEXT NOT NULL,
    address TEXT NOT NULL,
    activity TEXT NOT NULL,
    semester TEXT NOT NULL DEFAULT '',
    major TEXT NOT NULL DEFAULT '',
    division TEXT NOT NULL,
    interest_role TEXT NOT NULL,
    experience TEXT NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('MENUNGGU_REVIEW', 'DITERIMA', 'DITOLAK')),
    submitted_at INTEGER NOT NULL,
    reviewed_by TEXT NOT NULL DEFAULT '',
    review_note TEXT NOT NULL DEFAULT ''
  ) STRICT;

  CREATE TABLE IF NOT EXISTS public_applicant_limits (
    source_hash TEXT PRIMARY KEY,
    window_started INTEGER NOT NULL,
    request_count INTEGER NOT NULL
  ) STRICT;

  CREATE TABLE IF NOT EXISTS app_migrations (
    id TEXT PRIMARY KEY,
    applied_at INTEGER NOT NULL
  ) STRICT;

  CREATE TABLE IF NOT EXISTS member_profiles (
    member_id TEXT PRIMARY KEY,
    full_name TEXT NOT NULL,
    phone TEXT NOT NULL,
    address TEXT NOT NULL,
    status TEXT NOT NULL,
    selfie BLOB,
    selfie_mime TEXT CHECK (selfie_mime IS NULL OR selfie_mime = 'image/jpeg'),
    updated_by TEXT NOT NULL,
    updated_at INTEGER NOT NULL
  ) STRICT;

  CREATE INDEX IF NOT EXISTS sessions_expiry_idx ON sessions(expires_at);
  CREATE INDEX IF NOT EXISTS suggestions_created_idx ON public_suggestions(created_at DESC);
  CREATE UNIQUE INDEX IF NOT EXISTS public_applicants_pending_email_idx ON public_applicants(email COLLATE NOCASE) WHERE status = 'MENUNGGU_REVIEW';
  CREATE INDEX IF NOT EXISTS public_applicants_status_idx ON public_applicants(status, submitted_at DESC);
`);

const userColumns = db.prepare("PRAGMA table_info(users)").all() as Array<{ name: string }>;
if (!userColumns.some((column) => column.name === "position")) {
  db.exec("ALTER TABLE users ADD COLUMN position TEXT NOT NULL DEFAULT 'ANGGOTA'");
}
if (!userColumns.some((column) => column.name === "division")) {
  db.exec("ALTER TABLE users ADD COLUMN division TEXT NOT NULL DEFAULT ''");
}

const legacyState = db.prepare("SELECT version, data_json FROM app_state WHERE id = 1").get() as { version: number; data_json: string } | undefined;
if (legacyState) {
  try {
    const parsed = JSON.parse(legacyState.data_json) as Record<string, unknown>;
    const members = Array.isArray(parsed.members) ? parsed.members : [];
    const applicants = Array.isArray(parsed.applicants) ? parsed.applicants : [];
    const insertProfile = db.prepare(`
      INSERT OR IGNORE INTO member_profiles (member_id, full_name, phone, address, status, updated_by, updated_at)
      VALUES (?, ?, ?, ?, ?, 'migration', ?)
    `);
    const insertApplicant = db.prepare(`
      INSERT OR IGNORE INTO public_applicants
        (id, name, email, phone, address, activity, semester, major, division, interest_role, experience, status, submitted_at, reviewed_by, review_note)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, '', '')
    `);
    let legacyPiiFound = false;
    const scrubbedMembers = members.map((value) => {
      if (!value || typeof value !== "object" || Array.isArray(value)) return value;
      const member = value as Record<string, unknown>;
      const id = typeof member.id === "string" ? member.id : "";
      const fullName = typeof member.name === "string" ? member.name.slice(0, 120) : "Anggota";
      const phone = typeof member.phone === "string" ? member.phone : typeof member.wa === "string" ? member.wa : "";
      const address = typeof member.address === "string" ? member.address : "";
      if (id && (phone || address)) insertProfile.run(id, fullName, phone.slice(0, 24), address.slice(0, 300), "", Date.now());
      const safe = { ...member };
      ["email", "phone", "wa", "address", "selfie", "selfieDataUrl", "fullName"].forEach((key) => {
        if (key in safe) legacyPiiFound = true;
        delete safe[key];
      });
      return safe;
    });
    if (applicants.length) {
      const divisions = parsed.settings && typeof parsed.settings === "object" && Array.isArray((parsed.settings as { divisions?: unknown }).divisions)
        ? (parsed.settings as { divisions: string[] }).divisions
        : [];
      applicants.forEach((value) => {
        if (!value || typeof value !== "object" || Array.isArray(value)) return;
        const applicant = value as Record<string, unknown>;
        const name = typeof applicant.name === "string" ? applicant.name.trim().replace(/[<>\u0000-\u001f\u007f]/g, "").slice(0, 100) : "";
        const email = typeof applicant.email === "string" ? applicant.email.trim().toLowerCase().slice(0, 120) : "";
        if (!name || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) return;
        const activityText = typeof applicant.activity === "string" ? applicant.activity : "Umum";
        const activity = /kuliah/i.test(activityText) ? "Kuliah" : /sekolah/i.test(activityText) ? "Sekolah" : /kerja|pekerja/i.test(activityText) ? "Pekerja" : "Umum";
        const semester = activity === "Kuliah" ? activityText.match(/semester\s*(\d{1,2})/i)?.[1] || "" : "";
        const major = activity === "Kuliah" ? activityText.replace(/.*semester\s*\d{1,2}\s*/i, "").replace(/[<>\u0000-\u001f\u007f]/g, "").slice(0, 100) : "";
        const division = divisions.find((item) => typeof item === "string" && typeof applicant.interest === "string" && applicant.interest.toLowerCase().includes(item.toLowerCase())) || divisions[0] || "Umum";
        const interest = typeof applicant.interest === "string" ? applicant.interest : "";
        const interestRole = /desain|media|canva/i.test(interest) ? "Desain & Media" : /sekretaris/i.test(interest) ? "Sekretaris" : /bendahara/i.test(interest) ? "Bendahara" : "Pengurus Bidang";
        const oldStatus = applicant.status === "DITERIMA" || applicant.status === "DITOLAK" ? applicant.status : "MENUNGGU_REVIEW";
        const rawDate = typeof applicant.submittedAt === "string" ? Date.parse(applicant.submittedAt) : Number.NaN;
        const createdAt = Number.isFinite(rawDate) ? rawDate : Date.now();
        const phone = typeof applicant.phone === "string" ? applicant.phone : typeof applicant.wa === "string" ? applicant.wa : "";
        const address = typeof applicant.address === "string" ? applicant.address : "";
        const experience = typeof applicant.experience === "string" ? applicant.experience.replace(/[<>\u0000-\u001f\u007f]/g, "").slice(0, 1200) : "Belum ada pengalaman yang dicatat.";
        insertApplicant.run(`APP-${randomUUID()}`, name, email, phone.slice(0, 24), address.slice(0, 300), activity, semester, major, division, interestRole, experience, oldStatus, createdAt);
      });
      parsed.applicants = [];
      legacyPiiFound = true;
    }
    if (legacyPiiFound) {
      parsed.members = scrubbedMembers;
      db.prepare("UPDATE app_state SET data_json = ?, version = version + 1, updated_at = ? WHERE id = 1")
        .run(JSON.stringify(parsed), Date.now());
    }
  } catch {
    // Let the normal state reader report corrupted state without exposing legacy PII.
  }
}

const registrationMigration = db.prepare("SELECT id FROM app_migrations WHERE id = 'public-registration-enabled-v1'").get();
if (!registrationMigration) {
  const row = db.prepare("SELECT version, data_json FROM app_state WHERE id = 1").get() as { version: number; data_json: string } | undefined;
  if (row) {
    try {
      const state = JSON.parse(row.data_json) as Record<string, unknown> & { settings?: Record<string, unknown> };
      state.settings = { ...(state.settings || {}), registrationMode: "OPEN_PUBLIC" };
      db.prepare("UPDATE app_state SET version = version + 1, data_json = ?, updated_by = 'registration-migration', updated_at = ? WHERE id = 1 AND version = ?")
        .run(JSON.stringify(state), Date.now(), row.version);
    } catch {
      // Keep the normal state reader responsible for reporting malformed state.
    }
  }
  db.prepare("INSERT OR IGNORE INTO app_migrations (id, applied_at) VALUES ('public-registration-enabled-v1', ?)").run(Date.now());
}

for (const file of [databasePath, `${databasePath}-wal`, `${databasePath}-shm`]) {
  if (existsSync(/* turbopackIgnore: true */ file) && process.platform !== "win32") {
    try {
      chmodSync(file, 0o600);
    } catch {
      // Abaikan jika filesystem tidak mengizinkan chmod
    }
  }
}

