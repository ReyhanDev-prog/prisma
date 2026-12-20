import { db, withTransaction } from "@/lib/db";

export const MAX_STATE_BYTES = 3_500_000;
const ARRAY_KEYS = ["inviteLinks", "applicants", "members", "events", "kegiatan", "transactions", "budgetRequests", "checkedInKeys", "forums", "letters", "contacts", "suggestions", "auditLog"] as const;

export function isRecord(value: unknown): value is Record<string, unknown> {
  return !!value && typeof value === "object" && !Array.isArray(value);
}

function cleanStrings(value: unknown, depth = 0): unknown {
  if (depth > 12) return null;
  if (typeof value === "string") {
    if (value.startsWith("data:image/")) {
      return value.length <= 1_800_000 && /^data:image\/(png|jpeg|webp|svg\+xml);base64,[a-z0-9+/]+=*$/i.test(value) ? value : "";
    }
    return value.replace(/[<>\u0000-\u001f\u007f]/g, "").slice(0, 5000);
  }
  if (value === null || typeof value === "boolean" || typeof value === "number") return value;
  if (Array.isArray(value)) return value.slice(0, 1000).map((item) => cleanStrings(item, depth + 1));
  if (!isRecord(value)) return null;
  const clean: Record<string, unknown> = {};
  Object.entries(value).slice(0, 200).forEach(([key, item]) => {
    if (["__proto__", "prototype", "constructor"].includes(key)) return;
    if (["id", "token"].includes(key) && (typeof item !== "string" || !/^[A-Za-z0-9_-]{1,120}$/.test(item))) return;
    clean[key] = cleanStrings(item, depth + 1);
  });
  return clean;
}

export function validateAppState(input: unknown) {
  if (!isRecord(input)) return null;
  const clean = cleanStrings(input) as Record<string, unknown>;
  if (!isRecord(clean.ui) || !isRecord(clean.settings)) return null;
  for (const key of ARRAY_KEYS) if (!Array.isArray(clean[key])) clean[key] = [];
  if (!Array.isArray(clean.transactions) || clean.transactions.length > 1000) return null;
  const transactions = clean.transactions.filter((item) => isRecord(item) &&
    (item.type === "IN" || item.type === "OUT") && Number.isSafeInteger(item.amount) && Number(item.amount) > 0 && typeof item.desc === "string");
  if (transactions.length !== clean.transactions.length) return null;
  if (typeof clean.settings.customLogoDataUrl === "string" && clean.settings.customLogoDataUrl.length > 1_800_000) return null;
  const members = (clean.members as unknown[]).map((item) => {
    if (!isRecord(item)) return item;
    const safeMember = { ...item };
    ["email", "phone", "wa", "address", "selfie", "selfieDataUrl", "fullName"].forEach((key) => delete safeMember[key]);
    return safeMember;
  });
  return { ...clean, schemaVersion: 3, transactions, members, applicants: [] };
}

type StateRow = { version: number; data_json: string };

export function readStoredState() {
  const row = db.prepare("SELECT version, data_json FROM app_state WHERE id = 1").get() as StateRow | undefined;
  if (!row) return { version: 0, state: null };
  try {
    const state = JSON.parse(row.data_json) as Record<string, unknown>;
    state.suggestions = readPublicSuggestions();
    state.applicants = [];
    return { version: row.version, state };
  } catch {
    throw new Error("Penyimpanan data rusak. Pulihkan dari cadangan sebelum melanjutkan.");
  }
}

export function readPublicSuggestions() {
  return db.prepare("SELECT id, name, message, created_at AS createdAt FROM public_suggestions ORDER BY created_at DESC LIMIT 500").all()
    .map((row) => {
      const item = row as { id: string; name: string; message: string; createdAt: number };
      return {
        id: item.id,
        name: item.name,
        message: item.message,
        date: new Intl.DateTimeFormat("id-ID", { day: "2-digit", month: "short", year: "numeric" }).format(new Date(item.createdAt)),
      };
    });
}

const ROLE_STATE_KEYS: Record<string, string[] | null> = {
  ADMIN: null,
  KETUA: null,
  WAKIL: null,
  PEMBINA: ["events", "forums", "auditLog", "ui", "suggestions"],
  SEKRETARIS: ["events", "forums", "letters", "contacts", "checkedInKeys", "members", "auditLog", "ui", "suggestions", "kegiatan"],
  BENDAHARA: ["transactions", "budgetRequests", "members", "auditLog", "ui", "suggestions"],
  KOORDINATOR: ["events", "kegiatan", "forums", "checkedInKeys", "members", "auditLog", "ui", "suggestions"],
  KADER: ["ui"],
};

export function saveState(input: unknown, expectedVersion: number, userId: string, role: string, division = "") {
  const state = validateAppState(input);
  if (!state) return { error: "invalid" as const };
  const writableKeys = ROLE_STATE_KEYS[role];
  if (!ROLE_STATE_KEYS.hasOwnProperty(role)) return { error: "forbidden" as const };
  const payload = JSON.stringify({ ...state, suggestions: readPublicSuggestions() });
  if (Buffer.byteLength(payload, "utf8") > MAX_STATE_BYTES) return { error: "large" as const };

  const write = () => withTransaction(() => {
    const current = db.prepare("SELECT version, data_json FROM app_state WHERE id = 1").get() as (StateRow & { data_json: string }) | undefined;
    const version = current?.version ?? 0;
    if (version !== expectedVersion) return { error: "conflict" as const, version };
    if (!current && writableKeys !== null) return { error: "forbidden" as const };
    if (current && writableKeys !== null) {
      let previous: Record<string, unknown>;
      try {
        previous = JSON.parse(current.data_json) as Record<string, unknown>;
      } catch {
        throw new Error("Penyimpanan data rusak. Pulihkan dari cadangan sebelum melanjutkan.");
      }
      previous.suggestions = readPublicSuggestions();
      const next: Record<string, unknown> = { ...state, suggestions: readPublicSuggestions() };
      const blockedChange = [...new Set([...Object.keys(previous), ...Object.keys(next)])].some((key) => {
        if (writableKeys.includes(key)) {
          if (key === "kegiatan" && role === "KOORDINATOR") {
            if (!division) return JSON.stringify(next[key]) !== JSON.stringify(previous[key]);
            const outsideDivision = (items: unknown) => Array.isArray(items)
              ? items.filter((item) => !isRecord(item) || item.bidang !== division)
              : [];
            const nextActivities = Array.isArray(next.kegiatan) ? next.kegiatan : [];
            const invalidActivity = nextActivities.some((item) => isRecord(item) && item.bidang === division && typeof item.id !== "string");
            return invalidActivity ||
              JSON.stringify(outsideDivision(next.kegiatan)) !== JSON.stringify(outsideDivision(previous.kegiatan));
          }
          if (key !== "members") return false;
          const editableMemberFields = role === "BENDAHARA" ? ["dues"] : ["attendanceCount", "eventCount"];
          const withoutDues = (items: unknown) => Array.isArray(items) ? items.map((item) => {
            if (!isRecord(item)) return item;
            const member = { ...item };
            editableMemberFields.forEach((field) => delete member[field]);
            return member;
          }) : items;
          return JSON.stringify(withoutDues(next.members)) !== JSON.stringify(withoutDues(previous.members));
        }
        return JSON.stringify(next[key]) !== JSON.stringify(previous[key]);
      });
      if (blockedChange) return { error: "forbidden" as const };
    }
    const nextVersion = version + 1;
    if (current) {
      db.prepare("UPDATE app_state SET version = ?, data_json = ?, updated_by = ?, updated_at = ? WHERE id = 1 AND version = ?")
        .run(nextVersion, payload, userId, Date.now(), version);
    } else {
      db.prepare("INSERT INTO app_state (id, version, data_json, updated_by, updated_at) VALUES (1, ?, ?, ?, ?)")
        .run(nextVersion, payload, userId, Date.now());
    }
    return { version: nextVersion };
  });
  return write();
}

export function publicData() {
  const { state } = readStoredState();
  if (!state) return {
    transactions: [],
    events: [],
    settings: { registrationMode: "OPEN_PUBLIC", donorMaskMode: "HAMBA_ALLAH", divisions: [] },
  };
  const transactions = Array.isArray(state.transactions) ? state.transactions.filter(isRecord).map((item) => ({
    id: item.id,
    date: item.date,
    type: item.type,
    category: item.category,
    desc: item.desc,
    amount: item.amount,
    donorName: item.type === "IN" ? "Hamba Allah" : "",
    maskDonor: true,
    receiptDataUrl: null,
  })) : [];
  const events = Array.isArray(state.events) ? state.events.filter(isRecord).map((item) => ({
    id: item.id,
    title: item.title,
    division: item.division,
    date: item.date,
    time: item.time,
    location: item.location,
    status: item.status,
    description: item.description,
  })) : [];
  const settings = isRecord(state.settings) ? state.settings : {};
  return {
    transactions,
    events,
    settings: {
      customLogoDataUrl: settings.customLogoDataUrl,
      registrationMode: settings.registrationMode,
      divisions: Array.isArray(settings.divisions) ? settings.divisions.filter((item): item is string => typeof item === "string").slice(0, 20) : [],
      donorMaskMode: "HAMBA_ALLAH",
    },
  };
}
