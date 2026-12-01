// One PII scrub for every Sentry client (web, React Native, edge functions)
// and for any client error report path that skips the SDK.
//
// Allowlist, not a denylist: scrubEvent BUILDS a new event from the few fields
// we keep (scrubbed message, exception type/value, stack frames, release,
// environment, platform, screen tag, uuid user, scrubbed breadcrumbs). Anything
// else Sentry or an integration attaches (request.data, cookies, headers,
// extra, contexts with device ids, server_name, user email/username/ip) is
// never copied, so a new SDK field can't leak by default.
//
// No Sentry import: plain shapes, so the SDK stays an app dependency and this
// file runs under node --test.

import { redactSecrets } from "../security/secrets";

/** Max length of any message, exception value or breadcrumb message we send. */
export const SCRUB_MAX_LEN = 200;
/** Events sent per app session (process); repeats beyond the first are dropped too. */
export const SENTRY_SESSION_CAP = 20;

const UUID = /[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}/gi;
const UUID_ONLY = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

// Order matters: whole structures (Postgres echoes, JWTs) before the digit runs
// inside them, longer digit shapes before the 4 to 8 digit code rule.
const TEXT_RULES: [RegExp, string][] = [
  // Postgres echoes the offending values back: `Key (email)=(a@b.c) already exists.`
  [/Key \(([^)]*)\)=\([^)]*\)/g, "Key ($1)=([redacted])"],
  // `Failing row contains (uuid, Jane, 0412 345 678, ...)`.
  [/Failing row contains \([^)]*\)?/gi, "Failing row contains ([redacted])"],
  // PostgREST `details` / `hint` text repeats the same values.
  [/\b(details?|hint)(["']?\s*[:=]\s*)("[^"]*"|'[^']*'|[^,}\n]*)/gi, "$1$2[redacted]"],
  [/[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}/gi, "[email]"],
  // PIN / passcode / OTP with its value, whatever the digit count.
  [/\b(pin|passcode|otp|code)(\s*[:=#]?\s*)\d+/gi, "$1$2[redacted]"],
  // Phone: AU mobile/landline and +61, with spaces, dashes or dots.
  [/(?:\+?61[\s.-]?|\b0)[2-478](?:[\s.-]?\d){8}\b/g, "[phone]"],
  // TFN: 9 digits, often 3 3 3.
  [/\b\d{3}[\s-]?\d{3}[\s-]?\d{3}\b/g, "[number]"],
  // BSB (6 digits as 3-3) then bank account (6 to 10 digits).
  [/\b\d{3}-\d{3}\b/g, "[number]"],
  [/\b\d{9,}\b/g, "[number]"],
  // One time codes, PINs, short account numbers: any bare 4 to 8 digit run.
  [/\b\d{4,8}\b/g, "[number]"],
];

let knownTerms: string[] = [];

/**
 * Words to mask wherever they appear: the signed in person's first, last and
 * full name and the org (business) name. Call on sign in, `[]` on sign out.
 * Terms under 3 characters are ignored (they would mask ordinary words).
 */
export function setScrubTerms(terms: ReadonlyArray<string | null | undefined>): void {
  knownTerms = [...new Set(terms.map((t) => t?.trim() ?? "").filter((t) => t.length >= 3))].sort(
    (a, b) => b.length - a.length, // full name before its first name
  );
}

/**
 * `text` with emails, phones, TFNs, BSB and account numbers, JWTs, Bearer
 * tokens, 4 to 8 digit codes, PINs and Postgres value echoes masked, then
 * cut to `max` characters. Uuids are kept as `:id` so a reader can still see
 * that an id was there.
 */
export function scrubText(text: string | null | undefined, max = SCRUB_MAX_LEN): string {
  if (!text) return "";
  // Keys, JWTs, Bearer tokens (and configured secret env values on a server),
  // plus the signed in person's names and org name, which no pattern can know.
  let out = redactSecrets(String(text), knownTerms);
  out = out.replace(UUID, ":id");
  for (const [re, sub] of TEXT_RULES) out = out.replace(re, sub);
  return out.length > max ? out.slice(0, max) : out;
}

/** A URL or path with no query or hash, and uuid or numeric segments as `:id`. */
export function scrubUrl(url: string | null | undefined): string {
  if (!url) return "";
  const noQuery = String(url).split(/[?#]/)[0];
  const m = /^([a-z][a-z0-9+.-]*:\/\/[^/]*)?(.*)$/i.exec(noQuery);
  const origin = m?.[1] ?? "";
  const path = (m?.[2] ?? "")
    .split("/")
    .map((seg) => (/^\d+$/.test(seg) ? ":id" : seg.replace(UUID, ":id")))
    .join("/");
  return origin + path;
}

/** True when the DSN points at Sentry's EU (Frankfurt) region, `*.de.sentry.io`. */
export function isEuDsn(dsn: string): boolean {
  try {
    const host = new URL(dsn).hostname.toLowerCase();
    return host === "de.sentry.io" || host.endsWith(".de.sentry.io");
  } catch {
    return false;
  }
}

/**
 * The DSN to init Sentry with, or undefined (Sentry stays off). Blank, unparsable
 * and non EU DSNs all return undefined: data only ever goes to the EU region.
 */
export function resolveSentryDsn(raw: unknown): string | undefined {
  // Not a string (an app manifest can carry {}): Sentry off, never throw.
  const dsn = typeof raw === "string" ? raw.trim() : "";
  if (!dsn) return undefined;
  return isEuDsn(dsn) ? dsn : undefined;
}

// ── Shapes (the slice of Sentry's Event / Breadcrumb we read) ───────────────
type Dict = Record<string, unknown>;
export interface ScrubFrame {
  filename?: string;
  abs_path?: string;
  module?: string;
  function?: string;
  lineno?: number;
  colno?: number;
  in_app?: boolean;
  platform?: string;
}
export interface ScrubBreadcrumb {
  type?: string;
  category?: string;
  level?: string;
  message?: string;
  timestamp?: number;
  data?: Dict;
}
export interface ScrubEvent {
  event_id?: string;
  timestamp?: number;
  level?: string;
  platform?: string;
  release?: string;
  dist?: string;
  environment?: string;
  message?: string | { message?: string; formatted?: string };
  logentry?: { message?: string; formatted?: string };
  transaction?: string;
  fingerprint?: string[];
  exception?: { values?: Array<{ type?: string; value?: string; mechanism?: { type?: string; handled?: boolean }; stacktrace?: { frames?: ScrubFrame[] } }> };
  tags?: Record<string, unknown>;
  user?: { id?: string | number } & Dict;
  breadcrumbs?: ScrubBreadcrumb[];
  sdk?: Dict;
  [key: string]: unknown;
}

function scrubFrame(f: ScrubFrame): ScrubFrame {
  const out: ScrubFrame = {};
  if (f.filename) out.filename = scrubUrl(f.filename);
  if (f.abs_path) out.abs_path = scrubUrl(f.abs_path);
  if (f.module) out.module = f.module;
  if (f.function) out.function = f.function;
  if (typeof f.lineno === "number") out.lineno = f.lineno;
  if (typeof f.colno === "number") out.colno = f.colno;
  if (typeof f.in_app === "boolean") out.in_app = f.in_app;
  if (f.platform) out.platform = f.platform;
  return out;
}

/** Breadcrumb categories never sent: console lines carry raw values. */
const DROP_BREADCRUMBS = new Set(["console"]);

/** A breadcrumb with its name only (category, type, scrubbed message); `data` always dropped. Null drops it. */
export function scrubBreadcrumb<B extends ScrubBreadcrumb>(b: B | null | undefined): B | null {
  if (!b) return null;
  if (b.category && DROP_BREADCRUMBS.has(b.category)) return null;
  const out: ScrubBreadcrumb = {};
  if (b.type) out.type = b.type;
  if (b.category) out.category = b.category;
  if (b.level) out.level = b.level;
  if (typeof b.timestamp === "number") out.timestamp = b.timestamp;
  if (b.message) out.message = scrubText(b.message);
  return out as B;
}

function messageOf(e: ScrubEvent): string | undefined {
  if (typeof e.message === "string") return e.message;
  return e.message?.formatted ?? e.message?.message ?? e.logentry?.formatted ?? e.logentry?.message;
}

/** The event rebuilt from the allowlist. Never throws. */
export function scrubEvent<E extends ScrubEvent>(e: E): E {
  const out: ScrubEvent = {};
  for (const k of ["event_id", "timestamp", "level", "platform", "release", "dist", "environment", "fingerprint", "sdk"] as const) {
    if (e[k] !== undefined) (out as Dict)[k] = e[k];
  }
  const msg = messageOf(e);
  if (msg) out.message = scrubText(msg);
  if (e.transaction) out.transaction = scrubUrl(e.transaction);
  if (e.exception?.values) {
    out.exception = {
      values: e.exception.values.map((v) => ({
        ...(v.type ? { type: v.type } : {}),
        ...(v.value ? { value: scrubText(v.value) } : {}),
        ...(v.mechanism ? { mechanism: { type: v.mechanism.type, handled: v.mechanism.handled } } : {}),
        ...(v.stacktrace?.frames ? { stacktrace: { frames: v.stacktrace.frames.map(scrubFrame) } } : {}),
      })),
    };
  }
  const tags: Record<string, string> = {};
  const screen = e.tags?.screen;
  if (typeof screen === "string" && screen) tags.screen = scrubUrl(screen);
  // Auth warning tags: which app, build and install, the grants, and the browser.
  for (const k of ["app", "version", "auth", "client", "grants", "user_agent"]) {
    const v = e.tags?.[k];
    if (typeof v === "string" && v) tags[k] = scrubText(v);
  }
  if (Object.keys(tags).length) out.tags = tags;
  const id = e.user?.id;
  if (typeof id === "string" && UUID_ONLY.test(id)) out.user = { id };
  if (e.breadcrumbs) {
    out.breadcrumbs = e.breadcrumbs.map((b) => scrubBreadcrumb(b)).filter((b): b is ScrubBreadcrumb => b !== null);
  }
  return out as E;
}

function eventKey(e: ScrubEvent): string {
  const ex = e.exception?.values?.[0];
  const frames = ex?.stacktrace?.frames;
  const top = frames?.[frames.length - 1];
  return [ex?.type, ex?.value ?? messageOf(e), top?.filename, top?.lineno].join("|");
}

/**
 * The beforeSend for every Sentry client: scrub, then drop repeats and
 * anything past `cap` events this session. One gate per init (per process).
 */
export function createBeforeSend(cap = SENTRY_SESSION_CAP): <E extends ScrubEvent>(event: E) => E | null {
  const seen = new Set<string>();
  let sent = 0;
  return (event) => {
    try {
      const clean = scrubEvent(event);
      const key = eventKey(clean);
      if (seen.has(key) || sent >= cap) return null;
      seen.add(key);
      sent += 1;
      return clean;
    } catch {
      return null;
    }
  };
}

/**
 * Options every client shares. Spread first, then add dsn, release and the
 * platform's own switches. Turns off everything that collects beyond an error.
 */
export function baseSentryOptions() {
  return {
    sendDefaultPii: false,
    tracesSampleRate: 0,
    profilesSampleRate: 0,
    replaysSessionSampleRate: 0,
    replaysOnErrorSampleRate: 0,
    maxBreadcrumbs: 30,
    beforeSend: createBeforeSend(),
    beforeBreadcrumb: scrubBreadcrumb,
  };
}

/** The Sentry user for a signed in person: the auth uuid and nothing else; null clears it. */
export function sentryUser(userId: string | null | undefined): { id: string } | null {
  return userId && UUID_ONLY.test(userId) ? { id: userId } : null;
}
