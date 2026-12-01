// Secret hygiene for server code. SERVER ONLY.
//
// Why: a key pasted into an env var with a newline in the middle makes fetch
// throw `Headers.append: "<full key>" is an invalid header value.`, and a route
// that echoes that error leaks the whole key into its response and logs.
//
// Three defences, one module:
//   cleanKey      every Supabase key read strips ALL whitespace (keys never
//                 contain any), so the header can't be invalid in the first place.
//   redactSecrets masks key material in any text; installLogRedaction applies it
//                 to console.* once per process (instrumentation.ts, the choke point).
//   publicError   the only error body a route returns: a stable code plus a ref id
//                 that is also in the (redacted) log line, never raw error text.
//
// Self-contained and Web-API only (no Node types): runs in the Node and Edge runtimes.

/** A Supabase key from env with every whitespace character removed; undefined when blank. */
export function cleanKey(raw: string | null | undefined): string | undefined {
  const key = raw?.replace(/\s+/g, "");
  return key ? key : undefined;
}

const MASK = "[redacted]";
// Env names whose values are secrets. NEXT_PUBLIC_* values are public by design,
// but the anon/publishable key is still masked by the pattern below.
const SECRET_ENV_NAME = /(SECRET|KEY|TOKEN|PASSWORD|PASS|DSN|PRIVATE)/i;
// Below this length a value is too likely to collide with ordinary words.
const MIN_SECRET_LEN = 12;

const PATTERNS: [RegExp, string][] = [
  // sb_secret_… / sb_publishable_…: keep the prefix (tells a reader which kind), drop the
  // rest, including a tail wrapped onto the next line (a key pasted with a line break).
  [/\b(sb_(?:secret|publishable)_)[A-Za-z0-9_\-]+(?:\r?\n[A-Za-z0-9_\-]+)*/g, `$1${MASK}`],
  // JWTs (legacy anon/service_role keys, access tokens): eyJ header segment then two more.
  [/\beyJ[A-Za-z0-9_\-]*\.[A-Za-z0-9_\-]+\.[A-Za-z0-9_\-]*/g, MASK],
  // Authorization headers, whatever the token shape.
  [/\b(Bearer\s+)[^\s"',;]+/gi, `$1${MASK}`],
];

function envSecrets(): string[] {
  const env = (globalThis as { process?: { env?: Record<string, string | undefined> } }).process?.env ?? {};
  const out = new Set<string>();
  for (const [name, value] of Object.entries(env)) {
    if (!value || !SECRET_ENV_NAME.test(name)) continue;
    // The raw value, the value with whitespace stripped, and each whitespace-split
    // fragment: a key with a newline inside can show up in text in any of those forms.
    for (const v of [value, value.replace(/\s+/g, ""), ...value.split(/\s+/)]) {
      if (v.length >= MIN_SECRET_LEN) out.add(v);
    }
  }
  // Longest first so a whole value is masked before one of its fragments.
  return [...out].sort((a, b) => b.length - a.length);
}

/** `text` with Supabase keys, JWTs, Bearer tokens and every configured secret env value masked. */
export function redactSecrets(text: string, extraSecrets: readonly string[] = []): string {
  let out = text;
  for (const secret of [...extraSecrets, ...envSecrets()]) {
    if (secret) out = out.split(secret).join(MASK);
  }
  for (const [re, sub] of PATTERNS) out = out.replace(re, sub);
  return out;
}

function redactArg(arg: unknown): unknown {
  if (typeof arg === "string") return redactSecrets(arg);
  if (arg instanceof Error) return redactSecrets(arg.stack ?? `${arg.name}: ${arg.message}`);
  if (arg && typeof arg === "object") {
    try {
      const json = JSON.stringify(arg);
      const clean = redactSecrets(json);
      return clean === json ? arg : clean;
    } catch {
      return arg;
    }
  }
  return arg;
}

const INSTALLED = Symbol.for("ekoni.logRedaction");
type ConsoleMethod = "log" | "info" | "warn" | "error" | "debug";

/**
 * Routes every console.log/info/warn/error/debug through redactSecrets, once per
 * process. Call from each Next app's instrumentation.ts `register()`; covers our
 * own log lines and Next's own unhandled-error logging alike.
 */
export function installLogRedaction(target: Console = console): void {
  const flagged = target as Console & { [INSTALLED]?: boolean };
  if (flagged[INSTALLED]) return;
  flagged[INSTALLED] = true;
  for (const method of ["log", "info", "warn", "error", "debug"] as ConsoleMethod[]) {
    const original = target[method].bind(target);
    target[method] = (...args: unknown[]) => original(...args.map(redactArg));
  }
}

/** A short id that ties a response to its log line. */
export function errorRef(): string {
  return crypto.randomUUID().slice(0, 8);
}

export interface PublicError {
  error: string;
  ref: string;
}

/**
 * The response body for a failed request: `{ error: code, ref }`. Logs the real
 * error (redacted) under `[scope] ref=<ref>` so an operator can find it; the
 * caller sees the stable code and the ref, never the error's text.
 */
export function publicError(scope: string, code: string, err?: unknown): PublicError {
  const ref = errorRef();
  const detail = err instanceof Error ? (err.stack ?? err.message) : err === undefined ? "" : String(err);
  console.error(redactSecrets(`[${scope}] ${code} ref=${ref}${detail ? ` ${detail}` : ""}`));
  return { error: code, ref };
}
