import assert from "node:assert/strict";
import { registerHooks } from "node:module";
import { test } from "node:test";

// scrub.ts imports ../security/secrets the bundler way (no extension); let node
// find the .ts file, so the scrub reuses redactSecrets instead of a copy.
registerHooks({
  resolve(spec, ctx, next) {
    try {
      return next(spec, ctx);
    } catch (e) {
      if (spec.startsWith(".")) return next(`${spec}.ts`, ctx);
      throw e;
    }
  },
});

const {
  SCRUB_MAX_LEN,
  SENTRY_SESSION_CAP,
  baseSentryOptions,
  createBeforeSend,
  isEuDsn,
  resolveSentryDsn,
  scrubBreadcrumb,
  scrubEvent,
  scrubText,
  scrubUrl,
  sentryUser,
  setScrubTerms,
} = await import("./scrub.ts");

// Fixtures only: shaped like real values, none of them real.
const UUID = "3f1c2a9e-7b4d-4e21-9c3a-1d2e3f4a5b6c";
const JWT = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjMifQ.c2lnbmF0dXJl";

// ── One test per scrubbed field ──────────────────────────────────────
test("email is masked", () => {
  assert.equal(scrubText("invite failed for jane.citizen+test@example.com.au"), "invite failed for [email]");
});

test("phone is masked (04, +61 and landline shapes)", () => {
  for (const p of ["0412 345 678", "0412345678", "+61 412 345 678", "+61412345678", "02 4321 8765"]) {
    const out = scrubText(`call ${p} now`);
    assert.ok(!/\d{3}/.test(out), `${p} -> ${out}`);
  }
});

test("TFN is masked", () => {
  for (const t of ["123 456 782", "123-456-782", "123456782"]) {
    assert.ok(!/\d/.test(scrubText(`tfn ${t}`)), t);
  }
});

test("BSB and bank account numbers are masked", () => {
  const out = scrubText("bsb 062-000 account 12345678 and 1234567890");
  assert.ok(!/\d/.test(out), out);
});

test("JWTs and Bearer tokens are masked", () => {
  assert.ok(!scrubText(`token ${JWT}`).includes("eyJ"));
  const bearer = scrubText("Authorization: Bearer abc.def-ghi_123");
  assert.ok(!bearer.includes("abc.def"), bearer);
});

test("Supabase keys are masked", () => {
  assert.ok(!scrubText("key sb_secret_AbCdEfGhIjKlMnOp_123").includes("AbCdEf"));
});

test("4 to 8 digit codes are masked", () => {
  for (const c of ["4821", "123456", "12345678"]) {
    assert.ok(!scrubText(`your code ${c}`).includes(c), c);
    assert.ok(!scrubText(`ref ${c} failed`).includes(c), c);
  }
});

test("PINs are masked, with or without a separator", () => {
  for (const s of ["pin 1234", "PIN: 98", "pin=4821", "passcode 000111"]) {
    assert.ok(!/\d/.test(scrubText(s)), s);
  }
});

test("Postgres value echoes are masked", () => {
  const dup = scrubText('duplicate key value violates unique constraint "x" Key (email)=(jane@example.com) already exists.');
  assert.ok(dup.includes("Key (email)=([redacted])"), dup);
  assert.ok(!dup.includes("jane"));
  const row = scrubText("new row violates check constraint. Failing row contains (Jane, Citizen, Little Cha Pty Ltd, null).");
  assert.ok(!row.includes("Jane") && !row.includes("Little Cha"), row);
  const det = scrubText('{"code":"23505","details":"Key (phone)=(0412345678) exists","hint":"Jane Citizen"}');
  assert.ok(!det.includes("Jane") && !det.includes("0412"), det);
});

test("names and org name are masked once set, and not after sign out", () => {
  setScrubTerms(["Jane Citizen", "Jane", "Citizen", "Little Cha Pty Ltd", "Jo", null]);
  const out = scrubText("Jane Citizen at Little Cha Pty Ltd, Jane said Jo");
  assert.ok(!out.includes("Jane") && !out.includes("Citizen") && !out.includes("Little Cha"), out);
  assert.ok(out.includes("Jo"), "2 letter terms are ignored");
  setScrubTerms([]);
  assert.equal(scrubText("Jane"), "Jane");
});

test("uuids become :id in text", () => {
  assert.equal(scrubText(`row ${UUID} gone`), "row :id gone");
});

test("text is cut to 200 characters", () => {
  assert.equal(scrubText("x".repeat(500)).length, SCRUB_MAX_LEN);
  assert.equal(scrubText(null), "");
});

test("URLs lose query and hash; uuid and numeric segments become :id", () => {
  assert.equal(
    scrubUrl(`https://example.com/admin/staff/${UUID}/pay/42?email=a@b.c&token=x#tfn`),
    "https://example.com/admin/staff/:id/pay/:id",
  );
  assert.equal(scrubUrl(`/count/${UUID}?loc=1`), "/count/:id");
  assert.equal(scrubUrl("app:///index.bundle"), "app:///index.bundle");
});

// ── Event allowlist ─────────────────────────────────────────────────────────
function dirtyEvent(over = {}) {
  return {
    event_id: "e1",
    platform: "javascript",
    release: "flow@1.0.3+44",
    environment: "beta",
    level: "error",
    server_name: "ip-10-0-0-1",
    message: "failed for jane@example.com",
    exception: {
      values: [
        {
          type: "TypeError",
          value: "Cannot read x of Little Cha 0412 345 678",
          mechanism: { type: "onerror", handled: false, data: { secret: 1 } },
          stacktrace: {
            frames: [{ filename: `https://example.com/s/${UUID}.js?t=1`, function: "save", lineno: 10, colno: 2, in_app: true, vars: { pin: "1234" } }],
          },
        },
      ],
    },
    request: { url: "https://example.com/x?y=1", data: { pin: "1234" }, cookies: { sb: JWT }, headers: { authorization: `Bearer ${JWT}` } },
    extra: { email: "jane@example.com" },
    contexts: { device: { device_unique_identifier: "ABC" }, app: { device_app_hash: "h" } },
    user: { id: UUID, email: "jane@example.com", username: "jane", ip_address: "1.2.3.4" },
    tags: { screen: `/count/${UUID}`, org: "Little Cha" },
    breadcrumbs: [
      { category: "console", message: "jane@example.com" },
      { category: "navigation", message: "to /staff", data: { from: "/a", to: "/staff?id=1", params: { pin: "1" } } },
    ],
    ...over,
  };
}

test("scrubEvent keeps only the allowlisted fields", () => {
  setScrubTerms(["Little Cha"]);
  const out = scrubEvent(dirtyEvent());
  setScrubTerms([]);
  assert.deepEqual(Object.keys(out).sort(), ["breadcrumbs", "environment", "event_id", "exception", "level", "message", "platform", "release", "tags", "user"].sort());
  const s = JSON.stringify(out);
  for (const leak of ["jane", "Jane", "0412", "1234", JWT, "ip-10", "ABC", "1.2.3.4", "Little Cha", "?t=1", "vars"]) {
    assert.ok(!s.includes(leak), `leaked ${leak}: ${s}`);
  }
  assert.equal(out.release, "flow@1.0.3+44");
  assert.equal(out.exception.values[0].type, "TypeError");
  assert.equal(out.exception.values[0].stacktrace.frames[0].function, "save");
  assert.equal(out.exception.values[0].stacktrace.frames[0].lineno, 10);
  assert.equal(out.tags.screen, "/count/:id");
});

test("user is the uuid only; a non uuid id is dropped", () => {
  assert.deepEqual(scrubEvent(dirtyEvent()).user, { id: UUID });
  assert.equal(scrubEvent(dirtyEvent({ user: { id: "jane@example.com" } })).user, undefined);
  assert.deepEqual(sentryUser(UUID), { id: UUID });
  assert.equal(sentryUser("jane"), null);
  assert.equal(sentryUser(null), null);
});

test("breadcrumbs keep names only: no data, console dropped", () => {
  assert.equal(scrubBreadcrumb({ category: "console", message: "x" }), null);
  assert.deepEqual(scrubBreadcrumb({ category: "fetch", type: "http", data: { url: "https://x/y?token=1", body: "pin=1" } }), { category: "fetch", type: "http" });
  assert.deepEqual(scrubBreadcrumb({ category: "ui.click", message: "Save jane@example.com" }), { category: "ui.click", message: "Save [email]" });
});

// ── Cap and dedupe ──────────────────────────────────────────────────────────
test("beforeSend dedupes repeats and caps at 20 a session", () => {
  const send = createBeforeSend();
  assert.ok(send(dirtyEvent()));
  assert.equal(send(dirtyEvent()), null, "repeat dropped");
  let sent = 1;
  for (let i = 0; i < 40; i++) {
    if (send(dirtyEvent({ message: `m${i}`, exception: { values: [{ type: "E", value: `v ${"x".repeat(i)}` }] } }))) sent++;
  }
  assert.equal(sent, SENTRY_SESSION_CAP);
});

// ── EU region and no-op without a DSN ───────────────────────────────────────
test("DSN must be on *.de.sentry.io; any other host is refused", () => {
  const eu = "https://abc123@o450000.ingest.de.sentry.io/4500000";
  assert.equal(isEuDsn(eu), true);
  assert.equal(resolveSentryDsn(` ${eu} `), eu);
  for (const bad of [
    "https://abc@o1.ingest.sentry.io/1",
    "https://abc@o1.ingest.us.sentry.io/1",
    "https://abc@de.sentry.io.evil.com/1",
    "https://abc@evil.com/de.sentry.io",
    "not a url",
  ]) {
    assert.equal(isEuDsn(bad), false, bad);
    assert.equal(resolveSentryDsn(bad), undefined, bad);
  }
});

test("no DSN means no Sentry", () => {
  for (const v of [undefined, null, "", "   "]) assert.equal(resolveSentryDsn(v), undefined);
});

test("a non string DSN never throws and means no Sentry ({})", () => {
  for (const v of [{}, 123, [], true, { trim: 1 }]) assert.equal(resolveSentryDsn(v), undefined);
});

test("base options turn off PII, tracing, profiling and replay", () => {
  const o = baseSentryOptions();
  assert.equal(o.sendDefaultPii, false);
  assert.equal(o.tracesSampleRate, 0);
  assert.equal(o.profilesSampleRate, 0);
  assert.equal(o.replaysSessionSampleRate, 0);
  assert.equal(o.replaysOnErrorSampleRate, 0);
});
