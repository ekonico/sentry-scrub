import assert from "node:assert/strict";
import { test } from "node:test";
import { cleanKey, installLogRedaction, publicError, redactSecrets } from "./secrets.ts";

// Fixture only: shaped like a real key, not one.
const KEY = "sb_secret_AbCdEfGhIjKlMnOpQrStUv_0123456789";
const WRAPPED = `${KEY.slice(0, 20)}\n${KEY.slice(20)}`;

test("a key with an internal newline, tab or spaces reads back whole", () => {
  assert.equal(cleanKey(WRAPPED), KEY);
  assert.equal(cleanKey(` ${KEY.slice(0, 5)}\t${KEY.slice(5)} \r\n`), KEY);
  assert.equal(cleanKey("  \n "), undefined);
  assert.equal(cleanKey(undefined), undefined);
  // The cleaned key is a valid header value: the invalid header throw can't happen.
  assert.doesNotThrow(() => new Headers({ apikey: cleanKey(WRAPPED) }));
  assert.throws(() => new Headers({ apikey: WRAPPED }));
});

test("Supabase keys, JWTs and Bearer tokens are masked", () => {
  const jwt = "eyJhbGciOiJIUzI1NiJ9.eyJyb2xlIjoic2VydmljZV9yb2xlIn0.c2lnbmF0dXJlLWJ5dGVz";
  const text =
    `Headers.append: "${KEY}" is an invalid header value. ` +
    `anon=sb_publishable_ZZZyyyXXX123 jwt=${jwt} Authorization: Bearer abc.def-123`;
  const out = redactSecrets(text);
  assert.ok(!out.includes(KEY.slice("sb_secret_".length)));
  assert.ok(out.includes("sb_secret_[redacted]"));
  assert.ok(out.includes("sb_publishable_[redacted]"));
  assert.ok(!out.includes("ZZZyyyXXX123"));
  assert.ok(!out.includes(jwt));
  assert.ok(!out.includes("abc.def-123"));
  assert.ok(out.includes("is an invalid header value"));
});

test("a configured secret env value is masked, whole or split by its newline", () => {
  const name = "TEST_ONLY_WEBHOOK_SECRET";
  const secret = "whsec_plain-shape-with-no-prefix-pattern";
  process.env[name] = `${secret.slice(0, 15)}\n${secret.slice(15)}`;
  try {
    assert.equal(redactSecrets(`got ${secret}`), "got [redacted]");
    assert.ok(!redactSecrets(`got ${process.env[name]}`).includes(secret.slice(15)));
  } finally {
    delete process.env[name];
  }
});

function captureConsole() {
  const lines = [];
  const fake = { log() {}, info() {}, warn() {}, debug() {}, error: (...a) => lines.push(a) };
  installLogRedaction(fake);
  return { fake, lines };
}

test("a wrapped key in env and the error echoes it", () => {
  const prev = process.env.SUPABASE_SERVICE_ROLE_KEY;
  process.env.SUPABASE_SERVICE_ROLE_KEY = `  ${WRAPPED}\n`;
  try {
    const out = redactSecrets(`TypeError: Headers.append: "${process.env.SUPABASE_SERVICE_ROLE_KEY}" is an invalid header value.`);
    assert.ok(!out.includes(KEY.slice(10, 20)));
    assert.ok(!out.includes(KEY.slice(20)));
  } finally {
    if (prev === undefined) delete process.env.SUPABASE_SERVICE_ROLE_KEY;
    else process.env.SUPABASE_SERVICE_ROLE_KEY = prev;
  }
});

test("installed log redaction masks strings, Errors and objects", () => {
  const { fake, lines } = captureConsole();
  fake.error("[sync]", new TypeError(`Headers.append: "${WRAPPED}" is an invalid header value.`), {
    key: KEY,
  });
  const logged = JSON.stringify(lines);
  assert.ok(!logged.includes(KEY.slice(10, 20)));
  assert.ok(!logged.includes(KEY.slice(20)));
  assert.ok(logged.includes("invalid header value"));
  installLogRedaction(fake); // idempotent: no double wrap
  fake.error("x");
  assert.equal(lines.at(-1)[0], "x");
});

test("publicError returns a stable code and ref, logs the redacted detail under that ref", () => {
  const original = console.error;
  const lines = [];
  console.error = (...a) => lines.push(a.join(" "));
  try {
    const body = publicError("sync", "sync_unavailable", new Error(`bad header "${KEY}"`));
    assert.deepEqual(Object.keys(body).sort(), ["error", "ref"]);
    assert.equal(body.error, "sync_unavailable");
    assert.match(body.ref, /^[0-9a-f]{8}$/);
    assert.ok(!JSON.stringify(body).includes("sb_secret"));
    assert.equal(lines.length, 1);
    assert.ok(lines[0].includes(`ref=${body.ref}`));
    assert.ok(!lines[0].includes(KEY.slice(10)));
  } finally {
    console.error = original;
  }
});
