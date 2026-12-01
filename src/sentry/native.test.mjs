import assert from "node:assert/strict";
import { registerHooks } from "node:module";
import { test } from "node:test";

// Same extensionless-import resolve as scrub.test.mjs.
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
const { initNativeSentry, setNativeSentryUser } = await import("./native.ts");

const EU = "https://k@o1.ingest.de.sentry.io/2";
const UUID = "3f1c2a9e-7b4d-4e21-9c3a-1d2e3f4a5b6c";

function fakeSdk() {
  const calls = { init: [], user: [] };
  return {
    calls,
    init: (o) => calls.init.push(o),
    setUser: (u) => calls.user.push(u),
    breadcrumbsIntegration: (o) => ({ name: "Breadcrumbs", o }),
  };
}

function run(over) {
  let loaded = false;
  const sdk = fakeSdk();
  const out = initNativeSentry({
    dsn: EU,
    release: "flow@1",
    environment: "beta",
    nativePresent: true,
    load: () => {
      loaded = true;
      return sdk;
    },
    ...over,
  });
  return { out, loaded, sdk };
}

test("no DSN: the SDK is never loaded", () => {
  for (const dsn of [undefined, null, "", " "]) {
    const r = run({ dsn });
    assert.equal(r.out, null);
    assert.equal(r.loaded, false);
  }
});

test("a non string DSN ({}): no throw, the SDK is never loaded", () => {
  for (const dsn of [{}, 123, [], true]) {
    const r = run({ dsn });
    assert.equal(r.out, null);
    assert.equal(r.loaded, false);
  }
});

test("a non EU DSN: the SDK is never loaded", () => {
  const r = run({ dsn: "https://k@o1.ingest.us.sentry.io/2" });
  assert.equal(r.out, null);
  assert.equal(r.loaded, false);
});

test("a binary without the RNSentry module: the SDK is never loaded", () => {
  const r = run({ nativePresent: false });
  assert.equal(r.out, null);
  assert.equal(r.loaded, false);
});

test("a throwing init is swallowed", () => {
  const r = run({ load: () => { throw new Error("boom"); } });
  assert.equal(r.out, null);
});

test("EU DSN on a Sentry binary: init with everything extra off", () => {
  const { out, sdk } = run({});
  assert.equal(out, sdk);
  const o = sdk.calls.init[0];
  assert.equal(o.dsn, EU);
  assert.equal(o.sendDefaultPii, false);
  assert.equal(o.tracesSampleRate, 0);
  assert.equal(o.attachScreenshot, false);
  assert.equal(o.attachViewHierarchy, false);
  assert.equal(o.enableCaptureFailedRequests, false);
  assert.equal(typeof o.beforeSend, "function");
  assert.equal(typeof o.beforeBreadcrumb, "function");
  const ints = o.integrations([{ name: "Breadcrumbs" }, { name: "Other" }]);
  assert.deepEqual(ints.map((i) => i.name), ["Other", "Breadcrumbs"]);
  assert.equal(ints[1].o.console, false);
});

test("user is the uuid only and clears on sign out; null SDK is a no-op", () => {
  const sdk = fakeSdk();
  setNativeSentryUser(sdk, UUID);
  setNativeSentryUser(sdk, null);
  assert.deepEqual(sdk.calls.user, [{ id: UUID }, null]);
  setNativeSentryUser(null, UUID);
});
