# @ekoni/sentry-scrub

The privacy filter every Sentry client runs before an event leaves the device,
plus server-side secret redaction. No runtime dependencies, no Sentry import.

## What it does

- `@ekoni/sentry-scrub/sentry`: `scrubEvent` rebuilds each event from an
  allowlist (message, exception type and value, stack frames, release,
  environment, platform, a few tags, a uuid user, breadcrumbs). Everything else
  an SDK or integration attaches is never copied. Text is masked for emails,
  phone numbers, tax file and bank numbers, short codes and PINs, JWTs, Bearer
  tokens and Postgres value echoes. `baseSentryOptions()` turns off tracing,
  replays and default PII and installs a `beforeSend` that scrubs, dedupes and
  caps events per session. `resolveSentryDsn` only accepts an EU region DSN.
- `@ekoni/sentry-scrub/sentry/native`: `initNativeSentry` for React Native.
  The app passes a loader for `@sentry/react-native`, so a binary without the
  native module stays a no-op instead of crashing.
- `@ekoni/sentry-scrub/security/secrets`: `cleanKey`, `redactSecrets`,
  `installLogRedaction` and `publicError` for server code.

## Install

Git dependency pinned to a full commit SHA. Not published to npm.

```bash
pnpm add "git+https://github.com/ekonico/sentry-scrub.git#<full sha>"
```

`main`, `types` and `exports` point at TypeScript source, so the app's
bundler (Next, Metro, esbuild) compiles it. Imports inside the package are
extensionless, the bundler way.

## Test

```bash
node --test "src/**/*.test.mjs"
```

Needs Node 22.18 or later (type stripping).

## License

MIT
