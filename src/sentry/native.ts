// The one Sentry init for React Native apps. The app hands in whether the
// RNSentry native module is in this binary and a loader for
// @sentry/react-native, so this file needs neither package and a binary built
// before Sentry (an OTA onto it) stays a no-op instead of crashing on
// TurboModuleRegistry.getEnforcing("RNSentry").

import { baseSentryOptions, resolveSentryDsn, sentryUser } from "./scrub";

interface Integration {
  name: string;
}
/** The slice of @sentry/react-native we call. */
export interface NativeSentrySdk {
  init(options: Record<string, unknown>): void;
  setUser(user: { id: string } | null): void;
  breadcrumbsIntegration(options: Record<string, boolean>): Integration;
  captureMessage(message: string, context: { level: "warning"; tags: Record<string, string> }): unknown;
}

export interface NativeSentryInit {
  /** Whatever the manifest carried; anything but an EU DSN string keeps Sentry off. */
  dsn: unknown;
  /** Omit to keep the SDK's native default (bundle id @ version + build), which is what the build's source map upload is tagged with. */
  release?: string;
  environment: string;
  nativePresent: boolean;
  load: () => NativeSentrySdk;
}

/** Inits Sentry and returns the SDK, or null (no DSN, non EU DSN, no native module, or init threw). */
export function initNativeSentry(o: NativeSentryInit): NativeSentrySdk | null {
  // Everything inside the try: reporting must never kill the app on open.
  try {
    const dsn = resolveSentryDsn(o.dsn);
    if (!dsn || !o.nativePresent) return null;
    const sdk = o.load();
    sdk.init({
      ...baseSentryOptions(),
      dsn,
      ...(o.release ? { release: o.release } : {}),
      environment: o.environment,
      attachScreenshot: false,
      attachViewHierarchy: false,
      attachStacktrace: true,
      // Failed request capture sends request and response headers and bodies.
      enableCaptureFailedRequests: false,
      enableUserInteractionTracing: false,
      enableAutoPerformanceTracing: false,
      // No console breadcrumbs; fetch and xhr keep their category only (scrubBreadcrumb drops data).
      integrations: (defaults: Integration[]) => [
        ...defaults.filter((i) => i.name !== "Breadcrumbs"),
        sdk.breadcrumbsIntegration({ console: false, dom: false, history: false, fetch: true, xhr: true, sentry: true }),
      ],
    });
    return sdk;
  } catch {
    return null;
  }
}

/** Sets the Sentry user to the auth uuid, or clears it (sign out). Safe with a null SDK. */
export function setNativeSentryUser(sdk: NativeSentrySdk | null, userId: string | null | undefined): void {
  try {
    sdk?.setUser(sentryUser(userId));
  } catch {
    // Reporting must never throw into the app.
  }
}
