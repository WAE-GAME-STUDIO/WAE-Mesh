# WAE Mesh — Element X Fork Bundle (Option B)

Everything in this folder lives inside your persistent project workspace and pushes straight to your GitHub repository — nothing depends on `/tmp/`.

## What's Inside
- `apply_waemesh.py` — idempotent patch script targeting `element-hq/element-x-android` commit `f5c4cf9245f0a0ad7071a3057ec65f7504e4b2eb`. Applies:
  - **Branding:** `WAE Mesh`, `com.waemesh.messenger`, `ELEMENT_LINKS_ENABLED = false`, notification accent `#0069E0`, official launcher/round/monochrome/splash assets (preserves `namespace = "io.element.android.x"` and all `AGPL-3.0-only OR LicenseRef-Element-Commercial` licenses).
  - **Privacy:** `ModulesConfig.analyticsConfig()` unconditionally returns `AnalyticsConfig.Disabled`, `SentryExtensions.setupSentryMappingUpload()` is a no-op, `PlatformInitializer` forces `sdkSentryDsn = null`, `DefaultFtueService.needsAnalyticsOptIn()` returns `false`, PostHog/GMS location deps disabled, public room directory hidden, location/install permissions stripped, and `WaeMeshPrivacyRegressionTest` added.
  - **Local Lock & Screenshot Protection:** Mandatory 6-digit PIN, `0.seconds` grace period, biometrics off, unconditional `FLAG_SECURE` + `setRecentsScreenshotEnabled(false)`.
  - **Notifications:** `PUSH_CONFIG_INCLUDE_FIREBASE = false` (UnifiedPush-only) and `VISIBILITY_PRIVATE`.
  - **Ephemeral Queue:** Copies `libraries/ephemeral-queue/` (including Tink X25519 + HKDF-SHA256 + AES-256-GCM, SQLCipher store, `EncryptedFile` settings store, Metro DI container, and JUnit E2E tests) and `server/ephemeral-queue-relay/` (hardened TLS 1.2+, signed HMAC-SHA256 ACKs, replay nonce protection, PoW registration, rate limiting, `0600` SQLite WAL), and wires `:libraries:ephemeral-queue` into `allLibrariesImpl()`.
- `branding/` — official WAE Mesh icon and splash PNG/XML assets generated from your uploaded logo.
- `libraries/ephemeral-queue/` — standalone Kotlin Android library module.
- `server/ephemeral-queue-relay/` — hardened zero-dependency Python relay & test suite.

## How to Build the Real WAE Mesh APK (No Computer Required)
1. Push this AI Studio project to your GitHub repository (it includes `wae-mesh-elementx/` and `.github/workflows/waemesh-build.yml`).
2. Open your GitHub repository → **Actions** → **WAE Mesh APK Build** → **Run workflow**.
3. Choose `fdroid`, `gplay`, or `both`. GitHub Actions clones `element-hq/element-x-android@f5c4cf92`, applies `apply_waemesh.py`, runs the Python relay + Kotlin privacy/E2E tests, builds the real APKs, and attaches `wae-mesh-fdroid-debug` and `wae-mesh-gplay-debug` under **Artifacts**.
4. Download the APK and install it on your Android phone(s).

## Honest Limitations & Licensing
- **License:** Element X is licensed under `AGPL-3.0-only OR LicenseRef-Element-Commercial`. If you distribute modified APKs, you must comply with AGPL-3.0 source-availability obligations and keep all copyright/license notices intact.
- **Matrix Coexistence:** `libraries/ephemeral-queue/` is wired into Gradle and DI as an opt-in module; it does not silently replace Matrix messaging or Element X UI screens.
- **Build & Device Verification:** Run the GitHub Actions workflow to verify full `:app:assembleFdroidDebug` / `:app:assembleGplayDebug` compilation and test on physical Android phones before shipping.
- **Production Relay:** Public relay hosting still needs a domain/TLS reverse proxy (e.g., Caddy), encrypted disk with snapshots disabled, UnifiedPush wake-up integration, and migrating ACK signatures from HMAC-SHA256 to Ed25519.
