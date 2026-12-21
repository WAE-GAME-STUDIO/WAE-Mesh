#!/usr/bin/env python3
# Copyright (c) 2026 WAE Mesh Contributors.
#
# SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Element-Commercial.
"""
Idempotently transforms a clean checkout of element-hq/element-x-android
(commit f5c4cf9245f0a0ad7071a3057ec65f7504e4b2eb) into WAE Mesh.

Usage:
    python3 wae-mesh-elementx/apply_waemesh.py /path/to/element-x-android
"""

from __future__ import annotations

import shutil
import sys
from pathlib import Path

BUNDLE_ROOT = Path(__file__).resolve().parent


def replace_exact(path: Path, old: str, new: str, label: str) -> None:
    text = path.read_text(encoding="utf-8")
    if new in text:
        print(f"  [skip] {label} (already applied)")
        return
    if old not in text:
        raise RuntimeError(f"Anchor not found for {label} in {path}:\n{old}")
    path.write_text(text.replace(old, new, 1), encoding="utf-8")
    print(f"  [ok]   {label}")


def main() -> None:
    if len(sys.argv) != 2:
        raise SystemExit("Usage: python3 apply_waemesh.py <element-x-android-root>")
    repo = Path(sys.argv[1]).resolve()
    if not (repo / "settings.gradle.kts").exists() or not (repo / "app/build.gradle.kts").exists():
        raise SystemExit(f"Not an Element X Android checkout: {repo}")

    print(f"Applying WAE Mesh patches to {repo}")

    # ------------------------------------------------------------------
    # Phase 1 — WAE Mesh Branding (preserves namespace io.element.android.x & licenses)
    # ------------------------------------------------------------------
    btc = repo / "plugins/src/main/kotlin/config/BuildTimeConfig.kt"
    replace_exact(btc, 'const val APPLICATION_ID = "io.element.android.x"', 'const val APPLICATION_ID = "com.waemesh.messenger"', "APPLICATION_ID")
    replace_exact(btc, 'const val APPLICATION_NAME = "Element X"', 'const val APPLICATION_NAME = "WAE Mesh"', "APPLICATION_NAME")
    replace_exact(btc, 'const val ELEMENT_LINKS_ENABLED: Boolean = true', 'const val ELEMENT_LINKS_ENABLED: Boolean = false', "ELEMENT_LINKS_ENABLED=false")
    replace_exact(btc, 'const val PUSH_CONFIG_INCLUDE_FIREBASE: Boolean = true', 'const val PUSH_CONFIG_INCLUDE_FIREBASE: Boolean = false', "PUSH_CONFIG_INCLUDE_FIREBASE=false")

    ac = repo / "appconfig/src/main/kotlin/io/element/android/appconfig/ApplicationConfig.kt"
    replace_exact(ac, 'const val PRODUCTION_APPLICATION_NAME: String = "Element"', 'const val PRODUCTION_APPLICATION_NAME: String = "WAE Mesh"', "PRODUCTION_APPLICATION_NAME")
    replace_exact(ac, 'const val DESKTOP_APPLICATION_NAME: String = "Element"', 'const val DESKTOP_APPLICATION_NAME: String = "WAE Mesh"', "DESKTOP_APPLICATION_NAME")

    nc_cfg = repo / "appconfig/src/main/kotlin/io/element/android/appconfig/NotificationConfig.kt"
    replace_exact(nc_cfg, 'val NOTIFICATION_ACCENT_COLOR: Int = "#FF0DBD8B".toColorInt()', 'val NOTIFICATION_ACCENT_COLOR: Int = "#FF0069E0".toColorInt()', "NOTIFICATION_ACCENT_COLOR")

    replace_exact(repo / "settings.gradle.kts", 'rootProject.name = "ElementX"', 'rootProject.name = "WAEMesh"', "rootProject.name")

    # Official WAE Mesh logo assets (adaptive + round + monochrome + splash)
    branding = BUNDLE_ROOT / "branding"
    for variant in ("release", "debug", "nightly"):
        dst = repo / f"appicon/element/src/{variant}/res/drawable/ic_launcher_background.xml"
        dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(branding / "ic_launcher_background.xml", dst)
    for density in ("mdpi", "hdpi", "xhdpi", "xxhdpi", "xxxhdpi"):
        mdir = repo / f"appicon/element/src/main/res/mipmap-{density}"
        mdir.mkdir(parents=True, exist_ok=True)
        for old_webp in mdir.glob("ic_launcher*.webp"):
            old_webp.unlink()
        for png in (branding / f"mipmap-{density}").glob("*.png"):
            shutil.copy2(png, mdir / png.name)
    splash_dst = repo / "app/src/main/res/drawable-nodpi/ic_splash_waemesh.png"
    splash_dst.parent.mkdir(parents=True, exist_ok=True)
    shutil.copy2(branding / "drawable-nodpi/ic_splash_waemesh.png", splash_dst)
    for theme_rel in ("app/src/main/res/values/themes.xml", "app/src/main/res/values-night/themes.xml"):
        replace_exact(
            repo / theme_rel,
            '<item name="windowSplashScreenAnimatedIcon">@drawable/transparent</item>',
            '<item name="windowSplashScreenAnimatedIcon">@drawable/ic_splash_waemesh</item>',
            f"Splash icon in {theme_rel}",
        )
    print("  [ok]   Official WAE Mesh launcher, monochrome & splash assets copied")

    # ------------------------------------------------------------------
    # Phase 2 — Privacy Cleanup (unconditionally disable analytics/PostHog/Sentry/social discovery)
    # ------------------------------------------------------------------
    (repo / "plugins/src/main/kotlin/ModulesConfig.kt").write_text('''/*
 * Copyright (c) 2025 Element Creations Ltd.
 * Copyright 2024, 2025 New Vector Ltd.
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Element-Commercial.
 * Please see LICENSE files in the repository root for full details.
 */

import config.AnalyticsConfig
import config.BuildTimeConfig
import config.PushProvidersConfig

object ModulesConfig {
    val pushProvidersConfig = PushProvidersConfig(
        includeFirebase = BuildTimeConfig.PUSH_CONFIG_INCLUDE_FIREBASE,
        includeUnifiedPush = BuildTimeConfig.PUSH_CONFIG_INCLUDE_UNIFIED_PUSH,
    )

    fun analyticsConfig(@Suppress("UNUSED_PARAMETER") isEnterpriseBuild: Boolean): AnalyticsConfig {
        println("WAE Mesh privacy: Analytics, PostHog, and Sentry disabled")
        return AnalyticsConfig.Disabled
    }
}
''', encoding="utf-8")
    print("  [ok]   ModulesConfig.analyticsConfig() unconditionally disabled")

    replace_exact(
        repo / "plugins/src/main/kotlin/extension/SentryExtensions.kt",
        "fun Project.setupSentryMappingUpload() {",
        "fun Project.setupSentryMappingUpload() {\n    // WAE Mesh privacy: Sentry mapping uploads disabled unconditionally.\n    return",
        "SentryExtensions.setupSentryMappingUpload() no-op",
    )
    replace_exact(
        repo / "app/src/main/kotlin/io/element/android/x/initializer/PlatformInitializer.kt",
        "sdkSentryDsn = appBindings.sentrySdkDsn()?.value?.takeIf { it.isNotBlank() },",
        "sdkSentryDsn = null, // WAE Mesh privacy: Sentry reporting disabled unconditionally",
        "PlatformInitializer sdkSentryDsn=null",
    )
    replace_exact(
        repo / "features/ftue/impl/src/main/kotlin/io/element/android/features/ftue/impl/state/DefaultFtueService.kt",
        """    private suspend fun needsAnalyticsOptIn(): Boolean {
        return analyticsService.didAskUserConsentFlow.first().not()
    }""",
        """    private suspend fun needsAnalyticsOptIn(): Boolean {
        return false // WAE Mesh privacy: analytics completely disabled
    }""",
        "DefaultFtueService.needsAnalyticsOptIn()=false",
    )
    replace_exact(
        repo / "app/build.gradle.kts",
        '    "gplayImplementation"(projects.features.callnative.posthog)',
        '    // "gplayImplementation"(projects.features.callnative.posthog) // WAE Mesh privacy',
        "Disable callnative PostHog dep",
    )
    replace_exact(
        repo / "app/build.gradle.kts",
        '    "gplayImplementation"(libs.maplibre.compose.location.runtime.gms)',
        '    // "gplayImplementation"(libs.maplibre.compose.location.runtime.gms) // WAE Mesh privacy',
        "Disable GMS location backend dep",
    )
    replace_exact(
        repo / "features/startchat/impl/src/main/kotlin/io/element/android/features/startchat/impl/root/StartChatView.kt",
        """        item {
            CreateRoomActionButton(
                iconRes = CompoundDrawables.ic_compound_list_bulleted,
                text = stringResource(id = R.string.screen_room_directory_search_title),
                onClick = onRoomDirectorySearchClick,
            )
        }""",
        """        // WAE Mesh privacy: public room directory discovery removed from UI.""",
        "Hide public room directory button",
    )
    replace_exact(
        repo / "appnav/src/main/kotlin/io/element/android/appnav/LoggedInFlowNode.kt",
        """                    override fun navigateToRoomDirectory() {
                        backstack.push(NavTarget.RoomDirectory)
                    }""",
        """                    override fun navigateToRoomDirectory() {
                        // WAE Mesh privacy: public room directory disabled.
                    }""",
        "Disable navigateToRoomDirectory()",
    )
    replace_exact(
        repo / "app/src/main/AndroidManifest.xml",
        '    <application',
        '''    <!-- WAE Mesh privacy: strip unnecessary location and package-install permissions -->
    <uses-permission android:name="android.permission.ACCESS_COARSE_LOCATION" tools:node="remove" />
    <uses-permission android:name="android.permission.ACCESS_FINE_LOCATION" tools:node="remove" />
    <uses-permission android:name="android.permission.FOREGROUND_SERVICE_LOCATION" tools:node="remove" />
    <uses-permission android:name="android.permission.REQUEST_INSTALL_PACKAGES" tools:node="remove" />

    <application''',
        "Strip location & install permissions from Manifest",
    )

    # Privacy regression test inside :services:analytics:noop
    priv_test = repo / "services/analytics/noop/src/test/kotlin/io/element/android/services/analytics/noop/WaeMeshPrivacyRegressionTest.kt"
    priv_test.parent.mkdir(parents=True, exist_ok=True)
    priv_test.write_text('''/*
 * Copyright (c) 2026 WAE Mesh Contributors.
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Element-Commercial.
 * Please see LICENSE files in the repository root for full details.
 */

package io.element.android.services.analytics.noop

import com.google.common.truth.Truth.assertThat
import io.element.android.services.analytics.noop.di.NoopAnalyticsBindingContainer
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.test.runTest
import org.junit.Test

class WaeMeshPrivacyRegressionTest {
    @Test
    fun `analytics binding provides null Sentry SDK DSN`() {
        assertThat(NoopAnalyticsBindingContainer.providesSentrySdkDsn()).isNull()
    }

    @Test
    fun `analytics service exposes zero providers and disabled consent`() = runTest {
        val service = NoopAnalyticsService()
        assertThat(service.getAvailableAnalyticsProviders()).isEmpty()
        assertThat(service.userConsentFlow.first()).isFalse()
        assertThat(service.analyticsIdFlow.first()).isEmpty()
    }
}
''', encoding="utf-8")
    print("  [ok]   Added WaeMeshPrivacyRegressionTest.kt")

    # ------------------------------------------------------------------
    # Phase 4 — Mandatory Local App Lock & Screenshot Protection
    # ------------------------------------------------------------------
    lsc = repo / "appconfig/src/main/kotlin/io/element/android/appconfig/LockScreenConfig.kt"
    lsc.write_text('''/*
 * Copyright (c) 2025 Element Creations Ltd.
 * Copyright 2023-2025 New Vector Ltd.
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Element-Commercial.
 * Please see LICENSE files in the repository root for full details.
 */

package io.element.android.appconfig

import kotlin.time.Duration
import kotlin.time.Duration.Companion.seconds

object LockScreenConfig {
    const val IS_PIN_MANDATORY: Boolean = true
    val FORBIDDEN_PIN_CODES: Set<String> = setOf("000000", "111111", "123456", "654321", "999999", "0000", "1234")
    const val PIN_SIZE: Int = 6
    const val MAX_PIN_CODE_ATTEMPTS_BEFORE_LOGOUT: Int = 3
    val GRACE_PERIOD: Duration = 0.seconds
    const val IS_STRONG_BIOMETRICS_ENABLED: Boolean = false
    const val IS_WEAK_BIOMETRICS_ENABLED: Boolean = false
}
''', encoding="utf-8")
    print("  [ok]   LockScreenConfig.kt (mandatory 6-digit PIN, 0s grace, biometrics off)")

    replace_exact(
        repo / "features/lockscreen/api/src/main/kotlin/io/element/android/features/lockscreen/api/LockScreenService.kt",
        """fun LockScreenService.handleSecureFlag(activity: ComponentActivity) {
    isPinSetup()
        .onEach { isPinSetup ->
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                activity.setRecentsScreenshotEnabled(!isPinSetup)
            } else {
                if (isPinSetup) {
                    activity.window.setFlags(
                        WindowManager.LayoutParams.FLAG_SECURE,
                        WindowManager.LayoutParams.FLAG_SECURE
                    )
                } else {
                    activity.window.clearFlags(WindowManager.LayoutParams.FLAG_SECURE)
                }
            }
        }
        .launchIn(activity.lifecycleScope)
}""",
        """fun LockScreenService.handleSecureFlag(activity: ComponentActivity) {
    // WAE Mesh privacy: unconditionally block screenshots & recent-apps thumbnails.
    activity.window.setFlags(
        WindowManager.LayoutParams.FLAG_SECURE,
        WindowManager.LayoutParams.FLAG_SECURE,
    )
    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
        activity.setRecentsScreenshotEnabled(false)
    }
}""",
        "Unconditional FLAG_SECURE + setRecentsScreenshotEnabled(false)",
    )

    # ------------------------------------------------------------------
    # Phase 5 — Lock-Screen Private Notifications (UnifiedPush-only)
    # ------------------------------------------------------------------
    replace_exact(
        repo / "libraries/push/impl/src/main/kotlin/io/element/android/libraries/push/impl/notifications/factories/NotificationCreator.kt",
        """private fun NotificationCompat.Builder.configureWith(notificationAccountParams: NotificationAccountParams) = apply {
    setSmallIcon(CommonDrawables.ic_notification)
    setColor(notificationAccountParams.color)
    setGroup(notificationAccountParams.user.userId.value)
    if (notificationAccountParams.showSessionId) {
        setSubText(notificationAccountParams.user.userId.value)
    }
}""",
        """private fun NotificationCompat.Builder.configureWith(notificationAccountParams: NotificationAccountParams) = apply {
    setSmallIcon(CommonDrawables.ic_notification)
    setColor(notificationAccountParams.color)
    setGroup(notificationAccountParams.user.userId.value)
    setVisibility(NotificationCompat.VISIBILITY_PRIVATE)
    if (notificationAccountParams.showSessionId) {
        setSubText(notificationAccountParams.user.userId.value)
    }
}""",
        "NotificationCreator VISIBILITY_PRIVATE",
    )

    # ------------------------------------------------------------------
    # Ephemeral Encrypted Queue Module + Hardened Python Relay
    # ------------------------------------------------------------------
    dst_kt = repo / "libraries/ephemeral-queue"
    if dst_kt.exists():
        shutil.rmtree(dst_kt)
    shutil.copytree(BUNDLE_ROOT / "libraries/ephemeral-queue", dst_kt)

    dst_relay = repo / "server/ephemeral-queue-relay"
    if dst_relay.exists():
        shutil.rmtree(dst_relay)
    shutil.copytree(BUNDLE_ROOT / "server/ephemeral-queue-relay", dst_relay)

    replace_exact(
        repo / "plugins/src/main/kotlin/extension/DependencyHandleScope.kt",
        '    implementation(project(":libraries:emoji:impl"))\n}',
        '    implementation(project(":libraries:emoji:impl"))\n    implementation(project(":libraries:ephemeral-queue"))\n}',
        "Wire :libraries:ephemeral-queue into allLibrariesImpl()",
    )

    print("All WAE Mesh patches applied cleanly!")


if __name__ == "__main__":
    main()
