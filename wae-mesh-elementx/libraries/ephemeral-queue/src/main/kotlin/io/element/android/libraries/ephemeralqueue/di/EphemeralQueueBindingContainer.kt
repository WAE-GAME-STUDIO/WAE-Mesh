/*
 * Copyright (c) 2026 WAE Mesh Contributors.
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Element-Commercial.
 * Please see LICENSE files in the repository root for full details.
 */

package io.element.android.libraries.ephemeralqueue.di

import android.content.Context
import dev.zacsweers.metro.AppScope
import dev.zacsweers.metro.BindingContainer
import dev.zacsweers.metro.ContributesTo
import dev.zacsweers.metro.Provides
import dev.zacsweers.metro.SingleIn
import io.element.android.libraries.di.annotations.ApplicationContext
import io.element.android.libraries.ephemeralqueue.EncryptedFileVerifiedKeyTrustStore
import io.element.android.libraries.ephemeralqueue.EphemeralQueueSettingsStore
import io.element.android.libraries.ephemeralqueue.SqlCipherEphemeralQueueStore
import io.element.android.libraries.ephemeralqueue.VerifiedKeyTrustStore

@BindingContainer
@ContributesTo(AppScope::class)
object EphemeralQueueBindingContainer {
    @Provides @SingleIn(AppScope::class)
    fun providesSqlCipherEphemeralQueueStore(@ApplicationContext context: Context): SqlCipherEphemeralQueueStore =
        SqlCipherEphemeralQueueStore(context)

    @Provides @SingleIn(AppScope::class)
    fun providesEphemeralQueueSettingsStore(@ApplicationContext context: Context): EphemeralQueueSettingsStore =
        EphemeralQueueSettingsStore(context)

    @Provides @SingleIn(AppScope::class)
    fun providesVerifiedKeyTrustStore(@ApplicationContext context: Context): VerifiedKeyTrustStore =
        EncryptedFileVerifiedKeyTrustStore(context)
}
