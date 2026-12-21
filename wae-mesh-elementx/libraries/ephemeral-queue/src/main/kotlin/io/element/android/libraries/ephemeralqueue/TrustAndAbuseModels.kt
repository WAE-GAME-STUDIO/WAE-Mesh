/*
 * Copyright (c) 2026 WAE Mesh Contributors.
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Element-Commercial.
 * Please see LICENSE files in the repository root for full details.
 */

package io.element.android.libraries.ephemeralqueue

import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable

object ValidAbuseReportCategories {
    val ALL: Set<String> = setOf(
        "spam",
        "harassment",
        "impersonation",
        "scam",
        "threat",
        "malicious_contact_request",
        "suspicious_account",
    )
}

@Serializable
data class BlockUserRequest(
    @SerialName("blocked_username") val blockedUsername: String,
)

@Serializable
data class BlockActionResponse(
    val owner: String,
    @SerialName("blocked_username") val blockedUsername: String,
    val blocked: Boolean,
    @SerialName("replica_acks") val replicaAcks: Int = 0,
)

@Serializable
data class BlockedUserEntry(
    @SerialName("blocked_username") val blockedUsername: String,
    @SerialName("created_at_ms") val createdAtMs: Long,
)

@Serializable
data class BlockListResponse(
    val blocks: List<BlockedUserEntry> = emptyList(),
)

@Serializable
data class UpdateSafetyPolicyRequest(
    @SerialName("contact_policy") val contactPolicy: String,
    @SerialName("allow_unknown_senders") val allowUnknownSenders: Boolean,
    @SerialName("allow_invitations") val allowInvitations: Boolean,
)

@Serializable
data class SafetyPolicyResponse(
    val username: String,
    @SerialName("contact_policy") val contactPolicy: String,
    @SerialName("allow_unknown_senders") val allowUnknownSenders: Boolean,
    @SerialName("allow_invitations") val allowInvitations: Boolean,
    @SerialName("replica_acks") val replicaAcks: Int = 0,
)

@Serializable
data class SetPeerPermissionRequest(
    @SerialName("peer_username") val peerUsername: String,
    val permission: String,
)

@Serializable
data class PeerPermissionResponse(
    val owner: String,
    @SerialName("peer_username") val peerUsername: String = "",
    val permission: String = "block",
    @SerialName("blocked_username") val blockedUsername: String = "",
    val blocked: Boolean? = null,
    @SerialName("replica_acks") val replicaAcks: Int = 0,
)

@Serializable
data class ContactRequestPayload(
    @SerialName("recipient_username") val recipientUsername: String,
)

@Serializable
data class ContactRequestResponse(
    val accepted: Boolean,
    val status: String,
    @SerialName("repeated_attempt") val repeatedAttempt: Boolean = false,
    val attempts: Int = 0,
)

@Serializable
data class SubmitReportRequest(
    @SerialName("reported_username") val reportedUsername: String,
    val category: String,
    @SerialName("reported_device_id") val reportedDeviceId: String = "",
    @SerialName("summary_note") val summaryNote: String = "",
    @SerialName("user_evidence_text") val userEvidenceText: String? = null,
    @SerialName("evidence_consent_confirmed") val evidenceConsentConfirmed: Boolean = false,
)

@Serializable
data class SubmitReportResponse(
    @SerialName("report_id") val reportId: String,
    @SerialName("reported_username") val reportedUsername: String,
    val category: String,
    val status: String,
    @SerialName("case_id") val caseId: String = "",
    @SerialName("has_user_submitted_evidence") val hasUserSubmittedEvidence: Boolean = false,
    @SerialName("expires_at_ms") val expiresAtMs: Long,
)

@Serializable
data class OwnReportStatusResponse(
    @SerialName("report_id") val reportId: String,
    @SerialName("reported_username") val reportedUsername: String,
    val category: String,
    val status: String,
    @SerialName("status_message") val statusMessage: String = "",
    @SerialName("created_at_ms") val createdAtMs: Long,
    @SerialName("updated_at_ms") val updatedAtMs: Long,
    @SerialName("expires_at_ms") val expiresAtMs: Long,
)

@Serializable
data class EnforcementStateResponse(
    val username: String,
    val level: Int,
    @SerialName("level_label") val levelLabel: String,
    val reason: String = "",
    @SerialName("case_id") val caseId: String = "",
    @SerialName("appeal_status") val appealStatus: String = "none",
    @SerialName("actor_type") val actorType: String = "system",
    val origin: String = "AUTOMATED",
    @SerialName("set_at_ms") val setAtMs: Long? = null,
    @SerialName("expires_at_ms") val expiresAtMs: Long? = null,
    val restored: Boolean = false,
) {
    val isRestricted: Boolean get() = level >= 2
    val canAppeal: Boolean get() = level >= 1 && appealStatus != "open"

    /** Neutral, understandable notice that never labels a temporarily restricted user as guilty. */
    fun humanReadableNotice(): String = when {
        restored && level == 0 -> "Your account restrictions have been lifted and normal access is restored."
        level == 0 -> "Your account is in good standing."
        level == 1 -> "Notice: automated activity checks flagged your account for review."
        level == 2 -> "Temporary messaging cooldown is active while unusual activity slows down."
        level == 3 -> "Temporary contact-request limit is active."
        level == 4 -> "Temporary account restriction is active pending review."
        level == 5 -> "Your account is awaiting human moderation review."
        level == 6 -> "Your account is suspended. You may submit an appeal if you believe this is a mistake."
        else -> "Account status updated."
    }
}

@Serializable
data class SubmitAppealRequest(
    val message: String,
    @SerialName("user_evidence_text") val userEvidenceText: String? = null,
    @SerialName("evidence_consent_confirmed") val evidenceConsentConfirmed: Boolean = false,
)

@Serializable
data class AppealInfoEntry(
    @SerialName("timestamp_ms") val timestampMs: Long,
    val message: String,
    @SerialName("has_evidence") val hasEvidence: Boolean = false,
)

@Serializable
data class SubmitAppealInfoRequest(
    val message: String,
    @SerialName("user_evidence_text") val userEvidenceText: String? = null,
    @SerialName("evidence_consent_confirmed") val evidenceConsentConfirmed: Boolean = false,
)

@Serializable
data class SubmitAppealResponse(
    @SerialName("appeal_id") val appealId: String,
    @SerialName("case_id") val caseId: String = "",
    val username: String,
    @SerialName("enforcement_level") val enforcementLevel: Int,
    val message: String = "",
    @SerialName("has_user_submitted_evidence") val hasUserSubmittedEvidence: Boolean = false,
    @SerialName("evidence_consent_confirmed") val evidenceConsentConfirmed: Boolean = false,
    @SerialName("additional_info") val additionalInfo: List<AppealInfoEntry> = emptyList(),
    val status: String,
    @SerialName("decision_note") val decisionNote: String = "",
    @SerialName("created_at_ms") val createdAtMs: Long = 0L,
    @SerialName("updated_at_ms") val updatedAtMs: Long = 0L,
    @SerialName("expires_at_ms") val expiresAtMs: Long = 0L,
)

@Serializable
data class AppealListResponse(
    val appeals: List<SubmitAppealResponse> = emptyList(),
)
