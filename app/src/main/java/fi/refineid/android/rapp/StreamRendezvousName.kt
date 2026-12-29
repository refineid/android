// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

package fi.refineid.android.rapp

import uniffi.refineid_rapp.RappTxtEntry
import uniffi.refineid_rapp.rappSessionRecord

/**
 * Discovery records the custodian publishes (RAPP discovery hierarchy
 * section 4.2-4.3).
 *
 * The instance name is a fresh random value on every advertising start,
 * drawn by the core (`rappFreshInstanceName`).
 * The TXT record carries the version and the mode, and in session mode the
 * rotating discovery hints of the most recently used pairings. A hint is an
 * HMAC over the current 15-minute window keyed from the pairing's static
 * agreement, so nothing that stays the same across windows is published.
 * The core builds and matches every hinted record; this object only names
 * the instance and reads the version and mode.
 */
internal object StreamRendezvousName {
    const val ATTRIBUTE_VERSION = "v"
    const val ATTRIBUTE_MODE = "mode"
    private val wireVersion by lazy { attributes(rappSessionRecord(emptyList())).getValue(ATTRIBUTE_VERSION) }
    const val MODE_PAIRING = "pairing"
    const val MODE_SESSION = "session"
    const val ATTRIBUTE_HINTS = "hints"

    /** Length of one hint window in seconds (section 4.3). */
    const val HINT_WINDOW_SECONDS = 900L

    /** The TXT attributes of the given discovery mode, without hints. */
    fun attributes(mode: String): Map<String, String> = mapOf(ATTRIBUTE_VERSION to wireVersion, ATTRIBUTE_MODE to mode)

    /** TXT entries the core built, as the attributes a registration takes. */
    fun attributes(entries: List<RappTxtEntry>): Map<String, String> = entries.associate { it.key to it.value }

    /** Resolved TXT attributes as the entries the core matches. */
    fun entries(attributes: Map<String, ByteArray?>): List<RappTxtEntry> =
        attributes.map { (key, value) -> RappTxtEntry(key, value?.decodeToString().orEmpty()) }

    /** Whether resolved TXT attributes publish any discovery hints. */
    fun hasHints(attributes: Map<String, ByteArray?>): Boolean =
        attributes.any { (key, value) ->
            key.equals(ATTRIBUTE_HINTS, ignoreCase = true) && !value?.decodeToString().isNullOrBlank()
        }

    /** Milliseconds until the hint window after the one containing [unixMillis]. */
    fun millisUntilNextWindow(unixMillis: Long): Long {
        val windowMillis = HINT_WINDOW_SECONDS * MILLIS_PER_SECOND
        return windowMillis - Math.floorMod(unixMillis, windowMillis)
    }

    /** The wall clock in whole seconds, which hint windows count. */
    fun nowUnixSeconds(): Long = System.currentTimeMillis() / MILLIS_PER_SECOND

    private const val MILLIS_PER_SECOND = 1_000L

    /** The stamp comes from Core's minimal record for every discovery mode (hierarchy section 4.3). */
    fun matches(
        attributes: Map<String, ByteArray?>,
        mode: String,
    ): Boolean = advertisedVersion(attributes, mode) == wireVersion

    /** An incompatible pairing offer can prompt an update but never receives a connection. */
    fun incompatiblePairing(attributes: Map<String, ByteArray?>): Boolean =
        advertisedVersion(attributes, MODE_PAIRING)?.let { it != wireVersion } == true

    /** RFC 6763 section 6.4. Reject repeated keys in any case. Core checks keyed hints on the pairing. */
    private fun advertisedVersion(
        attributes: Map<String, ByteArray?>,
        mode: String,
    ): String? {
        fun value(key: String): String? =
            attributes.entries
                .singleOrNull { it.key.equals(key, ignoreCase = true) }
                ?.value
                ?.decodeToString()
        if (value(ATTRIBUTE_MODE) != mode) return null
        val keys = if (mode == MODE_SESSION && hasHints(attributes)) SESSION_KEYS else BASIC_KEYS
        if (attributes.size != keys) return null
        return value(ATTRIBUTE_VERSION)?.takeIf { it.isNotBlank() }
    }

    // RAPP discovery hierarchy section 4.3: v and mode, optionally hints for a session.
    private const val BASIC_KEYS = 2
    private const val SESSION_KEYS = BASIC_KEYS + 1
}
