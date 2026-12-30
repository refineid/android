// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

package fi.refineid.android.core

/**
 * Native bridge for reading in-memory card-delivered Root and Intermediate CA
 * certificates for the current card presence.
 */
internal object NativeCardCa {
    fun readRootCaCertificate(): ByteArray? =
        if (!NativeCore.isLoaded) {
            null
        } else {
            try {
                val bytes = readCardRootCaCertificateNative()
                bytes.takeIf { it.isNotEmpty() }
            } catch (_: LinkageError) {
                null
            } catch (_: RuntimeException) {
                null
            }
        }

    fun readIntermediateCaCertificate(): ByteArray? =
        if (!NativeCore.isLoaded) {
            null
        } else {
            try {
                val bytes = readCardIntermediateCaCertificateNative()
                bytes.takeIf { it.isNotEmpty() }
            } catch (_: LinkageError) {
                null
            } catch (_: RuntimeException) {
                null
            }
        }

    /** What the card answered to the last read of each on-card CA certificate. */
    fun lastReadAnswers(): List<CardCaReadAnswer> =
        CardCaFile.entries.map { file ->
            val encoded =
                if (!NativeCore.isLoaded) {
                    CardCaReadAnswer.NOT_ASKED_ENCODING
                } else {
                    try {
                        lastCaReadAnswerNative(file.slot)
                    } catch (_: LinkageError) {
                        CardCaReadAnswer.NOT_ASKED_ENCODING
                    } catch (_: RuntimeException) {
                        CardCaReadAnswer.NOT_ASKED_ENCODING
                    }
                }
            CardCaReadAnswer.decode(file, encoded)
        }

    @JvmStatic
    private external fun lastCaReadAnswerNative(slot: Int): Int

    @JvmStatic
    private external fun readCardRootCaCertificateNative(): ByteArray

    @JvmStatic
    private external fun readCardIntermediateCaCertificateNative(): ByteArray
}

/** The on-card CA certificates, in the native bridge's slot order. */
internal enum class CardCaFile(
    val slot: Int,
) {
    /** EF.4334, the root. */
    ROOT_CA(slot = 0),

    /** EF.4336, the issuing CA. */
    ISSUING_CA(slot = 1),
}

/** The command of a CA certificate read the card answered last. */
internal enum class CardCaReadStep(
    val code: Int,
) {
    NOT_ASKED(code = 0),
    SELECT_MF(code = CA_READ_STEP_SELECT_MF),
    SELECT_FILE(code = CA_READ_STEP_SELECT_FILE),
    READ_BINARY(code = CA_READ_STEP_READ_BINARY),

    /** The bytes read are not a CA certificate. */
    CERTIFICATE(code = CA_READ_STEP_CERTIFICATE),

    /** The read completed. */
    READ(code = CA_READ_STEP_READ),
}

/**
 * What the card answered to the read of one CA certificate: the step it
 * stopped at, and its status word when it gave one.
 */
internal data class CardCaReadAnswer(
    val file: CardCaFile,
    val step: CardCaReadStep,
    val statusWord: Int?,
) {
    val isRead: Boolean
        get() = step == CardCaReadStep.READ

    companion object {
        const val NOT_ASKED_ENCODING = 0
        private val STATUS_MASK = UShort.MAX_VALUE.toInt()
        private const val NO_STATUS_WORD = 0

        /** The native encoding is `step * 0x10000 + status word`, with no status word as 0. */
        fun decode(
            file: CardCaFile,
            encoded: Int,
        ): CardCaReadAnswer {
            val step = CardCaReadStep.entries.firstOrNull { it.code == (encoded ushr UShort.SIZE_BITS) }
            val status = encoded and STATUS_MASK
            return if (step == null || encoded < NOT_ASKED_ENCODING) {
                CardCaReadAnswer(file, CardCaReadStep.NOT_ASKED, null)
            } else {
                CardCaReadAnswer(file, step, status.takeUnless { it == NO_STATUS_WORD })
            }
        }
    }
}

private const val CA_READ_STEP_SELECT_MF = 1

private const val CA_READ_STEP_SELECT_FILE = 2

private const val CA_READ_STEP_READ_BINARY = 3

private const val CA_READ_STEP_CERTIFICATE = 4

private const val CA_READ_STEP_READ = 5
