// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

package fi.refineid.android.rapp

import fi.refineid.android.core.PinRetries
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitCancellation
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertSame
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * A PIN command the card did not answer runs again only when the PIN's
 * attempts, read before and after, show the card did not count it
 * (credential custody; RAPP v26.12.29 section 10.2).
 */
class RappCardRetryTest {
    @Test
    fun cancellingATapStopsTheWaitBeforeAnotherCardCanAnswer() =
        runBlocking {
            val cancelled = CompletableDeferred<Unit>()
            val started = CompletableDeferred<Unit>()
            var stopped = false
            val waiting =
                async {
                    RappCardRetry.awaitReady(cancelled) {
                        started.complete(Unit)
                        try {
                            awaitCancellation()
                        } finally {
                            stopped = true
                        }
                    }
                }
            started.await()
            cancelled.complete(Unit)
            assertEquals(false, waiting.await())
            assertTrue(stopped)
            assertEquals(false, RappCardRetry.awaitReady(cancelled) { error("wait restarted") })
        }

    @Test
    fun aFreshTapStillResumesTheRequest() =
        runBlocking {
            assertTrue(RappCardRetry.awaitReady(CompletableDeferred()) { true })
        }

    private enum class Answer { SIGNED, CARD_LEFT }

    private companion object {
        /** The attempts a scripted card allows before any command. */
        const val ATTEMPTS = 5

        /** The attempts after the card counted one wrong PIN. */
        const val ONE_COUNTED = 4
    }

    /** A scripted card: the answers its commands give, and the attempts each read reports. */
    private class ScriptedCard(
        answers: List<Answer>,
        attempts: List<Int?>,
    ) {
        private val answers = ArrayDeque(answers)
        private val attempts = ArrayDeque(attempts)

        /** The answers the commands sent so far gave, in order. */
        val commands = mutableListOf<Answer>()

        /** Whether the card came back, for each wait so far. */
        val waits = mutableListOf<Boolean>()

        fun command(): Answer = answers.removeFirst().also(commands::add)

        fun attemptsLeft(): PinRetries? = attempts.removeFirst()?.let(::PinRetries)

        fun awaitCard(present: Boolean): Boolean = present.also(waits::add)
    }

    private suspend fun ScriptedCard.run(cardComesBack: Boolean = true): RappCardRetry.Run<Answer> =
        RappCardRetry.run(
            before = attemptsLeft(),
            attemptsLeft = { attemptsLeft() },
            command = { command() },
            cardLeft = { it == Answer.CARD_LEFT },
            awaitUnlock = { false },
            awaitCard = { awaitCard(cardComesBack) },
        )

    @Test
    fun lastAttemptNeverDispatchesTheSigningCommand() =
        runBlocking {
            val card = ScriptedCard(emptyList(), listOf(1))
            assertEquals(RappCardRetry.Run.RetryFloor, card.run())
            assertTrue(card.commands.isEmpty())
        }

    @Test
    fun aCardThatAnswersIsNeverWaitedFor() =
        runBlocking {
            val card = ScriptedCard(listOf(Answer.SIGNED), listOf(ATTEMPTS))
            val run = card.run()
            assertSame(Answer.SIGNED, (run as RappCardRetry.Run.Answered).result)
            assertTrue(card.waits.isEmpty())
        }

    @Test
    fun anUnchangedCountSendsThePinAgain() =
        runBlocking {
            val card = ScriptedCard(listOf(Answer.CARD_LEFT, Answer.SIGNED), listOf(ATTEMPTS, ATTEMPTS))
            val run = card.run()
            assertSame(Answer.SIGNED, (run as RappCardRetry.Run.Answered).result)
            assertEquals(listOf(Answer.CARD_LEFT, Answer.SIGNED), card.commands)
        }

    @Test
    fun aFallenCountMeansTheCardCountedThePinAndItIsNotSentAgain() =
        runBlocking {
            val card = ScriptedCard(listOf(Answer.CARD_LEFT), listOf(ATTEMPTS, ONE_COUNTED))
            val run = card.run()
            assertEquals(PinRetries(ONE_COUNTED), (run as RappCardRetry.Run.Counted).attemptsLeft)
            assertEquals(listOf(Answer.CARD_LEFT), card.commands)
        }

    @Test
    fun withoutBothCountsThePinIsNotSentAgain() =
        runBlocking {
            for (counts in listOf(listOf(null, ATTEMPTS), listOf(ATTEMPTS, null))) {
                val card = ScriptedCard(listOf(Answer.CARD_LEFT), counts)
                assertSame(RappCardRetry.Run.Unproven, card.run())
                assertEquals(listOf(Answer.CARD_LEFT), card.commands)
            }
        }

    @Test
    fun aWaitThatEndsWithoutACardEndsTheRequest() =
        runBlocking {
            val card = ScriptedCard(listOf(Answer.CARD_LEFT), listOf(ATTEMPTS))
            assertSame(RappCardRetry.Run.CardMissing, card.run(cardComesBack = false))
            assertEquals(listOf(false), card.waits)
            assertEquals(listOf(Answer.CARD_LEFT), card.commands)
        }

    @Test
    fun relockBeforeRetryRequiresAnotherCounterRead() =
        runBlocking {
            val card = ScriptedCard(listOf(Answer.CARD_LEFT), listOf(ATTEMPTS, ONE_COUNTED))
            var relocked = false
            val result =
                RappCardRetry.run(
                    before = PinRetries(ATTEMPTS),
                    attemptsLeft = card::attemptsLeft,
                    command = {
                        if (card.commands.isEmpty()) {
                            card.command()
                        } else {
                            relocked = true
                            null
                        }
                    },
                    cardLeft = { it == Answer.CARD_LEFT },
                    awaitUnlock = { relocked.also { relocked = false } },
                    awaitCard = { card.awaitCard(true) },
                )
            assertEquals(PinRetries(ONE_COUNTED), (result as RappCardRetry.Run.Counted).attemptsLeft)
            assertEquals(listOf(Answer.CARD_LEFT), card.commands)
        }

    @Test
    fun aChangedCardDuringUnlockNeverGetsTheCommand() =
        runBlocking {
            val card = ScriptedCard(emptyList(), emptyList())
            val result =
                RappCardRetry.run(
                    before = PinRetries(ATTEMPTS),
                    attemptsLeft = card::attemptsLeft,
                    command = card::command,
                    cardLeft = { false },
                    awaitUnlock = { true },
                    awaitCard = { card.awaitCard(false) },
                )
            assertSame(RappCardRetry.Run.CardMissing, result)
            assertTrue(card.commands.isEmpty())
        }

    @Test
    fun unlockBeforeDispatchCanEstablishAnUnreadableBaseline() =
        runBlocking {
            val card = ScriptedCard(listOf(Answer.SIGNED), listOf(ATTEMPTS))
            var locked = true
            val result =
                RappCardRetry.run(
                    before = null,
                    attemptsLeft = card::attemptsLeft,
                    command = card::command,
                    cardLeft = { false },
                    awaitUnlock = { locked.also { locked = false } },
                    awaitCard = { card.awaitCard(true) },
                )
            assertSame(Answer.SIGNED, (result as RappCardRetry.Run.Answered).result)
        }
}
