// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

package fi.refineid.android.rapp

import android.content.ContextWrapper
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import org.junit.After
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertSame
import org.junit.Assert.assertTrue
import org.junit.Assume.assumeTrue
import org.junit.Before
import org.junit.Test
import uniffi.refineid_rapp.RappCloseReason
import uniffi.refineid_rapp.RappPairRecord
import uniffi.refineid_rapp.RappRequesterSessionEnd
import java.net.InetAddress
import java.net.ServerSocket
import java.net.Socket
import java.util.Collections

/**
 * Holds a session over loopback against a scripted custodian speaking the
 * stamped wire (RAPP v26.11.2 sections 6.3, 7.1, 8.3): the dial opens with
 * `session.ready` and this device's `session.hello`, operations run one at
 * a time on the open session, every close is acknowledged, and each end
 * reports how the driver treats it (section 4.5 item 6).
 */
class RappRequesterClientLoopbackTest {
    private companion object {
        val PROFILES = listOf("fi.refineid.card-status", "fi.refineid.authentication")
        const val OPEN_TIMEOUT_MS = 10_000L
        const val OPERATION_TIMEOUT_MS = 10_000L
        const val LOOPBACK_HOST = "127.0.0.1"
        const val NANOS_PER_MILLI = 1_000_000L

        /** How long event waits sleep between polls. */
        const val EVENT_POLL_MS = 10L

        fun monotonicMs(): ULong = (System.nanoTime() / NANOS_PER_MILLI).toULong()
    }

    private lateinit var scope: CoroutineScope

    @Before
    fun setUp() {
        RappNativeTestLibrary.require()
        scope = CoroutineScope(Dispatchers.IO + SupervisorJob())
    }

    @After
    fun tearDown() {
        scope.cancel()
    }

    /** A context that offers no system service, so nothing is advertised or browsed. */
    private class DummyContext : ContextWrapper(null) {
        override fun getSystemService(name: String): Any? = null

        override fun getApplicationContext(): android.content.Context = this
    }

    /** Both sides of one pairing, each persisted to its own vault. */
    private class Fixture(
        val requester: RappPairRecord,
        val requesterVault: RappMemoryVault,
        val custodian: RappPairRecord,
        val custodianVault: RappMemoryVault,
        val certificate: RappCertificate,
    ) : AutoCloseable {
        override fun close() {
            requester.close()
            custodian.close()
        }
    }

    private fun fixture(): Fixture {
        val der = RappTestCertificate.der
        assumeTrue("OpenSSL makes the synthetic certificate", der != null)
        val certificate = checkNotNull(RappCertificate.fromDer(checkNotNull(der)))
        val (requester, custodian) = RappTestOffers.pairRecords(PROFILES, monotonicMs())
        val requesterVault = RappMemoryVault()
        requester.persistDeviceOnly(requesterVault)
        val custodianVault = RappMemoryVault()
        custodian.persistDeviceOnly(custodianVault)
        return Fixture(requester, requesterVault, custodian, custodianVault, certificate)
    }

    private fun peer(
        socket: Socket,
        fixture: Fixture,
    ): RappLoopbackPeer = RappLoopbackPeer(socket, fixture.custodian, fixture.custodianVault, fixture.certificate)

    private data class ListenerEvents(
        val statuses: MutableList<RappCardStatus> = Collections.synchronizedList(mutableListOf()),
        val ends: MutableList<RappRequesterSessionEnd> = Collections.synchronizedList(mutableListOf()),
        val names: MutableList<RappDisplayName> = Collections.synchronizedList(mutableListOf()),
    )

    private fun client(
        fixture: Fixture,
        events: ListenerEvents,
    ): RappRequesterClient =
        RappRequesterClient(
            DummyContext(),
            scope,
            fixture.requester,
            fixture.requesterVault,
            object : RappRequesterClient.Listener {
                override fun onCardStatus(status: RappCardStatus) {
                    events.statuses.add(status)
                }

                override fun onSessionEnd(
                    end: RappRequesterSessionEnd,
                    interruptedRequest: Boolean,
                ) {
                    events.ends.add(end)
                }

                override fun onCustodianNamed(name: RappDisplayName) {
                    events.names.add(name)
                }
            },
            localName = { checkNotNull(RappDisplayName.parse(RappTestOffers.COMPUTER_NAME)) },
            monotonicMs = { monotonicMs() },
        )

    @Test
    fun onlyAProtocolViolationInterruptingAUserRequestSuggestsAnUpdate() {
        for (end in RappRequesterSessionEnd.entries) {
            assertEquals(false, end.suggestsUpdate(interruptedRequest = false))
            assertEquals(end == RappRequesterSessionEnd.VIOLATION, end.suggestsUpdate(interruptedRequest = true))
        }
    }

    @Test
    fun aSessionOpensServesAnOperationAndClosesAcknowledged() =
        runBlocking {
            fixture().use { held ->
                val server = ServerSocket(0, 0, InetAddress.getLoopbackAddress())
                try {
                    val endpoint = RappDialCandidates.Endpoint(LOOPBACK_HOST, server.localPort)
                    val peerDone =
                        scope.launch {
                            peer(server.accept(), held).use { peer ->
                                assertEquals(RappTestOffers.COMPUTER_NAME, peer.establish().text)
                                peer.reportCardPresent()
                                peer.answerCertificateRead()
                                assertEquals(RappCloseReason.NORMAL, peer.echoClose())
                            }
                        }
                    val events = ListenerEvents()
                    val dialed = client(held, events)
                    try {
                        assertSame(RappRequesterClient.OpenOutcome.Established, dialed.open(OPEN_TIMEOUT_MS, endpoint))
                        withTimeout(OPERATION_TIMEOUT_MS) {
                            val certificate = dialed.readAuthenticationCertificate(OPERATION_TIMEOUT_MS)
                            assertArrayEquals(held.certificate.toWire(), checkNotNull(certificate).toWire())
                        }
                        assertNull(dialed.close(RappCloseReason.NORMAL))
                    } finally {
                        dialed.shutdown()
                    }
                    withTimeout(OPERATION_TIMEOUT_MS) { peerDone.join() }
                    assertEquals(listOf(RappTestOffers.PHONE_NAME), events.names.map { it.text })
                    val status = events.statuses.single() as RappCardStatus.Present
                    assertEquals(RappCertificateFingerprint.of(held.certificate), status.fingerprint)
                    assertTrue(events.ends.isEmpty())
                } finally {
                    server.close()
                }
            }
        }

    @Test
    fun aRevokingCloseIsEchoedAndReported() {
        pendingClose(RappCloseReason.PAIRING_REVOKED, RappRequesterSessionEnd.REVOKED)
    }

    @Test
    fun aWithdrawalIsEchoedAndReported() {
        pendingClose(RappCloseReason.SERVICE_WITHDRAWN, RappRequesterSessionEnd.WITHDRAWN)
    }

    private fun pendingClose(
        reason: RappCloseReason,
        end: RappRequesterSessionEnd,
    ) = runBlocking {
        fixture().use { held ->
            val server = ServerSocket(0, 0, InetAddress.getLoopbackAddress())
            try {
                val endpoint = RappDialCandidates.Endpoint(LOOPBACK_HOST, server.localPort)
                val peerDone =
                    scope.launch {
                        peer(server.accept(), held).use { peer ->
                            peer.establish()
                            peer.closeWith(reason)
                        }
                    }
                val events = ListenerEvents()
                val dialed = client(held, events)
                try {
                    assertSame(RappRequesterClient.OpenOutcome.Established, dialed.open(OPEN_TIMEOUT_MS, endpoint))
                    withTimeout(OPERATION_TIMEOUT_MS) { peerDone.join() }
                    withTimeout(OPERATION_TIMEOUT_MS) {
                        while (events.ends.isEmpty()) delay(EVENT_POLL_MS)
                    }
                } finally {
                    dialed.shutdown()
                }
                assertEquals(listOf(end), events.ends)
            } finally {
                server.close()
            }
        }
    }

    @Test
    fun aDroppedTransportIsALoss() =
        runBlocking {
            fixture().use { held ->
                val server = ServerSocket(0, 0, InetAddress.getLoopbackAddress())
                try {
                    val endpoint = RappDialCandidates.Endpoint(LOOPBACK_HOST, server.localPort)
                    val peerDone =
                        scope.launch {
                            val peer = peer(server.accept(), held)
                            peer.establish()
                            peer.close()
                        }
                    val events = ListenerEvents()
                    val dialed = client(held, events)
                    try {
                        assertSame(RappRequesterClient.OpenOutcome.Established, dialed.open(OPEN_TIMEOUT_MS, endpoint))
                        withTimeout(OPERATION_TIMEOUT_MS) { peerDone.join() }
                        withTimeout(OPERATION_TIMEOUT_MS) {
                            while (events.ends.isEmpty()) delay(EVENT_POLL_MS)
                        }
                    } finally {
                        dialed.shutdown()
                    }
                    assertEquals(listOf(RappRequesterSessionEnd.LOSS), events.ends)
                } finally {
                    server.close()
                }
            }
        }
}
