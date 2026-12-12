// Copyright 2026 Petri Koistinen. Licensed under the Apache License, Version 2.0.

package fi.refineid.android.rapp

import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.net.InetAddress

class StreamRelayListenerPeerPolicyTest {
    @Test
    fun permitsLoopbackSiteLocalLinkLocalAndIpv6UlaPeers() {
        assertTrue(StreamRelayListener.isPermittedPeerAddress(InetAddress.getByName("127.0.0.1")))
        assertTrue(StreamRelayListener.isPermittedPeerAddress(InetAddress.getByName("::1")))
        assertTrue(StreamRelayListener.isPermittedPeerAddress(InetAddress.getByName("10.0.0.5")))
        assertTrue(StreamRelayListener.isPermittedPeerAddress(InetAddress.getByName("172.16.1.2")))
        assertTrue(StreamRelayListener.isPermittedPeerAddress(InetAddress.getByName("192.168.1.42")))
        assertTrue(StreamRelayListener.isPermittedPeerAddress(InetAddress.getByName("169.254.1.2")))
        assertTrue(StreamRelayListener.isPermittedPeerAddress(InetAddress.getByName("fe80::1")))
        assertTrue(StreamRelayListener.isPermittedPeerAddress(InetAddress.getByName("fd12:3456:789a::1")))
    }

    @Test
    fun rejectsPublicAndNullPeerAddresses() {
        assertFalse(StreamRelayListener.isPermittedPeerAddress(null))
        assertFalse(StreamRelayListener.isPermittedPeerAddress(InetAddress.getByName("8.8.8.8")))
        assertFalse(StreamRelayListener.isPermittedPeerAddress(InetAddress.getByName("198.51.100.1")))
        assertFalse(StreamRelayListener.isPermittedPeerAddress(InetAddress.getByName("2001:db8::1")))
    }
}
