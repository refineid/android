// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

package fi.refineid.android.ui

import org.junit.Assert.assertEquals
import org.junit.Test

class IdentityRowActionTest {
    @Test
    fun identityRowOpensActivationWhateverElseHolds() {
        assertEquals(
            IdentityRowAction.ACTIVATE_CARD,
            identityRowAction(
                hasHolder = true,
                usbCanRequested = true,
                hasNfc = true,
                preferUsb = true,
                activationRequired = true,
            ),
        )
    }

    @Test
    fun identityRowOffersNoTapWithHolder() {
        assertEquals(
            IdentityRowAction.NOTHING,
            identityRowAction(
                hasHolder = true,
                usbCanRequested = true,
                hasNfc = true,
                preferUsb = true,
            ),
        )
    }

    @Test
    fun identityRowRequestsUsbCanWithoutHolder() {
        assertEquals(
            IdentityRowAction.REQUEST_USB_CAN,
            identityRowAction(
                hasHolder = false,
                usbCanRequested = true,
                hasNfc = true,
                preferUsb = true,
            ),
        )
    }

    @Test
    fun identityRowAsksForACardWithoutNfc() {
        assertEquals(
            IdentityRowAction.CONNECT_CARD,
            identityRowAction(
                hasHolder = false,
                usbCanRequested = false,
                hasNfc = false,
                preferUsb = false,
            ),
        )
    }

    @Test
    fun identityRowWaitsWhileReaderIsChecking() {
        assertEquals(
            IdentityRowAction.NOTHING,
            identityRowAction(
                hasHolder = false,
                usbCanRequested = false,
                hasNfc = true,
                preferUsb = true,
            ),
        )
    }

    @Test
    fun identityRowAsksNfcReadWithoutReader() {
        assertEquals(
            IdentityRowAction.ASK_NFC_READ,
            identityRowAction(
                hasHolder = false,
                usbCanRequested = false,
                hasNfc = true,
                preferUsb = false,
            ),
        )
    }
}
