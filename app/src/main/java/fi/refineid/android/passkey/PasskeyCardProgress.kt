// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

package fi.refineid.android.passkey

import android.view.View
import android.widget.TextView
import fi.refineid.android.R
import fi.refineid.android.RefineIdApplication
import fi.refineid.android.core.AuthenticationCardService
import fi.refineid.android.nfc.NfcIdentityProgress
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.flow.combine
import kotlinx.coroutines.launch

/** The system opens the provider in its own Activity, outside the Compose screen. */
internal class PasskeyCardProgress(
    private val label: TextView,
    private val app: RefineIdApplication,
) {
    private var reading: Job? = null

    fun start(service: AuthenticationCardService) {
        stop()
        val reader = app.nfcReaderController
        val initial = reader.identityProgress
        val session = reader.operationProgress.frames
        val usb = app.readerController.contactlessProgress
        val usePad = service === app.readerController
        var waiting = !usePad
        if (waiting) show(0)
        reading =
            CoroutineScope(Dispatchers.Main.immediate).launch {
                combine(initial.display, session.display, usb.display) { tap, operation, pad ->
                    retire(initial, tap)
                    retire(session, operation)
                    retire(usb, pad)
                    if (usePad) pad else operation ?: tap
                }.collect { frame ->
                    if (frame?.complete == true) waiting = false
                    when {
                        frame != null -> show(frame.percent)
                        waiting -> show(0)
                        else -> label.visibility = View.GONE
                    }
                }
            }
    }

    private fun retire(
        meter: NfcIdentityProgress,
        frame: NfcIdentityProgress.Display?,
    ) {
        if (frame?.complete == true) {
            label.postOnAnimation { label.post { meter.rendered(frame) } }
        }
    }

    private fun show(percent: Int) {
        label.text = label.context.getString(R.string.travel_meter, percent)
        label.visibility = View.VISIBLE
    }

    fun stop() {
        reading?.cancel()
        reading = null
        label.visibility = View.GONE
    }
}
