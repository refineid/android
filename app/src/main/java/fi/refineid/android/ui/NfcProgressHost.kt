// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

package fi.refineid.android.ui

import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.statusBarsPadding
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.SideEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.compositionLocalOf
import androidx.compose.runtime.mutableStateListOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.withFrameNanos
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.stringResource
import fi.refineid.android.R
import fi.refineid.android.nfc.NfcIdentityProgress

private val LocalNfcFrame = compositionLocalOf<NfcIdentityProgress.Display?> { null }
private val LocalInitialRead = compositionLocalOf<NfcIdentityProgress.Display?> { null }
private val LocalNfcPrompts = compositionLocalOf<MutableList<Any>?> { null }

/** Retire a completed read even when the displayed transport or prompt has changed. */
@Composable
internal fun NfcIdentityProgress.displayedPercent(hidePassive: Boolean = false): Int? =
    displayedFrame()?.takeUnless { it.passive && hidePassive }?.percent

@Composable
private fun NfcIdentityProgress.displayedFrame(): NfcIdentityProgress.Display? {
    val frame = display.collectAsState().value
    if (frame?.complete == true) {
        LaunchedEffect(frame) {
            withFrameNanos {}
            rendered(frame)
        }
    }
    return frame
}

@Suppress("FunctionName", "ktlint:standard:function-naming")
@Composable
internal fun NfcProgressHost(
    nfc: NfcIdentityProgress,
    identity: NfcIdentityProgress,
    usb: NfcIdentityProgress,
    preferUsb: Boolean,
    showingDocument: Boolean,
    content: @Composable () -> Unit,
) {
    val builtIn = nfc.displayedFrame()
    val wired = usb.displayedFrame()
    val frame =
        when {
            showingDocument -> null
            preferUsb -> wired
            else -> builtIn
        }
    val prompts = remember { mutableStateListOf<Any>() }
    val initial = identity.display.collectAsState().value
    CompositionLocalProvider(
        LocalNfcFrame provides frame,
        LocalInitialRead provides initial.takeUnless { preferUsb || showingDocument },
        LocalNfcPrompts provides prompts,
    ) {
        Box { content() }
    }
}

/** A browser request or paired operation can continue after its dialog has closed. */
@Suppress("FunctionName", "ktlint:standard:function-naming")
@Composable
internal fun NfcScreenCounter(showInitial: Boolean) {
    if (LocalNfcPrompts.current?.isNotEmpty() == true) return
    val percent = LocalNfcFrame.current?.percent ?: LocalInitialRead.current?.percent?.takeIf { showInitial } ?: return
    Box(
        modifier = Modifier.fillMaxWidth().statusBarsPadding(),
        contentAlignment = Alignment.TopEnd,
    ) {
        Text(
            text = stringResource(R.string.travel_meter, percent),
            modifier =
                Modifier
                    .background(MaterialTheme.colorScheme.surface, MaterialTheme.shapes.small)
                    .padding(horizontal = ROW_HORIZONTAL_PADDING, vertical = SECTION_ITEM_SPACING),
        )
    }
}

/** Show one counter in the current prompt, above any screen that remains composed behind it. */
@Suppress("FunctionName", "ktlint:standard:function-naming")
@Composable
internal fun NfcPromptProgress(
    waitingForTap: Boolean = false,
    enteringCredentials: Boolean = false,
) {
    val prompts = LocalNfcPrompts.current
    val token = remember { Any() }
    DisposableEffect(prompts) {
        prompts?.add(token)
        onDispose { prompts?.remove(token) }
    }
    val frame = LocalNfcFrame.current ?: LocalInitialRead.current
    // A previous operation can still be retiring its final frame when this prompt opens.
    val inherited = remember { mutableStateOf(frame?.takeIf { it.complete }) }
    // Capture only the frame left over when entry opens. The next read can
    // publish bytes before the prompt observes that entry has finished.
    if (enteringCredentials) {
        val previous = remember { frame }
        SideEffect { inherited.value = previous }
        return
    }
    if (prompts != null && token in prompts && prompts.lastOrNull() !== token) return
    val percent = frame?.takeUnless { it === inherited.value }?.percent ?: if (waitingForTap) 0 else return
    Column(horizontalAlignment = Alignment.CenterHorizontally) {
        DocumentProgress(percent)
    }
}
