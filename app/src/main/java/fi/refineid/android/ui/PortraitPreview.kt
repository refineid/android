// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

package fi.refineid.android.ui

import android.graphics.Bitmap

private const val OPAQUE = 255
private const val RED_SHIFT = 16
private const val GREEN_SHIFT = 8
private const val ALPHA_SHIFT = 24
private const val RGB = 0x00ffffff
private const val PAPER_EDGE = 222
private const val PAPER_WHITE = 246

/** Work on the bounded display bitmap before it reaches Compose. Never re-encode exports. */
internal fun Bitmap.maskPortraitPaper() {
    val pixels = IntArray(width * height)
    try {
        getPixels(pixels, 0, width, 0, 0, width, height)
        if (fadePortraitPaper(pixels, width)) {
            setHasAlpha(true)
            setPixels(pixels, 0, width, 0, 0, width, height)
        }
    } finally {
        pixels.fill(0)
    }
}

/** Fade near-white pixels connected to the top or sides. Leave enclosed highlights intact. */
internal fun fadePortraitPaper(
    pixels: IntArray,
    width: Int,
): Boolean {
    val queue = IntArray(pixels.size)
    var end = 0

    fun visit(index: Int) {
        val color = pixels[index]
        // Changing alpha on enqueue also marks the pixel as visited.
        if (color ushr ALPHA_SHIFT != OPAQUE) return
        val light = minOf(color ushr RED_SHIFT and OPAQUE, color ushr GREEN_SHIFT and OPAQUE, color and OPAQUE)
        if (light <= PAPER_EDGE) return
        val alpha = (PAPER_WHITE - light).coerceAtLeast(0) * OPAQUE / (PAPER_WHITE - PAPER_EDGE)
        pixels[index] = (alpha shl ALPHA_SHIFT) or (color and RGB)
        queue[end++] = index
    }

    for (column in 0 until width) visit(column)
    for (row in width until pixels.size step width) {
        visit(row)
        visit(row + width - 1)
    }
    var next = 0
    while (next < end) {
        val index = queue[next++]
        if (index >= width) visit(index - width)
        if (index + width < pixels.size) visit(index + width)
        if (index % width != 0) visit(index - 1)
        if ((index + 1) % width != 0) visit(index + 1)
    }
    return end != 0
}
