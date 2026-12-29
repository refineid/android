// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

package fi.refineid.android.ui

import android.graphics.Bitmap

private const val OPAQUE = 255
private const val RED_SHIFT = 16
private const val GREEN_SHIFT = 8
private const val ALPHA_SHIFT = 24
private const val RGB = 0x00ffffff
private const val PAPER_WHITE = 246
private const val FADE_RANGE = 24
private const val LOWEST_PAPER = 175
private const val MAX_TINT = 20
private const val SAMPLE_DIVISOR = 20
private const val UPPER_QUARTER = 4
private const val TONE_TOLERANCE = 12
private const val MIN_PAPER_RUN = 4
private const val EDGE_RANGE = 56
private const val SHADOW_LIMIT = 155
private const val HALF_OPACITY = 128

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

private fun neutralLight(color: Int): Int {
    val red = color ushr RED_SHIFT and OPAQUE
    val green = color ushr GREEN_SHIFT and OPAQUE
    val blue = color and OPAQUE
    val light = minOf(red, green, blue)
    return if (maxOf(red, green, blue) - light <= MAX_TINT) light else 0
}

/** Older scans may have pale grey paper or a thin dark border. Require agreement on both sides. */
private fun paperLevel(
    pixels: IntArray,
    width: Int,
    inset: Int,
): Int? {
    val height = pixels.size / width
    if (inset == 0 || height < SAMPLE_DIVISOR) return null

    fun side(column: Int): Int {
        val first = height / SAMPLE_DIVISOR
        val span = 2 * inset + 1
        val samples =
            IntArray((height / UPPER_QUARTER - first) * span) { offset ->
                val row = first + offset / span
                val color = pixels[row * width + column - inset + offset % span]
                if (color ushr ALPHA_SHIFT == OPAQUE) neutralLight(color) else 0
            }
        samples.sort()
        return samples[samples.size / 2]
    }

    val left = side(inset)
    val right = side(width - 1 - inset)
    val light = minOf(left, right)
    if (light < LOWEST_PAPER || kotlin.math.abs(left - right) > TONE_TOLERANCE) return null
    return (light - TONE_TOLERANCE).coerceAtMost(PAPER_WHITE)
}

/** A scan border can isolate the backdrop. Start inside the dominant stretch of each
 * sampled margin, never at an arbitrary pixel that could be an enclosed highlight. */
private fun marginSeed(
    pixels: IntArray,
    width: Int,
    column: Int,
    paper: Int,
): Int? {
    val height = pixels.size / width
    val rows = height / SAMPLE_DIVISOR until height / UPPER_QUARTER
    val required = maxOf(MIN_PAPER_RUN, rows.count() / 2 + 1)
    var run = 0
    for (row in rows) {
        val index = row * width + column
        val color = pixels[index]
        run = if (color ushr ALPHA_SHIFT == OPAQUE && neutralLight(color) >= paper) run + 1 else 0
        if (run == required) return index
    }
    return null
}

/** Fade only the connected backdrop. Leave enclosed highlights and colored details intact. */
internal fun fadePortraitPaper(
    pixels: IntArray,
    width: Int,
): Boolean {
    val inset = width / SAMPLE_DIVISOR
    val sampledPaper = paperLevel(pixels, width, inset)
    val paper = sampledPaper ?: PAPER_WHITE
    val fade = if (sampledPaper == null) FADE_RANGE else minOf(EDGE_RANGE, paper - SHADOW_LIMIT)
    val queue = IntArray(pixels.size)
    var end = 0

    fun visit(index: Int) {
        val color = pixels[index]
        // Changing alpha on enqueue also marks the pixel as visited.
        if (color ushr ALPHA_SHIFT != OPAQUE) return
        val light = neutralLight(color)
        if (light <= paper - fade) return
        // A scanned edge blends fine strands with the paper. Soften the pale end
        // of that transition only when the margins established the background.
        val linear = (paper - light).coerceAtLeast(0) * OPAQUE / fade
        val alpha = if (sampledPaper == null) linear else linear * linear / OPAQUE
        pixels[index] = (alpha shl ALPHA_SHIFT) or (color and RGB)
        // A contour may receive a softer edge without opening a path through it.
        if (sampledPaper == null || alpha < HALF_OPACITY) queue[end++] = index
    }

    for (column in 0 until width) visit(column)
    for (row in width until pixels.size step width) {
        visit(row)
        visit(row + width - 1)
    }
    if (end == 0 && sampledPaper != null) {
        for (column in intArrayOf(inset, width - 1 - inset)) {
            marginSeed(pixels, width, column, paper)?.let(::visit)
        }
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
