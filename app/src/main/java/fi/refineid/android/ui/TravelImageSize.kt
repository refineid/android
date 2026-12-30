// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

package fi.refineid.android.ui

import android.graphics.Bitmap
import fi.refineid.android.core.NativeTravel

/** The decoder header and the returned bitmap must both fit the display budget. */
internal class TravelImageSize(
    val width: Int,
    val height: Int,
) {
    init {
        require(width in 1..MAX_SIDE && height in 1..MAX_SIDE)
        require(width * height <= MAX_PIXELS)
    }

    private companion object {
        const val MAX_SIDE = 4096
        const val MAX_PIXELS = 2_000_000
    }

    fun maskPortrait(bitmap: Bitmap) {
        require(bitmap.width == width && bitmap.height == height)
        val pixels = IntArray(width * height)
        try {
            bitmap.getPixels(pixels, 0, width, 0, 0, width, height)
            if (NativeTravel.maskPortrait(pixels, width, height)) {
                bitmap.setHasAlpha(true)
                bitmap.setPixels(pixels, 0, width, 0, 0, width, height)
            }
        } finally {
            pixels.fill(0)
        }
    }
}
