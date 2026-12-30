// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

package fi.refineid.android.ui

import fi.refineid.android.core.NativeTravel

/** Run in a separate JVM with the production Android JNI library. */
internal object PortraitPreviewCheck {
    @JvmStatic
    fun main(args: Array<String>) {
        check(args.isEmpty())
        rejectInvalidRasters()
        keepExistingTransparency()
        removeWhiteSpillWithoutErasingHighlights()
        clearMatchingMarginsBehindAScannerFrame()
        clearTintedPaper()
        preserveEnclosedHighlights()
        keepUnevenMargins()
    }

    private fun rejectInvalidRasters() {
        val row = intArrayOf(WHITE, DARK)
        val before = row.copyOf()
        for (invalid in listOf(Int.MIN_VALUE, -1, 0, MAX_SIDE + 1, Int.MAX_VALUE)) {
            check(runCatching { TravelImageSize(invalid, 1) }.exceptionOrNull() is IllegalArgumentException)
            check(runCatching { TravelImageSize(1, invalid) }.exceptionOrNull() is IllegalArgumentException)
            check(!NativeTravel.maskPortrait(row, invalid, 1))
            check(!NativeTravel.maskPortrait(row, 1, invalid))
        }
        check(!NativeTravel.maskPortrait(row, 1, 1))
        check(!NativeTravel.maskPortrait(row, row.size, row.size))
        check(row.contentEquals(before))
        val wide = IntArray(MAX_SIDE) { WHITE }
        check(NativeTravel.maskPortrait(wide, MAX_SIDE, 1))
        check(wide.all { it == 0 })
        val tooWide = IntArray(MAX_SIDE + 1) { WHITE }
        check(!NativeTravel.maskPortrait(tooWide, tooWide.size, 1))
        check(!NativeTravel.maskPortrait(tooWide, 1, tooWide.size))
        val excessHeight = MAX_PIXELS / MAX_SIDE + 1
        check(runCatching { TravelImageSize(MAX_SIDE, excessHeight) }.exceptionOrNull() is IllegalArgumentException)
        val excess = IntArray(MAX_SIDE * excessHeight) { WHITE }
        check(!NativeTravel.maskPortrait(excess, MAX_SIDE, excessHeight))
        check(excess.all { it == WHITE })
    }

    private fun keepExistingTransparency() {
        val pixels = intArrayOf(WHITE, ACCENT, SEMITRANSPARENT)
        val before = pixels.copyOf()
        check(!NativeTravel.maskPortrait(pixels, pixels.size, 1))
        check(pixels.contentEquals(before))
    }

    private fun removeWhiteSpillWithoutErasingHighlights() {
        val row = intArrayOf(WHITE, MIXED, HAIR, HAIR, HAIR, HAIR, ACCENT, WHITE)
        val middle = intArrayOf(WHITE, MIXED, HAIR, WHITE, HAIR, HAIR, ACCENT, WHITE)
        val pixels = row + middle + row
        val width = row.size
        check(NativeTravel.maskPortrait(pixels, width, pixels.size / width))
        val expected = intArrayOf(0, STRAIGHT_HAIR, HAIR, WHITE, HAIR, HAIR, ACCENT, 0)
        check(pixels.copyOfRange(width, width + width).contentEquals(expected))
    }

    private fun clearMatchingMarginsBehindAScannerFrame() {
        for (width in listOf(PHOTO_SIDE, SMALL_SCAN_SIDE)) {
            val photo = IntArray(width * width) { BORDER }
            for (row in 1 until width - 1) photo.fill(GREY, row * width + 1, (row + 1) * width - 1)
            check(NativeTravel.maskPortrait(photo, width, width))
            check(photo[width + 1] == 0)
        }
    }

    private fun clearTintedPaper() {
        val width = PHOTO_SIDE
        val photo = IntArray(width * width) { if (it % width < width / 2) COOL_LEFT else COOL_RIGHT }
        check(NativeTravel.maskPortrait(photo, width, width))
        check(photo.all { it == 0 })
    }

    private fun preserveEnclosedHighlights() {
        val width = PHOTO_SIDE
        val middle = width / 2
        val center = middle * width + middle
        for (outline in listOf(DARK_OUTLINE, SOFT_OUTLINE)) {
            val photo = IntArray(width * width) { GREY }
            val radius = width / OUTLINE_DIVISOR
            for (row in middle - radius..middle + radius) {
                val start = row * width + middle
                photo.fill(outline, start - radius, start + radius + 1)
            }
            photo[center] = WHITE
            photo[center - 1] = ACCENT
            check(NativeTravel.maskPortrait(photo, width, width))
            check(photo.first() == 0 && photo[center] == WHITE && photo[center - 1] == ACCENT)
            check(photo[center + 1] == outline)
        }
    }

    private fun keepUnevenMargins() {
        val width = PHOTO_SIDE
        val photo = IntArray(width * width) { if (it % width < width / 2) GREY else SHADOW }
        val before = photo.copyOf()
        check(NativeTravel.maskPortrait(photo, width, width))
        check(photo.contentEquals(before))
    }
}

private const val MAX_SIDE = 4096
private const val MAX_PIXELS = 2_000_000
private const val OUTLINE_DIVISOR = 4
private const val MIXED_ARGB = 0xff919191u
private val MIXED = MIXED_ARGB.toInt()
private const val HAIR_ARGB = 0xff232323u
private val HAIR = HAIR_ARGB.toInt()

// Half opacity with premultiplied grey 17 must reach Bitmap.setPixels as straight grey 34.
private const val STRAIGHT_HAIR = 0x7f222222
private const val PHOTO_SIDE = 60
private const val SMALL_SCAN_SIDE = 39

private const val WHITE_ARGB = 0xffffffffu
private val WHITE = WHITE_ARGB.toInt()

private const val DARK_ARGB = 0xff454545u
private val DARK = DARK_ARGB.toInt()

private const val ACCENT_ARGB = 0xffff9a00u
private val ACCENT = ACCENT_ARGB.toInt()

private const val SEMITRANSPARENT_ARGB = 0x80ffffffu
private val SEMITRANSPARENT = SEMITRANSPARENT_ARGB.toInt()

private const val GREY_ARGB = 0xffc7c7c7u
private val GREY = GREY_ARGB.toInt()

private const val BORDER_ARGB = 0xff404040u
private val BORDER = BORDER_ARGB.toInt()

private const val COOL_LEFT_ARGB = 0xffe9eef8u
private val COOL_LEFT = COOL_LEFT_ARGB.toInt()

private const val COOL_RIGHT_ARGB = 0xffe7ecf6u
private val COOL_RIGHT = COOL_RIGHT_ARGB.toInt()

private const val DARK_OUTLINE_ARGB = 0xff303030u
private val DARK_OUTLINE = DARK_OUTLINE_ARGB.toInt()

private const val SOFT_OUTLINE_ARGB = 0xff9c9c9cu
private val SOFT_OUTLINE = SOFT_OUTLINE_ARGB.toInt()

private const val SHADOW_ARGB = 0xffaaaaaau
private val SHADOW = SHADOW_ARGB.toInt()
