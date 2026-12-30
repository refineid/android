// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

package fi.refineid.android.ui

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class PortraitPreviewTest {
    @Test
    fun paperFadesFromEdgesWithoutErasingEnclosedHighlights() {
        val white = WHITE
        val clear = RGB_MASK
        val dark = DARK
        val paper = PAPER
        val faded = HALF_FADED_PAPER
        val outline = intArrayOf(white, dark, dark, dark, white)
        val width = outline.size
        val top = IntArray(width) { white }
        val middle = intArrayOf(paper, dark, white, dark, paper)
        val bottom = intArrayOf(dark, dark, white, dark, dark)
        val pixels = top + outline + middle + outline + bottom
        assertTrue(fadePortraitPaper(pixels, width))
        val rim = intArrayOf(clear, dark, dark, dark, clear)
        val expected = IntArray(width) { clear } + rim + intArrayOf(faded, dark, white, dark, faded) + rim + bottom
        assertArrayEquals(expected, pixels)
    }

    @Test
    fun coloredAndAlreadyTransparentPixelsStayIntact() {
        val pixels = intArrayOf(WARM, SEMITRANSPARENT, MID_GREY)
        val before = pixels.copyOf()
        assertFalse(fadePortraitPaper(pixels, pixels.size))
        assertArrayEquals(before, pixels)
    }

    @Test
    fun matchingGreyMarginsBehindAScanBorderFadeWithoutErasingTheSubject() {
        val width = PHOTO_SIDE
        val grey = GREY
        val clear = TRANSPARENT_GREY
        val border = BORDER
        val dark = BLACK
        val tinted = TINT
        val middle = width / 2
        val photo = IntArray(width * width) { grey }
        val expected = IntArray(photo.size) { clear }
        for (frame in listOf(photo, expected)) {
            for (edge in 0 until width) {
                frame[edge] = border
                frame[edge * width] = border
                frame[(edge + 1) * width - 1] = border
            }
            val center = width * middle + middle
            frame[center] = grey
            frame[center - 1] = dark
            frame[center + 1] = dark
            frame[center + width] = dark
            frame[center - width] = dark
            frame[center - width - 1] = tinted
        }
        assertTrue(fadePortraitPaper(photo, width))
        assertArrayEquals(expected, photo)
    }

    @Test
    fun slightlyTintedPaperWithDifferentBrightnessOnEachSideClearsFully() {
        val width = PHOTO_SIDE
        val left = COOL_LEFT
        val right = COOL_RIGHT
        val photo = IntArray(width * width) { if (it % width < width / 2) left else right }
        val clear = IntArray(photo.size) { photo[it] and RGB_MASK }
        assertTrue(fadePortraitPaper(photo, width))
        assertArrayEquals(clear, photo)
    }

    @Test
    fun palePixelsAlongFineStrandsFadeButDarkStrandsAndColorStay() {
        val width = PHOTO_SIDE
        val paper = COOL_RIGHT
        val strand = STRAND
        val color = SKIN
        val photo = IntArray(width * width) { paper }
        val start = width * SAMPLE_ROW + width / 2
        photo[start] = strand
        photo[start + 1] = EDGE
        photo[start + 2] = strand
        val tinted = start + TINT_OFFSET
        val alphaShift = Int.SIZE_BITS - Byte.SIZE_BITS
        val faint = FAINT_ALPHA
        photo[tinted] = color
        assertTrue(fadePortraitPaper(photo, width))
        assertTrue(photo[start] == strand && photo[start + 2] == strand)
        assertTrue(photo[start + 1] ushr alphaShift < faint)
        assertTrue(photo[tinted] == color)
    }

    @Test
    fun enclosedHighlightsAtTheInsetStayBehindBothDarkAndSoftOutlines() {
        val width = PHOTO_SIDE
        val white = WHITE
        val dark = DARK_OUTLINE
        val soft = SOFT_OUTLINE
        val short = INSET_LEFT..INSET_RIGHT
        val tall = INSET_TOP..INSET_BOTTOM
        for ((rows, outline) in listOf(short to dark, tall to soft)) {
            val pixels = IntArray(width * width) { GREY }
            for (row in rows.first - 1..rows.last + 1) {
                for (column in short.first - 1..short.last + 1) {
                    pixels[row * width + column] = if (row in rows && column in short) white else outline
                }
            }
            assertTrue(fadePortraitPaper(pixels, width))
            for (row in rows) {
                for (column in short) assertTrue(pixels[row * width + column] == white)
            }
        }
    }

    @Test
    fun smallBorderedScanUsesTheVisibleMargins() {
        val width = SMALL_SCAN_SIDE
        val grey = GREY
        val border = BORDER
        val photo = IntArray(width * width) { border }
        for (y in 1 until width - 1) photo.fill(grey, y * width + 1, (y + 1) * width - 1)
        assertTrue(fadePortraitPaper(photo, width))
        val clear = TRANSPARENT_GREY
        assertTrue(photo[width + 1] == clear)
    }

    @Test
    fun differentSideTonesDoNotLowerTheThreshold() {
        val width = PHOTO_SIDE
        val grey = GREY
        val shadow = SHADOW
        val photo = IntArray(width * width) { if (it % width < width / 2) grey else shadow }
        val isolatedHighlight = width * SAMPLE_ROW + SAMPLE_COLUMN
        photo[isolatedHighlight] = WHITE
        assertFalse(fadePortraitPaper(photo, width))
    }
}

private const val RGB_MASK = 0x00ffffff
private const val TRANSPARENT_GREY = 0x00c7c7c7
private const val HALF_FADED_PAPER = 0x7feaeaea
private const val PHOTO_SIDE = 60
private const val SMALL_SCAN_SIDE = 39
private const val SAMPLE_ROW = 10
private const val SAMPLE_COLUMN = 3
private const val TINT_OFFSET = 3
private const val FAINT_ALPHA = 32
private const val INSET_LEFT = 2
private const val INSET_RIGHT = 4
private const val INSET_TOP = 3
private const val INSET_BOTTOM = 11

private const val WHITE_ARGB = 0xffffffffu
private val WHITE = WHITE_ARGB.toInt()

private const val DARK_ARGB = 0xff454545u
private val DARK = DARK_ARGB.toInt()

private const val PAPER_ARGB = 0xffeaeaeau
private val PAPER = PAPER_ARGB.toInt()

private const val WARM_ARGB = 0xffffebbbu
private val WARM = WARM_ARGB.toInt()

private const val SEMITRANSPARENT_ARGB = 0x80ffffffu
private val SEMITRANSPARENT = SEMITRANSPARENT_ARGB.toInt()

private const val MID_GREY_ARGB = 0xff999999u
private val MID_GREY = MID_GREY_ARGB.toInt()

private const val GREY_ARGB = 0xffc7c7c7u
private val GREY = GREY_ARGB.toInt()

private const val BORDER_ARGB = 0xff404040u
private val BORDER = BORDER_ARGB.toInt()

private const val BLACK_ARGB = 0xff252525u
private val BLACK = BLACK_ARGB.toInt()

private const val TINT_ARGB = 0xfff0ceaau
private val TINT = TINT_ARGB.toInt()

private const val COOL_LEFT_ARGB = 0xffe9eef8u
private val COOL_LEFT = COOL_LEFT_ARGB.toInt()

private const val COOL_RIGHT_ARGB = 0xffe7ecf6u
private val COOL_RIGHT = COOL_RIGHT_ARGB.toInt()

private const val STRAND_ARGB = 0xff37323au
private val STRAND = STRAND_ARGB.toInt()

private const val SKIN_ARGB = 0xffebcfb1u
private val SKIN = SKIN_ARGB.toInt()

private const val EDGE_ARGB = 0xffcbd1d7u
private val EDGE = EDGE_ARGB.toInt()

private const val DARK_OUTLINE_ARGB = 0xff303030u
private val DARK_OUTLINE = DARK_OUTLINE_ARGB.toInt()

private const val SOFT_OUTLINE_ARGB = 0xff9c9c9cu
private val SOFT_OUTLINE = SOFT_OUTLINE_ARGB.toInt()

private const val SHADOW_ARGB = 0xffaaaaaau
private val SHADOW = SHADOW_ARGB.toInt()
