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
        val white = 0xffffffff.toInt()
        val clear = 0x00ffffff
        val dark = 0xff454545.toInt()
        val paper = 0xffeaeaea.toInt()
        val faded = 0x7feaeaea
        val width = 5
        val top = IntArray(width) { white }
        val outline = intArrayOf(white, dark, dark, dark, white)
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
        val pixels = intArrayOf(0xffffebbb.toInt(), 0x80ffffff.toInt(), 0xff999999.toInt())
        val before = pixels.copyOf()
        assertFalse(fadePortraitPaper(pixels, pixels.size))
        assertArrayEquals(before, pixels)
    }

    @Test
    fun matchingGreyMarginsBehindAScanBorderFadeWithoutErasingTheSubject() {
        val width = 60
        val grey = 0xffc7c7c7.toInt()
        val clear = 0x00c7c7c7
        val border = 0xff404040.toInt()
        val dark = 0xff252525.toInt()
        val tinted = 0xfff0ceaa.toInt()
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
        val width = 60
        val left = 0xffe9eef8.toInt()
        val right = 0xffe7ecf6.toInt()
        val photo = IntArray(width * width) { if (it % width < width / 2) left else right }
        val clear = IntArray(photo.size) { photo[it] and 0x00ffffff }
        assertTrue(fadePortraitPaper(photo, width))
        assertArrayEquals(clear, photo)
    }

    @Test
    fun palePixelsAlongFineStrandsFadeButDarkStrandsAndColorStay() {
        val width = 60
        val paper = 0xffe7ecf6.toInt()
        val strand = 0xff37323a.toInt()
        val color = 0xffebcfb1.toInt()
        val photo = IntArray(width * width) { paper }
        val start = width * 10 + width / 2
        photo[start] = strand
        photo[start + 1] = 0xffcbd1d7.toInt()
        photo[start + 2] = strand
        val tinted = start + 3
        val alphaShift = 24
        val faint = 32
        photo[tinted] = color
        assertTrue(fadePortraitPaper(photo, width))
        assertTrue(photo[start] == strand && photo[start + 2] == strand)
        assertTrue(photo[start + 1] ushr alphaShift < faint)
        assertTrue(photo[tinted] == color)
    }

    @Test
    fun enclosedHighlightsAtTheInsetStayBehindBothDarkAndSoftOutlines() {
        val width = 60
        val white = 0xffffffff.toInt()
        val dark = 0xff303030.toInt()
        val soft = 0xff9c9c9c.toInt()
        val short = 2..4
        val tall = 3..11
        for ((rows, outline) in listOf(short to dark, tall to soft)) {
            val pixels = IntArray(width * width) { 0xffc7c7c7.toInt() }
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
        val width = 39
        val grey = 0xffc7c7c7.toInt()
        val border = 0xff404040.toInt()
        val photo = IntArray(width * width) { border }
        for (y in 1 until width - 1) photo.fill(grey, y * width + 1, (y + 1) * width - 1)
        assertTrue(fadePortraitPaper(photo, width))
        val clear = 0x00c7c7c7
        assertTrue(photo[width + 1] == clear)
    }

    @Test
    fun differentSideTonesDoNotLowerTheThreshold() {
        val width = 60
        val grey = 0xffc7c7c7.toInt()
        val shadow = 0xffaaaaaa.toInt()
        val photo = IntArray(width * width) { if (it % width < width / 2) grey else shadow }
        val isolatedHighlight = width * 10 + 3
        photo[isolatedHighlight] = 0xffffffff.toInt()
        assertFalse(fadePortraitPaper(photo, width))
    }
}
