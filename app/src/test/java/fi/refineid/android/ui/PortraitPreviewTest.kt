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
}
