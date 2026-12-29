// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

package fi.refineid.android.core

import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.rules.TemporaryFolder
import java.io.File

class CitizenIssuerFilesTest {
    @Test
    fun onlyAStillCurrentOpenCanPublishTheNativeCandidate() {
        val folder = TemporaryFolder()
        folder.create()
        try {
            val files = CitizenIssuerFiles(folder.root)
            val first = checkNotNull(files.begin())
            val saved = File(first.path.decodeToString())
            val staged = File(folder.root, "nfc-citizen-issuers.pending")
            staged.writeText("one")
            first.finish(true)
            assertTrue(saved.readText() == "one")
            val cancelled = checkNotNull(files.begin())
            staged.writeText("cancelled")
            cancelled.finish(false)
            assertTrue(saved.readText() == "one")
            assertFalse(staged.exists())
            val stale = checkNotNull(files.begin())
            files.forget()
            assertNull(files.begin())
            staged.writeText("late")
            stale.finish(true)
            assertFalse(saved.exists())
            assertFalse(staged.exists())
            staged.writeText("interrupted")
            checkNotNull(files.begin()).finish(true)
            assertFalse(saved.exists())
        } finally {
            folder.delete()
        }
    }
}
