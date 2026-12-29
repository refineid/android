// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

package fi.refineid.android.ui

import android.content.ClipData
import android.content.ClipDescription
import android.content.ClipboardManager
import android.content.ContentProvider
import android.content.ContentValues
import android.content.Context
import android.database.Cursor
import android.net.Uri
import android.os.Handler
import android.os.Looper
import android.os.ParcelFileDescriptor
import android.os.PersistableBundle
import android.os.SystemClock
import android.provider.MediaStore
import fi.refineid.android.core.TravelResult
import java.io.FileNotFoundException
import java.io.IOException
import java.util.UUID

/** One explicit clipboard export. No file or reusable document identifier. */
internal class TravelImageProvider : ContentProvider() {
    override fun onCreate() = true

    override fun getType(uri: Uri): String? = synchronized(lock) { current(uri)?.mime }

    override fun openFile(
        uri: Uri,
        mode: String,
    ): ParcelFileDescriptor {
        if (mode != "r") throw FileNotFoundException()
        val data =
            synchronized(lock) {
                val item = current(uri) ?: throw FileNotFoundException()
                item.copy(bytes = item.bytes.copyOf())
            }
        return openPipeHelper(uri, data.mime, null, data) { pipe, _, _, _, _ ->
            try {
                ParcelFileDescriptor.AutoCloseOutputStream(pipe).use { it.write(data.bytes) }
            } catch (_: IOException) {
                // Receiving application closed its end of the pipe.
            } finally {
                data.bytes.fill(0)
            }
        }
    }

    override fun query(
        uri: Uri,
        projection: Array<out String>?,
        selection: String?,
        selectionArgs: Array<out String>?,
        sortOrder: String?,
    ): Cursor? = null

    override fun insert(
        uri: Uri,
        values: ContentValues?,
    ): Uri? = null

    override fun delete(
        uri: Uri,
        selection: String?,
        selectionArgs: Array<out String>?,
    ) = 0

    override fun update(
        uri: Uri,
        values: ContentValues?,
        selection: String?,
        selectionArgs: Array<out String>?,
    ) = 0

    private data class Export(
        val uri: Uri,
        val mime: String,
        val bytes: ByteArray,
        val until: Long,
    )

    companion object {
        private const val LIFETIME_MS = 60_000L
        private val lock = Any()
        private var item: Export? = null

        private fun current(uri: Uri): Export? =
            item?.takeIf { it.uri == uri && SystemClock.elapsedRealtime() < it.until }

        fun copy(
            context: Context,
            image: TravelImage,
        ) {
            val uri =
                Uri
                    .Builder()
                    .scheme("content")
                    .authority(context.packageName + ".travel")
                    .appendPath(UUID.randomUUID().toString())
                    .build()
            synchronized(lock) {
                item?.bytes?.fill(0)
                item = Export(uri, image.mime, image.bytes.copyOf(), SystemClock.elapsedRealtime() + LIFETIME_MS)
            }
            Handler(Looper.getMainLooper()).postDelayed({
                synchronized(lock) {
                    if (item?.uri == uri) {
                        item?.bytes?.fill(0)
                        item = null
                    }
                }
            }, LIFETIME_MS)
            val clip = ClipData.newUri(context.contentResolver, "RefineID", uri)
            clip.description.extras = PersistableBundle().apply { putBoolean(ClipDescription.EXTRA_IS_SENSITIVE, true) }
            context.getSystemService(ClipboardManager::class.java)?.setPrimaryClip(clip)
        }
    }
}

/** The verified MRZ name stays surname-first, independent of the detail heading and locale. */
internal fun TravelImage.fileName(
    data: TravelResult,
    picture: DocumentPicture,
): String {
    val name = data.displayName ?: "RefineID"
    val kind =
        when (picture) {
            DocumentPicture.PORTRAIT -> "Portrait"
            DocumentPicture.SIGNATURE -> "Signature"
        }
    return "$name - $kind.$extension"
}

/** Explicit original-file export. Only a complete file becomes visible. */
internal fun saveTravelImage(
    context: Context,
    image: TravelImage,
    fileName: String,
    export: ByteArray,
): Boolean {
    val resolver = context.contentResolver
    val values =
        ContentValues().apply {
            put(MediaStore.MediaColumns.DISPLAY_NAME, fileName)
            put(MediaStore.MediaColumns.MIME_TYPE, image.mime)
            put(MediaStore.MediaColumns.IS_PENDING, 1)
        }
    val uri = resolver.insert(MediaStore.Downloads.EXTERNAL_CONTENT_URI, values) ?: return false
    var saved = false
    try {
        resolver.openOutputStream(uri)?.use { it.write(export) } ?: return false
        values.clear()
        values.put(MediaStore.MediaColumns.IS_PENDING, 0)
        saved = resolver.update(uri, values, null, null) == 1
        return saved
    } finally {
        if (!saved) resolver.delete(uri, null, null)
    }
}
