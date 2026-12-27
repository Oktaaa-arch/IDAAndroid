package com.oktadev.idars.engine

import android.content.Context
import android.net.Uri
import android.provider.OpenableColumns
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.io.File
import java.io.FileOutputStream

object ApkExtractor {
    suspend fun listInstalledApps(context: Context): List<InstalledAppItem> =
        withContext(Dispatchers.IO) {
            val pm = context.packageManager
            pm.getInstalledApplications(0)
                .mapNotNull { info ->
                    val src = info.publicSourceDir ?: info.sourceDir ?: return@mapNotNull null
                    InstalledAppItem(
                        label = pm.getApplicationLabel(info).toString(),
                        packageName = info.packageName,
                        apkPath = src
                    )
                }
                .sortedBy { it.label.lowercase() }
        }

    suspend fun copyUriToCache(context: Context, uri: Uri): File = withContext(Dispatchers.IO) {
        val dir = File(context.cacheDir, "targets").apply { mkdirs() }
        var name = "target.bin"
        context.contentResolver.query(uri, null, null, null, null)?.use { c ->
            val idx = c.getColumnIndex(OpenableColumns.DISPLAY_NAME)
            if (idx >= 0 && c.moveToFirst()) {
                val n = c.getString(idx)
                if (!n.isNullOrBlank()) name = n.replace(Regex("[^a-zA-Z0-9._-]"), "_")
            }
        }
        val out = File(dir, name)
        context.contentResolver.openInputStream(uri)?.use { input ->
            FileOutputStream(out).use { output -> input.copyTo(output) }
        } ?: error("Cannot open selected URI")
        out
    }

    suspend fun listDirectory(path: String): List<File> = withContext(Dispatchers.IO) {
        val dir = File(path)
        if (!dir.exists() || !dir.isDirectory) return@withContext emptyList()
        dir.listFiles()?.sortedWith(compareBy({ !it.isDirectory }, { it.name.lowercase() }))
            ?: emptyList()
    }
}
