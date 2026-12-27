package com.oktadev.idars.engine

import android.content.Context

object IdaPrefs {
    private const val PREF_NAME = "ida_rs_settings"

    fun load(context: Context): IdaSettings {
        val sp = context.getSharedPreferences(PREF_NAME, Context.MODE_PRIVATE)
        val themeName = sp.getString("theme", IdaThemePreset.IDA_DARK.name)
        val theme = IdaThemePreset.entries.firstOrNull { it.name == themeName } ?: IdaThemePreset.IDA_DARK
        return IdaSettings(
            theme = theme,
            showLinePrefixes = sp.getBoolean("showLinePrefixes", true),
            showFileOffsets = sp.getBoolean("showFileOffsets", true),
            opcodeBytes = sp.getInt("opcodeBytes", 4),
            showStackPointer = sp.getBoolean("showStackPointer", true),
            showAutoComments = sp.getBoolean("showAutoComments", false),
            showRepeatableComments = sp.getBoolean("showRepeatableComments", true),
            showStackFrameVars = sp.getBoolean("showStackFrameVars", true),
            showFlowArrows = sp.getBoolean("showFlowArrows", true),
            showBranchTargets = sp.getBoolean("showBranchTargets", true),
            uppercaseAsm = sp.getBoolean("uppercaseAsm", true),
            inlineXrefCount = sp.getInt("inlineXrefCount", 2),
            showXrefTypes = sp.getBoolean("showXrefTypes", true),
            demangleMode = sp.getString("demangleMode", "short") ?: "short",
            fontSizeSp = sp.getFloat("fontSizeSp", 11.5f).coerceIn(9f, 15f),
            autoAnalyze = sp.getBoolean("autoAnalyze", true)
        )
    }

    fun save(context: Context, s: IdaSettings) {
        context.getSharedPreferences(PREF_NAME, Context.MODE_PRIVATE).edit()
            .putString("theme", s.theme.name)
            .putBoolean("showLinePrefixes", s.showLinePrefixes)
            .putBoolean("showFileOffsets", s.showFileOffsets)
            .putInt("opcodeBytes", s.opcodeBytes)
            .putBoolean("showStackPointer", s.showStackPointer)
            .putBoolean("showAutoComments", s.showAutoComments)
            .putBoolean("showRepeatableComments", s.showRepeatableComments)
            .putBoolean("showStackFrameVars", s.showStackFrameVars)
            .putBoolean("showFlowArrows", s.showFlowArrows)
            .putBoolean("showBranchTargets", s.showBranchTargets)
            .putBoolean("uppercaseAsm", s.uppercaseAsm)
            .putInt("inlineXrefCount", s.inlineXrefCount)
            .putBoolean("showXrefTypes", s.showXrefTypes)
            .putString("demangleMode", s.demangleMode)
            .putFloat("fontSizeSp", s.fontSizeSp)
            .putBoolean("autoAnalyze", s.autoAnalyze)
            .apply()
    }

    fun saveSession(context: Context, sess: SavedSession) {
        context.getSharedPreferences(PREF_NAME, Context.MODE_PRIVATE).edit()
            .putString("last_path", sess.path)
            .putString("last_arch", sess.arch)
            .putString("last_base", sess.base)
            .putString("last_apk_entry", sess.apkEntry)
            .putLong("last_addr", sess.currentAddr)
            .putLong("last_hex_addr", sess.hexBaseAddr)
            .putString("last_tab", sess.activeTabName)
            .apply()
    }

    fun loadSession(context: Context): SavedSession? {
        val sp = context.getSharedPreferences(PREF_NAME, Context.MODE_PRIVATE)
        val path = sp.getString("last_path", null) ?: return null
        return SavedSession(
            path = path,
            arch = sp.getString("last_arch", null),
            base = sp.getString("last_base", null),
            apkEntry = sp.getString("last_apk_entry", null),
            currentAddr = sp.getLong("last_addr", 0L),
            hexBaseAddr = sp.getLong("last_hex_addr", 0L),
            activeTabName = sp.getString("last_tab", "IDA_VIEW") ?: "IDA_VIEW"
        )
    }

    fun clearSession(context: Context) {
        context.getSharedPreferences(PREF_NAME, Context.MODE_PRIVATE).edit()
            .remove("last_path")
            .remove("last_arch")
            .remove("last_base")
            .remove("last_apk_entry")
            .remove("last_addr")
            .remove("last_hex_addr")
            .remove("last_tab")
            .apply()
    }
}
