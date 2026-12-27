package com.oktadev.idars.vm

import android.app.Application
import android.net.Uri
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import com.oktadev.idars.engine.*
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import java.io.File

enum class IdaTab(val title: String) {
    IDA_VIEW("IDA View"),
    GRAPH("Graph"),
    PSEUDOCODE("Pseudocode"),
    HEX("Hex"),
    FUNCTIONS("Functions"),
    STRINGS("Strings"),
    IMPORTS("Imports"),
    EXPORTS("Exports"),
    XREFS("XRefs"),
    SEGMENTS("Segments"),
    DEBUGGER("Debugger"),
    SCRIPT("Script")
}

data class IdaUiState(
    val activeTab: IdaTab = IdaTab.IDA_VIEW,
    val settings: IdaSettings = IdaSettings(),
    val highlightedToken: String? = null,
    val darkTheme: Boolean = true,
    val rootAvailable: Boolean = false,
    val rootBoostEnabled: Boolean = false,
    val busy: Boolean = false,
    val loadingLabel: String? = null,
    val loadPercent: Int = 0,
    val loadStage: String = "",
    val loadDetail: String = "",
    val analysisCompleted: Boolean = false,
    val loadingMore: Boolean = false,
    val hexLoadingMore: Boolean = false,
    val showBytes: Boolean = true,
    val showOffsets: Boolean = true,
    val scrollTargetIndex: Int? = null,
    val statusMessage: String? = null,
    val binaryInfo: BinaryInfo? = null,
    val lastArch: String? = null,
    val lastBase: String? = null,
    val lastApkEntry: String? = null,
    val currentAddr: Long = 0L,
    val hexBaseAddr: Long = 0L,
    val navHistory: List<Long> = emptyList(),
    val selectedInsn: InsnItem? = null,
    val disasm: List<InsnItem> = emptyList(),
    val cfg: CfgGraph? = null,
    val callGraph: CallGraphData? = null,
    val showCallGraph: Boolean = false,
    val decompiled: DecompileResult? = null,
    val hexRows: List<HexRow> = emptyList(),
    val functions: List<FunctionItem> = emptyList(),
    val strings: List<StringItem> = emptyList(),
    val imports: List<ImportItem> = emptyList(),
    val exports: List<ExportItem> = emptyList(),
    val xrefs: List<XrefItem> = emptyList(),
    val patches: List<PatchEntry> = emptyList(),
    val bookmarks: List<BookmarkItem> = emptyList(),
    val structs: List<StructDef> = emptyList(),
    val searchHits: List<SearchHit> = emptyList(),
    val sigMatches: List<SigMatch> = emptyList(),
    val sdkDump: SdkDumpResult? = null,
    val scriptCode: String = """// IDA-RS Offline Script (IDC / IDAPython-style)
info();
list_funcs();
// set_name(0x1000, "entry_main");
// set_cmt(0x1000, "analyzed on Android", 0);
""",
    val scriptOutput: List<String> = emptyList(),
    val debugger: DebuggerState = DebuggerState(),
    val processes: List<ProcItem> = emptyList(),
    val installedApps: List<InstalledAppItem> = emptyList(),
    val apkEntries: List<ApkEntryItem> = emptyList(),
    val activeApkPath: String? = null,
    val actionBarExpanded: Boolean = true
)

class IdaViewModel(app: Application) : AndroidViewModel(app) {
    private val engine = RustEngineClient(app)
    private val rootDbg = RootDbgClient(app)

    private val _state = MutableStateFlow(IdaUiState())
    val state: StateFlow<IdaUiState> = _state.asStateFlow()

    init {
        val loaded = IdaPrefs.load(app)
        _state.update {
            it.copy(
                settings = loaded,
                darkTheme = loaded.theme != IdaThemePreset.CLASSIC_LIGHT,
                showBytes = loaded.opcodeBytes > 0,
                showOffsets = loaded.showFileOffsets
            )
        }
        viewModelScope.launch {
            val hasRoot = rootDbg.checkRootAvailable()
            _state.update { it.copy(rootAvailable = hasRoot) }
        }
        // Auto-resume last saved session so user never loses progress on reopen
        val saved = IdaPrefs.loadSession(app)
        if (saved != null && File(saved.path).exists()) {
            loadBinaryPath(
                path = saved.path,
                arch = saved.arch,
                base = saved.base,
                apkEntry = saved.apkEntry,
                resumeAddr = saved.currentAddr,
                resumeHexAddr = saved.hexBaseAddr,
                resumeTabName = saved.activeTabName
            )
        }
    }

    private fun autoSaveFileFor(sha256: String): File {
        val dir = File(getApplication<Application>().filesDir, "autosave").apply { mkdirs() }
        return File(dir, "$sha256.ridb")
    }

    fun autoSaveSession() {
        val st = _state.value
        val info = st.binaryInfo ?: return
        val realPath = info.path.substringBefore("!/")
        IdaPrefs.saveSession(
            getApplication(),
            SavedSession(
                path = realPath,
                arch = st.lastArch,
                base = st.lastBase,
                apkEntry = st.lastApkEntry,
                currentAddr = st.currentAddr,
                hexBaseAddr = st.hexBaseAddr,
                activeTabName = st.activeTab.name
            )
        )
        viewModelScope.launch {
            runCatching { engine.saveDb(autoSaveFileFor(info.sha256).absolutePath) }
        }
    }

    fun updateSettings(transform: (IdaSettings) -> IdaSettings) {
        val next = transform(_state.value.settings)
        IdaPrefs.save(getApplication(), next)
        _state.update {
            it.copy(
                settings = next,
                darkTheme = next.theme != IdaThemePreset.CLASSIC_LIGHT,
                showBytes = next.opcodeBytes > 0,
                showOffsets = next.showFileOffsets
            )
        }
    }

    fun resetSettings() {
        val def = IdaSettings()
        IdaPrefs.save(getApplication(), def)
        _state.update {
            it.copy(
                settings = def,
                darkTheme = true,
                showBytes = def.opcodeBytes > 0,
                showOffsets = def.showFileOffsets,
                statusMessage = "IDA Options reset to defaults"
            )
        }
    }

    fun toggleHighlightToken(token: String?) {
        val clean = token?.trim()?.takeIf { it.length >= 2 }
        _state.update { cur ->
            val next = if (cur.highlightedToken.equals(clean, ignoreCase = true)) null else clean
            cur.copy(highlightedToken = next)
        }
    }

    fun selectTab(tab: IdaTab) {
        _state.update { it.copy(activeTab = tab) }
        val info = _state.value.binaryInfo ?: return
        val addr = _state.value.currentAddr.takeIf { it > 0 } ?: info.defaultCodeAddr.coerceAtLeast(info.baseAddr)
        when (tab) {
            IdaTab.GRAPH -> if (_state.value.cfg?.funcAddr != addr) loadGraph(addr)
            IdaTab.PSEUDOCODE -> if (_state.value.decompiled?.funcAddr != addr) loadDecompile(addr)
            IdaTab.HEX -> if (_state.value.hexRows.isEmpty()) loadHex(_state.value.hexBaseAddr.takeIf { it > 0 } ?: info.baseAddr)
            IdaTab.XREFS -> if (_state.value.xrefs.isEmpty()) loadXrefs(null)
            else -> {}
        }
        autoSaveSession()
    }

    fun toggleTheme() {
        val cur = _state.value.settings.theme
        val next = if (cur == IdaThemePreset.CLASSIC_LIGHT) IdaThemePreset.IDA_DARK else IdaThemePreset.CLASSIC_LIGHT
        updateSettings { it.copy(theme = next) }
    }
    fun toggleActionBar() = _state.update { it.copy(actionBarExpanded = !it.actionBarExpanded) }
    fun clearStatus() = _state.update { it.copy(statusMessage = null) }
    fun clearSdkDump() = _state.update { it.copy(sdkDump = null) }
    fun toggleShowBytes() = updateSettings {
        it.copy(opcodeBytes = if (it.opcodeBytes == 0) 4 else if (it.opcodeBytes == 4) 8 else 0)
    }
    fun toggleShowOffsets() = updateSettings { it.copy(showFileOffsets = !it.showFileOffsets) }
    fun clearScrollTarget() = _state.update { it.copy(scrollTargetIndex = null) }
    fun updateScriptCode(code: String) = _state.update { it.copy(scriptCode = code) }

    fun selectInstruction(insn: InsnItem?, syncCurrent: Boolean = true) = _state.update {
        it.copy(selectedInsn = insn, currentAddr = if (syncCurrent && insn != null) insn.addr else it.currentAddr)
    }

    fun setRootBoost(enabled: Boolean) {
        _state.update {
            it.copy(
                rootBoostEnabled = enabled && it.rootAvailable,
                statusMessage = if (enabled && it.rootAvailable) "Root-Boost enabled" else "Non-Root mode active"
            )
        }
    }

    fun openSafUri(uri: Uri) = runTask("Copying target...") {
        val file = ApkExtractor.copyUriToCache(getApplication(), uri)
        if (file.name.endsWith(".apk", ignoreCase = true)) {
            inspectApk(file.absolutePath)
        } else {
            loadBinaryPath(file.absolutePath)
        }
    }

    fun inspectApk(apkPath: String) = runTask("Reading APK...") {
        val entries = engine.listApkEntries(apkPath)
        _state.update {
            it.copy(
                activeApkPath = apkPath,
                apkEntries = entries,
                statusMessage = "Found ${entries.size} DEX/SO entries in APK"
            )
        }
    }

    fun loadInstalledApps() = runTask("Listing installed apps...") {
        val apps = ApkExtractor.listInstalledApps(getApplication())
        _state.update { it.copy(installedApps = apps) }
    }

    fun loadBinaryPath(
        path: String,
        arch: String? = null,
        base: String? = null,
        apkEntry: String? = null,
        resumeAddr: Long? = null,
        resumeHexAddr: Long? = null,
        resumeTabName: String? = null
    ) = runTask("Opening ${path.substringAfterLast('/')}...") {
        val autoAn = _state.value.settings.autoAnalyze
        _state.update {
            it.copy(
                loadPercent = 2,
                loadStage = if (autoAn) "Starting full auto-analysis" else "Loading headers (Auto-Analysis OFF)",
                loadDetail = path.substringAfterLast('/')
            )
        }
        val info = engine.loadBinary(path, arch, base, apkEntry, autoAnalyze = autoAn) { pct, stage, detail ->
            _state.update {
                it.copy(
                    loadPercent = pct,
                    loadStage = stage,
                    loadDetail = detail,
                    loadingLabel = "$pct% · $stage"
                )
            }
        }
        // Restore auto-saved .ridb annotations if available
        val autoDb = autoSaveFileFor(info.sha256)
        if (autoDb.exists()) {
            runCatching { engine.loadDb(autoDb.absolutePath) }
        }
        val start = resumeAddr?.takeIf { it > 0L }
            ?: if (info.defaultCodeAddr > 0L) info.defaultCodeAddr
            else if (info.entryPoint > 0L) info.entryPoint
            else info.baseAddr
        val hexStart = resumeHexAddr?.takeIf { it >= info.baseAddr } ?: info.baseAddr
        val insns = engine.disasmWindow(start, before = 60, after = 300)
        val targetIdx = insns.indexOfFirst { it.addr >= start }.takeIf { it >= 0 } ?: 0
        val funcs = engine.functions("", 0, 500)
        val strs = engine.strings("", 0, 500)
        val imps = engine.imports("")
        val exps = engine.exports("")
        val xrs = engine.xrefs(null, "")
        val hexRows = engine.hex(hexStart, 96, 16)
        val patches = runCatching { engine.patches() }.getOrDefault(emptyList())
        val bms = runCatching { engine.bookmarks() }.getOrDefault(emptyList())
        val tab = resumeTabName?.let { n -> IdaTab.entries.firstOrNull { it.name == n } } ?: IdaTab.IDA_VIEW

        _state.update {
            it.copy(
                binaryInfo = info,
                lastArch = arch,
                lastBase = base,
                lastApkEntry = apkEntry,
                analysisCompleted = autoAn,
                currentAddr = start,
                hexBaseAddr = hexStart,
                navHistory = emptyList(),
                selectedInsn = insns.getOrNull(targetIdx),
                disasm = insns,
                scrollTargetIndex = targetIdx,
                functions = funcs,
                strings = strs,
                imports = imps,
                exports = exps,
                xrefs = xrs,
                hexRows = hexRows,
                patches = patches,
                bookmarks = bms,
                cfg = null,
                decompiled = null,
                loadPercent = 100,
                activeTab = tab,
                statusMessage = if (resumeAddr != null) "Restored session @ ${start.toHex()}"
                else "100% · ${info.functionCount} funcs · ${info.xrefCount} xrefs · ${info.stringCount} strs"
            )
        }
        autoSaveSession()
    }

    fun runManualAnalysis() = runTask("Running full auto-analysis...") {
        if (_state.value.binaryInfo == null) return@runTask
        val info = engine.runAnalysis { pct, stage, detail ->
            _state.update {
                it.copy(
                    loadPercent = pct,
                    loadStage = stage,
                    loadDetail = detail,
                    loadingLabel = "$pct% · $stage"
                )
            }
        }
        val cur = _state.value.currentAddr
        val insns = engine.disasmWindow(cur, before = 60, after = 300)
        val funcs = engine.functions("", 0, 500)
        val strs = engine.strings("", 0, 500)
        val xrs = engine.xrefs(null, "")
        _state.update {
            it.copy(
                binaryInfo = info,
                analysisCompleted = true,
                disasm = insns,
                functions = funcs,
                strings = strs,
                xrefs = xrs,
                loadPercent = 100,
                statusMessage = "Analysis 100% · ${info.functionCount} funcs · ${info.xrefCount} xrefs"
            )
        }
        autoSaveSession()
    }

    fun jumpTo(addr: Long, switchToDisasm: Boolean = true) = runTask("Jumping to ${addr.toHex()}...") {
        val prev = _state.value.currentAddr
        val hist = if (prev != addr && prev != 0L) (_state.value.navHistory + prev).takeLast(64) else _state.value.navHistory
        val insns = engine.disasmWindow(addr, before = 60, after = 300)
        val targetIdx = insns.indexOfFirst { it.addr >= addr }.takeIf { it >= 0 } ?: 0
        _state.update {
            it.copy(
                currentAddr = addr,
                selectedInsn = insns.getOrNull(targetIdx),
                navHistory = hist,
                disasm = insns,
                scrollTargetIndex = targetIdx,
                activeTab = if (switchToDisasm) IdaTab.IDA_VIEW else it.activeTab
            )
        }
        when (_state.value.activeTab) {
            IdaTab.GRAPH -> loadGraph(addr)
            IdaTab.PSEUDOCODE -> loadDecompile(addr)
            IdaTab.HEX -> loadHex(addr)
            else -> {}
        }
        autoSaveSession()
    }

    fun jumpInput(raw: String) = runTask("Resolving $raw...") {
        val addr = engine.resolveAddr(raw)
        jumpTo(addr, switchToDisasm = true)
    }

    fun appendMoreDisasm() {
        val st = _state.value
        if (st.loadingMore || st.busy || st.disasm.isEmpty()) return
        val last = st.disasm.last()
        val nextAddr = last.addr + last.size.toLong().coerceAtLeast(1L)
        viewModelScope.launch {
            _state.update { it.copy(loadingMore = true) }
            try {
                val more = engine.disasm(nextAddr, 260, false)
                if (more.isNotEmpty()) {
                    _state.update { cur ->
                        val existing = cur.disasm.map { it.addr }.toHashSet()
                        val fresh = more.filter { it.addr !in existing }
                        val merged = (cur.disasm + fresh).takeLast(2400)
                        cur.copy(disasm = merged)
                    }
                }
            } catch (_: Exception) {
            } finally {
                _state.update { it.copy(loadingMore = false) }
            }
        }
    }

    suspend fun prependMoreDisasm(): Int {
        val st = _state.value
        if (st.loadingMore || st.busy || st.disasm.isEmpty()) return 0
        val first = st.disasm.first().addr
        val base = st.binaryInfo?.baseAddr ?: 0L
        if (first <= base) return 0
        _state.update { it.copy(loadingMore = true) }
        return try {
            val step = when (st.binaryInfo?.arch) {
                "arm64", "arm", "mips32", "mips64", "riscv32", "riscv64" -> 4L
                "thumb" -> 2L
                else -> 1L
            }
            val fetchStart = (first - 200L * step).coerceAtLeast(base)
            val beforeList = engine.disasm(fetchStart, 220, false).filter { it.addr < first }
            if (beforeList.isNotEmpty()) {
                var added = 0
                _state.update { cur ->
                    val existing = cur.disasm.map { it.addr }.toHashSet()
                    val fresh = beforeList.filter { it.addr !in existing }
                    added = fresh.size
                    val merged = (fresh + cur.disasm).take(2400)
                    cur.copy(disasm = merged)
                }
                added
            } else 0
        } catch (_: Exception) {
            0
        } finally {
            _state.update { it.copy(loadingMore = false) }
        }
    }

    fun navigateBack() {
        val hist = _state.value.navHistory
        if (hist.isEmpty()) return
        val target = hist.last()
        _state.update { it.copy(navHistory = hist.dropLast(1)) }
        jumpTo(target, switchToDisasm = true)
    }

    fun loadGraph(addr: Long = _state.value.currentAddr) = runTask("Building graph...") {
        val cfg = engine.cfg(addr)
        val cg = engine.callGraph(addr)
        _state.update { it.copy(cfg = cfg, callGraph = cg, activeTab = IdaTab.GRAPH) }
    }

    fun toggleGraphMode() = _state.update { it.copy(showCallGraph = !it.showCallGraph) }

    fun loadDecompile(addr: Long = _state.value.currentAddr) = runTask("Decompiling...") {
        val dec = engine.decompile(addr)
        _state.update { it.copy(decompiled = dec, activeTab = IdaTab.PSEUDOCODE) }
    }

    fun loadHex(addr: Long = _state.value.hexBaseAddr) = runTask("Reading hex @ ${addr.toHex()}...") {
        val aligned = addr and -16L
        val rows = engine.hex(aligned, 96, 16)
        _state.update { it.copy(hexBaseAddr = aligned, hexRows = rows) }
    }

    fun appendMoreHex() {
        val st = _state.value
        if (st.hexLoadingMore || st.busy || st.hexRows.isEmpty()) return
        val nextAddr = st.hexRows.last().addr + 16L
        viewModelScope.launch {
            _state.update { it.copy(hexLoadingMore = true) }
            try {
                val more = engine.hex(nextAddr, 96, 16)
                if (more.isNotEmpty()) {
                    _state.update { cur ->
                        val existing = cur.hexRows.map { it.addr }.toHashSet()
                        val fresh = more.filter { it.addr !in existing }
                        cur.copy(hexRows = (cur.hexRows + fresh).takeLast(2000))
                    }
                }
            } catch (_: Exception) {
            } finally {
                _state.update { it.copy(hexLoadingMore = false) }
            }
        }
    }

    suspend fun prependMoreHex(): Int {
        val st = _state.value
        if (st.hexLoadingMore || st.busy || st.hexRows.isEmpty()) return 0
        val first = st.hexRows.first().addr
        val base = st.binaryInfo?.baseAddr ?: 0L
        if (first <= base) return 0
        _state.update { it.copy(hexLoadingMore = true) }
        return try {
            val start = (first - 64L * 16L).coerceAtLeast(base)
            val before = engine.hex(start, 64, 16).filter { it.addr < first }
            if (before.isNotEmpty()) {
                var added = 0
                _state.update { cur ->
                    val existing = cur.hexRows.map { it.addr }.toHashSet()
                    val fresh = before.filter { it.addr !in existing }
                    added = fresh.size
                    cur.copy(hexRows = (fresh + cur.hexRows).take(2000))
                }
                added
            } else 0
        } catch (_: Exception) {
            0
        } finally {
            _state.update { it.copy(hexLoadingMore = false) }
        }
    }

    fun searchFunctions(query: String) = runTask("Filtering functions...") {
        val list = engine.functions(query, 0, 500)
        _state.update { it.copy(functions = list) }
    }

    fun searchStrings(query: String) = runTask("Filtering strings...") {
        val list = engine.strings(query, 0, 500)
        _state.update { it.copy(strings = list) }
    }

    fun searchImports(query: String) = runTask("Filtering imports...") {
        val list = engine.imports(query)
        _state.update { it.copy(imports = list) }
    }

    fun searchExports(query: String) = runTask("Filtering exports...") {
        val list = engine.exports(query)
        _state.update { it.copy(exports = list) }
    }

    fun searchXrefs(query: String) = runTask("Filtering XRefs...") {
        val list = engine.xrefs(null, query)
        _state.update { it.copy(xrefs = list) }
    }

    fun loadXrefs(addr: Long?) = runTask("Loading XRefs...") {
        val list = engine.xrefs(addr, "")
        _state.update {
            it.copy(
                xrefs = list,
                activeTab = IdaTab.XREFS,
                statusMessage = if (addr != null) "${list.size} XRefs for ${addr.toHex()}" else "${list.size} XRefs"
            )
        }
    }

    fun dumpSdk(saveToDisk: Boolean = false, filter: String = "") = runTask("Dumping SDK...") {
        val outDir = if (saveToDisk) {
            val baseName = _state.value.binaryInfo?.path?.substringAfterLast('/')?.replace('.', '_') ?: "target"
            File(getApplication<Application>().getExternalFilesDir(null), "sdk_dump/$baseName").absolutePath
        } else null
        val res = engine.dumpSdk(outDir, filter)
        _state.update {
            it.copy(
                sdkDump = res,
                statusMessage = if (res.savedFiles.isNotEmpty()) "SDK saved: ${res.savedFiles.first()}"
                else "SDK: ${res.classCount} classes · ${res.methodCount} methods · ${res.jniCount} JNI"
            )
        }
    }

    fun rename(addr: Long, newName: String) = runTask("Renaming...") {
        engine.rename(addr, newName)
        val funcs = engine.functions()
        val insns = engine.disasmWindow(_state.value.currentAddr, 60, 300)
        _state.update { it.copy(functions = funcs, disasm = insns, statusMessage = "Renamed ${addr.toHex()} -> $newName") }
        autoSaveSession()
    }

    fun setComment(addr: Long, text: String, repeatable: Boolean = false) = runTask("Commenting...") {
        engine.comment(addr, text, repeatable)
        val insns = engine.disasmWindow(_state.value.currentAddr, 60, 300)
        _state.update { it.copy(disasm = insns, statusMessage = "Comment saved at ${addr.toHex()}") }
        autoSaveSession()
    }

    fun makeFunction(addr: Long) = runTask("Creating function...") {
        val funcs = engine.makeFunction(addr)
        _state.update { it.copy(functions = funcs, statusMessage = "Function created at ${addr.toHex()}") }
        autoSaveSession()
    }

    fun addBookmark(addr: Long, label: String, note: String = "") = runTask("Adding bookmark...") {
        val bms = engine.addBookmark(addr, label, note)
        _state.update { it.copy(bookmarks = bms, statusMessage = "Bookmarked ${addr.toHex()}") }
        autoSaveSession()
    }

    fun applyPatch(addr: Long, hexBytes: String? = null, quick: String? = null, note: String = "") =
        runTask("Patching...") {
            engine.patch(addr, hexBytes, quick, note)
            val patches = engine.patches()
            val insns = engine.disasmWindow(_state.value.currentAddr, 60, 300)
            val hexRows = engine.hex(_state.value.hexBaseAddr, 96, 16)
            _state.update {
                it.copy(patches = patches, disasm = insns, hexRows = hexRows, statusMessage = "Patched at ${addr.toHex()}")
            }
            autoSaveSession()
        }

    fun revertPatch(index: Int? = null, all: Boolean = false) = runTask("Reverting patch...") {
        val patches = engine.revertPatch(index, all)
        val insns = engine.disasmWindow(_state.value.currentAddr, 60, 300)
        val hexRows = engine.hex(_state.value.hexBaseAddr, 96, 16)
        _state.update { it.copy(patches = patches, disasm = insns, hexRows = hexRows, statusMessage = "Patch reverted") }
        autoSaveSession()
    }

    fun savePatchedBinary(fileName: String = "patched_output.bin") = runTask("Saving patched binary...") {
        val dir = File(getApplication<Application>().getExternalFilesDir(null), "exports").apply { mkdirs() }
        val out = File(dir, fileName)
        engine.savePatched(out.absolutePath)
        _state.update { it.copy(statusMessage = "Saved: ${out.absolutePath}") }
    }

    fun search(query: String, mode: String) = runTask("Searching...") {
        val hits = engine.search(query, mode)
        _state.update { it.copy(searchHits = hits, statusMessage = "${hits.size} search hits") }
    }

    fun scanSignatures(sigPath: String? = null) = runTask("Scanning signatures...") {
        val matches = engine.sigScan(sigPath)
        _state.update { it.copy(sigMatches = matches, statusMessage = "${matches.size} signature matches") }
    }

    fun runScript() = runTask("Running script...") {
        val res = engine.runScript(_state.value.scriptCode)
        val lines = if (res.error != null) res.output + "ERROR: ${res.error}" else res.output
        val insns = if (res.modified) engine.disasmWindow(_state.value.currentAddr, 60, 300) else _state.value.disasm
        val funcs = if (res.modified) engine.functions() else _state.value.functions
        _state.update {
            it.copy(
                scriptOutput = lines,
                disasm = insns,
                functions = funcs,
                statusMessage = if (res.error != null) "Script error" else "Script finished (${lines.size} lines)"
            )
        }
        if (res.modified) autoSaveSession()
    }

    fun saveRidb() = runTask("Saving .ridb...") {
        val dir = File(getApplication<Application>().getExternalFilesDir(null), "projects").apply { mkdirs() }
        val baseName = _state.value.binaryInfo?.path?.substringAfterLast('/') ?: "project"
        val out = File(dir, "$baseName.ridb")
        engine.saveDb(out.absolutePath)
        _state.update { it.copy(statusMessage = "Saved .ridb: ${out.absolutePath}") }
    }

    fun exportIdc() = runTask("Exporting .idc...") {
        val dir = File(getApplication<Application>().getExternalFilesDir(null), "exports").apply { mkdirs() }
        val out = File(dir, "annotations.idc")
        engine.exportIdc(out.absolutePath)
        _state.update { it.copy(statusMessage = "Exported: ${out.absolutePath}") }
    }

    fun exportJson() = runTask("Exporting .json...") {
        val dir = File(getApplication<Application>().getExternalFilesDir(null), "exports").apply { mkdirs() }
        val out = File(dir, "annotations.json")
        engine.exportJson(out.absolutePath)
        _state.update { it.copy(statusMessage = "Exported: ${out.absolutePath}") }
    }

    fun gdbConnect(endpoint: String) = runTask("Connecting GDB $endpoint...") {
        val st = engine.gdbConnect(endpoint)
        _state.update { it.copy(debugger = st, statusMessage = "GDB connected: $endpoint") }
    }

    fun gdbDisconnect() = runTask("Disconnecting...") {
        val st = engine.gdbDisconnect()
        _state.update { it.copy(debugger = st, statusMessage = "Debugger disconnected") }
    }

    fun listRootProcesses() = runTask("Listing processes (Root)...") {
        if (!_state.value.rootBoostEnabled) error("Enable Root-Boost in Settings first")
        val procs = rootDbg.listProcesses()
        _state.update { it.copy(processes = procs, statusMessage = "${procs.size} processes") }
    }

    fun rootAttach(pid: Int) = runTask("Attaching PID $pid...") {
        if (!_state.value.rootBoostEnabled) error("Enable Root-Boost first")
        rootDbg.attach(pid)
        val regs = rootDbg.regs()
        val maps = rootDbg.maps(pid)
        _state.update {
            it.copy(
                debugger = DebuggerState(
                    mode = "root_ptrace",
                    connected = true,
                    attachedPid = pid,
                    stopReason = "attached",
                    registers = regs,
                    maps = maps
                ),
                statusMessage = "Attached to PID $pid"
            )
        }
    }

    fun rootDetach() = runTask("Detaching...") {
        rootDbg.detach()
        _state.update { it.copy(debugger = DebuggerState(), statusMessage = "Detached") }
    }

    fun dbgAction(action: String, addr: Long? = null) = runTask("DBG $action...") {
        val d = _state.value.debugger
        if (d.mode == "root_ptrace") {
            when (action) {
                "step" -> {
                    val regs = rootDbg.step()
                    _state.update { it.copy(debugger = d.copy(registers = regs, stopReason = "step")) }
                }
                "cont" -> {
                    val regs = rootDbg.cont()
                    _state.update { it.copy(debugger = d.copy(registers = regs, stopReason = "stopped")) }
                }
                "regs" -> {
                    val regs = rootDbg.regs()
                    _state.update { it.copy(debugger = d.copy(registers = regs)) }
                }
                "maps" -> {
                    val maps = rootDbg.maps(d.attachedPid)
                    _state.update { it.copy(debugger = d.copy(maps = maps)) }
                }
                "set_bp" -> if (addr != null) {
                    val bps = rootDbg.setBp(addr)
                    _state.update { it.copy(debugger = d.copy(breakpoints = bps)) }
                }
                "del_bp" -> if (addr != null) {
                    val bps = rootDbg.delBp(addr)
                    _state.update { it.copy(debugger = d.copy(breakpoints = bps)) }
                }
                "read_mem" -> if (addr != null) {
                    val hex = rootDbg.readMem(addr, 128)
                    _state.update { it.copy(debugger = d.copy(memHex = hex)) }
                }
            }
        } else if (d.mode == "gdb") {
            val res = engine.gdbCmd(action, addr)
            _state.update {
                it.copy(debugger = if (action == "read_mem") d.copy(memHex = res.memHex) else res.copy(maps = d.maps))
            }
        } else {
            error("Connect Remote GDB or attach a process with Root-Boost first")
        }
    }

    private fun runTask(label: String, block: suspend () -> Unit) {
        viewModelScope.launch {
            _state.update { it.copy(busy = true, loadingLabel = label) }
            try {
                block()
            } catch (e: Exception) {
                _state.update { it.copy(statusMessage = "Error: ${e.message ?: label}") }
            } finally {
                _state.update { it.copy(busy = false, loadingLabel = null) }
            }
        }
    }

    override fun onCleared() {
        autoSaveSession()
        engine.close()
        rootDbg.close()
        super.onCleared()
    }
}
