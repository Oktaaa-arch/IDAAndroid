package com.oktadev.idars.ui

import androidx.compose.foundation.background
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Menu
import androidx.compose.material.icons.filled.KeyboardArrowDown
import androidx.compose.material.icons.filled.KeyboardArrowUp
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import com.oktadev.idars.engine.InstalledAppItem
import com.oktadev.idars.engine.toHex
import com.oktadev.idars.ui.components.*
import com.oktadev.idars.ui.screens.*
import com.oktadev.idars.ui.theme.IdaMonoStyle
import com.oktadev.idars.vm.IdaTab
import com.oktadev.idars.vm.IdaUiState
import com.oktadev.idars.vm.IdaViewModel
import kotlinx.coroutines.launch

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun MainScreen(
    vm: IdaViewModel,
    onPickFile: () -> Unit
) {
    val state by vm.state.collectAsState()
    val drawerState = rememberDrawerState(DrawerValue.Closed)
    val scope = rememberCoroutineScope()
    val snackbarHostState = remember { SnackbarHostState() }
    val clipboard = androidx.compose.ui.platform.LocalClipboardManager.current

    var showJump by remember { mutableStateOf(false) }
    var showSearch by remember { mutableStateOf(false) }
    var showPatch by remember { mutableStateOf(false) }
    var patchTargetAddr by remember { mutableLongStateOf(0L) }
    var showRename by remember { mutableStateOf(false) }
    var showComment by remember { mutableStateOf(false) }
    var showApkDialog by remember { mutableStateOf(false) }
    var showSettings by remember { mutableStateOf(false) }
    var showCompat by remember { mutableStateOf(false) }
    var showContextSheet by remember { mutableStateOf(false) }

    LaunchedEffect(state.statusMessage) {
        val msg = state.statusMessage ?: return@LaunchedEffect
        snackbarHostState.showSnackbar(msg, duration = SnackbarDuration.Short)
        vm.clearStatus()
    }

    ModalNavigationDrawer(
        drawerState = drawerState,
        drawerContent = {
            ModalDrawerSheet {
                Text(
                    "IDA-RS Android",
                    style = MaterialTheme.typography.titleMedium,
                    color = MaterialTheme.colorScheme.primary,
                    modifier = Modifier.padding(16.dp)
                )
                Text(
                    if (state.rootBoostEnabled) "Mode: Root-Boost (su)" else "Mode: Non-Root Standalone",
                    style = IdaMonoStyle,
                    modifier = Modifier.padding(horizontal = 16.dp, vertical = 4.dp)
                )
                HorizontalDivider(Modifier.padding(vertical = 8.dp))
                NavigationDrawerItem(
                    label = { Text("Open Binary / APK (SAF)") },
                    selected = false,
                    onClick = { scope.launch { drawerState.close() }; onPickFile() }
                )
                NavigationDrawerItem(
                    label = { Text("Installed App / APK Extractor") },
                    selected = false,
                    onClick = {
                        scope.launch { drawerState.close() }
                        vm.loadInstalledApps()
                        showApkDialog = true
                    }
                )
                NavigationDrawerItem(
                    label = { Text("Dump SDK (C++ / JNI / Offsets)") },
                    selected = false,
                    onClick = { scope.launch { drawerState.close() }; vm.dumpSdk(saveToDisk = false) }
                )
                NavigationDrawerItem(
                    label = { Text("Scan Signatures (FLIRT / Built-in)") },
                    selected = false,
                    onClick = { scope.launch { drawerState.close() }; vm.scanSignatures() }
                )
                NavigationDrawerItem(
                    label = { Text("Save Project (.ridb)") },
                    selected = false,
                    onClick = { scope.launch { drawerState.close() }; vm.saveRidb() }
                )
                NavigationDrawerItem(
                    label = { Text("Export .idc Script") },
                    selected = false,
                    onClick = { scope.launch { drawerState.close() }; vm.exportIdc() }
                )
                NavigationDrawerItem(
                    label = { Text("Export .json Annotations") },
                    selected = false,
                    onClick = { scope.launch { drawerState.close() }; vm.exportJson() }
                )
                HorizontalDivider(Modifier.padding(vertical = 8.dp))
                NavigationDrawerItem(
                    label = { Text("Settings (Theme / Root-Boost)") },
                    selected = false,
                    onClick = { scope.launch { drawerState.close() }; showSettings = true }
                )
                NavigationDrawerItem(
                    label = { Text("Compatibility Matrix") },
                    selected = false,
                    onClick = { scope.launch { drawerState.close() }; showCompat = true }
                )
            }
        }
    ) {
        Scaffold(
            snackbarHost = { SnackbarHost(snackbarHostState) },
            topBar = {
                Column {
                    TopAppBar(
                        title = {
                            Column {
                                Text(
                                    state.binaryInfo?.path?.substringAfterLast('/') ?: "IDA-RS Android",
                                    maxLines = 1,
                                    style = MaterialTheme.typography.titleMedium
                                )
                                if (state.binaryInfo != null) {
                                    Text(
                                        "${state.currentAddr.toHex()} · ${state.binaryInfo?.arch?.uppercase()}",
                                        style = IdaMonoStyle,
                                        color = MaterialTheme.colorScheme.primary
                                    )
                                }
                            }
                        },
                        navigationIcon = {
                            IconButton(onClick = { scope.launch { drawerState.open() } }) {
                                Icon(Icons.Default.Menu, contentDescription = "Drawer")
                            }
                        },
                        actions = {
                            if (state.busy) {
                                CircularProgressIndicator(
                                    modifier = Modifier.size(20.dp).padding(end = 4.dp),
                                    strokeWidth = 2.dp
                                )
                            }
                            TextButton(onClick = { vm.toggleTheme() }) {
                                Text(if (state.darkTheme) "Light" else "Dark")
                            }
                        }
                    )
                    // IDA-Style Horizontal Scrollable Tab Dock
                    ScrollableTabRow(
                        selectedTabIndex = state.activeTab.ordinal,
                        edgePadding = 4.dp,
                        containerColor = MaterialTheme.colorScheme.surface
                    ) {
                        IdaTab.entries.forEach { tab ->
                            Tab(
                                selected = state.activeTab == tab,
                                onClick = { vm.selectTab(tab) },
                                text = {
                                    Text(
                                        tab.title,
                                        maxLines = 1,
                                        fontWeight = if (state.activeTab == tab) FontWeight.Bold else FontWeight.Normal
                                    )
                                }
                            )
                        }
                    }
                }
            },
            bottomBar = {
                IdaActionBar(
                    state = state,
                    onToggle = { vm.toggleActionBar() },
                    onJump = { showJump = true },
                    onXrefs = { vm.loadXrefs(state.currentAddr) },
                    onRename = { showRename = true },
                    onComment = { showComment = true },
                    onSpace = {
                        if (state.activeTab == IdaTab.GRAPH) vm.selectTab(IdaTab.IDA_VIEW)
                        else vm.loadGraph(state.currentAddr)
                    },
                    onDecompile = { vm.loadDecompile(state.currentAddr) },
                    onBack = { vm.navigateBack() },
                    onSearch = { showSearch = true },
                    onPatch = {
                        patchTargetAddr = state.selectedInsn?.addr ?: state.currentAddr
                        showPatch = true
                    },
                    onDbgAction = { act -> vm.dbgAction(act, state.currentAddr) }
                )
            }
        ) { pad ->
            Box(Modifier.padding(pad).fillMaxSize()) {
                when (state.activeTab) {
                    IdaTab.IDA_VIEW -> IdaDisasmScreen(
                        info = state.binaryInfo,
                        instructions = state.disasm,
                        selectedAddr = state.selectedInsn?.addr ?: state.currentAddr,
                        settings = state.settings,
                        analysisCompleted = state.analysisCompleted,
                        highlightedToken = state.highlightedToken,
                        loadingLabel = state.loadingLabel,
                        loadPercent = state.loadPercent,
                        loadStage = state.loadStage,
                        loadDetail = state.loadDetail,
                        loadingMore = state.loadingMore,
                        scrollTargetIndex = state.scrollTargetIndex,
                        onToggleBytes = { vm.toggleShowBytes() },
                        onToggleSp = { vm.updateSettings { it.copy(showStackPointer = !it.showStackPointer) } },
                        onToggleHints = { vm.updateSettings { it.copy(showAutoComments = !it.showAutoComments) } },
                        onToggleAutoAnalyze = { vm.updateSettings { it.copy(autoAnalyze = !it.autoAnalyze) } },
                        onRunAnalysisNow = { vm.runManualAnalysis() },
                        onOpenSettings = { showSettings = true },
                        onOpenGraph = { vm.loadGraph(state.currentAddr) },
                        onOpenDecompile = { vm.loadDecompile(state.currentAddr) },
                        onOpenJump = { showJump = true },
                        onHighlightToken = { vm.toggleHighlightToken(it) },
                        onSelect = { vm.selectInstruction(it, syncCurrent = true) },
                        onJumpTarget = { vm.jumpTo(it) },
                        onLongPress = {
                            vm.selectInstruction(it, syncCurrent = true)
                            showContextSheet = true
                        },
                        onAppendMore = { vm.appendMoreDisasm() },
                        onPrependMore = { vm.prependMoreDisasm() },
                        onClearScrollTarget = { vm.clearScrollTarget() },
                        onOpenFile = onPickFile,
                        onOpenApk = {
                            vm.loadInstalledApps()
                            showApkDialog = true
                        }
                    )
                    IdaTab.GRAPH -> CfgGraphScreen(
                        cfg = state.cfg,
                        callGraph = state.callGraph,
                        showCallGraph = state.showCallGraph,
                        darkTheme = state.darkTheme,
                        onJumpBlock = { vm.jumpTo(it, true) },
                        onToggleMode = { vm.toggleGraphMode() },
                        onRefresh = { vm.loadGraph(state.currentAddr) }
                    )
                    IdaTab.PSEUDOCODE -> PseudocodeScreen(
                        result = state.decompiled,
                        darkTheme = state.darkTheme,
                        onLineClick = { vm.jumpTo(it, switchToDisasm = true) },
                        onRefresh = { vm.loadDecompile(state.currentAddr) }
                    )
                    IdaTab.HEX -> HexScreen(
                        rows = state.hexRows,
                        baseAddr = state.hexBaseAddr,
                        patches = state.patches,
                        loadingMore = state.hexLoadingMore,
                        onAppendMore = { vm.appendMoreHex() },
                        onPrependMore = { vm.prependMoreHex() },
                        onPatchAddr = { a -> patchTargetAddr = a; showPatch = true },
                        onRevertPatch = { vm.revertPatch(index = it) },
                        onRevertAll = { vm.revertPatch(all = true) },
                        onSavePatched = { vm.savePatchedBinary() }
                    )
                    IdaTab.FUNCTIONS -> FunctionsScreen(
                        items = state.functions,
                        totalCount = state.binaryInfo?.functionCount ?: state.functions.size,
                        onSearchBackend = { vm.searchFunctions(it) },
                        onJump = { vm.jumpTo(it, true) },
                        onDecompile = { vm.loadDecompile(it) }
                    )
                    IdaTab.STRINGS -> StringsScreen(
                        items = state.strings,
                        totalCount = state.binaryInfo?.stringCount ?: state.strings.size,
                        onSearchBackend = { vm.searchStrings(it) },
                        onJump = { vm.jumpTo(it, true) }
                    )
                    IdaTab.IMPORTS -> ImportsScreen(
                        items = state.imports,
                        totalCount = state.binaryInfo?.importCount ?: state.imports.size,
                        onSearchBackend = { vm.searchImports(it) },
                        onJump = { vm.jumpTo(it, true) }
                    )
                    IdaTab.EXPORTS -> ExportsScreen(
                        items = state.exports,
                        totalCount = state.binaryInfo?.exportCount ?: state.exports.size,
                        onSearchBackend = { vm.searchExports(it) },
                        onJump = { vm.jumpTo(it, true) }
                    )
                    IdaTab.XREFS -> XrefsScreen(
                        items = state.xrefs,
                        totalCount = state.binaryInfo?.xrefCount ?: state.xrefs.size,
                        onSearchBackend = { vm.searchXrefs(it) },
                        onJump = { vm.jumpTo(it, true) }
                    )
                    IdaTab.SEGMENTS -> SegmentsScreen(info = state.binaryInfo, onJump = { vm.jumpTo(it, true) })
                    IdaTab.DEBUGGER -> DebuggerScreen(
                        state = state.debugger,
                        rootAvailable = state.rootAvailable,
                        rootBoostEnabled = state.rootBoostEnabled,
                        processes = state.processes,
                        onConnectGdb = { vm.gdbConnect(it) },
                        onDisconnect = { vm.gdbDisconnect() },
                        onListProcs = { vm.listRootProcesses() },
                        onAttachRoot = { vm.rootAttach(it) },
                        onDetachRoot = { vm.rootDetach() },
                        onAction = { act, addr -> vm.dbgAction(act, addr) }
                    )
                    IdaTab.SCRIPT -> ScriptScreen(
                        code = state.scriptCode,
                        output = state.scriptOutput,
                        onCodeChange = { vm.updateScriptCode(it) },
                        onRun = { vm.runScript() },
                        onExportIdc = { vm.exportIdc() },
                        onExportJson = { vm.exportJson() }
                    )
                }
            }
        }
    }

    if (showContextSheet && state.selectedInsn != null) {
        val insn = state.selectedInsn!!
        ModalBottomSheet(onDismissRequest = { showContextSheet = false }) {
            Column(Modifier.padding(bottom = 24.dp)) {
                Text(
                    "${insn.addr.toHex()}  ${insn.mnemonic} ${insn.opStr}",
                    style = IdaMonoStyle,
                    color = MaterialTheme.colorScheme.primary,
                    modifier = Modifier.padding(horizontal = 16.dp, vertical = 8.dp)
                )
                HorizontalDivider()
                TextButton(onClick = { showContextSheet = false; showRename = true }, modifier = Modifier.fillMaxWidth()) { Text("Rename (N)") }
                TextButton(onClick = { showContextSheet = false; showComment = true }, modifier = Modifier.fillMaxWidth()) { Text("Comment (;)") }
                TextButton(onClick = { showContextSheet = false; vm.loadXrefs(insn.addr) }, modifier = Modifier.fillMaxWidth()) { Text("Show XRefs (X)") }
                TextButton(onClick = { showContextSheet = false; vm.loadDecompile(insn.addr) }, modifier = Modifier.fillMaxWidth()) { Text("Decompile Function (F5)") }
                TextButton(onClick = { showContextSheet = false; vm.loadGraph(insn.addr) }, modifier = Modifier.fillMaxWidth()) { Text("Open CFG Graph (Space)") }
                TextButton(onClick = { showContextSheet = false; vm.makeFunction(insn.addr) }, modifier = Modifier.fillMaxWidth()) { Text("Create Function (P)") }
                TextButton(onClick = { showContextSheet = false; vm.addBookmark(insn.addr, "bm_${insn.addr.toHex()}") }, modifier = Modifier.fillMaxWidth()) { Text("Add Bookmark") }
                TextButton(onClick = { showContextSheet = false; patchTargetAddr = insn.addr; showPatch = true }, modifier = Modifier.fillMaxWidth()) { Text("Patch Instruction") }
            }
        }
    }

    if (showJump) JumpDialog(onDismiss = { showJump = false }, onJumpRaw = { vm.jumpInput(it) })
    if (showSearch) SearchDialog(
        hits = state.searchHits,
        onDismiss = { showSearch = false },
        onSearch = { q, m -> vm.search(q, m) },
        onJump = { vm.jumpTo(it) }
    )
    if (showPatch) PatchDialog(
        defaultAddr = patchTargetAddr,
        onDismiss = { showPatch = false },
        onApplyHex = { a, h, n -> vm.applyPatch(a, hexBytes = h, note = n) },
        onApplyQuick = { a, q -> vm.applyPatch(a, quick = q, note = q) }
    )
    if (showRename) TextInputDialog(
        title = "Rename (N)", label = "New name",
        initial = state.selectedInsn?.label ?: "",
        onDismiss = { showRename = false },
        onConfirm = { vm.rename(state.selectedInsn?.addr ?: state.currentAddr, it) }
    )
    if (showComment) TextInputDialog(
        title = "Comment (;)", label = "Comment text",
        initial = state.selectedInsn?.comment ?: "",
        onDismiss = { showComment = false },
        onConfirm = { vm.setComment(state.selectedInsn?.addr ?: state.currentAddr, it) }
    )
    if (showApkDialog) ApkExtractorDialog(
        apps = state.installedApps,
        apkEntries = state.apkEntries,
        activeApkPath = state.activeApkPath,
        onDismiss = { showApkDialog = false },
        onSelectApp = { app: InstalledAppItem -> vm.inspectApk(app.apkPath) },
        onSelectEntry = { apk, entry -> vm.loadBinaryPath(apk, apkEntry = entry) }
    )
    if (showSettings) SettingsDialog(
        settings = state.settings,
        rootAvailable = state.rootAvailable,
        rootBoostEnabled = state.rootBoostEnabled,
        onUpdateSettings = { vm.updateSettings(it) },
        onRunAnalysisNow = { vm.runManualAnalysis() },
        onResetSettings = { vm.resetSettings() },
        onSetRootBoost = { vm.setRootBoost(it) },
        onDismiss = { showSettings = false }
    )
    if (state.sdkDump != null) SdkDumpDialog(
        result = state.sdkDump!!,
        onSaveToDisk = { vm.dumpSdk(saveToDisk = true) },
        onCopy = { txt ->
            clipboard.setText(androidx.compose.ui.text.AnnotatedString(txt))
        },
        onDismiss = { vm.clearSdkDump() }
    )
    if (showCompat) CompatibilityDialog(onDismiss = { showCompat = false })
}

@Composable
private fun IdaActionBar(
    state: IdaUiState,
    onToggle: () -> Unit,
    onJump: () -> Unit,
    onXrefs: () -> Unit,
    onRename: () -> Unit,
    onComment: () -> Unit,
    onSpace: () -> Unit,
    onDecompile: () -> Unit,
    onBack: () -> Unit,
    onSearch: () -> Unit,
    onPatch: () -> Unit,
    onDbgAction: (String) -> Unit
) {
    Surface(
        color = MaterialTheme.colorScheme.surfaceVariant,
        tonalElevation = 3.dp,
        modifier = Modifier.fillMaxWidth()
    ) {
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .heightIn(min = if (state.actionBarExpanded) 48.dp else 28.dp)
                .horizontalScroll(rememberScrollState())
                .padding(horizontal = 4.dp),
            verticalAlignment = Alignment.CenterVertically
        ) {
            IconButton(onClick = onToggle, modifier = Modifier.size(36.dp)) {
                Icon(
                    if (state.actionBarExpanded) Icons.Default.KeyboardArrowDown else Icons.Default.KeyboardArrowUp,
                    contentDescription = "Toggle Action Bar"
                )
            }
            if (state.actionBarExpanded) {
                if (state.activeTab == IdaTab.DEBUGGER) {
                    ActionKey("F2 BP") { onDbgAction("set_bp") }
                    ActionKey("F7 Step") { onDbgAction("step") }
                    ActionKey("F9 Run") { onDbgAction("cont") }
                    ActionKey("Regs") { onDbgAction("regs") }
                    ActionKey("Maps") { onDbgAction("maps") }
                } else {
                    ActionKey("G") { onJump() }
                    ActionKey("X") { onXrefs() }
                    ActionKey("N") { onRename() }
                    ActionKey(";") { onComment() }
                    ActionKey("Space") { onSpace() }
                    ActionKey("F5") { onDecompile() }
                    ActionKey("Esc") { onBack() }
                    ActionKey("/") { onSearch() }
                    ActionKey("Patch") { onPatch() }
                }
            } else {
                Text("IDA Bar", style = MaterialTheme.typography.labelMedium, color = MaterialTheme.colorScheme.onSurfaceVariant)
            }
        }
    }
}

@Composable
private fun ActionKey(label: String, onClick: () -> Unit) {
    TextButton(
        onClick = onClick,
        contentPadding = PaddingValues(horizontal = 10.dp, vertical = 4.dp),
        modifier = Modifier.heightIn(min = 40.dp)
    ) {
        Text(label, style = IdaMonoStyle.copy(fontWeight = FontWeight.Bold))
    }
}
