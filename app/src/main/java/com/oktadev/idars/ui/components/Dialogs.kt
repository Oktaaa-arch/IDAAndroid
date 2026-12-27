package com.oktadev.idars.ui.components

import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
import com.oktadev.idars.engine.*
import com.oktadev.idars.ui.theme.IdaMonoStyle

@Composable
fun JumpDialog(onDismiss: () -> Unit, onJumpRaw: (String) -> Unit) {
    var txt by remember { mutableStateOf("0x") }
    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text("Jump to VA / File Offset (G)") },
        text = {
            OutlinedTextField(
                value = txt, onValueChange = { txt = it },
                label = { Text("0x252f618 or off:0x1dc6c20") }, singleLine = true
            )
        },
        confirmButton = {
            Button(onClick = {
                if (txt.isNotBlank()) onJumpRaw(txt.trim())
                onDismiss()
            }) { Text("Go") }
        },
        dismissButton = { TextButton(onClick = onDismiss) { Text("Cancel") } }
    )
}

@Composable
fun SearchDialog(
    hits: List<SearchHit>,
    onDismiss: () -> Unit,
    onSearch: (String, String) -> Unit,
    onJump: (Long) -> Unit
) {
    var query by remember { mutableStateOf("") }
    var mode by remember { mutableStateOf("aob") }
    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text("Search (/)") },
        text = {
            Column {
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    FilterChip(selected = mode == "aob", onClick = { mode = "aob" }, label = { Text("AOB ??") })
                    FilterChip(selected = mode == "text", onClick = { mode = "text" }, label = { Text("Text") })
                }
                OutlinedTextField(
                    value = query, onValueChange = { query = it },
                    label = { Text(if (mode == "aob") "e.g. FD 7B ?? A9" else "ASCII string") },
                    singleLine = true, modifier = Modifier.fillMaxWidth()
                )
                Spacer(Modifier.height(6.dp))
                Button(onClick = { onSearch(query, mode) }, modifier = Modifier.fillMaxWidth()) { Text("Find") }
                LazyColumn(Modifier.heightIn(max = 180.dp)) {
                    items(hits) { h ->
                        ListItem(
                            headlineContent = { Text(h.addr.toHex(), style = IdaMonoStyle) },
                            supportingContent = { Text("${h.section}: ${h.preview}", style = IdaMonoStyle, maxLines = 1) },
                            modifier = Modifier.clickable { onJump(h.addr); onDismiss() }
                        )
                    }
                }
            }
        },
        confirmButton = { TextButton(onClick = onDismiss) { Text("Close") } }
    )
}

@Composable
fun PatchDialog(
    defaultAddr: Long,
    onDismiss: () -> Unit,
    onApplyHex: (Long, String, String) -> Unit,
    onApplyQuick: (Long, String) -> Unit
) {
    var addrTxt by remember { mutableStateOf(defaultAddr.toHex()) }
    var hexTxt by remember { mutableStateOf("") }
    var noteTxt by remember { mutableStateOf("manual") }
    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text("Patch Binary") },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
                OutlinedTextField(value = addrTxt, onValueChange = { addrTxt = it }, label = { Text("Address") }, singleLine = true)
                OutlinedTextField(value = hexTxt, onValueChange = { hexTxt = it }, label = { Text("Hex bytes (e.g. 1f2003d5)") }, singleLine = true)
                OutlinedTextField(value = noteTxt, onValueChange = { noteTxt = it }, label = { Text("Note") }, singleLine = true)
                Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                    for (q in listOf("nop", "ret", "ret0", "ret1")) {
                        OutlinedButton(
                            onClick = {
                                parseHexLong(addrTxt)?.let { onApplyQuick(it, q) }
                                onDismiss()
                            },
                            contentPadding = PaddingValues(horizontal = 8.dp, vertical = 4.dp)
                        ) { Text(q.uppercase()) }
                    }
                }
            }
        },
        confirmButton = {
            Button(onClick = {
                val a = parseHexLong(addrTxt)
                if (a != null && hexTxt.isNotBlank()) onApplyHex(a, hexTxt, noteTxt)
                onDismiss()
            }) { Text("Patch") }
        },
        dismissButton = { TextButton(onClick = onDismiss) { Text("Cancel") } }
    )
}

@Composable
fun TextInputDialog(
    title: String,
    label: String,
    initial: String = "",
    onDismiss: () -> Unit,
    onConfirm: (String) -> Unit
) {
    var txt by remember { mutableStateOf(initial) }
    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text(title) },
        text = {
            OutlinedTextField(value = txt, onValueChange = { txt = it }, label = { Text(label) }, singleLine = true)
        },
        confirmButton = {
            Button(onClick = { onConfirm(txt); onDismiss() }) { Text("Save") }
        },
        dismissButton = { TextButton(onClick = onDismiss) { Text("Cancel") } }
    )
}

@Composable
fun ApkExtractorDialog(
    apps: List<InstalledAppItem>,
    apkEntries: List<ApkEntryItem>,
    activeApkPath: String?,
    onDismiss: () -> Unit,
    onSelectApp: (InstalledAppItem) -> Unit,
    onSelectEntry: (String, String) -> Unit
) {
    var filter by remember { mutableStateOf("") }
    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text(if (activeApkPath == null) "Installed Apps / APKs" else "Select DEX or Native .so") },
        text = {
            if (activeApkPath == null) {
                Column {
                    OutlinedTextField(
                        value = filter, onValueChange = { filter = it },
                        label = { Text("Filter apps") }, singleLine = true, modifier = Modifier.fillMaxWidth()
                    )
                    LazyColumn(Modifier.height(300.dp)) {
                        items(apps.filter { filter.isBlank() || it.label.contains(filter, true) || it.packageName.contains(filter, true) }) { app ->
                            ListItem(
                                headlineContent = { Text(app.label, maxLines = 1) },
                                supportingContent = { Text(app.packageName, style = IdaMonoStyle, maxLines = 1) },
                                modifier = Modifier.clickable { onSelectApp(app) }
                            )
                            HorizontalDivider()
                        }
                    }
                }
            } else {
                LazyColumn(Modifier.height(300.dp)) {
                    items(apkEntries) { entry ->
                        ListItem(
                            headlineContent = { Text(entry.name, style = IdaMonoStyle, maxLines = 1) },
                            supportingContent = { Text("${entry.kind} · ${entry.size} bytes", style = MaterialTheme.typography.bodySmall) },
                            modifier = Modifier.clickable {
                                onSelectEntry(activeApkPath, entry.name)
                                onDismiss()
                            }
                        )
                        HorizontalDivider()
                    }
                }
            }
        },
        confirmButton = { TextButton(onClick = onDismiss) { Text("Close") } }
    )
}

@Composable
fun SdkDumpDialog(
    result: SdkDumpResult,
    onSaveToDisk: () -> Unit,
    onCopy: (String) -> Unit,
    onDismiss: () -> Unit
) {
    var tab by remember { mutableIntStateOf(0) }
    val contentText = if (tab == 0) result.sdkHpp else result.offsetsTxt
    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text("SDK Dump — ${result.binaryName}") },
        text = {
            Column(Modifier.fillMaxWidth()) {
                Text(
                    "Classes: ${result.classCount} · Methods: ${result.methodCount} · VTables: ${result.vtableCount} · JNI: ${result.jniCount}",
                    style = IdaMonoStyle,
                    color = MaterialTheme.colorScheme.primary
                )
                if (result.engineHints.isNotEmpty()) {
                    Text(
                        "Engine: ${result.engineHints.joinToString(", ")}",
                        style = MaterialTheme.typography.bodySmall
                    )
                }
                if (result.savedFiles.isNotEmpty()) {
                    Text(
                        "Saved: ${result.savedFiles.first().substringBeforeLast('/')}/",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.primary
                    )
                }
                Spacer(Modifier.height(6.dp))
                PrimaryTabRow(selectedTabIndex = tab) {
                    Tab(selected = tab == 0, onClick = { tab = 0 }, text = { Text("SDK.hpp") })
                    Tab(selected = tab == 1, onClick = { tab = 1 }, text = { Text("Offsets.txt") })
                }
                Surface(
                    color = MaterialTheme.colorScheme.surfaceVariant,
                    modifier = Modifier.fillMaxWidth().height(260.dp).padding(top = 6.dp)
                ) {
                    LazyColumn(contentPadding = PaddingValues(8.dp)) {
                        item {
                            Text(contentText.take(24_000), style = IdaMonoStyle)
                        }
                    }
                }
            }
        },
        confirmButton = {
            Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                TextButton(onClick = { onCopy(contentText) }) { Text("Copy") }
                Button(onClick = onSaveToDisk) { Text("Save") }
            }
        },
        dismissButton = { TextButton(onClick = onDismiss) { Text("Close") } }
    )
}

@Composable
fun SettingsDialog(
    settings: IdaSettings,
    rootAvailable: Boolean,
    rootBoostEnabled: Boolean,
    onUpdateSettings: ((IdaSettings) -> IdaSettings) -> Unit,
    onRunAnalysisNow: () -> Unit,
    onResetSettings: () -> Unit,
    onSetRootBoost: (Boolean) -> Unit,
    onDismiss: () -> Unit
) {
    var tab by remember { mutableIntStateOf(0) } // 0=Display, 1=Disasm, 2=XRefs, 3=System
    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text("IDA Options (General)") },
        text = {
            Column(Modifier.fillMaxWidth()) {
                PrimaryTabRow(selectedTabIndex = tab) {
                    Tab(selected = tab == 0, onClick = { tab = 0 }, text = { Text("Display") })
                    Tab(selected = tab == 1, onClick = { tab = 1 }, text = { Text("Disasm") })
                    Tab(selected = tab == 2, onClick = { tab = 2 }, text = { Text("XRefs") })
                    Tab(selected = tab == 3, onClick = { tab = 3 }, text = { Text("System") })
                }
                Spacer(Modifier.height(10.dp))
                LazyColumn(
                    modifier = Modifier.heightIn(max = 310.dp),
                    verticalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    when (tab) {
                        0 -> {
                            item {
                                Text("Theme Preset", style = MaterialTheme.typography.labelMedium)
                                Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(4.dp)) {
                                    IdaThemePreset.entries.take(2).forEach { preset ->
                                        FilterChip(
                                            selected = settings.theme == preset,
                                            onClick = { onUpdateSettings { it.copy(theme = preset) } },
                                            label = { Text(preset.label.substringBefore(" (")) }
                                        )
                                    }
                                }
                                Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(4.dp)) {
                                    IdaThemePreset.entries.drop(2).forEach { preset ->
                                        FilterChip(
                                            selected = settings.theme == preset,
                                            onClick = { onUpdateSettings { it.copy(theme = preset) } },
                                            label = { Text(preset.label) }
                                        )
                                    }
                                }
                            }
                            item {
                                Text("Font Size: ${"%.1f".format(settings.fontSizeSp)} sp", style = MaterialTheme.typography.labelMedium)
                                Slider(
                                    value = settings.fontSizeSp,
                                    onValueChange = { v -> onUpdateSettings { it.copy(fontSizeSp = v) } },
                                    valueRange = 9f..15f
                                )
                                Text(
                                    ".text:0252F618  STP  X29, X30, [SP, #-0x20]!",
                                    style = IdaMonoStyle.copy(fontSize = androidx.compose.ui.unit.TextUnit(settings.fontSizeSp, androidx.compose.ui.unit.TextUnitType.Sp)),
                                    maxLines = 1
                                )
                            }
                            item { OptSwitch("Line Prefixes (.text:ADDR)", settings.showLinePrefixes) { v -> onUpdateSettings { it.copy(showLinePrefixes = v) } } }
                            item { OptSwitch("File Offsets (+000000)", settings.showFileOffsets) { v -> onUpdateSettings { it.copy(showFileOffsets = v) } } }
                            item { OptSwitch("Flow Gutter Arrows", settings.showFlowArrows) { v -> onUpdateSettings { it.copy(showFlowArrows = v) } } }
                            item { OptSwitch("Uppercase Mnemonics", settings.uppercaseAsm) { v -> onUpdateSettings { it.copy(uppercaseAsm = v) } } }
                        }
                        1 -> {
                            item {
                                Text("Opcode Bytes", style = MaterialTheme.typography.labelMedium)
                                Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                                    listOf(0, 4, 8).forEach { n ->
                                        FilterChip(
                                            selected = settings.opcodeBytes == n,
                                            onClick = { onUpdateSettings { it.copy(opcodeBytes = n) } },
                                            label = { Text(if (n == 0) "Off" else "$n B") }
                                        )
                                    }
                                }
                            }
                            item { OptSwitch("Stack Pointer Delta (SP)", settings.showStackPointer) { v -> onUpdateSettings { it.copy(showStackPointer = v) } } }
                            item { OptSwitch("Stack Frame Vars (var_X)", settings.showStackFrameVars) { v -> onUpdateSettings { it.copy(showStackFrameVars = v) } } }
                            item { OptSwitch("Auto-Comments (Hints)", settings.showAutoComments) { v -> onUpdateSettings { it.copy(showAutoComments = v) } } }
                            item { OptSwitch("Repeatable Comments", settings.showRepeatableComments) { v -> onUpdateSettings { it.copy(showRepeatableComments = v) } } }
                            item { OptSwitch("Branch Labels (loc_...)", settings.showBranchTargets) { v -> onUpdateSettings { it.copy(showBranchTargets = v) } } }
                        }
                        2 -> {
                            item {
                                Text("Inline XRef Count", style = MaterialTheme.typography.labelMedium)
                                Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                                    listOf(0, 2, 4, 6).forEach { n ->
                                        FilterChip(
                                            selected = settings.inlineXrefCount == n,
                                            onClick = { onUpdateSettings { it.copy(inlineXrefCount = n) } },
                                            label = { Text(if (n == 0) "Off" else "$n") }
                                        )
                                    }
                                }
                            }
                            item { OptSwitch("Show XRef Type (↑p / ↓j / r)", settings.showXrefTypes) { v -> onUpdateSettings { it.copy(showXrefTypes = v) } } }
                            item {
                                Text("Demangled Names", style = MaterialTheme.typography.labelMedium)
                                Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                                    listOf("short" to "Short", "full" to "Full", "off" to "Off").forEach { (k, lbl) ->
                                        FilterChip(
                                            selected = settings.demangleMode == k,
                                            onClick = { onUpdateSettings { it.copy(demangleMode = k) } },
                                            label = { Text(lbl) }
                                        )
                                    }
                                }
                            }
                        }
                        3 -> {
                            item {
                                OptSwitch(
                                    "Auto-Analysis (Full Scan on Load)",
                                    settings.autoAnalyze
                                ) { v -> onUpdateSettings { it.copy(autoAnalyze = v) } }
                            }
                            item {
                                Button(
                                    onClick = { onDismiss(); onRunAnalysisNow() },
                                    modifier = Modifier.fillMaxWidth()
                                ) { Text("Run Full Auto-Analysis Now") }
                            }
                            item {
                                Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween) {
                                    Column(Modifier.weight(1f)) {
                                        Text("Root-Boost (su + ptrace)")
                                        Text(
                                            if (rootAvailable) "su detected — enables local attach & /data/app"
                                            else "su not available (Non-Root mode only)",
                                            style = MaterialTheme.typography.bodySmall,
                                            color = MaterialTheme.colorScheme.onSurfaceVariant
                                        )
                                    }
                                    Switch(checked = rootBoostEnabled, enabled = rootAvailable, onCheckedChange = onSetRootBoost)
                                }
                            }
                            item {
                                OutlinedButton(onClick = onResetSettings, modifier = Modifier.fillMaxWidth()) {
                                    Text("Reset IDA Options to Defaults")
                                }
                            }
                        }
                    }
                }
            }
        },
        confirmButton = { TextButton(onClick = onDismiss) { Text("Done") } }
    )
}

@Composable
private fun OptSwitch(label: String, checked: Boolean, onChange: (Boolean) -> Unit) {
    Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween) {
        Text(label, style = MaterialTheme.typography.bodySmall, modifier = Modifier.weight(1f))
        Switch(checked = checked, onCheckedChange = onChange)
    }
}

@Composable
fun CompatibilityDialog(onDismiss: () -> Unit) {
    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text("Compatibility Notes") },
        text = {
            LazyColumn(Modifier.heightIn(max = 320.dp)) {
                item {
                    Text(
                        """Supported natively on Android ARM64:
• ELF 32/64, PE 32/64, Mach-O (incl. Fat), DEX/APK, Raw Binary
• Disasm: ARM64, ARM/Thumb, x86, x86-64, RISC-V, MIPS, Dalvik
• CFG & Call Graph, Clean-room C Decompiler, Hex/Patcher
• XRefs, Strings, Imports/Exports, Entropy, DWARF, Demangler
• AOB Search, FLIRT .sig header parser, Offline Script Console
• .ridb SQLite DB, .idc/.json Export, Remote GDB & Root ptrace

Not possible natively on Android (see COMPATIBILITY.md):
• Closed-source x86-64 IDA plugins (.so/.dll) & Hex-Rays Decompiler
• Proprietary .idb/.i64 B-tree database format
• Local native debugging of Windows/macOS/x86-64 targets (use Remote GDB)
• Non-root cross-app ptrace attach (blocked by Android SELinux)
• Qt5/X11/Wayland multi-window UI & CPython idapython3.so ABI
• Lumina / IDA Teams cloud & License server (hv/hvui)
• 70+ retro processors & Microsoft DIA COM PDB SDK""",
                        style = MaterialTheme.typography.bodySmall
                    )
                }
            }
        },
        confirmButton = { TextButton(onClick = onDismiss) { Text("Close") } }
    )
}

private fun parseHexLong(s: String): Long? = runCatching {
    val clean = s.trim()
    if (clean.startsWith("0x", true)) clean.substring(2).toLong(16) else clean.toLong(16)
}.getOrNull()
