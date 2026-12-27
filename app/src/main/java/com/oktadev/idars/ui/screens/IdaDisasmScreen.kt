package com.oktadev.idars.ui.screens

import androidx.compose.foundation.Canvas
import androidx.compose.foundation.ExperimentalFoundationApi
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.combinedClickable
import androidx.compose.foundation.gestures.detectHorizontalDragGestures
import androidx.compose.foundation.gestures.detectTapGestures
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.lazy.rememberLazyListState
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.input.pointer.pointerInput
import androidx.compose.ui.text.AnnotatedString
import androidx.compose.ui.text.SpanStyle
import androidx.compose.ui.text.buildAnnotatedString
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.text.withStyle
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.oktadev.idars.engine.*
import com.oktadev.idars.ui.theme.IdaMonoStyle
import com.oktadev.idars.ui.theme.IdaSyntaxColors
import com.oktadev.idars.ui.theme.LocalIdaColors
import kotlinx.coroutines.launch

private val REG_REGEX = Regex(
    "^(x\\d{1,2}|w\\d{1,2}|sp|lr|fp|pc|xzr|wzr|v\\d{1,2}|d\\d{1,2}|s\\d{1,2}|q\\d{1,2}|r\\d{1,2}|rax|rbx|rcx|rdx|rsi|rdi|rbp|rsp|rip|r8|r9|r10|r11|r12|r13|r14|r15|eax|ebx|ecx|edx|esi|edi|ebp|esp|a\\d|t\\d|\\$[a-z0-9]+)$",
    RegexOption.IGNORE_CASE
)
private val TOKEN_SPLIT = Regex("([,\\[\\]#!+\\-\\s]+)")

@OptIn(ExperimentalFoundationApi::class)
@Composable
fun IdaDisasmScreen(
    info: BinaryInfo?,
    instructions: List<InsnItem>,
    selectedAddr: Long,
    settings: IdaSettings,
    analysisCompleted: Boolean,
    highlightedToken: String?,
    loadingLabel: String?,
    loadPercent: Int,
    loadStage: String,
    loadDetail: String,
    loadingMore: Boolean,
    scrollTargetIndex: Int?,
    onToggleBytes: () -> Unit,
    onToggleSp: () -> Unit,
    onToggleHints: () -> Unit,
    onToggleAutoAnalyze: () -> Unit,
    onRunAnalysisNow: () -> Unit,
    onOpenSettings: () -> Unit,
    onOpenGraph: () -> Unit,
    onOpenDecompile: () -> Unit,
    onOpenJump: () -> Unit,
    onHighlightToken: (String?) -> Unit,
    onSelect: (InsnItem) -> Unit,
    onJumpTarget: (Long) -> Unit,
    onLongPress: (InsnItem) -> Unit,
    onAppendMore: () -> Unit,
    onPrependMore: suspend () -> Int,
    onClearScrollTarget: () -> Unit,
    onOpenFile: () -> Unit,
    onOpenApk: () -> Unit
) {
    val colors = LocalIdaColors.current
    val listState = rememberLazyListState()
    val hScroll = rememberScrollState()
    val scope = rememberCoroutineScope()
    val fs = settings.fontSizeSp.sp
    val subFs = (settings.fontSizeSp - 1.0f).coerceAtLeast(8.5f).sp
    val lineH = (settings.fontSizeSp + 4.5f).sp

    LaunchedEffect(scrollTargetIndex, instructions.size) {
        val idx = scrollTargetIndex ?: return@LaunchedEffect
        if (idx in instructions.indices) {
            listState.scrollToItem(idx)
            onClearScrollTarget()
        }
    }

    val nearEnd by remember {
        derivedStateOf {
            val total = listState.layoutInfo.totalItemsCount
            val lastVis = listState.layoutInfo.visibleItemsInfo.lastOrNull()?.index ?: 0
            total > 0 && lastVis >= total - 35
        }
    }
    LaunchedEffect(nearEnd) {
        if (nearEnd && info != null) onAppendMore()
    }

    val atTop by remember {
        derivedStateOf { listState.firstVisibleItemIndex <= 3 && instructions.isNotEmpty() }
    }
    LaunchedEffect(atTop) {
        if (atTop && info != null && !loadingMore && scrollTargetIndex == null) {
            val added = onPrependMore()
            if (added > 0) {
                scope.launch {
                    listState.scrollToItem(
                        (listState.firstVisibleItemIndex + added).coerceAtMost(instructions.size - 1),
                        listState.firstVisibleItemScrollOffset
                    )
                }
            }
        }
    }

    val selectedInsn = remember(instructions, selectedAddr) {
        instructions.firstOrNull { it.addr == selectedAddr }
    }

    Box(Modifier.fillMaxSize().background(colors.bg)) {
        if (info == null) {
            EmptyStateView(onOpenFile = onOpenFile, onOpenApk = onOpenApk)
        } else {
            Column(Modifier.fillMaxSize()) {
                // Pinned IDA Navigation Band
                IdaNavBand(
                    segments = info.navBand,
                    currentAddr = selectedAddr,
                    colors = colors,
                    onJump = onJumpTarget
                )

                // Pinned Human-Friendly Quick Strip
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .background(colors.surface)
                        .horizontalScroll(rememberScrollState())
                        .padding(horizontal = 6.dp, vertical = 4.dp),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(5.dp)
                ) {
                    QuickChip("Graph", false, colors, onOpenGraph)
                    QuickChip("F5 C", false, colors, onOpenDecompile)
                    QuickChip(
                        if (settings.autoAnalyze) "AU:ON" else "AU:OFF",
                        settings.autoAnalyze,
                        colors,
                        onToggleAutoAnalyze
                    )
                    if (!analysisCompleted) {
                        QuickChip("▶ Analyze", true, colors, onRunAnalysisNow)
                    }
                    QuickChip("B:${settings.opcodeBytes}", settings.opcodeBytes > 0, colors, onToggleBytes)
                    QuickChip("SP", settings.showStackPointer, colors, onToggleSp)
                    QuickChip("Hints", settings.showAutoComments, colors, onToggleHints)
                    QuickChip("⚙ Opts", false, colors, onOpenSettings)
                    if (highlightedToken != null) {
                        QuickChip("✕ $highlightedToken", true, colors) { onHighlightToken(null) }
                    }
                    Text(
                        "${info.arch.uppercase()} · ${info.functionCount}f · ${info.xrefCount}x · swipe ↔",
                        style = IdaMonoStyle.copy(fontSize = 10.sp),
                        color = colors.prefix,
                        modifier = Modifier.padding(start = 6.dp)
                    )
                }
                HorizontalDivider(color = colors.border)

                // 2D Scrollable Pure-IDA Listing (Horizontal + Vertical — ZERO cramped text!)
                Box(
                    modifier = Modifier
                        .weight(1f)
                        .fillMaxWidth()
                        .horizontalScroll(hScroll)
                ) {
                    val listingWidth = 860.dp
                    Column(Modifier.width(listingWidth).fillMaxHeight()) {
                        // Pinned Column Header aligned with rows
                        Row(
                            modifier = Modifier
                                .fillMaxWidth()
                                .background(colors.panel)
                                .padding(horizontal = 8.dp, vertical = 3.dp),
                            verticalAlignment = Alignment.CenterVertically
                        ) {
                            if (settings.showFlowArrows) {
                                Text(" ", style = IdaMonoStyle.copy(fontSize = 10.sp), modifier = Modifier.width(16.dp))
                            }
                            Text(
                                if (settings.showLinePrefixes) "SEG:ADDRESS" else "ADDRESS",
                                style = IdaMonoStyle.copy(fontSize = 10.sp, fontWeight = FontWeight.Bold),
                                color = colors.prefix,
                                modifier = Modifier.width(if (settings.showLinePrefixes) 128.dp else 78.dp)
                            )
                            if (settings.showStackPointer) {
                                Text("SP", style = IdaMonoStyle.copy(fontSize = 10.sp, fontWeight = FontWeight.Bold), color = colors.spDelta, modifier = Modifier.width(36.dp))
                            }
                            if (settings.showFileOffsets) {
                                Text("+OFFSET", style = IdaMonoStyle.copy(fontSize = 10.sp, fontWeight = FontWeight.Bold), color = colors.prefix, modifier = Modifier.width(72.dp))
                            }
                            if (settings.opcodeBytes > 0) {
                                Text(
                                    "BYTES",
                                    style = IdaMonoStyle.copy(fontSize = 10.sp, fontWeight = FontWeight.Bold),
                                    color = colors.bytes,
                                    modifier = Modifier.width(if (settings.opcodeBytes >= 8) 170.dp else 98.dp)
                                )
                            }
                            Text("MNEM", style = IdaMonoStyle.copy(fontSize = 10.sp, fontWeight = FontWeight.Bold), color = colors.mnemonic, modifier = Modifier.width(66.dp))
                            Text("OPERANDS", style = IdaMonoStyle.copy(fontSize = 10.sp, fontWeight = FontWeight.Bold), color = colors.text, modifier = Modifier.width(210.dp))
                            Text("COMMENT / XREF", style = IdaMonoStyle.copy(fontSize = 10.sp, fontWeight = FontWeight.Bold), color = colors.comment, modifier = Modifier.weight(1f))
                        }
                        HorizontalDivider(color = colors.border)

                        LazyColumn(
                            state = listState,
                            modifier = Modifier.fillMaxSize(),
                            contentPadding = PaddingValues(vertical = 4.dp)
                        ) {
                            items(instructions, key = { it.addr }) { insn ->
                                val isSelected = insn.addr == selectedAddr
                                val isData = insn.kind == "data"
                                val mnemColor = when (insn.kind) {
                                    "call" -> colors.callMnem
                                    "cond_jump", "jump" -> colors.branchMnem
                                    "return" -> colors.retMnem
                                    "data" -> colors.dataMnem
                                    else -> colors.mnemonic
                                }
                                val displayMnem = if (settings.uppercaseAsm) insn.mnemonic.uppercase() else insn.mnemonic
                                val displayOps = formatOperands(insn, settings)
                                val displayLabel = insn.label?.let { formatSymbol(it, settings.demangleMode) }
                                val addrHex = insn.addr.toHex().removePrefix("0x").padStart(8, '0').takeLast(8)
                                val prefixText = if (settings.showLinePrefixes && insn.section.isNotBlank()) {
                                    "${insn.section.take(7)}:$addrHex"
                                } else addrHex
                                val opcodePreview = if (settings.opcodeBytes > 0 && insn.bytes.isNotBlank()) {
                                    insn.bytes.uppercase().chunked(2).take(settings.opcodeBytes).joinToString(" ")
                                } else ""
                                val effectiveComment = buildString {
                                    if (!insn.comment.isNullOrBlank()) append(insn.comment)
                                    if (settings.showAutoComments && !insn.autoComment.isNullOrBlank()) {
                                        if (isNotEmpty()) append(" · ")
                                        append(insn.autoComment)
                                    }
                                }
                                val hasJump = insn.target != null && (insn.kind == "call" || insn.kind == "jump" || insn.kind == "cond_jump")

                                Column(
                                    modifier = Modifier
                                        .fillMaxWidth()
                                        .background(if (isSelected) colors.selectBg else colors.bg)
                                        .combinedClickable(
                                            onClick = {
                                                onSelect(insn)
                                                if (isSelected) {
                                                    val reg = extractFirstRegister(insn.opStr)
                                                    if (reg != null) onHighlightToken(reg)
                                                }
                                            },
                                            onLongClick = { onLongPress(insn) }
                                        )
                                        .padding(horizontal = 8.dp, vertical = 2.dp)
                                ) {
                                    if (insn.funcStart) {
                                        Spacer(Modifier.height(6.dp))
                                        Text(
                                            text = "; ══════════════════ S U B R O U T I N E ══════════════════",
                                            style = IdaMonoStyle.copy(fontSize = subFs),
                                            color = colors.comment,
                                            maxLines = 1
                                        )
                                        if (insn.isExport) {
                                            Text(
                                                text = "EXPORT ${displayLabel ?: "sub_${insn.addr.toHex()}"}",
                                                style = IdaMonoStyle.copy(fontSize = fs, fontWeight = FontWeight.Bold),
                                                color = colors.exportBanner,
                                                maxLines = 1
                                            )
                                        }
                                        Text(
                                            text = "${displayLabel ?: "sub_${insn.addr.toHex()}"}   ; size=0x${(insn.funcSize ?: 0).toString(16).uppercase()}",
                                            style = IdaMonoStyle.copy(fontSize = fs, fontWeight = FontWeight.Bold),
                                            color = colors.symbol,
                                            maxLines = 1
                                        )
                                        if (settings.inlineXrefCount > 0 && insn.inlineXrefs.isNotEmpty()) {
                                            InlineXrefRow(
                                                xrefs = insn.inlineXrefs.take(settings.inlineXrefCount),
                                                showTypes = settings.showXrefTypes,
                                                colors = colors,
                                                fontSize = subFs,
                                                onJump = onJumpTarget
                                            )
                                        }
                                        if (settings.showStackFrameVars && insn.stackVars.isNotEmpty()) {
                                            for (sv in insn.stackVars.take(8)) {
                                                val sign = if (sv.offset < 0) "-" else "+"
                                                val absHex = kotlin.math.abs(sv.offset).toString(16).uppercase()
                                                Text(
                                                    text = "    ${sv.name.padEnd(10)} = ${sign}0x$absHex",
                                                    style = IdaMonoStyle.copy(fontSize = subFs),
                                                    color = colors.register.copy(alpha = 0.88f),
                                                    maxLines = 1
                                                )
                                            }
                                        }
                                    } else if (insn.isBranchTarget && settings.showBranchTargets) {
                                        Text(
                                            text = "${displayLabel ?: "loc_${insn.addr.toHex().removePrefix("0x").uppercase()}"}:",
                                            style = IdaMonoStyle.copy(fontSize = fs, fontWeight = FontWeight.Bold),
                                            color = colors.exportBanner,
                                            maxLines = 1
                                        )
                                        if (settings.inlineXrefCount > 0 && insn.inlineXrefs.isNotEmpty()) {
                                            InlineXrefRow(
                                                xrefs = insn.inlineXrefs.take(settings.inlineXrefCount),
                                                showTypes = settings.showXrefTypes,
                                                colors = colors,
                                                fontSize = subFs,
                                                onJump = onJumpTarget
                                            )
                                        }
                                    } else if (displayLabel != null) {
                                        Text(
                                            text = "$displayLabel:",
                                            style = IdaMonoStyle.copy(fontSize = fs, fontWeight = FontWeight.Bold),
                                            color = colors.symbol,
                                            maxLines = 1
                                        )
                                    }

                                    // Single Spacious Desktop-Style Pure-IDA Row (scrolls smoothly horizontally!)
                                    Row(
                                        modifier = Modifier.fillMaxWidth(),
                                        verticalAlignment = Alignment.CenterVertically
                                    ) {
                                        if (settings.showFlowArrows) {
                                            val gutterChar = when {
                                                insn.funcStart -> "┌"
                                                insn.funcEnd -> "└"
                                                insn.kind == "cond_jump" -> "├"
                                                insn.kind == "jump" -> "╰"
                                                insn.isBranchTarget -> "▶"
                                                else -> "│"
                                            }
                                            Text(
                                                text = gutterChar,
                                                style = IdaMonoStyle.copy(fontSize = fs),
                                                color = if (insn.isBranchTarget || insn.kind == "cond_jump") colors.branchMnem else colors.flowArrow.copy(alpha = 0.5f),
                                                modifier = Modifier.width(16.dp)
                                            )
                                        }
                                        Text(
                                            text = prefixText,
                                            style = IdaMonoStyle.copy(fontSize = subFs),
                                            color = if (isSelected) colors.mnemonic else colors.prefix,
                                            modifier = Modifier.width(if (settings.showLinePrefixes) 128.dp else 78.dp),
                                            maxLines = 1
                                        )
                                        if (settings.showStackPointer) {
                                            val spTxt = insn.spDelta?.let {
                                                val abs = kotlin.math.abs(it).toString(16).uppercase().padStart(3, '0')
                                                if (it < 0) "-$abs" else abs
                                            } ?: "   "
                                            Text(
                                                text = spTxt,
                                                style = IdaMonoStyle.copy(fontSize = subFs),
                                                color = colors.spDelta,
                                                modifier = Modifier.width(36.dp),
                                                maxLines = 1
                                            )
                                        }
                                        if (settings.showFileOffsets) {
                                            val offTxt = insn.fileOffset?.let {
                                                "+${java.lang.Long.toHexString(it).uppercase().padStart(6, '0')}"
                                            } ?: "------"
                                            Text(
                                                text = offTxt,
                                                style = IdaMonoStyle.copy(fontSize = subFs),
                                                color = colors.prefix.copy(alpha = 0.85f),
                                                modifier = Modifier.width(72.dp),
                                                maxLines = 1
                                            )
                                        }
                                        if (settings.opcodeBytes > 0) {
                                            Text(
                                                text = opcodePreview,
                                                style = IdaMonoStyle.copy(fontSize = subFs),
                                                color = colors.bytes,
                                                modifier = Modifier.width(if (settings.opcodeBytes >= 8) 170.dp else 98.dp),
                                                maxLines = 1
                                            )
                                        }
                                        Text(
                                            text = displayMnem,
                                            style = IdaMonoStyle.copy(fontSize = fs, fontWeight = FontWeight.SemiBold, lineHeight = lineH),
                                            color = mnemColor,
                                            modifier = Modifier.width(66.dp),
                                            maxLines = 1
                                        )
                                        Text(
                                            text = highlightOperands(displayOps, isData, mnemColor, highlightedToken, colors),
                                            style = IdaMonoStyle.copy(fontSize = fs, lineHeight = lineH),
                                            modifier = Modifier.width(210.dp),
                                            maxLines = 1
                                        )
                                        Row(
                                            verticalAlignment = Alignment.CenterVertically,
                                            horizontalArrangement = Arrangement.spacedBy(6.dp),
                                            modifier = Modifier.padding(start = 6.dp)
                                        ) {
                                            if (hasJump && insn.target != null) {
                                                Surface(
                                                    color = mnemColor.copy(alpha = 0.18f),
                                                    shape = RoundedCornerShape(3.dp),
                                                    modifier = Modifier.clickable { onJumpTarget(insn.target) }
                                                ) {
                                                    Text(
                                                        text = "→ ${insn.target.toHex()}",
                                                        style = IdaMonoStyle.copy(fontSize = 9.5.sp, fontWeight = FontWeight.Bold),
                                                        color = mnemColor,
                                                        modifier = Modifier.padding(horizontal = 4.dp, vertical = 1.dp),
                                                        maxLines = 1
                                                    )
                                                }
                                            }
                                            if (insn.xrefCount > 0) {
                                                Text(
                                                    text = "x${insn.xrefCount}",
                                                    style = IdaMonoStyle.copy(fontSize = 9.5.sp, fontWeight = FontWeight.Bold),
                                                    color = colors.xref,
                                                    maxLines = 1
                                                )
                                            }
                                            if (effectiveComment.isNotEmpty()) {
                                                Text(
                                                    text = "; $effectiveComment",
                                                    style = IdaMonoStyle.copy(fontSize = subFs),
                                                    color = if (!insn.comment.isNullOrBlank()) colors.comment else colors.autoComment,
                                                    maxLines = 1
                                                )
                                            }
                                        }
                                    }

                                    if (insn.funcEnd) {
                                        Text(
                                            text = "; End of function ${insn.label ?: "sub_${insn.addr.toHex()}"}",
                                            style = IdaMonoStyle.copy(fontSize = subFs),
                                            color = colors.comment,
                                            modifier = Modifier.padding(top = 2.dp, bottom = 4.dp),
                                            maxLines = 1
                                        )
                                    }
                                }
                            }

                            if (loadingMore) {
                                item {
                                    Box(Modifier.fillMaxWidth().padding(10.dp), contentAlignment = Alignment.Center) {
                                        CircularProgressIndicator(modifier = Modifier.size(18.dp), strokeWidth = 2.dp)
                                    }
                                }
                            }
                        }
                    }
                }

                // Pinned Authentic IDA Bottom Status Bar
                Surface(
                    color = colors.surface,
                    modifier = Modifier.fillMaxWidth().clickable {
                        if (!analysisCompleted) onRunAnalysisNow() else onOpenJump()
                    }
                ) {
                    Row(
                        modifier = Modifier.padding(horizontal = 8.dp, vertical = 3.dp),
                        horizontalArrangement = Arrangement.SpaceBetween
                    ) {
                        val auTxt = when {
                            loadingLabel != null && loadPercent in 1..99 -> "AU: $loadPercent%"
                            analysisCompleted -> "AU: 100%"
                            else -> "AU: OFF (tap)"
                        }
                        val offStr = selectedInsn?.fileOffset?.let { "0x${java.lang.Long.toHexString(it).uppercase()}" } ?: "-"
                        val secStr = selectedInsn?.section?.ifBlank { "?" } ?: "?"
                        Text(
                            text = "$auTxt | ${selectedAddr.toHex()} | Off $offStr | $secStr",
                            style = IdaMonoStyle.copy(fontSize = 10.sp),
                            color = if (analysisCompleted) colors.prefix else colors.exportBanner,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis,
                            modifier = Modifier.weight(1f)
                        )
                        Text(
                            text = "G",
                            style = IdaMonoStyle.copy(fontSize = 10.sp, fontWeight = FontWeight.Bold),
                            color = colors.mnemonic
                        )
                    }
                }
            }
        }

        // Live Percentage Progress Overlay
        if (loadingLabel != null) {
            Box(
                modifier = Modifier
                    .fillMaxSize()
                    .background(colors.bg.copy(alpha = 0.85f)),
                contentAlignment = Alignment.Center
            ) {
                Card(modifier = Modifier.fillMaxWidth(0.86f)) {
                    Column(
                        modifier = Modifier.padding(20.dp),
                        verticalArrangement = Arrangement.spacedBy(10.dp)
                    ) {
                        Row(
                            Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.SpaceBetween,
                            verticalAlignment = Alignment.CenterVertically
                        ) {
                            Text(
                                text = if (loadStage.isNotBlank()) loadStage else "Analyzing...",
                                style = MaterialTheme.typography.titleMedium,
                                modifier = Modifier.weight(1f)
                            )
                            Text(
                                text = "${loadPercent.coerceIn(0, 100)}%",
                                style = IdaMonoStyle.copy(fontSize = 18.sp, fontWeight = FontWeight.Bold),
                                color = colors.mnemonic
                            )
                        }
                        if (loadPercent > 0) {
                            LinearProgressIndicator(
                                progress = { (loadPercent / 100f).coerceIn(0f, 1f) },
                                modifier = Modifier.fillMaxWidth().height(8.dp)
                            )
                        } else {
                            LinearProgressIndicator(modifier = Modifier.fillMaxWidth().height(8.dp))
                        }
                        Text(
                            text = if (loadDetail.isNotBlank()) loadDetail else loadingLabel,
                            style = IdaMonoStyle.copy(fontSize = 11.sp),
                            color = colors.prefix,
                            maxLines = 2,
                            overflow = TextOverflow.Ellipsis
                        )
                    }
                }
            }
        }
    }
}

@Composable
private fun InlineXrefRow(
    xrefs: List<InlineXref>,
    showTypes: Boolean,
    colors: IdaSyntaxColors,
    fontSize: androidx.compose.ui.unit.TextUnit,
    onJump: (Long) -> Unit
) {
    Row(
        modifier = Modifier.padding(vertical = 1.dp),
        horizontalArrangement = Arrangement.spacedBy(8.dp)
    ) {
        Text(text = "; CODE XREF:", style = IdaMonoStyle.copy(fontSize = fontSize), color = colors.comment)
        for (xr in xrefs) {
            val arrow = if (xr.dir == "up") "↑" else "↓"
            val tag = if (showTypes) "$arrow${xr.kind}" else ""
            Text(
                text = "${xr.label}$tag",
                style = IdaMonoStyle.copy(fontSize = fontSize, fontWeight = FontWeight.Medium),
                color = colors.xref,
                modifier = Modifier.clickable { onJump(xr.addr) }
            )
        }
    }
}

@Composable
private fun QuickChip(
    label: String,
    active: Boolean,
    colors: IdaSyntaxColors,
    onClick: () -> Unit
) {
    Surface(
        color = if (active) colors.mnemonic.copy(alpha = 0.22f) else colors.panel,
        shape = RoundedCornerShape(4.dp),
        modifier = Modifier.clickable(onClick = onClick)
    ) {
        Text(
            text = label,
            style = IdaMonoStyle.copy(fontSize = 10.sp, fontWeight = if (active) FontWeight.Bold else FontWeight.Normal),
            color = if (active) colors.mnemonic else colors.text,
            modifier = Modifier.padding(horizontal = 7.dp, vertical = 3.dp)
        )
    }
}

private fun formatOperands(insn: InsnItem, settings: IdaSettings): String =
    if (insn.targetName != null && (insn.kind == "call" || insn.kind == "jump")) {
        formatSymbol(insn.targetName, settings.demangleMode)
    } else {
        insn.opStr
    }

private fun formatSymbol(name: String, mode: String): String = when (mode) {
    "short" -> name.substringBefore('(').take(44)
    "off" -> name.take(48)
    else -> name
}

private fun extractFirstRegister(opStr: String): String? {
    val tok = opStr.split(TOKEN_SPLIT).firstOrNull { it.isNotBlank() } ?: return null
    return if (REG_REGEX.matches(tok)) tok.lowercase() else null
}

private fun highlightOperands(
    opStr: String,
    isData: Boolean,
    mnemColor: Color,
    highlightedToken: String?,
    colors: IdaSyntaxColors
): AnnotatedString = buildAnnotatedString {
    if (isData) {
        withStyle(SpanStyle(color = mnemColor)) { append(opStr) }
        return@buildAnnotatedString
    }
    var pos = 0
    for (match in TOKEN_SPLIT.findAll(opStr)) {
        if (match.range.first > pos) {
            appendToken(opStr.substring(pos, match.range.first), highlightedToken, colors)
        }
        withStyle(SpanStyle(color = colors.prefix)) { append(match.value) }
        pos = match.range.last + 1
    }
    if (pos < opStr.length) {
        appendToken(opStr.substring(pos), highlightedToken, colors)
    }
}

private fun AnnotatedString.Builder.appendToken(
    tok: String,
    highlightedToken: String?,
    colors: IdaSyntaxColors
) {
    val isHit = highlightedToken != null && tok.equals(highlightedToken, ignoreCase = true)
    val style = when {
        isHit -> SpanStyle(color = colors.bg, background = colors.exportBanner, fontWeight = FontWeight.Bold)
        REG_REGEX.matches(tok) -> SpanStyle(color = colors.register)
        tok.startsWith("0x", true) || tok.all { it.isDigit() } -> SpanStyle(color = colors.immediate)
        tok.contains('_') || tok.startsWith("sub_") || tok.startsWith("loc_") -> SpanStyle(color = colors.symbol)
        else -> SpanStyle(color = colors.text)
    }
    withStyle(style) { append(tok) }
}

@Composable
private fun IdaNavBand(
    segments: List<NavBandItem>,
    currentAddr: Long,
    colors: IdaSyntaxColors,
    onJump: (Long) -> Unit
) {
    if (segments.isEmpty()) return
    val minAddr = segments.minOf { it.vaddr }
    val maxAddr = segments.maxOf { it.vaddr + it.size }.coerceAtLeast(minAddr + 1)
    val span = (maxAddr - minAddr).toDouble().coerceAtLeast(1.0)

    fun addrForX(x: Float, width: Float): Long {
        val frac = (x / width.coerceAtLeast(1f)).coerceIn(0f, 1f)
        return (minAddr + (frac * span).toLong()).coerceIn(minAddr, maxAddr - 4)
    }

    Canvas(
        modifier = Modifier
            .fillMaxWidth()
            .height(18.dp)
            .background(if (colors.isDark) Color(0xFF141414) else Color(0xFFDCE1E7))
            .pointerInput(minAddr, maxAddr) {
                detectTapGestures { offset -> onJump(addrForX(offset.x, size.width.toFloat())) }
            }
            .pointerInput(minAddr, maxAddr) {
                detectHorizontalDragGestures { change, _ ->
                    change.consume()
                    onJump(addrForX(change.position.x, size.width.toFloat()))
                }
            }
    ) {
        val w = size.width
        val h = size.height
        for (seg in segments) {
            val sx = ((seg.vaddr - minAddr) / span).toFloat() * w
            val sw = ((seg.size / span).toFloat() * w).coerceAtLeast(2f)
            val color = when (seg.kind) {
                "code" -> Color(0xFF3B82F6)
                "plt" -> Color(0xFFA855F7)
                "rodata" -> Color(0xFF22C55E)
                "data" -> Color(0xFFF59E0B)
                else -> Color(0xFF64748B)
            }
            drawRect(color = color, topLeft = Offset(sx, 0f), size = Size(sw, h))
        }
        val cx = (((currentAddr - minAddr) / span).toFloat() * w).coerceIn(0f, w)
        drawLine(color = Color(0xFFFFD54F), start = Offset(cx, 0f), end = Offset(cx, h), strokeWidth = 4f)
    }
}

@Composable
fun EmptyStateView(
    onOpenFile: () -> Unit,
    onOpenApk: () -> Unit
) {
    Column(
        modifier = Modifier.fillMaxSize().padding(24.dp),
        verticalArrangement = Arrangement.Center,
        horizontalAlignment = Alignment.CenterHorizontally
    ) {
        Text("IDA-RS Android", style = MaterialTheme.typography.headlineSmall, color = MaterialTheme.colorScheme.primary)
        Spacer(Modifier.height(8.dp))
        Text(
            "Clean-room ARM64 Rust RE Engine\nELF · PE · Mach-O · DEX/APK · Raw Binary",
            style = MaterialTheme.typography.bodyMedium,
            color = MaterialTheme.colorScheme.onSurfaceVariant
        )
        Spacer(Modifier.height(20.dp))
        Button(onClick = onOpenFile, modifier = Modifier.fillMaxWidth(0.75f).heightIn(min = 48.dp)) {
            Text("Open Binary / APK (SAF)")
        }
        Spacer(Modifier.height(10.dp))
        OutlinedButton(onClick = onOpenApk, modifier = Modifier.fillMaxWidth(0.75f).heightIn(min = 48.dp)) {
            Text("Extract Installed App (.apk/.so/.dex)")
        }
    }
}
