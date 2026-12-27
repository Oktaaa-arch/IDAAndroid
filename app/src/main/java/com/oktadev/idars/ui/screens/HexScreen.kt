package com.oktadev.idars.ui.screens

import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.lazy.itemsIndexed
import androidx.compose.foundation.lazy.rememberLazyListState
import androidx.compose.foundation.rememberScrollState
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.oktadev.idars.engine.HexRow
import com.oktadev.idars.engine.PatchEntry
import com.oktadev.idars.engine.toHex
import com.oktadev.idars.ui.theme.IdaDarkPatched
import com.oktadev.idars.ui.theme.IdaMonoStyle
import com.oktadev.idars.ui.theme.LocalIdaColors
import kotlinx.coroutines.launch

@Composable
fun HexScreen(
    rows: List<HexRow>,
    baseAddr: Long,
    patches: List<PatchEntry>,
    loadingMore: Boolean,
    onAppendMore: () -> Unit,
    onPrependMore: suspend () -> Int,
    onPatchAddr: (Long) -> Unit,
    onRevertPatch: (Int) -> Unit,
    onRevertAll: () -> Unit,
    onSavePatched: () -> Unit
) {
    val colors = LocalIdaColors.current
    val listState = rememberLazyListState()
    val hScroll = rememberScrollState()
    val scope = rememberCoroutineScope()

    val nearEnd by remember {
        derivedStateOf {
            val total = listState.layoutInfo.totalItemsCount
            val lastVis = listState.layoutInfo.visibleItemsInfo.lastOrNull()?.index ?: 0
            total > 0 && lastVis >= total - 24
        }
    }
    LaunchedEffect(nearEnd) {
        if (nearEnd) onAppendMore()
    }

    val atTop by remember {
        derivedStateOf { listState.firstVisibleItemIndex <= 2 && rows.isNotEmpty() }
    }
    LaunchedEffect(atTop) {
        if (atTop && !loadingMore) {
            val added = onPrependMore()
            if (added > 0) {
                scope.launch {
                    listState.scrollToItem(
                        (listState.firstVisibleItemIndex + added).coerceAtMost(rows.size - 1),
                        listState.firstVisibleItemScrollOffset
                    )
                }
            }
        }
    }

    Column(modifier = Modifier.fillMaxSize().background(colors.bg)) {
        Surface(color = colors.surface, modifier = Modifier.fillMaxWidth()) {
            Row(
                modifier = Modifier.padding(horizontal = 8.dp, vertical = 4.dp),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.SpaceBetween
            ) {
                Text(
                    "Hex View-A (16B/row · swipe ↔) · ${patches.size} patches",
                    style = IdaMonoStyle.copy(fontSize = 10.5.sp),
                    color = colors.mnemonic
                )
                if (patches.isNotEmpty()) {
                    Row {
                        TextButton(onClick = onRevertAll, contentPadding = PaddingValues(horizontal = 6.dp)) { Text("Undo") }
                        TextButton(onClick = onSavePatched, contentPadding = PaddingValues(horizontal = 6.dp)) { Text("Save") }
                    }
                }
            }
        }
        HorizontalDivider(color = colors.border)

        // Seamless 2D Hex Stream (16 bytes per row + ASCII)
        Box(
            modifier = Modifier
                .weight(1f)
                .fillMaxWidth()
                .horizontalScroll(hScroll)
        ) {
            Column(Modifier.width(610.dp).fillMaxHeight()) {
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .background(colors.panel)
                        .padding(horizontal = 8.dp, vertical = 3.dp)
                ) {
                    Text("ADDRESS", style = IdaMonoStyle.copy(fontSize = 10.sp, fontWeight = FontWeight.Bold), color = colors.prefix, modifier = Modifier.width(74.dp))
                    Text("00 01 02 03 04 05 06 07  08 09 0A 0B 0C 0D 0E 0F", style = IdaMonoStyle.copy(fontSize = 10.sp, fontWeight = FontWeight.Bold), color = colors.bytes, modifier = Modifier.width(390.dp))
                    Text("ASCII", style = IdaMonoStyle.copy(fontSize = 10.sp, fontWeight = FontWeight.Bold), color = colors.symbol, modifier = Modifier.width(130.dp))
                }
                HorizontalDivider(color = colors.border)

                LazyColumn(
                    state = listState,
                    modifier = Modifier.fillMaxSize(),
                    contentPadding = PaddingValues(horizontal = 8.dp, vertical = 4.dp)
                ) {
                    items(rows, key = { it.addr }) { row ->
                        val left = row.hexBytes.take(8).joinToString(" ")
                        val right = row.hexBytes.drop(8).joinToString(" ")
                        val fullHex = if (right.isNotEmpty()) "$left  $right" else left
                        Row(
                            modifier = Modifier
                                .fillMaxWidth()
                                .clickable { onPatchAddr(row.addr) }
                                .padding(vertical = 2.dp)
                        ) {
                            Text(
                                row.addr.toHex().removePrefix("0x").padStart(8, '0').takeLast(8),
                                style = IdaMonoStyle.copy(fontSize = 11.sp),
                                color = colors.prefix,
                                modifier = Modifier.width(74.dp),
                                maxLines = 1
                            )
                            Text(
                                fullHex,
                                style = IdaMonoStyle.copy(
                                    fontSize = 11.sp,
                                    fontWeight = if (row.patchedOffsets.isNotEmpty()) FontWeight.Bold else FontWeight.Normal
                                ),
                                color = if (row.patchedOffsets.isNotEmpty()) IdaDarkPatched else colors.text,
                                modifier = Modifier.width(390.dp),
                                maxLines = 1
                            )
                            Text(
                                row.ascii,
                                style = IdaMonoStyle.copy(fontSize = 11.sp),
                                color = colors.symbol,
                                modifier = Modifier.width(130.dp),
                                maxLines = 1
                            )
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

        if (patches.isNotEmpty()) {
            HorizontalDivider(color = colors.border)
            Text(
                "Applied Patches (tap Revert to undo)",
                style = MaterialTheme.typography.labelMedium,
                modifier = Modifier.padding(horizontal = 10.dp, vertical = 4.dp),
                color = colors.mnemonic
            )
            LazyColumn(modifier = Modifier.heightIn(max = 110.dp)) {
                itemsIndexed(patches) { idx, p ->
                    Row(
                        modifier = Modifier.fillMaxWidth().padding(horizontal = 10.dp, vertical = 2.dp),
                        horizontalArrangement = Arrangement.SpaceBetween
                    ) {
                        Text(
                            "${p.addr.toHex()}: ${p.origHex} -> ${p.newHex} (${p.note})",
                            style = IdaMonoStyle,
                            modifier = Modifier.weight(1f)
                        )
                        TextButton(onClick = { onRevertPatch(idx) }) { Text("Revert") }
                    }
                }
            }
        }
    }
}
