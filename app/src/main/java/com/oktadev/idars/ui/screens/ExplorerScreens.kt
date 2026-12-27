package com.oktadev.idars.ui.screens

import androidx.compose.foundation.background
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
fun FunctionsScreen(
    items: List<FunctionItem>,
    totalCount: Int,
    onSearchBackend: (String) -> Unit,
    onJump: (Long) -> Unit,
    onDecompile: (Long) -> Unit
) {
    var query by remember { mutableStateOf("") }
    Column(Modifier.fillMaxSize().background(MaterialTheme.colorScheme.background)) {
        Row(
            modifier = Modifier.fillMaxWidth().padding(8.dp),
            horizontalArrangement = Arrangement.spacedBy(6.dp)
        ) {
            OutlinedTextField(
                value = query, onValueChange = { query = it },
                label = { Text("Search all $totalCount funcs (showing ${items.size})") },
                singleLine = true, modifier = Modifier.weight(1f)
            )
            Button(
                onClick = { onSearchBackend(query) },
                modifier = Modifier.heightIn(min = 52.dp)
            ) { Text("Find") }
        }
        LazyColumn(Modifier.fillMaxSize()) {
            items(items, key = { it.addr }) { f ->
                ListItem(
                    headlineContent = { Text(f.demangled, style = IdaMonoStyle, maxLines = 1) },
                    supportingContent = {
                        Text("${f.addr.toHex()} · ${f.segment} · ${f.size}B · xIn:${f.xrefInCount}", style = MaterialTheme.typography.bodySmall)
                    },
                    trailingContent = {
                        TextButton(onClick = { onDecompile(f.addr) }) { Text("F5") }
                    },
                    modifier = Modifier.clickable { onJump(f.addr) }
                )
                HorizontalDivider()
            }
        }
    }
}

@Composable
fun StringsScreen(
    items: List<StringItem>,
    totalCount: Int,
    onSearchBackend: (String) -> Unit,
    onJump: (Long) -> Unit
) {
    var query by remember { mutableStateOf("") }
    Column(Modifier.fillMaxSize().background(MaterialTheme.colorScheme.background)) {
        Row(
            modifier = Modifier.fillMaxWidth().padding(8.dp),
            horizontalArrangement = Arrangement.spacedBy(6.dp)
        ) {
            OutlinedTextField(
                value = query, onValueChange = { query = it },
                label = { Text("Search all $totalCount strings (showing ${items.size})") },
                singleLine = true, modifier = Modifier.weight(1f)
            )
            Button(
                onClick = { onSearchBackend(query) },
                modifier = Modifier.heightIn(min = 52.dp)
            ) { Text("Find") }
        }
        LazyColumn(Modifier.fillMaxSize()) {
            items(items, key = { "${it.addr}_${it.fileOffset}" }) { s ->
                ListItem(
                    headlineContent = { Text("\"${s.value}\"", style = IdaMonoStyle, maxLines = 2) },
                    supportingContent = {
                        Text("${s.addr.toHex()} · ${s.encoding} · ${s.section} · xrefs:${s.xrefCount}", style = MaterialTheme.typography.bodySmall)
                    },
                    modifier = Modifier.clickable { onJump(s.addr) }
                )
                HorizontalDivider()
            }
        }
    }
}

@Composable
fun ImportsScreen(
    items: List<ImportItem>,
    totalCount: Int,
    onSearchBackend: (String) -> Unit,
    onJump: (Long) -> Unit
) {
    var query by remember { mutableStateOf("") }
    Column(Modifier.fillMaxSize().background(MaterialTheme.colorScheme.background)) {
        Row(
            modifier = Modifier.fillMaxWidth().padding(8.dp),
            horizontalArrangement = Arrangement.spacedBy(6.dp)
        ) {
            OutlinedTextField(
                value = query, onValueChange = { query = it },
                label = { Text("Search imports ($totalCount total, showing ${items.size})") },
                singleLine = true, modifier = Modifier.weight(1f)
            )
            Button(onClick = { onSearchBackend(query) }, modifier = Modifier.heightIn(min = 52.dp)) {
                Text("Find")
            }
        }
        LazyColumn(Modifier.fillMaxSize()) {
            items(items) { imp ->
                ListItem(
                    headlineContent = { Text(imp.demangled, style = IdaMonoStyle) },
                    supportingContent = { Text("${imp.library} · ${imp.addr.toHex()}", style = MaterialTheme.typography.bodySmall) },
                    modifier = Modifier.clickable(enabled = imp.addr > 0) { onJump(imp.addr) }
                )
                HorizontalDivider()
            }
        }
    }
}

@Composable
fun ExportsScreen(
    items: List<ExportItem>,
    totalCount: Int,
    onSearchBackend: (String) -> Unit,
    onJump: (Long) -> Unit
) {
    var query by remember { mutableStateOf("") }
    Column(Modifier.fillMaxSize().background(MaterialTheme.colorScheme.background)) {
        Row(
            modifier = Modifier.fillMaxWidth().padding(8.dp),
            horizontalArrangement = Arrangement.spacedBy(6.dp)
        ) {
            OutlinedTextField(
                value = query, onValueChange = { query = it },
                label = { Text("Search exports ($totalCount total, showing ${items.size})") },
                singleLine = true, modifier = Modifier.weight(1f)
            )
            Button(onClick = { onSearchBackend(query) }, modifier = Modifier.heightIn(min = 52.dp)) {
                Text("Find")
            }
        }
        LazyColumn(Modifier.fillMaxSize()) {
            items(items) { exp ->
                ListItem(
                    headlineContent = { Text(exp.demangled, style = IdaMonoStyle) },
                    supportingContent = { Text("${exp.addr.toHex()} · size ${exp.size}", style = MaterialTheme.typography.bodySmall) },
                    modifier = Modifier.clickable(enabled = exp.addr > 0) { onJump(exp.addr) }
                )
                HorizontalDivider()
            }
        }
    }
}

@Composable
fun XrefsScreen(
    items: List<XrefItem>,
    totalCount: Int,
    onSearchBackend: (String) -> Unit,
    onJump: (Long) -> Unit
) {
    var query by remember { mutableStateOf("") }
    Column(Modifier.fillMaxSize().background(MaterialTheme.colorScheme.background)) {
        Row(
            modifier = Modifier.fillMaxWidth().padding(8.dp),
            horizontalArrangement = Arrangement.spacedBy(6.dp)
        ) {
            OutlinedTextField(
                value = query, onValueChange = { query = it },
                label = { Text("Search XRefs ($totalCount total, showing ${items.size})") },
                singleLine = true, modifier = Modifier.weight(1f)
            )
            Button(onClick = { onSearchBackend(query) }, modifier = Modifier.heightIn(min = 52.dp)) {
                Text("Find")
            }
        }
        LazyColumn(Modifier.fillMaxSize()) {
            items(items) { xr ->
                ListItem(
                    headlineContent = { Text("${xr.kind.uppercase()}: ${xr.fromFunc} -> ${xr.toName}", style = IdaMonoStyle) },
                    supportingContent = { Text("${xr.fromAddr.toHex()} -> ${xr.toAddr.toHex()}  |  ${xr.preview}", style = MaterialTheme.typography.bodySmall) },
                    modifier = Modifier.clickable { onJump(xr.fromAddr) }
                )
                HorizontalDivider()
            }
        }
    }
}

@Composable
fun SegmentsScreen(info: BinaryInfo?, onJump: (Long) -> Unit) {
    if (info == null) {
        Box(Modifier.fillMaxSize().padding(24.dp)) { Text("No binary loaded.") }
        return
    }
    LazyColumn(Modifier.fillMaxSize().background(MaterialTheme.colorScheme.background), contentPadding = PaddingValues(8.dp)) {
        item {
            Card(Modifier.fillMaxWidth().padding(bottom = 8.dp)) {
                Column(Modifier.padding(12.dp)) {
                    Text("${info.format.uppercase()} · ${info.arch.uppercase()} ${info.bitness}-bit", style = MaterialTheme.typography.titleMedium)
                    Text("SHA-256: ${info.sha256.take(24)}...", style = IdaMonoStyle)
                    Text("Base: ${info.baseAddr.toHex()}  Entry: ${info.entryPoint.toHex()}", style = IdaMonoStyle)
                    Text("NX: ${info.nxEnabled}  PIE: ${info.isPie}  Stripped: ${info.isStripped}  Canary: ${info.canaryHint}", style = IdaMonoStyle)
                }
            }
            Text("Sections (${info.sections.size})", style = MaterialTheme.typography.titleSmall, modifier = Modifier.padding(vertical = 4.dp))
        }
        items(info.sections) { sec ->
            Column(
                Modifier
                    .fillMaxWidth()
                    .clickable { onJump(sec.vaddr) }
                    .padding(vertical = 6.dp, horizontal = 4.dp)
            ) {
                Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween) {
                    Text("${sec.name} [${sec.flags}]", style = IdaMonoStyle, color = MaterialTheme.colorScheme.primary)
                    Text("${sec.vaddr.toHex()} (${sec.size} B) · H=${sec.entropy}", style = IdaMonoStyle)
                }
                Spacer(Modifier.height(4.dp))
                LinearProgressIndicator(
                    progress = { (sec.entropy / 8.0).toFloat().coerceIn(0f, 1f) },
                    modifier = Modifier.fillMaxWidth().height(6.dp)
                )
            }
            HorizontalDivider()
        }
        item {
            Text("Segments (${info.segments.size})", style = MaterialTheme.typography.titleSmall, modifier = Modifier.padding(top = 12.dp, bottom = 4.dp))
        }
        items(info.segments) { seg ->
            ListItem(
                headlineContent = { Text("${seg.name} [${seg.perms}] · H=${seg.entropy}", style = IdaMonoStyle) },
                supportingContent = { Text("VA ${seg.vaddr.toHex()} (mem ${seg.vsize}, file ${seg.fileSize})", style = MaterialTheme.typography.bodySmall) },
                modifier = Modifier.clickable { onJump(seg.vaddr) }
            )
            HorizontalDivider()
        }
    }
}
