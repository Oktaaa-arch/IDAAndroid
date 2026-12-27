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
import com.oktadev.idars.engine.DebuggerState
import com.oktadev.idars.engine.ProcItem
import com.oktadev.idars.engine.toHex
import com.oktadev.idars.ui.theme.IdaMonoStyle

@Composable
fun DebuggerScreen(
    state: DebuggerState,
    rootAvailable: Boolean,
    rootBoostEnabled: Boolean,
    processes: List<ProcItem>,
    onConnectGdb: (String) -> Unit,
    onDisconnect: () -> Unit,
    onListProcs: () -> Unit,
    onAttachRoot: (Int) -> Unit,
    onDetachRoot: () -> Unit,
    onAction: (String, Long?) -> Unit
) {
    var endpoint by remember { mutableStateOf("127.0.0.1:23946") }
    var bpInput by remember { mutableStateOf("") }
    var subTab by remember { mutableIntStateOf(0) } // 0=Regs, 1=Maps, 2=Procs, 3=Mem

    Column(Modifier.fillMaxSize().background(MaterialTheme.colorScheme.background).padding(8.dp)) {
        Card(Modifier.fillMaxWidth()) {
            Column(Modifier.padding(10.dp)) {
                Text(
                    "Debugger: ${state.mode.uppercase()} | ${state.stopReason}" +
                        (state.attachedPid?.let { " | PID $it" } ?: ""),
                    style = IdaMonoStyle,
                    color = MaterialTheme.colorScheme.primary
                )
                Spacer(Modifier.height(6.dp))
                Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                    OutlinedTextField(
                        value = endpoint, onValueChange = { endpoint = it },
                        label = { Text("GDB / android_server") },
                        singleLine = true, modifier = Modifier.weight(1f)
                    )
                    if (state.connected && state.mode == "gdb") {
                        Button(onClick = onDisconnect, modifier = Modifier.heightIn(min = 48.dp)) { Text("Stop") }
                    } else {
                        Button(onClick = { onConnectGdb(endpoint) }, modifier = Modifier.heightIn(min = 48.dp)) { Text("GDB") }
                    }
                }
                Spacer(Modifier.height(6.dp))
                Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                    OutlinedButton(
                        onClick = { onListProcs(); subTab = 2 },
                        enabled = rootAvailable && rootBoostEnabled
                    ) { Text(if (rootBoostEnabled) "Root Procs" else "Root Off") }
                    if (state.connected && state.mode == "root_ptrace") {
                        OutlinedButton(onClick = onDetachRoot) { Text("Detach") }
                    }
                    OutlinedButton(onClick = { onAction("step", null) }, enabled = state.connected) { Text("Step") }
                    OutlinedButton(onClick = { onAction("cont", null) }, enabled = state.connected) { Text("Run") }
                }
                Spacer(Modifier.height(6.dp))
                Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                    OutlinedTextField(
                        value = bpInput, onValueChange = { bpInput = it },
                        label = { Text("Addr (0x...)") },
                        singleLine = true, modifier = Modifier.weight(1f)
                    )
                    TextButton(onClick = {
                        parseAddr(bpInput)?.let { onAction("set_bp", it) }
                    }, enabled = state.connected) { Text("+BP") }
                    TextButton(onClick = {
                        parseAddr(bpInput)?.let { onAction("read_mem", it); subTab = 3 }
                    }, enabled = state.connected) { Text("Read") }
                }
            }
        }

        Spacer(Modifier.height(6.dp))
        TabRow(selectedTabIndex = subTab) {
            Tab(selected = subTab == 0, onClick = { subTab = 0 }, text = { Text("Regs (${state.registers.size})") })
            Tab(selected = subTab == 1, onClick = { subTab = 1 }, text = { Text("Maps (${state.maps.size})") })
            Tab(selected = subTab == 2, onClick = { subTab = 2 }, text = { Text("Procs") })
            Tab(selected = subTab == 3, onClick = { subTab = 3 }, text = { Text("Mem") })
        }

        when (subTab) {
            0 -> LazyColumn(Modifier.fillMaxSize(), contentPadding = PaddingValues(6.dp)) {
                items(state.registers.entries.toList()) { (k, v) ->
                    Row(Modifier.fillMaxWidth().padding(vertical = 2.dp), horizontalArrangement = Arrangement.SpaceBetween) {
                        Text(k.uppercase(), style = IdaMonoStyle, color = MaterialTheme.colorScheme.secondary)
                        Text(v, style = IdaMonoStyle)
                    }
                }
                if (state.breakpoints.isNotEmpty()) {
                    item {
                        Text("Breakpoints: ${state.breakpoints.joinToString { it.toHex() }}", style = IdaMonoStyle, color = MaterialTheme.colorScheme.primary)
                    }
                }
            }
            1 -> LazyColumn(Modifier.fillMaxSize(), contentPadding = PaddingValues(6.dp)) {
                items(state.maps) { line ->
                    Text(line, style = IdaMonoStyle, modifier = Modifier.padding(vertical = 1.dp))
                }
            }
            2 -> LazyColumn(Modifier.fillMaxSize()) {
                items(processes, key = { it.pid }) { p ->
                    ListItem(
                        headlineContent = { Text("${p.pid}: ${p.name}", style = IdaMonoStyle, maxLines = 1) },
                        modifier = Modifier.clickable { onAttachRoot(p.pid); subTab = 0 }
                    )
                    HorizontalDivider()
                }
            }
            3 -> Box(Modifier.fillMaxSize().padding(8.dp)) {
                Text(
                    state.memHex.ifBlank { "Use Read with an address above to inspect target memory." },
                    style = IdaMonoStyle
                )
            }
        }
    }
}

private fun parseAddr(s: String): Long? = runCatching {
    val clean = s.trim()
    if (clean.startsWith("0x", true)) clean.substring(2).toLong(16) else clean.toLong(16)
}.getOrNull()
