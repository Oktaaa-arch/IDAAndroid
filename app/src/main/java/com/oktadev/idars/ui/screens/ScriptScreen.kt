package com.oktadev.idars.ui.screens

import androidx.compose.foundation.background
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material3.*
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
import com.oktadev.idars.ui.theme.IdaMonoStyle

@Composable
fun ScriptScreen(
    code: String,
    output: List<String>,
    onCodeChange: (String) -> Unit,
    onRun: () -> Unit,
    onExportIdc: () -> Unit,
    onExportJson: () -> Unit
) {
    Column(Modifier.fillMaxSize().background(MaterialTheme.colorScheme.background).padding(8.dp)) {
        Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            Button(onClick = onRun, modifier = Modifier.heightIn(min = 48.dp)) { Text("Run Script") }
            OutlinedButton(onClick = onExportIdc, modifier = Modifier.heightIn(min = 48.dp)) { Text("Export .idc") }
            OutlinedButton(onClick = onExportJson, modifier = Modifier.heightIn(min = 48.dp)) { Text("Export .json") }
        }
        Spacer(Modifier.height(6.dp))
        OutlinedTextField(
            value = code,
            onValueChange = onCodeChange,
            label = { Text("IDC / IDAPython-style Offline Console") },
            textStyle = IdaMonoStyle,
            modifier = Modifier.fillMaxWidth().weight(1f)
        )
        Spacer(Modifier.height(6.dp))
        Text("Console Output (${output.size})", style = MaterialTheme.typography.labelMedium, color = MaterialTheme.colorScheme.primary)
        Surface(
            color = MaterialTheme.colorScheme.surfaceVariant,
            modifier = Modifier.fillMaxWidth().height(160.dp)
        ) {
            LazyColumn(contentPadding = PaddingValues(8.dp)) {
                items(output) { line ->
                    Text(line, style = IdaMonoStyle)
                }
            }
        }
    }
}
