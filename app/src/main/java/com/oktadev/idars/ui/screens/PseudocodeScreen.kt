package com.oktadev.idars.ui.screens

import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material3.*
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
import com.oktadev.idars.engine.DecompileResult
import com.oktadev.idars.engine.toHex
import com.oktadev.idars.ui.theme.*

@Composable
fun PseudocodeScreen(
    result: DecompileResult?,
    darkTheme: Boolean,
    onLineClick: (Long) -> Unit,
    onRefresh: () -> Unit
) {
    Column(
        modifier = Modifier
            .fillMaxSize()
            .background(MaterialTheme.colorScheme.background)
    ) {
        Surface(color = MaterialTheme.colorScheme.surfaceVariant, modifier = Modifier.fillMaxWidth()) {
            Row(
                modifier = Modifier.padding(horizontal = 10.dp, vertical = 4.dp),
                horizontalArrangement = Arrangement.SpaceBetween
            ) {
                Text(
                    if (result != null) "${result.funcName} (${result.arch} | ${result.fidelity})" else "Pseudocode (F5)",
                    style = IdaMonoStyle,
                    color = MaterialTheme.colorScheme.primary
                )
                TextButton(onClick = onRefresh) { Text("Re-decompile") }
            }
        }

        if (result == null) {
            Box(modifier = Modifier.fillMaxSize().padding(24.dp)) {
                Text(
                    "Press F5 or select a function to generate clean-room C pseudocode.",
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
            }
            return
        }

        LazyColumn(modifier = Modifier.fillMaxSize(), contentPadding = PaddingValues(8.dp)) {
            items(result.lines, key = { it.lineNo }) { line ->
                val txtColor = when {
                    line.text.trimStart().startsWith("//") -> if (darkTheme) IdaDarkComment else MaterialTheme.colorScheme.onSurfaceVariant
                    line.text.trimStart().startsWith("return ") || line.text.trimStart().startsWith("if ") || line.text.trimStart().startsWith("goto ") ->
                        if (darkTheme) IdaDarkCall else MaterialTheme.colorScheme.primary
                    line.text.contains("loc_0x") -> if (darkTheme) IdaDarkRegister else MaterialTheme.colorScheme.secondary
                    else -> MaterialTheme.colorScheme.onBackground
                }
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .clickable(enabled = line.addr != null) { line.addr?.let(onLineClick) }
                        .padding(vertical = 1.dp)
                ) {
                    Text(
                        text = line.lineNo.toString().padStart(3, ' '),
                        style = IdaMonoStyle,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                        modifier = Modifier.width(34.dp)
                    )
                    Text(
                        text = line.text,
                        style = IdaMonoStyle,
                        color = txtColor,
                        modifier = Modifier.weight(1f)
                    )
                    if (line.addr != null) {
                        Text(
                            text = line.addr.toHex().takeLast(6),
                            style = IdaMonoStyle,
                            color = MaterialTheme.colorScheme.outline
                        )
                    }
                }
            }
        }
    }
}
