package com.oktadev.idars.ui.screens

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.gestures.detectTransformGestures
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clipToBounds
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.Path
import androidx.compose.ui.graphics.TransformOrigin
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.graphics.graphicsLayer
import androidx.compose.ui.input.pointer.pointerInput
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.IntOffset
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.oktadev.idars.engine.CallGraphData
import com.oktadev.idars.engine.CfgGraph
import com.oktadev.idars.engine.toHex
import com.oktadev.idars.ui.theme.*
import kotlin.math.roundToInt

/**
 * 60 FPS GPU-composited CFG & Call Graph.
 * - Background Canvas draws ONLY Bezier routed edges + arrowheads (ZERO TextMeasurer per frame!).
 * - Block nodes are native Compose Surfaces inside a single graphicsLayer transform.
 */
@Composable
fun CfgGraphScreen(
    cfg: CfgGraph?,
    callGraph: CallGraphData?,
    showCallGraph: Boolean,
    darkTheme: Boolean,
    onJumpBlock: (Long) -> Unit,
    onToggleMode: () -> Unit,
    onRefresh: () -> Unit
) {
    val colors = LocalIdaColors.current
    var scale by remember { mutableFloatStateOf(0.85f) }
    var offset by remember { mutableStateOf(Offset.Zero) }
    val density = LocalDensity.current

    Column(modifier = Modifier.fillMaxSize().background(colors.bg)) {
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .background(colors.surface)
                .padding(horizontal = 10.dp, vertical = 4.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.SpaceBetween
        ) {
            Text(
                if (showCallGraph) "Call Graph (${callGraph?.nodes?.size ?: 0})"
                else "CFG: ${cfg?.funcName ?: "-"} (${cfg?.blocks?.size ?: 0} blk)",
                style = IdaMonoStyle.copy(fontSize = 11.sp),
                color = colors.mnemonic,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis,
                modifier = Modifier.weight(1f)
            )
            Row {
                TextButton(onClick = onToggleMode, contentPadding = PaddingValues(horizontal = 6.dp)) {
                    Text(if (showCallGraph) "CFG" else "Calls")
                }
                TextButton(
                    onClick = {
                        scale = 0.65f
                        offset = Offset.Zero
                    },
                    contentPadding = PaddingValues(horizontal = 6.dp)
                ) { Text("Fit") }
                TextButton(
                    onClick = {
                        scale = 1f
                        offset = Offset.Zero
                    },
                    contentPadding = PaddingValues(horizontal = 6.dp)
                ) { Text("Reset") }
                TextButton(onClick = onRefresh, contentPadding = PaddingValues(horizontal = 6.dp)) {
                    Text("Reload")
                }
            }
        }
        HorizontalDivider(color = colors.border)

        BoxWithConstraints(
            modifier = Modifier
                .fillMaxSize()
                .clipToBounds()
                .pointerInput(Unit) {
                    detectTransformGestures { _, pan, zoom, _ ->
                        scale = (scale * zoom).coerceIn(0.28f, 2.6f)
                        offset += pan
                    }
                }
        ) {
            if (!showCallGraph && (cfg == null || cfg.blocks.isEmpty())) {
                Text(
                    "No CFG available for current address. Select a function and tap Reload.",
                    modifier = Modifier.align(Alignment.Center).padding(16.dp),
                    color = colors.prefix
                )
            } else if (!showCallGraph && cfg != null) {
                val blockMap = remember(cfg) { cfg.blocks.associateBy { it.id } }
                val totalW = cfg.totalWidth.coerceAtLeast(480f)
                val totalH = cfg.totalHeight.coerceAtLeast(320f)
                val pxPerDp = density.density

                Box(
                    modifier = Modifier
                        .requiredSize(totalW.dp, totalH.dp)
                        .graphicsLayer {
                            transformOrigin = TransformOrigin(0f, 0f)
                            scaleX = scale
                            scaleY = scale
                            translationX = offset.x
                            translationY = offset.y
                        }
                ) {
                    // GPU-cached Bezier Edges Layer
                    Canvas(modifier = Modifier.fillMaxSize()) {
                        for (edge in cfg.edges) {
                            val from = blockMap[edge.fromBlock] ?: continue
                            val to = blockMap[edge.toBlock] ?: continue
                            val sx = (from.x + from.width / 2f) * pxPerDp
                            val sy = (from.y + from.height) * pxPerDp
                            val ex = (to.x + to.width / 2f) * pxPerDp
                            val ey = to.y * pxPerDp
                            val isBackEdge = to.id <= from.id
                            val edgeColor = when {
                                isBackEdge -> colors.exportBanner
                                edge.kind == "true_branch" -> IdaDarkBranchTrue
                                edge.kind == "false_branch" -> IdaDarkBranchFalse
                                else -> IdaDarkBranchUncond
                            }
                            val path = Path().apply {
                                moveTo(sx, sy)
                                if (isBackEdge) {
                                    val sideX = (sx.coerceAtLeast(ex)) + 64f * pxPerDp
                                    cubicTo(sideX, sy + 24f * pxPerDp, sideX, ey - 24f * pxPerDp, ex, ey)
                                } else {
                                    val midY = (sy + ey) / 2f
                                    cubicTo(sx, midY, ex, midY, ex, ey)
                                }
                            }
                            drawPath(path, color = edgeColor, style = Stroke(width = 2.6f * pxPerDp))
                            // Arrowhead
                            val arrow = Path().apply {
                                moveTo(ex, ey)
                                lineTo(ex - 5.5f * pxPerDp, ey - 9f * pxPerDp)
                                lineTo(ex + 5.5f * pxPerDp, ey - 9f * pxPerDp)
                                close()
                            }
                            drawPath(arrow, color = edgeColor)
                        }
                    }

                    // Crisp Native Compose Block Cards
                    for (blk in cfg.blocks) {
                        Surface(
                            color = colors.surface,
                            shape = RoundedCornerShape(6.dp),
                            border = BorderStroke(1.2.dp, colors.mnemonic.copy(alpha = 0.7f)),
                            shadowElevation = 3.dp,
                            modifier = Modifier
                                .offset {
                                    IntOffset(
                                        (blk.x * pxPerDp).roundToInt(),
                                        (blk.y * pxPerDp).roundToInt()
                                    )
                                }
                                .width(blk.width.dp)
                                .clickable { onJumpBlock(blk.startAddr) }
                        ) {
                            Column {
                                Box(
                                    modifier = Modifier
                                        .fillMaxWidth()
                                        .background(colors.panel)
                                        .padding(horizontal = 8.dp, vertical = 3.dp)
                                ) {
                                    Text(
                                        text = "loc_${blk.startAddr.toHex().removePrefix("0x").uppercase()}",
                                        style = IdaMonoStyle.copy(fontSize = 10.sp, fontWeight = FontWeight.Bold),
                                        color = colors.exportBanner,
                                        maxLines = 1
                                    )
                                }
                                Column(Modifier.padding(horizontal = 8.dp, vertical = 4.dp)) {
                                    for (insn in blk.instructions.take(14)) {
                                        val mColor = when (insn.kind) {
                                            "call" -> colors.callMnem
                                            "cond_jump", "jump" -> colors.branchMnem
                                            "return" -> colors.retMnem
                                            else -> colors.mnemonic
                                        }
                                        Row(Modifier.fillMaxWidth()) {
                                            Text(
                                                text = insn.mnemonic.uppercase(),
                                                style = IdaMonoStyle.copy(fontSize = 9.5.sp, fontWeight = FontWeight.SemiBold),
                                                color = mColor,
                                                modifier = Modifier.width(46.dp),
                                                maxLines = 1
                                            )
                                            Text(
                                                text = insn.opStr,
                                                style = IdaMonoStyle.copy(fontSize = 9.5.sp),
                                                color = colors.text,
                                                maxLines = 1,
                                                overflow = TextOverflow.Ellipsis
                                            )
                                        }
                                    }
                                    if (blk.instructions.size > 14) {
                                        Text(
                                            text = "... (+${blk.instructions.size - 14} more)",
                                            style = IdaMonoStyle.copy(fontSize = 9.sp),
                                            color = colors.prefix
                                        )
                                    }
                                }
                            }
                        }
                    }
                }
            } else if (callGraph != null) {
                val nodeMap = remember(callGraph) { callGraph.nodes.associateBy { it.addr } }
                val pxPerDp = density.density
                Box(
                    modifier = Modifier
                        .requiredSize(900.dp, 700.dp)
                        .graphicsLayer {
                            transformOrigin = TransformOrigin(0f, 0f)
                            scaleX = scale
                            scaleY = scale
                            translationX = offset.x
                            translationY = offset.y
                        }
                ) {
                    Canvas(Modifier.fillMaxSize()) {
                        for (e in callGraph.edges) {
                            val f = nodeMap[e.fromAddr] ?: continue
                            val t = nodeMap[e.toAddr] ?: continue
                            val sx = (f.x + 82f) * pxPerDp
                            val sy = (f.y + 40f) * pxPerDp
                            val ex = (t.x + 82f) * pxPerDp
                            val ey = t.y * pxPerDp
                            val path = Path().apply {
                                moveTo(sx, sy)
                                cubicTo(sx, (sy + ey) / 2f, ex, (sy + ey) / 2f, ex, ey)
                            }
                            drawPath(path, color = colors.callMnem, style = Stroke(width = 2.2f * pxPerDp))
                        }
                    }
                    for (n in callGraph.nodes) {
                        Surface(
                            color = if (n.isRoot) colors.panel else colors.surface,
                            shape = RoundedCornerShape(8.dp),
                            border = BorderStroke(1.5.dp, if (n.isRoot) colors.exportBanner else colors.mnemonic),
                            modifier = Modifier
                                .offset { IntOffset((n.x * pxPerDp).roundToInt(), (n.y * pxPerDp).roundToInt()) }
                                .width(165.dp)
                                .clickable { onJumpBlock(n.addr) }
                        ) {
                            Column(Modifier.padding(8.dp)) {
                                Text(n.name, style = IdaMonoStyle.copy(fontSize = 10.sp, fontWeight = FontWeight.Bold), color = colors.text, maxLines = 1, overflow = TextOverflow.Ellipsis)
                                Text(n.addr.toHex(), style = IdaMonoStyle.copy(fontSize = 9.sp), color = colors.prefix)
                            }
                        }
                    }
                }
            }
        }
    }
}
