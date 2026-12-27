package com.oktadev.idars.engine

data class SegmentInfo(
    val name: String,
    val vaddr: Long,
    val vsize: Long,
    val fileOffset: Long,
    val fileSize: Long,
    val perms: String,
    val entropy: Double,
    val isExec: Boolean,
    val isWrite: Boolean,
    val isRead: Boolean
)

data class SectionInfo(
    val name: String,
    val vaddr: Long,
    val size: Long,
    val fileOffset: Long,
    val flags: String,
    val entropy: Double,
    val isCode: Boolean,
    val isData: Boolean
)

data class NavBandItem(
    val name: String,
    val vaddr: Long,
    val size: Long,
    val kind: String
)

data class BinaryInfo(
    val path: String,
    val sha256: String,
    val size: Long,
    val format: String,
    val arch: String,
    val bigEndian: Boolean,
    val entryPoint: Long,
    val baseAddr: Long,
    val defaultCodeAddr: Long,
    val totalCodeBytes: Long,
    val bitness: Int,
    val isPie: Boolean,
    val isStripped: Boolean,
    val nxEnabled: Boolean,
    val canaryHint: Boolean,
    val segments: List<SegmentInfo>,
    val sections: List<SectionInfo>,
    val navBand: List<NavBandItem>,
    val libraries: List<String>,
    val functionCount: Int,
    val stringCount: Int,
    val importCount: Int,
    val exportCount: Int,
    val xrefCount: Int
)

enum class IdaThemePreset(val label: String) {
    IDA_DARK("IDA Dark (Default)"),
    DARCULA("Darcula"),
    DARK_PRO("Dark Pro"),
    CLASSIC_LIGHT("Classic Light")
}

data class IdaSettings(
    val theme: IdaThemePreset = IdaThemePreset.IDA_DARK,
    val showLinePrefixes: Boolean = true,
    val showFileOffsets: Boolean = true,
    val opcodeBytes: Int = 4, // 0, 4, 8
    val showStackPointer: Boolean = true,
    val showAutoComments: Boolean = false,
    val showRepeatableComments: Boolean = true,
    val showStackFrameVars: Boolean = true,
    val showFlowArrows: Boolean = true,
    val showBranchTargets: Boolean = true,
    val uppercaseAsm: Boolean = true,
    val inlineXrefCount: Int = 2, // 0, 2, 4, 6
    val showXrefTypes: Boolean = true,
    val demangleMode: String = "short", // "short" | "full" | "off"
    val fontSizeSp: Float = 11.5f,
    val autoAnalyze: Boolean = true
)

data class SavedSession(
    val path: String,
    val arch: String?,
    val base: String?,
    val apkEntry: String?,
    val currentAddr: Long,
    val hexBaseAddr: Long,
    val activeTabName: String
)

data class SdkDumpResult(
    val binaryName: String,
    val arch: String,
    val classCount: Int,
    val methodCount: Int,
    val vtableCount: Int,
    val jniCount: Int,
    val engineHints: List<String>,
    val sdkHpp: String,
    val offsetsTxt: String,
    val savedFiles: List<String>
)

data class InlineXref(
    val addr: Long,
    val label: String,
    val kind: String,
    val dir: String
)

data class StackVar(
    val name: String,
    val offset: Long
)

data class InsnItem(
    val addr: Long,
    val fileOffset: Long?,
    val section: String,
    val bytes: String,
    val mnemonic: String,
    val opStr: String,
    val size: Int,
    val kind: String,
    val target: Long?,
    val targetName: String?,
    val spDelta: Long?,
    val comment: String?,
    val autoComment: String?,
    val xrefCount: Int,
    val inlineXrefs: List<InlineXref>,
    val label: String?,
    val funcStart: Boolean,
    val funcEnd: Boolean,
    val funcSize: Long?,
    val isExport: Boolean,
    val isBranchTarget: Boolean,
    val stackVars: List<StackVar>
)

data class FunctionItem(
    val addr: Long,
    val endAddr: Long,
    val size: Long,
    val name: String,
    val demangled: String,
    val segment: String,
    val blockCount: Int,
    val insnCount: Int,
    val xrefInCount: Int,
    val xrefOutCount: Int,
    val isImport: Boolean,
    val isAuto: Boolean
)

data class StringItem(
    val addr: Long,
    val fileOffset: Long,
    val value: String,
    val encoding: String,
    val section: String,
    val xrefCount: Int
)

data class ImportItem(
    val name: String,
    val demangled: String,
    val library: String,
    val addr: Long
)

data class ExportItem(
    val name: String,
    val demangled: String,
    val addr: Long,
    val size: Long
)

data class XrefItem(
    val fromAddr: Long,
    val toAddr: Long,
    val kind: String,
    val fromFunc: String,
    val toName: String,
    val preview: String
)

data class CfgBlock(
    val id: Int,
    val startAddr: Long,
    val endAddr: Long,
    val instructions: List<InsnItem>,
    val x: Float,
    val y: Float,
    val width: Float,
    val height: Float,
    val layer: Int
)

data class CfgEdge(
    val fromBlock: Int,
    val toBlock: Int,
    val kind: String
)

data class CfgGraph(
    val funcAddr: Long,
    val funcName: String,
    val blocks: List<CfgBlock>,
    val edges: List<CfgEdge>,
    val totalWidth: Float,
    val totalHeight: Float
)

data class CallGraphNode(
    val addr: Long,
    val name: String,
    val x: Float,
    val y: Float,
    val isRoot: Boolean
)

data class CallGraphEdge(
    val fromAddr: Long,
    val toAddr: Long
)

data class CallGraphData(
    val rootAddr: Long,
    val nodes: List<CallGraphNode>,
    val edges: List<CallGraphEdge>
)

data class DecompileLine(
    val lineNo: Int,
    val text: String,
    val addr: Long?
)

data class DecompileResult(
    val funcAddr: Long,
    val funcName: String,
    val arch: String,
    val fidelity: String,
    val signature: String,
    val code: String,
    val lines: List<DecompileLine>,
    val locals: List<String>,
    val warnings: List<String>
)

data class HexRow(
    val addr: Long,
    val hexBytes: List<String>,
    val ascii: String,
    val patchedOffsets: List<Int>
)

data class PatchEntry(
    val addr: Long,
    val fileOffset: Long,
    val origHex: String,
    val newHex: String,
    val note: String
)

data class BookmarkItem(
    val addr: Long,
    val label: String,
    val note: String
)

data class StructField(
    val name: String,
    val fieldType: String,
    val offset: Long,
    val size: Long
)

data class StructDef(
    val name: String,
    val isEnum: Boolean,
    val fields: List<StructField>
)

data class SearchHit(
    val addr: Long,
    val fileOffset: Long,
    val section: String,
    val preview: String
)

data class SigMatch(
    val name: String,
    val addr: Long,
    val source: String,
    val pattern: String
)

data class ScriptOutput(
    val output: List<String>,
    val modified: Boolean,
    val error: String?
)

data class ApkEntryItem(
    val name: String,
    val size: Long,
    val compressedSize: Long,
    val kind: String
)

data class InstalledAppItem(
    val label: String,
    val packageName: String,
    val apkPath: String
)

data class ProcItem(
    val pid: Int,
    val name: String
)

data class DebuggerState(
    val mode: String = "none", // "none" | "gdb" | "root_ptrace"
    val connected: Boolean = false,
    val endpoint: String = "",
    val attachedPid: Int? = null,
    val stopReason: String = "idle",
    val registers: Map<String, String> = emptyMap(),
    val breakpoints: List<Long> = emptyList(),
    val maps: List<String> = emptyList(),
    val memHex: String = ""
)

fun Long.toHex(): String = "0x${java.lang.Long.toHexString(this).uppercase()}"
