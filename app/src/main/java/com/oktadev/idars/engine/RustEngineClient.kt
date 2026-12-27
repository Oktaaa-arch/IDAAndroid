package com.oktadev.idars.engine

import android.content.Context
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import org.json.JSONArray
import org.json.JSONObject
import java.io.BufferedReader
import java.io.BufferedWriter
import java.io.File
import java.io.InputStreamReader
import java.io.OutputStreamWriter
import java.util.concurrent.atomic.AtomicLong

class RustEngineClient(private val context: Context) {
    private val mutex = Mutex()
    private val nextId = AtomicLong(1)
    private var process: Process? = null
    private var writer: BufferedWriter? = null
    private var reader: BufferedReader? = null

    private fun coreBinaryPath(): String =
        File(context.applicationInfo.nativeLibraryDir, "libida_rs_core.so").absolutePath

    private fun ensureStarted() {
        val p = process
        if (p != null && p.isAlive) return
        val bin = coreBinaryPath()
        val pb = ProcessBuilder(bin, "serve", "--stdio")
            .redirectErrorStream(false)
        pb.environment()["HOME"] = context.filesDir.absolutePath
        pb.environment()["TMPDIR"] = context.cacheDir.absolutePath
        val started = pb.start()
        process = started
        writer = BufferedWriter(OutputStreamWriter(started.outputStream, Charsets.UTF_8))
        reader = BufferedReader(InputStreamReader(started.inputStream, Charsets.UTF_8))
    }

    suspend fun call(
        method: String,
        params: JSONObject = JSONObject(),
        onProgress: ((percent: Int, stage: String, detail: String) -> Unit)? = null
    ): JSONObject =
        withContext(Dispatchers.IO) {
            mutex.withLock {
                ensureStarted()
                val id = nextId.getAndIncrement()
                val req = JSONObject()
                    .put("id", id)
                    .put("method", method)
                    .put("params", params)
                val w = writer ?: error("Engine stdin closed")
                val r = reader ?: error("Engine stdout closed")
                w.write(req.toString())
                w.newLine()
                w.flush()
                while (true) {
                    val line = r.readLine() ?: error("Engine exited unexpectedly")
                    val obj = JSONObject(line)
                    if (obj.optBoolean("progress", false)) {
                        onProgress?.invoke(
                            obj.optInt("percent", 0),
                            obj.optString("stage", ""),
                            obj.optString("detail", "")
                        )
                        continue
                    }
                    if (!obj.optBoolean("ok", false)) {
                        error(obj.optString("error", "Unknown RPC error"))
                    }
                    return@withLock obj
                }
                @Suppress("UNREACHABLE_CODE")
                error("Unreachable")
            }
        }

    fun close() {
        runCatching { writer?.close() }
        runCatching { reader?.close() }
        runCatching { process?.destroy() }
        process = null
    }

    suspend fun loadBinary(
        path: String,
        arch: String? = null,
        base: String? = null,
        apkEntry: String? = null,
        autoAnalyze: Boolean = true,
        onProgress: ((percent: Int, stage: String, detail: String) -> Unit)? = null
    ): BinaryInfo {
        val p = JSONObject().put("path", path).put("auto_analyze", autoAnalyze)
        if (!arch.isNullOrBlank()) p.put("arch", arch)
        if (!base.isNullOrBlank()) p.put("base", base)
        if (!apkEntry.isNullOrBlank()) p.put("apk_entry", apkEntry)
        val res = call("load", p, onProgress).getJSONObject("result")
        return parseBinaryInfo(res)
    }

    suspend fun runAnalysis(
        onProgress: ((percent: Int, stage: String, detail: String) -> Unit)? = null
    ): BinaryInfo {
        val res = call("run_analysis", JSONObject(), onProgress).getJSONObject("result")
        return parseBinaryInfo(res)
    }

    suspend fun dumpSdk(outDir: String? = null, filter: String = ""): SdkDumpResult {
        val p = JSONObject().put("filter", filter)
        if (!outDir.isNullOrBlank()) p.put("out_dir", outDir)
        val o = call("dump_sdk", p).getJSONObject("result")
        return SdkDumpResult(
            binaryName = o.optString("binary_name"),
            arch = o.optString("arch"),
            classCount = o.optInt("class_count"),
            methodCount = o.optInt("method_count"),
            vtableCount = o.optInt("vtable_count"),
            jniCount = o.optInt("jni_count"),
            engineHints = o.optJSONArray("engine_hints").toStringList(),
            sdkHpp = o.optString("sdk_hpp"),
            offsetsTxt = o.optString("offsets_txt"),
            savedFiles = o.optJSONArray("saved_files").toStringList()
        )
    }

    suspend fun listApkEntries(path: String): List<ApkEntryItem> {
        val arr = call("apk_list", JSONObject().put("path", path)).getJSONArray("result")
        return (0 until arr.length()).map { i ->
            val o = arr.getJSONObject(i)
            ApkEntryItem(
                name = o.getString("name"),
                size = o.optLong("size"),
                compressedSize = o.optLong("compressed_size"),
                kind = o.optString("kind")
            )
        }
    }

    suspend fun disasmWindow(addr: Long, before: Int = 60, after: Int = 300): List<InsnItem> {
        val arr = call(
            "disasm_window",
            JSONObject()
                .put("addr", addr.toHex())
                .put("before", before)
                .put("after", after)
        ).getJSONArray("result")
        return parseInsns(arr)
    }

    suspend fun disasm(addr: Long, count: Int = 120, func: Boolean = false): List<InsnItem> {
        val arr = call(
            "disasm",
            JSONObject()
                .put("addr", addr.toHex())
                .put("count", count)
                .put("func", func)
        ).getJSONArray("result")
        return parseInsns(arr)
    }

    suspend fun cfg(addr: Long): CfgGraph {
        val o = call("cfg", JSONObject().put("addr", addr.toHex())).getJSONObject("result")
        val blocksArr = o.getJSONArray("blocks")
        val blocks = (0 until blocksArr.length()).map { i ->
            val b = blocksArr.getJSONObject(i)
            CfgBlock(
                id = b.getInt("id"),
                startAddr = b.getLong("start_addr"),
                endAddr = b.getLong("end_addr"),
                instructions = parseInsns(b.getJSONArray("instructions")),
                x = b.getDouble("x").toFloat(),
                y = b.getDouble("y").toFloat(),
                width = b.getDouble("width").toFloat(),
                height = b.getDouble("height").toFloat(),
                layer = b.getInt("layer")
            )
        }
        val edgesArr = o.getJSONArray("edges")
        val edges = (0 until edgesArr.length()).map { i ->
            val e = edgesArr.getJSONObject(i)
            CfgEdge(e.getInt("from_block"), e.getInt("to_block"), e.getString("kind"))
        }
        return CfgGraph(
            funcAddr = o.getLong("func_addr"),
            funcName = o.getString("func_name"),
            blocks = blocks,
            edges = edges,
            totalWidth = o.getDouble("total_width").toFloat(),
            totalHeight = o.getDouble("total_height").toFloat()
        )
    }

    suspend fun callGraph(addr: Long): CallGraphData {
        val o = call("callgraph", JSONObject().put("addr", addr.toHex())).getJSONObject("result")
        val na = o.getJSONArray("nodes")
        val nodes = (0 until na.length()).map { i ->
            val n = na.getJSONObject(i)
            CallGraphNode(
                addr = n.getLong("addr"),
                name = n.getString("name"),
                x = n.getDouble("x").toFloat(),
                y = n.getDouble("y").toFloat(),
                isRoot = n.optBoolean("is_root")
            )
        }
        val ea = o.getJSONArray("edges")
        val edges = (0 until ea.length()).map { i ->
            val e = ea.getJSONObject(i)
            CallGraphEdge(e.getLong("from_addr"), e.getLong("to_addr"))
        }
        return CallGraphData(o.getLong("root_addr"), nodes, edges)
    }

    suspend fun decompile(addr: Long): DecompileResult {
        val o = call("decompile", JSONObject().put("addr", addr.toHex())).getJSONObject("result")
        val la = o.getJSONArray("lines")
        val lines = (0 until la.length()).map { i ->
            val l = la.getJSONObject(i)
            DecompileLine(
                lineNo = l.getInt("line_no"),
                text = l.getString("text"),
                addr = if (l.isNull("addr")) null else l.getLong("addr")
            )
        }
        return DecompileResult(
            funcAddr = o.getLong("func_addr"),
            funcName = o.getString("func_name"),
            arch = o.getString("arch"),
            fidelity = o.getString("fidelity"),
            signature = o.getString("signature"),
            code = o.getString("code"),
            lines = lines,
            locals = o.optJSONArray("locals").toStringList(),
            warnings = o.optJSONArray("warnings").toStringList()
        )
    }

    suspend fun resolveAddr(raw: String): Long =
        call("resolve_addr", JSONObject().put("addr", raw)).getJSONObject("result").getLong("va")

    suspend fun functions(filter: String = "", offset: Int = 0, limit: Int = 500): List<FunctionItem> {
        val arr = call(
            "functions",
            JSONObject().put("filter", filter).put("offset", offset).put("limit", limit)
        ).getJSONArray("result")
        return (0 until arr.length()).map { i ->
            val o = arr.getJSONObject(i)
            FunctionItem(
                addr = o.getLong("addr"),
                endAddr = o.optLong("end_addr"),
                size = o.optLong("size"),
                name = o.getString("name"),
                demangled = o.optString("demangled", o.getString("name")),
                segment = o.optString("segment"),
                blockCount = o.optInt("block_count"),
                insnCount = o.optInt("insn_count"),
                xrefInCount = o.optInt("xref_in_count"),
                xrefOutCount = o.optInt("xref_out_count"),
                isImport = o.optBoolean("is_import"),
                isAuto = o.optBoolean("is_auto")
            )
        }
    }

    suspend fun strings(filter: String = "", offset: Int = 0, limit: Int = 500): List<StringItem> {
        val arr = call(
            "strings",
            JSONObject().put("filter", filter).put("offset", offset).put("limit", limit)
        ).getJSONArray("result")
        return (0 until arr.length()).map { i ->
            val o = arr.getJSONObject(i)
            StringItem(
                addr = o.getLong("addr"),
                fileOffset = o.optLong("file_offset"),
                value = o.getString("value"),
                encoding = o.optString("encoding"),
                section = o.optString("section"),
                xrefCount = o.optInt("xref_count")
            )
        }
    }

    suspend fun imports(filter: String = ""): List<ImportItem> {
        val arr = call("imports", JSONObject().put("filter", filter)).getJSONArray("result")
        return (0 until arr.length()).map { i ->
            val o = arr.getJSONObject(i)
            ImportItem(
                name = o.getString("name"),
                demangled = o.optString("demangled", o.getString("name")),
                library = o.optString("library"),
                addr = o.optLong("addr")
            )
        }
    }

    suspend fun exports(filter: String = ""): List<ExportItem> {
        val arr = call("exports", JSONObject().put("filter", filter)).getJSONArray("result")
        return (0 until arr.length()).map { i ->
            val o = arr.getJSONObject(i)
            ExportItem(
                name = o.getString("name"),
                demangled = o.optString("demangled", o.getString("name")),
                addr = o.optLong("addr"),
                size = o.optLong("size")
            )
        }
    }

    suspend fun xrefs(addr: Long? = null, filter: String = ""): List<XrefItem> {
        val p = JSONObject().put("filter", filter)
        if (addr != null) p.put("addr", addr.toHex())
        val arr = call("xrefs", p).getJSONArray("result")
        return (0 until arr.length()).map { i ->
            val o = arr.getJSONObject(i)
            XrefItem(
                fromAddr = o.getLong("from_addr"),
                toAddr = o.getLong("to_addr"),
                kind = o.optString("kind"),
                fromFunc = o.optString("from_func"),
                toName = o.optString("to_name"),
                preview = o.optString("preview")
            )
        }
    }

    suspend fun hex(addr: Long, rows: Int = 64, width: Int = 8): List<HexRow> {
        val arr = call(
            "hex",
            JSONObject()
                .put("addr", addr.toHex())
                .put("rows", rows)
                .put("width", width)
        ).getJSONArray("result")
        return (0 until arr.length()).map { i ->
            val o = arr.getJSONObject(i)
            val pa = o.optJSONArray("patched_offsets")
            val patched = if (pa != null) (0 until pa.length()).map { pa.getInt(it) } else emptyList()
            HexRow(
                addr = o.getLong("addr"),
                hexBytes = o.optJSONArray("hex_bytes").toStringList(),
                ascii = o.optString("ascii"),
                patchedOffsets = patched
            )
        }
    }

    suspend fun patch(addr: Long, hexBytes: String? = null, quick: String? = null, note: String = ""): PatchEntry {
        val p = JSONObject().put("addr", addr.toHex()).put("note", note)
        if (quick != null) p.put("quick", quick) else p.put("hex", hexBytes ?: "")
        val o = call("patch", p).getJSONObject("result")
        return PatchEntry(
            addr = o.getLong("addr"),
            fileOffset = o.getLong("file_offset"),
            origHex = o.getString("orig_hex"),
            newHex = o.getString("new_hex"),
            note = o.optString("note")
        )
    }

    suspend fun patches(): List<PatchEntry> {
        val arr = call("patches").getJSONArray("result")
        return (0 until arr.length()).map { i ->
            val o = arr.getJSONObject(i)
            PatchEntry(
                addr = o.getLong("addr"),
                fileOffset = o.getLong("file_offset"),
                origHex = o.getString("orig_hex"),
                newHex = o.getString("new_hex"),
                note = o.optString("note")
            )
        }
    }

    suspend fun revertPatch(index: Int? = null, all: Boolean = false): List<PatchEntry> {
        val p = JSONObject().put("all", all)
        if (index != null) p.put("index", index)
        call("revert_patch", p)
        return patches()
    }

    suspend fun savePatched(path: String) {
        call("save_patched", JSONObject().put("path", path))
    }

    suspend fun rename(addr: Long, name: String) {
        call("rename", JSONObject().put("addr", addr.toHex()).put("name", name))
    }

    suspend fun comment(addr: Long, text: String, repeatable: Boolean = false) {
        call(
            "comment",
            JSONObject().put("addr", addr.toHex()).put("text", text).put("repeatable", repeatable)
        )
    }

    suspend fun makeFunction(addr: Long): List<FunctionItem> {
        call("make_function", JSONObject().put("addr", addr.toHex()))
        return functions()
    }

    suspend fun bookmarks(): List<BookmarkItem> {
        val arr = call("bookmarks").getJSONArray("result")
        return (0 until arr.length()).map { i ->
            val o = arr.getJSONObject(i)
            BookmarkItem(o.getLong("addr"), o.optString("label"), o.optString("note"))
        }
    }

    suspend fun addBookmark(addr: Long, label: String, note: String = ""): List<BookmarkItem> {
        call("add_bookmark", JSONObject().put("addr", addr.toHex()).put("label", label).put("note", note))
        return bookmarks()
    }

    suspend fun structs(): List<StructDef> {
        val arr = call("structs").getJSONArray("result")
        return (0 until arr.length()).map { i ->
            val o = arr.getJSONObject(i)
            val fa = o.optJSONArray("fields")
            val fields = if (fa != null) (0 until fa.length()).map { j ->
                val f = fa.getJSONObject(j)
                StructField(f.getString("name"), f.getString("field_type"), f.getLong("offset"), f.getLong("size"))
            } else emptyList()
            StructDef(o.getString("name"), o.optBoolean("is_enum"), fields)
        }
    }

    suspend fun search(query: String, mode: String): List<SearchHit> {
        val arr = call("search", JSONObject().put("query", query).put("mode", mode))
            .getJSONArray("result")
        return (0 until arr.length()).map { i ->
            val o = arr.getJSONObject(i)
            SearchHit(o.getLong("addr"), o.getLong("file_offset"), o.optString("section"), o.optString("preview"))
        }
    }

    suspend fun sigScan(sigPath: String? = null): List<SigMatch> {
        val p = JSONObject()
        if (!sigPath.isNullOrBlank()) p.put("sig_path", sigPath)
        val arr = call("sig_scan", p).getJSONArray("result")
        return (0 until arr.length()).map { i ->
            val o = arr.getJSONObject(i)
            SigMatch(o.getString("name"), o.getLong("addr"), o.optString("source"), o.optString("pattern"))
        }
    }

    suspend fun runScript(code: String): ScriptOutput {
        val o = call("script", JSONObject().put("code", code)).getJSONObject("result")
        return ScriptOutput(
            output = o.optJSONArray("output").toStringList(),
            modified = o.optBoolean("modified"),
            error = if (o.isNull("error")) null else o.optString("error")
        )
    }

    suspend fun saveDb(path: String) {
        call("save_db", JSONObject().put("path", path))
    }

    suspend fun loadDb(path: String): String {
        val o = call("load_db", JSONObject().put("path", path)).getJSONObject("result")
        return "Loaded .ridb (${o.optInt("renames")} renames, ${o.optInt("comments")} comments)"
    }

    suspend fun exportIdc(path: String) {
        call("export_idc", JSONObject().put("path", path))
    }

    suspend fun exportJson(path: String) {
        call("export_json", JSONObject().put("path", path))
    }

    suspend fun gdbConnect(endpoint: String): DebuggerState =
        parseGdbState(call("gdb_connect", JSONObject().put("endpoint", endpoint)).getJSONObject("result"))

    suspend fun gdbDisconnect(): DebuggerState =
        parseGdbState(call("gdb_disconnect").getJSONObject("result"))

    suspend fun gdbCmd(action: String, addr: Long? = null, hex: String? = null): DebuggerState {
        val p = JSONObject().put("action", action)
        if (addr != null) p.put("addr", addr.toHex())
        if (hex != null) p.put("hex", hex)
        val o = call("gdb_cmd", p).getJSONObject("result")
        return if (action == "read_mem") {
            DebuggerState(mode = "gdb", connected = true, memHex = o.optString("hex"))
        } else {
            parseGdbState(o)
        }
    }

    private fun parseGdbState(o: JSONObject): DebuggerState {
        val regsObj = o.optJSONObject("registers")
        val regs = mutableMapOf<String, String>()
        regsObj?.keys()?.forEach { k -> regs[k] = regsObj.optString(k) }
        val bpsArr = o.optJSONArray("breakpoints")
        val bps = if (bpsArr != null) (0 until bpsArr.length()).map { bpsArr.getLong(it) } else emptyList()
        return DebuggerState(
            mode = if (o.optBoolean("connected")) "gdb" else "none",
            connected = o.optBoolean("connected"),
            endpoint = o.optString("endpoint"),
            stopReason = o.optString("stop_reason"),
            registers = regs,
            breakpoints = bps
        )
    }

    private fun parseInsns(arr: JSONArray): List<InsnItem> =
        (0 until arr.length()).map { i ->
            val o = arr.getJSONObject(i)
            val xrsArr = o.optJSONArray("inline_xrefs")
            val inlineXrefs = if (xrsArr != null) (0 until xrsArr.length()).map { j ->
                val x = xrsArr.getJSONObject(j)
                InlineXref(
                    addr = x.optLong("addr"),
                    label = x.optString("label"),
                    kind = x.optString("kind", "p"),
                    dir = x.optString("dir", "up")
                )
            } else emptyList()
            val svArr = o.optJSONArray("stack_vars")
            val stackVars = if (svArr != null) (0 until svArr.length()).map { j ->
                val sv = svArr.getJSONObject(j)
                StackVar(sv.optString("name"), sv.optLong("offset"))
            } else emptyList()
            InsnItem(
                addr = o.getLong("addr"),
                fileOffset = if (o.isNull("file_offset")) null else o.optLong("file_offset"),
                section = o.optString("section", ""),
                bytes = o.optString("bytes"),
                mnemonic = o.optString("mnemonic"),
                opStr = o.optString("op_str"),
                size = o.optInt("size"),
                kind = o.optString("kind"),
                target = if (o.isNull("target")) null else o.getLong("target"),
                targetName = if (o.isNull("target_name")) null else o.optString("target_name"),
                spDelta = if (o.isNull("sp_delta")) null else o.optLong("sp_delta"),
                comment = if (o.isNull("comment")) null else o.optString("comment"),
                autoComment = if (o.isNull("auto_comment")) null else o.optString("auto_comment"),
                xrefCount = o.optInt("xref_count"),
                inlineXrefs = inlineXrefs,
                label = if (o.isNull("label")) null else o.optString("label"),
                funcStart = o.optBoolean("func_start", false),
                funcEnd = o.optBoolean("func_end", false),
                funcSize = if (o.isNull("func_size")) null else o.optLong("func_size"),
                isExport = o.optBoolean("is_export", false),
                isBranchTarget = o.optBoolean("is_branch_target", false),
                stackVars = stackVars
            )
        }

    private fun parseBinaryInfo(o: JSONObject): BinaryInfo {
        val sa = o.optJSONArray("segments")
        val segs = if (sa != null) (0 until sa.length()).map { i ->
            val s = sa.getJSONObject(i)
            SegmentInfo(
                s.getString("name"), s.getLong("vaddr"), s.getLong("vsize"),
                s.getLong("file_offset"), s.getLong("file_size"), s.getString("perms"),
                s.getDouble("entropy"), s.optBoolean("is_exec"), s.optBoolean("is_write"), s.optBoolean("is_read")
            )
        } else emptyList()
        val sca = o.optJSONArray("sections")
        val secs = if (sca != null) (0 until sca.length()).map { i ->
            val s = sca.getJSONObject(i)
            SectionInfo(
                s.getString("name"), s.getLong("vaddr"), s.getLong("size"),
                s.getLong("file_offset"), s.getString("flags"), s.getDouble("entropy"),
                s.optBoolean("is_code"), s.optBoolean("is_data")
            )
        } else emptyList()
        val nba = o.optJSONArray("nav_band")
        val navBand = if (nba != null) (0 until nba.length()).map { i ->
            val n = nba.getJSONObject(i)
            NavBandItem(n.optString("name"), n.optLong("vaddr"), n.optLong("size"), n.optString("kind"))
        } else emptyList()
        return BinaryInfo(
            path = o.getString("path"),
            sha256 = o.optString("sha256"),
            size = o.optLong("size"),
            format = o.optString("format"),
            arch = o.optString("arch"),
            bigEndian = o.optBoolean("big_endian"),
            entryPoint = o.optLong("entry_point"),
            baseAddr = o.optLong("base_addr"),
            defaultCodeAddr = o.optLong("default_code_addr", o.optLong("entry_point")),
            totalCodeBytes = o.optLong("total_code_bytes", 0L),
            bitness = o.optInt("bitness"),
            isPie = o.optBoolean("is_pie"),
            isStripped = o.optBoolean("is_stripped"),
            nxEnabled = o.optBoolean("nx_enabled"),
            canaryHint = o.optBoolean("canary_hint"),
            segments = segs,
            sections = secs,
            navBand = navBand,
            libraries = o.optJSONArray("libraries").toStringList(),
            functionCount = o.optInt("function_count"),
            stringCount = o.optInt("string_count"),
            importCount = o.optInt("import_count"),
            exportCount = o.optInt("export_count"),
            xrefCount = o.optInt("xref_count")
        )
    }

    private fun JSONArray?.toStringList(): List<String> =
        if (this == null) emptyList() else (0 until length()).map { optString(it) }
}
