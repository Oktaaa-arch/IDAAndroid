package com.oktadev.idars.engine

import android.content.Context
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import org.json.JSONObject
import java.io.BufferedReader
import java.io.BufferedWriter
import java.io.File
import java.io.InputStreamReader
import java.io.OutputStreamWriter
import java.util.concurrent.atomic.AtomicLong

class RootDbgClient(private val context: Context) {
    private val mutex = Mutex()
    private val nextId = AtomicLong(1)
    private var process: Process? = null
    private var writer: BufferedWriter? = null
    private var reader: BufferedReader? = null

    private fun helperPath(): String =
        File(context.applicationInfo.nativeLibraryDir, "libida_rs_dbg.so").absolutePath

    suspend fun checkRootAvailable(): Boolean = withContext(Dispatchers.IO) {
        runCatching {
            val p = ProcessBuilder("su", "-c", "id").start()
            val out = p.inputStream.bufferedReader().readText()
            p.waitFor() == 0 && out.contains("uid=0")
        }.getOrDefault(false)
    }

    private fun ensureStarted() {
        val p = process
        if (p != null && p.isAlive) return
        val cmd = helperPath()
        val started = ProcessBuilder("su", "-c", cmd).start()
        process = started
        writer = BufferedWriter(OutputStreamWriter(started.outputStream, Charsets.UTF_8))
        reader = BufferedReader(InputStreamReader(started.inputStream, Charsets.UTF_8))
    }

    suspend fun call(method: String, params: JSONObject = JSONObject()): JSONObject =
        withContext(Dispatchers.IO) {
            mutex.withLock {
                ensureStarted()
                val id = nextId.getAndIncrement()
                val req = JSONObject()
                    .put("id", id)
                    .put("method", method)
                    .put("params", params)
                val w = writer ?: error("Root debugger stdin closed")
                val r = reader ?: error("Root debugger stdout closed")
                w.write(req.toString())
                w.newLine()
                w.flush()
                val line = r.readLine() ?: error("Root debugger exited")
                val resp = JSONObject(line)
                if (!resp.optBoolean("ok", false)) {
                    error(resp.optString("error", "Root debugger error"))
                }
                resp
            }
        }

    suspend fun listProcesses(): List<ProcItem> {
        val arr = call("list_processes").getJSONArray("result")
        return (0 until arr.length()).map { i ->
            val o = arr.getJSONObject(i)
            ProcItem(o.getInt("pid"), o.optString("name"))
        }.sortedBy { it.pid }
    }

    suspend fun attach(pid: Int): Int {
        val o = call("attach", JSONObject().put("pid", pid)).getJSONObject("result")
        return o.getInt("attached")
    }

    suspend fun detach() {
        runCatching { call("detach") }
    }

    suspend fun regs(): Map<String, String> {
        val o = call("regs").getJSONObject("result")
        val m = linkedMapOf<String, String>()
        o.keys().forEach { k -> m[k] = o.optString(k) }
        return m
    }

    suspend fun maps(pid: Int? = null): List<String> {
        val p = JSONObject()
        if (pid != null) p.put("pid", pid)
        val arr = call("maps", p).getJSONArray("result")
        return (0 until arr.length()).map { arr.getString(it) }
    }

    suspend fun readMem(addr: Long, size: Int = 64): String {
        val o = call("read_mem", JSONObject().put("addr", addr.toHex()).put("size", size))
            .getJSONObject("result")
        return o.optString("hex")
    }

    suspend fun setBp(addr: Long): List<Long> {
        val arr = call("set_bp", JSONObject().put("addr", addr.toHex()))
            .getJSONObject("result").getJSONArray("breakpoints")
        return (0 until arr.length()).map { arr.getString(it).removePrefix("0x").toLong(16) }
    }

    suspend fun delBp(addr: Long): List<Long> {
        val arr = call("del_bp", JSONObject().put("addr", addr.toHex()))
            .getJSONObject("result").getJSONArray("breakpoints")
        return (0 until arr.length()).map { arr.getString(it).removePrefix("0x").toLong(16) }
    }

    suspend fun step(): Map<String, String> {
        val o = call("step").getJSONObject("result").getJSONObject("regs")
        val m = linkedMapOf<String, String>()
        o.keys().forEach { k -> m[k] = o.optString(k) }
        return m
    }

    suspend fun cont(): Map<String, String> {
        val o = call("cont").getJSONObject("result").getJSONObject("regs")
        val m = linkedMapOf<String, String>()
        o.keys().forEach { k -> m[k] = o.optString(k) }
        return m
    }

    fun close() {
        runCatching { writer?.close() }
        runCatching { reader?.close() }
        runCatching { process?.destroy() }
        process = null
    }
}
