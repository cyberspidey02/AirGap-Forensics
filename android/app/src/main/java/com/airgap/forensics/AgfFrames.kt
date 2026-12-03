package com.airgap.forensics

import java.io.ByteArrayOutputStream
import java.security.MessageDigest
import java.util.Base64

internal fun sha256Hex(bytes: ByteArray): String = MessageDigest.getInstance("SHA-256")
    .digest(bytes).joinToString("") { "%02x".format(it.toInt() and 255) }
internal fun decode64(text: String): ByteArray {
    val bytes = Base64.getDecoder().decode(text)
    require(Base64.getEncoder().encodeToString(bytes) == text) { "Noncanonical base64" }
    return bytes
}
internal fun encode64(bytes: ByteArray): String = Base64.getEncoder().encodeToString(bytes)

class AgfFrames {
    private var tag: String? = null
    var total: Int = 0
        private set
    private val parts = mutableMapOf<Int, ByteArray>()
    val count: Int get() = parts.size
    val complete: Boolean get() = total > 0 && count == total
    fun reset() { tag = null; total = 0; parts.clear() }
    fun add(text: String) {
        require(text.length <= 740) { "Frame too large" }
        val f = text.split('|')
        require(f.size == 5 && f[0] == "AGF1") { "Not an AGF1 frame" }
        require(f[1].matches(Regex("[0-9a-f]{64}")) && f[2].matches(Regex("[0-9]+")) && f[3].matches(Regex("[0-9]+"))) { "Invalid frame header" }
        val i = f[2].toInt(); val n = f[3].toInt()
        require(n in 1..1093 && i in 0 until n) { "Invalid frame index" }
        val chunk = decode64(f[4])
        require(chunk.size in 1..480 && (i == n - 1 || chunk.size == 480)) { "Invalid chunk size" }
        if (tag == null) { tag = f[1]; total = n }
        require(tag == f[1] && total == n) { "Different transfer; reset before switching" }
        val previous = parts[i]
        if (previous != null) require(previous.contentEquals(chunk)) { "Conflicting duplicate frame" }
        else parts[i] = chunk
    }
    fun finish(): ByteArray {
        require(complete) { "Transfer incomplete" }
        val out = ByteArrayOutputStream()
        for (i in 0 until total) out.write(parts.getValue(i))
        val bytes = out.toByteArray()
        require(bytes.size <= 524288 && sha256Hex(bytes) == tag) { "Package digest mismatch; reset and rescan" }
        return bytes
    }
}
