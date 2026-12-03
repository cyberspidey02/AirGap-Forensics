package com.airgap.forensics

internal object ReceiptOptical {
    private const val CHUNK=96
    fun frames(raw:ByteArray):List<String> {
        require(raw.size in 1..4096) { "Invalid receipt size" }
        val tag=sha256Hex(raw)
        val total=(raw.size+CHUNK-1)/CHUNK
        return (0 until total).map { i ->
            val chunk=raw.copyOfRange(i*CHUNK,minOf(raw.size,(i+1)*CHUNK))
            "AGR1|$tag|$i|$total|${encode64(chunk)}"
        }
    }
}
