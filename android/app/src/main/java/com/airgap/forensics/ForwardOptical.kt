package com.airgap.forensics
internal object ForwardOptical {
    fun frames(raw:ByteArray):List<String> {
        require(raw.size in 1..32768) { "Optical forwarding supports packages up to 32 KiB; export .agf instead" }
        val chunk=96; val tag=sha256Hex(raw); val total=(raw.size+chunk-1)/chunk
        return (0 until total).map { i -> "AGH1|$tag|$i|$total|${encode64(raw.copyOfRange(i*chunk,minOf(raw.size,(i+1)*chunk)))}" }
    }
}
