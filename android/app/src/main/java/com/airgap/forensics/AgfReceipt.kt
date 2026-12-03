package com.airgap.forensics

import java.math.BigInteger
import java.time.Instant

internal object AgfReceipt {
    private val order=BigInteger("FFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551",16)
    // Android providers may emit high-S ECDSA signatures; AGF1 requires low-S DER.
    fun lowS(sig:ByteArray):ByteArray {
        require(sig.size in 8..72 && sig[0]==0x30.toByte() && sig[1].toInt()==sig.size-2) { "Invalid signature DER" }
        var pos=2
        fun integer():BigInteger {
            require(pos+2<=sig.size && sig[pos++]==2.toByte())
            val n=sig[pos++].toInt(); require(n in 1..33 && pos+n<=sig.size)
            val v=sig.copyOfRange(pos,pos+n); pos+=n
            require(v[0].toInt()>=0 && !(n>1 && v[0]==0.toByte() && v[1].toInt()>=0))
            return BigInteger(v)
        }
        val r=integer(); val s=integer()
        require(pos==sig.size && r.signum()>0 && r<order && s.signum()>0 && s<order)
        fun derInt(n:BigInteger):ByteArray { val b=n.toByteArray(); return byteArrayOf(2,b.size.toByte())+b }
        val content=derInt(r)+derInt(s.min(order-s))
        return byteArrayOf(0x30,content.size.toByte())+content
    }
    fun create(e:VerifiedEvidence, sign:(ByteArray)->ByteArray):String {
        require(e.session.matches(Regex("[0-9a-f]{32}")) && e.offerId.matches(Regex("[0-9a-f]{64}")) && e.recipient.matches(Regex("[0-9a-f]{64}")))
        require(sha256Hex(e.data)==e.sha256) { "Evidence hash mismatch" }
        val raw="""{"kind":"receipt","offer":"${e.offerId}","received_at":"${Instant.now()}","recipient":"${e.recipient}","session":"${e.session}"}""".toByteArray(Charsets.US_ASCII)
        val sig=lowS(sign("AGF1 signed\u0000".toByteArray(Charsets.US_ASCII)+raw))
        return """{"payload":"${encode64(raw)}","signature":"${encode64(sig)}"}"""
    }
}
