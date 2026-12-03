package com.airgap.forensics

import java.math.BigInteger
import java.nio.ByteBuffer
import java.nio.charset.CodingErrorAction
import java.security.AlgorithmParameters
import java.security.KeyFactory
import java.security.Signature
import java.security.interfaces.ECPublicKey
import java.security.spec.ECGenParameterSpec
import java.security.spec.ECParameterSpec
import java.security.spec.X509EncodedKeySpec
import javax.crypto.Cipher
import javax.crypto.Mac
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

// Restricted, duplicate-rejecting JSON reader for AGF1 (only objects, arrays, strings, integers).
// Signatures and AAD always use original bytes, never reconstructed JSON.
internal object AgfJson {
    fun read(bytes: ByteArray): Map<String, Any> {
        require(bytes.size in 1..524288) { "Invalid JSON size" }
        val text = Charsets.UTF_8.newDecoder().onMalformedInput(CodingErrorAction.REPORT)
            .onUnmappableCharacter(CodingErrorAction.REPORT).decode(ByteBuffer.wrap(bytes)).toString()
        val p = Parser(text)
        val obj = p.value(0).obj()
        p.ws(); require(p.end()) { "Trailing JSON data" }
        return obj
    }
    private class Parser(val s: String) {
        var i = 0
        fun end() = i == s.length
        fun ws() { while(i < s.length && s[i] in " \t\r\n") i++ }
        fun take(c: Char): Boolean { ws(); if(i < s.length && s[i] == c) { i++; return true }; return false }
        fun expect(c: Char) { require(take(c)) { "Invalid JSON" } }
        fun value(depth: Int): Any {
            require(depth <= 12) { "JSON nesting limit" }; ws(); require(i < s.length) { "Truncated JSON" }
            return when(s[i]) {
                '{' -> {
                    i++; val m = linkedMapOf<String, Any>(); if(!take('}')) {
                        do { ws(); val k = string(); require(k !in m) { "Duplicate JSON key" }; expect(':'); m[k] = value(depth+1); require(m.size <= 32) { "Too many JSON fields" } } while(take(',')); expect('}')
                    }; m
                }
                '[' -> {
                    i++; val a = mutableListOf<Any>(); if(!take(']')) { do { a.add(value(depth+1)); require(a.size <= 32) { "Too many array entries" } } while(take(',')); expect(']') }; a
                }
                '"' -> string()
                else -> {
                    val start=i; if(s[i]=='-') i++
                    require(i<s.length && s[i] in '0'..'9') { "Expected JSON integer" }
                    if(s[i]=='0') i++ else while(i<s.length && s[i] in '0'..'9') i++
                    s.substring(start,i).toLong()
                }
            }
        }
        fun string(): String {
            require(i < s.length && s[i++] == '"') { "Expected JSON string" }; val b=StringBuilder()
            while(i<s.length) {
                val c=s[i++]; if(c=='"') return b.toString()
                require(c.code>=32) { "Invalid JSON string" }
                if(c!='\\') b.append(c) else {
                    require(i<s.length) { "Truncated escape" }
                    when(val e=s[i++]) {
                        '"','\\','/' -> b.append(e)
                        'b' -> b.append('\b'); 'f' -> b.append('\u000c'); 'n' -> b.append('\n'); 'r' -> b.append('\r'); 't' -> b.append('\t')
                        'u' -> { require(i+4<=s.length) { "Truncated Unicode escape" }; val h=s.substring(i,i+4); require(h.matches(Regex("[0-9a-fA-F]{4}"))) { "Invalid Unicode escape" }; b.append(h.toInt(16).toChar()); i+=4 }
                        else -> error("Invalid JSON escape")
                    }
                }
            }; error("Unterminated JSON string")
        }
    }
}
@Suppress("UNCHECKED_CAST")
private fun Any?.obj(): Map<String,Any> = this as? Map<String,Any> ?: error("Expected JSON object")
private fun Map<String,Any>.str(k:String): String = this[k] as? String ?: error("Invalid $k")
private fun Map<String,Any>.fields(vararg names:String) { require(keys == names.toSet()) { "Unexpected JSON fields" } }
private fun hex(s:String, n:Int): ByteArray {
    require(s.length==n*2 && s.matches(Regex("[0-9a-f]+"))) { "Invalid hexadecimal field" }
    return ByteArray(n) { s.substring(it*2,it*2+2).toInt(16).toByte() }
}
private fun domain(s:String)=s.toByteArray(Charsets.US_ASCII)
internal data class VerifiedEvidence(val data:ByteArray, val filename:String, val caseId:String, val sha256:String, val sender:String, val session:String, val offerId:String, val recipient:String, val passport:Map<String,Any> = emptyMap(), val priorChain:List<Map<String,Any>> = emptyList(), val signedOffer:Map<String,Any> = emptyMap())

internal object AgfCrypto {
    private val order=BigInteger("FFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551",16)
    private val zero="0".repeat(64)
    private fun key(der:ByteArray): ECPublicKey {
        require(der.size<=256) { "Public key too large" }
        val k=KeyFactory.getInstance("EC").generatePublic(X509EncodedKeySpec(der)) as ECPublicKey
        val p=AlgorithmParameters.getInstance("EC").apply { init(ECGenParameterSpec("secp256r1")) }.getParameterSpec(ECParameterSpec::class.java)
        require(k.params.curve==p.curve && k.params.generator==p.generator && k.params.order==p.order && k.params.cofactor==p.cofactor && k.encoded.contentEquals(der)) { "Expected canonical P-256 key" }
        return k
    }
    private fun canonicalSignature(sig:ByteArray) {
        require(sig.size in 8..72 && sig[0]==0x30.toByte() && sig[1].toInt()==sig.size-2) { "Invalid ECDSA DER" }
        var pos=2
        fun integer():BigInteger {
            require(pos+2<=sig.size && sig[pos++]==2.toByte()) { "Invalid ECDSA integer" }
            val n=sig[pos++].toInt(); require(n in 1..33 && pos+n<=sig.size) { "Invalid ECDSA length" }
            val v=sig.copyOfRange(pos,pos+n); pos+=n
            require(v[0].toInt()>=0 && !(n>1 && v[0]==0.toByte() && v[1].toInt()>=0)) { "Noncanonical ECDSA integer" }
            return BigInteger(v)
        }
        val r=integer(); val s=integer()
        require(pos==sig.size && r.signum()>0 && r<order && s.signum()>0 && s<=order.shiftRight(1)) { "Noncanonical ECDSA signature" }
    }
    private fun payload(r:Map<String,Any>): ByteArray { r.fields("payload","signature"); return decode64(r.str("payload")) }
    private fun read(r:Map<String,Any>)=AgfJson.read(payload(r))
    private fun id(r:Map<String,Any>)=sha256Hex(domain("AGF1 record\u0000")+payload(r)+byteArrayOf(0)+decode64(r.str("signature")))
    private fun verify(r:Map<String,Any>, who:String, trusted:(String)->ByteArray):Map<String,Any> {
        hex(who,32); val sig=decode64(r.str("signature")); canonicalSignature(sig)
        val raw=payload(r)
        require(Signature.getInstance("SHA256withECDSA").apply { initVerify(key(trusted(who))); update(domain("AGF1 signed\u0000")); update(raw) }.verify(sig)) { "Invalid signature" }
        return AgfJson.read(raw)
    }
    fun verifyReceipt(raw:ByteArray,e:VerifiedEvidence, trusted:(String)->ByteArray) {
        val r=verify(AgfJson.read(raw),e.recipient,trusted)
        r.fields("kind","session","offer","recipient","received_at"); r.str("received_at")
        require(r.str("kind")=="receipt" && r.str("session")==e.session && r.str("offer")==e.offerId && r.str("recipient")==e.recipient) { "Receipt does not match verified evidence" }
    }
    private data class Offer(val h:Map<String,Any>,val raw:ByteArray,val digest:String)
    private fun offer(r:Map<String,Any>, trusted:(String)->ByteArray):Offer {
        val p=read(r); p.fields("kind","header","ciphertext_sha256"); require(p.str("kind")=="offer") { "Not an offer" }
        val raw=decode64(p.str("header")); val h=AgfJson.read(raw)
        h.fields("version","session","sender","recipient","passport","previous","ephemeral","nonce","created_at")
        require(h["version"]==1L && h.str("sender")!=h.str("recipient")) { "Invalid offer header" }
        hex(h.str("session"),16); hex(h.str("passport"),32); hex(h.str("previous"),32); hex(p.str("ciphertext_sha256"),32); hex(h.str("recipient"),32)
        require(decode64(h.str("nonce")).size==12) { "Invalid nonce" }; key(decode64(h.str("ephemeral"))); h.str("created_at")
        verify(r,h.str("sender"),trusted); key(trusted(h.str("recipient")))
        return Offer(h,raw,p.str("ciphertext_sha256"))
    }
    private fun hmac(key:ByteArray, msg:ByteArray):ByteArray = Mac.getInstance("HmacSHA256").apply { init(SecretKeySpec(key,"HmacSHA256")) }.doFinal(msg)
    fun open(packageBytes:ByteArray, own:String, trusted:(String)->ByteArray, agree:(ECPublicKey)->ByteArray):VerifiedEvidence {
        val outer=AgfJson.read(packageBytes); outer.fields("offer","ciphertext")
        val signedOffer=outer["offer"].obj(); val o=offer(signedOffer,trusted); val h=o.h
        require(h.str("recipient")==own) { "Transfer addressed to another recipient" }
        val ct=decode64(outer.str("ciphertext")); require(ct.size>=16 && sha256Hex(ct)==o.digest) { "Ciphertext digest mismatch" }
        val secret=agree(key(decode64(h.str("ephemeral")))); require(secret.size==32) { "Invalid ECDH secret" }
        val prk=try { hmac(hex(h.str("session"),16),secret) } finally { secret.fill(0) }
        val aes=try { hmac(prk,domain("AGF1 transfer key")+byteArrayOf(1)) } finally { prk.fill(0) }
        val plain=try { Cipher.getInstance("AES/GCM/NoPadding").apply { init(Cipher.DECRYPT_MODE,SecretKeySpec(aes,"AES"),GCMParameterSpec(128,decode64(h.str("nonce")))); updateAAD(o.raw) }.doFinal(ct) } finally { aes.fill(0) }
        val inner=try { AgfJson.read(plain) } finally { plain.fill(0) }
        inner.fields("file","passport","chain")
        val data=decode64(inner.str("file")); val passport=inner["passport"].obj(); val origin=read(passport).str("origin"); val p=verify(passport,origin,trusted)
        p.fields("kind","version","evidence_id","case_id","filename","size","sha256","origin","created_at")
        require(p.str("kind")=="passport" && p["version"]==1L) { "Invalid passport" }; hex(p.str("evidence_id"),16); p.str("created_at")
        val filename=p.str("filename"); val caseId=p.str("case_id")
        require(filename.length in 1..240 && filename.codePointCount(0,filename.length)<=120 && filename !in listOf(".","..") && filename.none { it in "/\\:\u0000" || it.code<32 }) { "Unsafe evidence filename" }
        require(caseId.isNotEmpty() && caseId.codePointCount(0,caseId.length)<=120) { "Invalid case ID" }
        require(data.size in 1..131072 && p["size"]==data.size.toLong() && p.str("sha256")==sha256Hex(data)) { "Evidence content mismatch" }
        val chain=inner["chain"] as? List<*> ?: error("Invalid custody chain"); require(chain.size<32) { "Custody chain too long" }
        var current=origin; var previous=zero; val seen=mutableSetOf<String>(); val passportId=id(passport)
        for (item in chain) {
            val pair=item.obj(); pair.fields("offer","receipt"); val so=pair["offer"].obj(); val oh=offer(so,trusted).h; val sr=pair["receipt"].obj()
            require(oh.str("sender")==current && oh.str("previous")==previous && oh.str("passport")==passportId && seen.add(oh.str("session"))) { "Custody continuity failure" }
            val r=verify(sr,oh.str("recipient"),trusted); r.fields("kind","session","offer","recipient","received_at"); r.str("received_at")
            require(r.str("kind")=="receipt" && r.str("offer")==id(so) && r.str("recipient")==oh.str("recipient") && r.str("session")==oh.str("session")) { "Receipt mismatch" }
            previous=sha256Hex(domain("AGF1 handover\u0000")+hex(id(so),32)+hex(id(sr),32)); current=oh.str("recipient")
        }
        require(current==h.str("sender") && previous==h.str("previous") && passportId==h.str("passport") && h.str("session") !in seen) { "Offer does not match verified custody" }
        return VerifiedEvidence(data,filename,caseId,p.str("sha256"),current,h.str("session"),id(signedOffer),own,passport,chain.map { it.obj() },signedOffer)
    }
    // Only call with evidence freshly opened from a verified local journal.
    fun forward(e:VerifiedEvidence, receipt:ByteArray, recipientId:String, recipientKey:ECPublicKey,
                trusted:(String)->ByteArray, sign:(ByteArray)->ByteArray):ByteArray {
        require(e.recipient!=recipientId && e.priorChain.size+1<32) { "Recipient or custody limit invalid" }
        verifyReceipt(receipt,e,trusted)
        require(e.passport.isNotEmpty() && e.signedOffer.isNotEmpty() && sha256Hex(e.data)==e.sha256) { "Evidence not verified" }
        require(id(e.signedOffer)==e.offerId) { "Offer mismatch" }
        val r=AgfJson.read(receipt)
        val pair=mapOf("offer" to e.signedOffer,"receipt" to r)
        val chain=e.priorChain+pair
        val previous=sha256Hex(domain("AGF1 handover\u0000")+hex(id(e.signedOffer),32)+hex(id(r),32))
        val ephemeral=java.security.KeyPairGenerator.getInstance("EC").apply { initialize(ECGenParameterSpec("secp256r1")) }.generateKeyPair()
        val session=java.util.UUID.randomUUID().toString().replace("-", "")
        val nonce=ByteArray(12).also { java.security.SecureRandom().nextBytes(it) }
        val header=mapOf("version" to 1,"session" to session,"sender" to e.recipient,"recipient" to recipientId,"passport" to id(e.passport),"previous" to previous,"ephemeral" to encode64(ephemeral.public.encoded),"nonce" to encode64(nonce),"created_at" to java.time.Instant.now().toString())
        val raw=AgfWrite.bytes(header)
        val secret=javax.crypto.KeyAgreement.getInstance("ECDH").apply { init(ephemeral.private); doPhase(recipientKey,true) }.generateSecret()
        val prk=try { hmac(hex(session,16),secret) } finally { secret.fill(0) }
        val aes=try { hmac(prk,domain("AGF1 transfer key")+byteArrayOf(1)) } finally { prk.fill(0) }
        val plain=AgfWrite.bytes(mapOf("file" to encode64(e.data),"passport" to e.passport,"chain" to chain))
        val ct=try { Cipher.getInstance("AES/GCM/NoPadding").apply { init(Cipher.ENCRYPT_MODE,SecretKeySpec(aes,"AES"),GCMParameterSpec(128,nonce)); updateAAD(raw) }.doFinal(plain) } finally { aes.fill(0); plain.fill(0) }
        val payload=AgfWrite.bytes(mapOf("kind" to "offer","header" to encode64(raw),"ciphertext_sha256" to sha256Hex(ct)))
        val signed=mapOf("payload" to encode64(payload),"signature" to encode64(AgfReceipt.lowS(sign(domain("AGF1 signed\u0000")+payload))))
        verify(signed,e.recipient,trusted)
        return AgfWrite.bytes(mapOf("offer" to signed,"ciphertext" to encode64(ct))).also { require(it.size<=524288) { "Transfer exceeds package limit" } }
    }

}
