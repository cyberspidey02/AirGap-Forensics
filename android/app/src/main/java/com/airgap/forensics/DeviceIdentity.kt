package com.airgap.forensics

import android.content.Context
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.util.JsonReader
import android.util.JsonToken
import org.json.JSONObject
import java.io.StringReader
import java.security.AlgorithmParameters
import java.security.KeyFactory
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.PrivateKey
import java.security.interfaces.ECPublicKey
import java.security.spec.ECGenParameterSpec
import java.security.spec.ECParameterSpec
import java.security.spec.X509EncodedKeySpec
import javax.crypto.KeyAgreement

internal data class PublicBundle(val label: String, val sign: String, val agree: String) {
    fun json(): String = JSONObject().put("label",label).put("sign",sign).put("agree",agree).toString()
    fun fingerprint(): String = sha256Hex("AGF1 identity\u0000".toByteArray(Charsets.US_ASCII) + decode64(sign) + decode64(agree))
    companion object {
        fun parse(raw: String): PublicBundle {
            require(raw.toByteArray(Charsets.UTF_8).size in 1..4096) { "Invalid identity size" }
            val values = mutableMapOf<String,String>()
            JsonReader(StringReader(raw)).use { reader ->
                reader.isLenient = false
                reader.beginObject()
                while (reader.hasNext()) {
                    val key = reader.nextName()
                    require(key in setOf("label","sign","agree") && !values.containsKey(key) && reader.peek() == JsonToken.STRING) { "Invalid identity field" }
                    values[key] = reader.nextString()
                }
                reader.endObject()
                require(reader.peek() == JsonToken.END_DOCUMENT && values.size == 3) { "Invalid identity JSON" }
            }
            val b = PublicBundle(values.getValue("label"), values.getValue("sign"), values.getValue("agree"))
            require(b.label.length in 1..80 && b.label.trim() == b.label && b.label.none { Character.isISOControl(it) }) { "Invalid label" }
            val a = checkedPublic(b.sign); val c = checkedPublic(b.agree)
            require(!a.encoded.contentEquals(c.encoded)) { "Keys must be separate" }
            return b
        }
        fun checkedPublic(text: String): ECPublicKey {
            val der = decode64(text)
            require(der.size <= 256) { "Public key too large" }
            val key = KeyFactory.getInstance("EC").generatePublic(X509EncodedKeySpec(der)) as ECPublicKey
            val expected = AlgorithmParameters.getInstance("EC").apply { init(ECGenParameterSpec("secp256r1")) }.getParameterSpec(ECParameterSpec::class.java)
            val p = key.params
            require(p.curve == expected.curve && p.generator == expected.generator && p.order == expected.order && p.cofactor == expected.cofactor && key.encoded.contentEquals(der)) { "Expected canonical P-256 public key" }
            return key
        }
    }
}

internal class DeviceIdentity(context: Context) {
    private val store = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
    private val prefs = context.getSharedPreferences("agf_identity", Context.MODE_PRIVATE)
    private val signAlias = "agf1-sign-v1"
    private val agreeAlias = "agf1-agree-v1"
    val bundle: PublicBundle
    init {
        val saved = prefs.getString("fingerprint",null)
        // Never silently replace a key belonging to an established identity.
        if (saved != null) require(store.containsAlias(signAlias) && store.containsAlias(agreeAlias)) { "Existing identity key missing" }
        if (!store.containsAlias(signAlias)) generate(signAlias, KeyProperties.PURPOSE_SIGN)
        if (!store.containsAlias(agreeAlias)) generate(agreeAlias, KeyProperties.PURPOSE_AGREE_KEY)
        bundle = PublicBundle.parse(PublicBundle("AirGap Mobile", encode64(store.getCertificate(signAlias).publicKey.encoded), encode64(store.getCertificate(agreeAlias).publicKey.encoded)).json())
        val fingerprint = bundle.fingerprint()
        require(saved == null || saved == fingerprint) { "Identity fingerprint changed" }
        // Exercise the actual agreement key before registering it as usable.
        val ephemeral = KeyPairGenerator.getInstance("EC").apply { initialize(ECGenParameterSpec("secp256r1")) }.generateKeyPair()
        val shared = KeyAgreement.getInstance("ECDH", "AndroidKeyStore").apply { init(store.getKey(agreeAlias,null) as PrivateKey); doPhase(ephemeral.public,true) }.generateSecret()
        val expected = KeyAgreement.getInstance("ECDH").apply { init(ephemeral.private); doPhase(store.getCertificate(agreeAlias).publicKey,true) }.generateSecret()
        require(shared.contentEquals(expected)) { "ECDH self-test failed" }
        shared.fill(0); expected.fill(0)
        val message = "AGF1 identity self-test".toByteArray()
        val signature = java.security.Signature.getInstance("SHA256withECDSA").apply { initSign(store.getKey(signAlias,null) as PrivateKey); update(message) }.sign()
        require(java.security.Signature.getInstance("SHA256withECDSA").apply { initVerify(store.getCertificate(signAlias).publicKey); update(message) }.verify(signature)) { "ECDSA self-test failed" }
        require(prefs.edit().putString("fingerprint",fingerprint).commit()) { "Unable to save identity fingerprint" }
    }
    private fun generate(alias: String, purpose: Int) {
        val spec = KeyGenParameterSpec.Builder(alias,purpose).setAlgorithmParameterSpec(ECGenParameterSpec("secp256r1"))
        if (purpose == KeyProperties.PURPOSE_SIGN) spec.setDigests(KeyProperties.DIGEST_SHA256)
        KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC,"AndroidKeyStore").apply { initialize(spec.build()) }.generateKeyPair()
    }
    fun openTransfer(context: Context, bytes: ByteArray): VerifiedEvidence {
        val own = bundle.fingerprint()
        val peers = context.getSharedPreferences("agf_peers", Context.MODE_PRIVATE)
        return AgfCrypto.open(bytes, own, { id ->
            val b = if (id == own) bundle else PublicBundle.parse(requireNotNull(peers.getString(id,null)) { "Untrusted identity: $id" })
            require(b.fingerprint() == id) { "Trusted fingerprint mismatch" }
            decode64(b.sign)
        }, { peer ->
            KeyAgreement.getInstance("ECDH", "AndroidKeyStore").apply {
                init(store.getKey(agreeAlias,null) as PrivateKey); doPhase(peer,true)
            }.generateSecret()
        })
    }
    fun issueReceipt(evidence: VerifiedEvidence): String {
        require(evidence.recipient == bundle.fingerprint()) { "Wrong receipt recipient" }
        return AgfReceipt.create(evidence) { message ->
            java.security.Signature.getInstance("SHA256withECDSA").apply {
                initSign(store.getKey(signAlias,null) as PrivateKey); update(message)
            }.sign()
        }
    }
    fun verifyOwnReceipt(e:VerifiedEvidence,receipt:String) {
        val own=bundle.fingerprint()
        require(e.recipient==own) { "Wrong receipt recipient" }
        AgfCrypto.verifyReceipt(receipt.toByteArray(Charsets.UTF_8),e) { id ->
            require(id==own) { "Unknown receipt signer" }; decode64(bundle.sign)
        }
    }
    fun trustedPeers(context:Context):List<PublicBundle> = context.getSharedPreferences("agf_peers",Context.MODE_PRIVATE).all.map { (id, raw) ->
        PublicBundle.parse(raw as String).also { require(it.fingerprint()==id) { "Trusted fingerprint mismatch" } }
    }
    fun forwardAccepted(context:Context, journal:ReceiptJournal, entry:ReceiptJournal.Entry, recipient:PublicBundle):ByteArray {
        val own=bundle.fingerprint()
        val peers=trustedPeers(context).associateBy { it.fingerprint() }
        val target=requireNotNull(peers[recipient.fingerprint()]) { "Recipient not trusted" }
        val e=openTransfer(context,journal.packageFor(entry.session))
        require(e.session==entry.session && e.sha256==entry.sha256 && e.filename==entry.filename && e.caseId==entry.caseId) { "Stored record mismatch" }
        return AgfCrypto.forward(e,entry.receipt.toByteArray(Charsets.UTF_8),target.fingerprint(),PublicBundle.checkedPublic(target.agree), { id ->
            decode64(if(id==own) bundle.sign else requireNotNull(peers[id]) { "Untrusted identity" }.sign)
        }, { message -> java.security.Signature.getInstance("SHA256withECDSA").apply { initSign(store.getKey(signAlias,null) as PrivateKey); update(message) }.sign() })
    }
    fun pin(context: Context, peer: PublicBundle) {
        require(peer.fingerprint() != bundle.fingerprint()) { "Cannot register own identity" }
        require(context.getSharedPreferences("agf_peers", Context.MODE_PRIVATE).edit().putString(peer.fingerprint(),peer.json()).commit()) { "Unable to save trusted peer" }
    }
}
