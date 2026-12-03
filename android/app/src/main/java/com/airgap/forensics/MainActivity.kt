package com.airgap.forensics

import android.Manifest
import android.app.AlertDialog
import android.content.pm.PackageManager
import android.graphics.Color
import android.os.Bundle
import android.util.Size
import android.view.ViewGroup
import android.view.WindowInsets
import android.widget.*
import androidx.activity.ComponentActivity
import androidx.activity.result.contract.ActivityResultContracts
import androidx.camera.core.CameraSelector
import androidx.camera.core.ExperimentalGetImage
import androidx.camera.core.ImageAnalysis
import androidx.camera.core.ImageProxy
import androidx.camera.core.Preview
import androidx.camera.lifecycle.ProcessCameraProvider
import androidx.camera.view.PreviewView
import androidx.core.content.ContextCompat
import com.google.mlkit.vision.barcode.BarcodeScannerOptions
import com.google.mlkit.vision.barcode.BarcodeScanning
import com.google.mlkit.vision.barcode.common.Barcode
import com.google.mlkit.vision.common.InputImage

class MainActivity : ComponentActivity() {
    private lateinit var preview: PreviewView
    private lateinit var status: TextView
    private lateinit var identityText: TextView
    private lateinit var resultOverview: TextView
    private var transportInfo = "No package collected."
    private var verificationInfo = "Evidence not verified."
    private val activityEvents = ArrayDeque<String>()
    private fun recordEvent(message:String) {
        val first=message.substringBefore('\n')
        if(first.startsWith("Unique frames:") || first.startsWith("Scanning frames:")) return
        val time=java.text.SimpleDateFormat("HH:mm:ss", java.util.Locale.ROOT).format(java.util.Date())
        if(activityEvents.size>=30) activityEvents.removeFirst()
        activityEvents.addLast("$time  $first")
    }
    private fun updateResults() {
        if(!::resultOverview.isInitialized) return
        resultOverview.text = transportInfo.lineSequence().take(2).joinToString("\n") + "\n" + verificationInfo.substringBefore('\n')
        resultOverview.setTextColor(if(verificationInfo.startsWith("Authenticated decryption: PASS") || verificationInfo.startsWith("Stored evidence reverified")) SpiderTheme.green else SpiderTheme.silver)
    }
    private fun clearResults() {
        transportInfo="No package collected."; verificationInfo="Evidence not verified."; updateResults()
    }
    private fun showResultDetails() {
        AlertDialog.Builder(this).setTitle("Transfer results")
            .setMessage(transportInfo+"\n\n"+verificationInfo+"\n\nACTIVITY LOG (current app session)\n"+activityEvents.joinToString("\n")).setPositiveButton("Close",null).show()
    }
    private var identity: DeviceIdentity? = null
    private val frames = AgfFrames()
    private var reconstructed: ByteArray? = null
    private var verified: VerifiedEvidence? = null
    private val journal by lazy { ReceiptJournal(this) }
    private var selectedReceipt: String? = null
    private val exportReceipt = registerForActivityResult(ActivityResultContracts.CreateDocument("application/json")) { uri ->
        if(uri!=null) runCatching {
            val receipt=requireNotNull(selectedReceipt) { "Select a receipt from history" }
            requireNotNull(contentResolver.openOutputStream(uri,"wt")).use { it.write(receipt.toByteArray(Charsets.UTF_8)) }
        }.onSuccess { status.text="Signed receipt exported." }.onFailure { status.text="Receipt export failed: ${it.message}" }
    }
    private var forwarded:ByteArray?=null
    private val exportForward=registerForActivityResult(ActivityResultContracts.CreateDocument("application/octet-stream")) { uri ->
        if(uri!=null) runCatching { requireNotNull(contentResolver.openOutputStream(uri,"wt")).use { it.write(requireNotNull(forwarded)) } }
            .onSuccess { status.text="Forwarded encrypted package exported. Await recipient acceptance." }.onFailure { status.text="Export failed: ${it.message}" }
    }
    private fun forwardHistory() {
        stopCamera()
        runCatching {
            val own=requireNotNull(identity); val entries=journal.history(); val peers=own.trustedPeers(this)
            require(entries.isNotEmpty() && peers.isNotEmpty()) { "Accepted evidence and trusted recipient required" }
            AlertDialog.Builder(this).setTitle("Forward verified evidence").setItems(entries.map { "${it.filename} | ${it.caseId}\n${it.session}" }.toTypedArray()) { _,index ->
                val entry=entries[index]
                AlertDialog.Builder(this).setTitle("Choose trusted recipient").setItems(peers.map { "${it.label}\n${it.fingerprint()}" }.toTypedArray()) { _,j ->
                    runCatching {
                        forwarded=own.forwardAccepted(this,journal,entry,peers[j]); val bytes=requireNotNull(forwarded)
                        status.text="Forward prepared: ${bytes.size} bytes. Original passport and prior custody preserved. Await recipient acceptance."
                        AlertDialog.Builder(this).setTitle("Forward prepared").setMessage(status.text)
                            .setPositiveButton("Show optical QR") { _,_ -> runCatching { showForwardQr(this,bytes) }.onFailure { status.text="Optical export failed: ${it.message}" } }
                            .setNeutralButton("Export .agf") { _,_ -> exportForward.launch("forward-${entry.session}.agf") }
                            .setNegativeButton("Close",null).show()
                    }.onFailure { status.text="Forward rejected: ${it.message}" }
                }.setNegativeButton("Cancel",null).show()
            }.setNegativeButton("Cancel",null).show()
        }.onFailure { status.text="Forward unavailable: ${it.message}" }
    }
    private fun receiptHistory(reopen:Boolean=false) {
        runCatching { journal.history() }.onSuccess { entries ->
            if(entries.isEmpty()) { status.text="No accepted transfers yet."; return@onSuccess }
            AlertDialog.Builder(this).setTitle("Accepted transfers — select receipt")
                .setItems(entries.map { "${it.filename} | ${it.caseId}\n${it.session}" }.toTypedArray()) { _,i ->
                    val e=entries[i]
                    if(reopen) { reopenEvidence(e); return@setItems }
                    AlertDialog.Builder(this).setTitle(e.filename)
                        .setMessage("Case: ${e.caseId}\nSession: ${e.session}\nSHA-256: ${e.sha256}")
                        .setPositiveButton("Export receipt") { _,_ ->
                            selectedReceipt=e.receipt; exportReceipt.launch("receipt-${e.session}.json")
                        }.setNeutralButton("Show receipt QR") { _,_ ->
                            stopCamera()
                            runCatching {
                                val own=requireNotNull(identity); val evidence=own.openTransfer(this,journal.packageFor(e.session))
                                require(evidence.session==e.session && evidence.sha256==e.sha256 && evidence.filename==e.filename && evidence.caseId==e.caseId) { "Stored record mismatch" }
                                own.verifyOwnReceipt(evidence,e.receipt)
                                showReceiptQr(this,e.receipt)
                            }.onFailure { status.text="Receipt QR rejected: ${it.message}" }
                        }
                        .setNegativeButton("Close",null).show()
                }.setNegativeButton("Close",null).show()
        }.onFailure { status.text="History unavailable: ${it.message}" }
    }
    private fun reopenEvidence(entry:ReceiptJournal.Entry) {
        stopCamera(); verified=null; reconstructed=null; frames.reset(); clearResults()
        runCatching {
            val own=requireNotNull(identity); val bytes=journal.packageFor(entry.session)
            val e=own.openTransfer(this,bytes)
            require(e.session==entry.session && e.sha256==entry.sha256 && e.filename==entry.filename && e.caseId==entry.caseId) { "Stored record mismatch" }
            own.verifyOwnReceipt(e,entry.receipt)
            frames.reset(); reconstructed=bytes; verified=e
        }.onSuccess {
            val e=requireNotNull(verified); transportInfo="Stored encrypted package: ${requireNotNull(reconstructed).size} bytes\nPackage SHA-256: ${sha256Hex(requireNotNull(reconstructed))}"
            verificationInfo="Stored evidence reverified.\nEvidence: ${e.filename}\nCase: ${e.caseId}\nOriginal size: ${e.data.size} bytes\nSHA-256: ${e.sha256}\nNo new receipt issued."; updateResults()
            status.text="Stored evidence reverified. Export verified original file. No new receipt issued." }
        .onFailure { verificationInfo="Stored evidence rejected: ${it.message}"; updateResults(); status.text=verificationInfo }
    }
    private var provider: ProcessCameraProvider? = null
    private var cameraGeneration = 0
    private var scanMode = "identity"
    private var scanning = false
    private var pairingDialog = false
    private val executor by lazy { ContextCompat.getMainExecutor(this) }
    private val scanner by lazy { BarcodeScanning.getClient(BarcodeScannerOptions.Builder().setBarcodeFormats(Barcode.FORMAT_QR_CODE).build()) }
    private val permission = registerForActivityResult(ActivityResultContracts.RequestPermission()) { granted ->
        if (granted) startCamera() else status.text = "Camera permission denied. Allow camera access to scan."
    }
    private val exportIdentity = registerForActivityResult(ActivityResultContracts.CreateDocument("application/json")) { uri ->
        if (uri != null) runCatching {
            val b = requireNotNull(identity).bundle.json().toByteArray(Charsets.UTF_8)
            requireNotNull(contentResolver.openOutputStream(uri)).use { it.write(b) }
        }.onSuccess { status.text = "Public identity exported. No private keys included." }.onFailure { status.text = "Export failed: ${it.message}" }
    }
    private val exportPackage = registerForActivityResult(ActivityResultContracts.CreateDocument("application/octet-stream")) { uri ->
        if (uri != null) runCatching {
            val bytes = requireNotNull(reconstructed)
            requireNotNull(contentResolver.openOutputStream(uri)).use { it.write(bytes) }
        }.onSuccess { status.text = "Encrypted package exported. No custody receipt issued." }.onFailure { status.text = "Export failed: ${it.message}" }
    }
    private val exportEvidence = registerForActivityResult(ActivityResultContracts.CreateDocument("application/octet-stream")) { uri ->
        if (uri != null) runCatching {
            val e = requireNotNull(verified) { "No verified evidence in memory" }
            require(sha256Hex(e.data) == e.sha256) { "Evidence hash mismatch" }
            requireNotNull(contentResolver.openOutputStream(uri,"wt")).use { it.write(e.data) }
        }.onSuccess { status.text = "Verified file exported. Plaintext copy." }.onFailure { status.text = "Export failed: ${it.message}" }
    }
    private fun verifyPackage() {
        stopCamera(); verified = null; verificationInfo="Verification in progress."; updateResults()
        runCatching {
            val own = requireNotNull(identity) { "Identity unavailable" }
            val bytes = requireNotNull(reconstructed) { "Scan a complete encrypted package first" }
            val e=own.openTransfer(this,bytes)
            require(!journal.contains(e.session)) { "Session already accepted (replay). Use receipt history." }
            val receipt=own.issueReceipt(e)
            own.verifyOwnReceipt(e,receipt)
            journal.accept(e,receipt,bytes)
            e
        }.onSuccess { e ->
            verified=e
            status.text="Authenticated decryption: PASS\nSender and passport signatures: VALID\nPrior custody chain: VALID\nEvidence: ${e.filename}\nCase: ${e.caseId}\nOriginal size: ${e.data.size} bytes\nSHA-256: ${e.sha256}\nEvidence hash matches. Signed acceptance receipt saved. Encrypted package retained in receipt history."
            verificationInfo=status.text.toString(); updateResults()
            AlertDialog.Builder(this).setTitle("Authenticated decryption: PASS").setMessage(status.text).setPositiveButton("OK",null).show()
        }.onFailure {
            status.text="Verification rejected: ${it.message ?: it.javaClass.simpleName}"
            verificationInfo=status.text.toString(); updateResults()
            AlertDialog.Builder(this).setTitle("Verification rejected").setMessage(status.text).setPositiveButton("OK",null).show()
        }
    }
    private fun dp(n: Int) = (n * resources.displayMetrics.density).toInt()
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val root = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setBackgroundColor(SpiderTheme.bg)
            setPadding(dp(16),dp(12),dp(16),dp(12))
        }
        root.setOnApplyWindowInsetsListener { v, insets ->
            val bars = insets.getInsets(WindowInsets.Type.systemBars() or WindowInsets.Type.displayCutout())
            v.setPadding(dp(16)+bars.left,dp(12)+bars.top,dp(16)+bars.right,dp(12)+bars.bottom)
            insets
        }
        setContentView(root)
        fun text(s: String, size: Float, color: Int = Color.WHITE) = TextView(this).apply { this.text=s; textSize=size; setTextColor(color); setPadding(0,dp(4),0,dp(4)) }
        window.statusBarColor=SpiderTheme.bg; window.navigationBarColor=SpiderTheme.bg
        root.addView(SpiderBanner(this),LinearLayout.LayoutParams(-1,dp(55)))
        val results=LinearLayout(this).apply {
            orientation=LinearLayout.VERTICAL; background=SpiderTheme.card(this@MainActivity); setPadding(dp(10),dp(5),dp(10),dp(6))
        }
        root.addView(results,LinearLayout.LayoutParams(-1,-2).apply { topMargin=dp(6); bottomMargin=dp(6) })
        val resultHeader=LinearLayout(this).apply { orientation=LinearLayout.HORIZONTAL; gravity=android.view.Gravity.CENTER_VERTICAL }
        resultHeader.addView(text("TRANSFER STATUS",13f,SpiderTheme.red).apply { setTypeface(null,android.graphics.Typeface.BOLD) },LinearLayout.LayoutParams(0,-2,1f))
        resultHeader.addView(TextView(this).apply { this.text="Details / log ›"; textSize=13f; setTextColor(SpiderTheme.silver); setPadding(dp(10),dp(10),dp(4),dp(10)); setOnClickListener { showResultDetails() }; isFocusable=true; contentDescription="Show full transfer and verification results" })
        results.addView(resultHeader)
        resultOverview=text("",13f,SpiderTheme.silver).apply { maxLines=3; ellipsize=android.text.TextUtils.TruncateAt.END; setTextIsSelectable(true) }
        results.addView(resultOverview); updateResults()
        status=text("Ready",13f,SpiderTheme.muted); status.setTextIsSelectable(true)
        val statusScroll=ScrollView(this).apply { isFillViewport=false; addView(status) }
        results.addView(statusScroll,LinearLayout.LayoutParams(-1,dp(56)))
        status.addTextChangedListener(object:android.text.TextWatcher {
            override fun beforeTextChanged(s:CharSequence?,start:Int,count:Int,after:Int) {}
            override fun onTextChanged(s:CharSequence?,start:Int,before:Int,count:Int) { s?.let { recordEvent(it.toString()) }; statusScroll.post { statusScroll.scrollTo(0,0) } }
            override fun afterTextChanged(s:android.text.Editable?) {}
        })
        val scroll=ScrollView(this).apply { isFillViewport=false; isNestedScrollingEnabled=true }
        val panel=LinearLayout(this).apply { orientation=LinearLayout.VERTICAL; setPadding(0,0,0,dp(8)) }
        root.addView(scroll, LinearLayout.LayoutParams(-1,0,1f)); scroll.addView(panel)
        panel.addView(text("DEVICE IDENTITY",13f,SpiderTheme.red))
        identityText=text("Initializing device keys…",13f); identityText.setTextIsSelectable(true); identityText.background=SpiderTheme.card(this); identityText.setPadding(dp(9),dp(7),dp(9),dp(7)); panel.addView(identityText)
        panel.addView(text("EVIDENCE OPERATIONS",13f,SpiderTheme.red))
        var actionRow:LinearLayout?=null
        var actionCount=0
        fun button(label: String, action: () -> Unit) {
            val b=Button(this).apply { this.text=label; SpiderTheme.styleButton(this,label.startsWith("Decrypt") || label.startsWith("Scan encrypted")); setOnClickListener { action() } }
            if(actionCount%2==0) {
                actionRow=LinearLayout(this).apply { orientation=LinearLayout.HORIZONTAL; setBaselineAligned(false) }
                panel.addView(actionRow,LinearLayout.LayoutParams(-1,-2))
            }
            actionRow!!.addView(b,LinearLayout.LayoutParams(0,-2,1f).apply { bottomMargin=dp(6); if(actionCount%2==0) rightMargin=dp(6) })
            // Both columns use a minimum touch target, and long labels wrap naturally.
            actionCount++
        }
        button("Export mobile public identity JSON") { if(identity!=null) exportIdentity.launch("mobile-public.json") else status.text="Identity unavailable" }
        button("Scan desktop identity QR") { scanMode="identity"; requestCamera() }
        button("Scan encrypted transfer frames") { scanMode="frames"; requestCamera() }
        button("Reset frame collection") { stopCamera(); frames.reset(); reconstructed=null; verified=null; clearResults(); status.text="Frame collection reset. Start scanning again." }
        button("Export reconstructed encrypted package") { if(reconstructed!=null) exportPackage.launch("received.agf") else status.text="No complete package to export" }
        button("Decrypt & verify evidence") { verifyPackage() }
        button("Export verified original file") {
            val e=verified
            if(e==null) status.text="Decrypt and verify evidence first" else AlertDialog.Builder(this)
                .setTitle("Export plaintext test evidence?")
                .setMessage("The exported copy is not encrypted. The signed receipt confirms verified acceptance, not this plaintext export. Use test files only.")
                .setNegativeButton("Cancel",null).setPositiveButton("Export") { _,_ -> exportEvidence.launch(e.filename) }.show()
        }
        button("Receipt history / export signed receipt") { receiptHistory() }
        button("Reopen accepted evidence") { receiptHistory(true) }
        button("Forward accepted evidence") { forwardHistory() }
        preview=PreviewView(this).apply { implementationMode=PreviewView.ImplementationMode.COMPATIBLE; scaleType=PreviewView.ScaleType.FIT_CENTER }
        root.addView(text("LIVE OPTICAL CAMERA",12f,SpiderTheme.red))
        val cameraBox=android.widget.FrameLayout(this).apply { background=SpiderTheme.card(this@MainActivity,Color.BLACK,SpiderTheme.red); setPadding(dp(2),dp(2),dp(2),dp(2)) }
        cameraBox.addView(preview,android.widget.FrameLayout.LayoutParams(-1,-1))
        root.addView(cameraBox,LinearLayout.LayoutParams(-1,dp(140)))
        runCatching { DeviceIdentity(this) }.onSuccess {
            identity=it
            identityText.text="AirGap Mobile\nFingerprint:\n${it.bundle.fingerprint()}\nKeystore ECDH and ECDSA self-tests passed."
            status.text="Ready. Scan desktop identity or transport frames."
        }.onFailure { identityText.text="Identity setup failed: ${it.message}"; status.text="Do not register this device until identity setup succeeds." }
    }
    private fun requestCamera() {
        if (ContextCompat.checkSelfPermission(this,Manifest.permission.CAMERA)==PackageManager.PERMISSION_GRANTED) startCamera()
        else permission.launch(Manifest.permission.CAMERA)
    }
    private fun startCamera() {
        stopCamera(); scanning=true
        val generation=cameraGeneration
        status.text=if(scanMode=="identity") "Point at desktop public identity QR" else "Scanning frames: ${frames.count}/${frames.total}"
        val future=ProcessCameraProvider.getInstance(this)
        future.addListener({
            if(!scanning || generation!=cameraGeneration || isDestroyed) return@addListener
            runCatching {
                provider=future.get()
                val live=Preview.Builder().build().also { it.setSurfaceProvider(preview.surfaceProvider) }
                val analysis=ImageAnalysis.Builder().setTargetResolution(Size(1280,720)).setBackpressureStrategy(ImageAnalysis.STRATEGY_KEEP_ONLY_LATEST).build()
                analysis.setAnalyzer(executor) { proxy -> analyze(proxy,generation) }
                provider!!.bindToLifecycle(this,CameraSelector.DEFAULT_BACK_CAMERA,live,analysis)
            }.onFailure { stopCamera(); status.text="Camera failed: ${it.message}" }
        },executor)
    }
    @androidx.annotation.OptIn(ExperimentalGetImage::class)
    private fun analyze(proxy: ImageProxy, generation: Int) {
        val media=proxy.image
        if(media==null || !scanning || generation!=cameraGeneration) { proxy.close(); return }
        try {
            scanner.process(InputImage.fromMediaImage(media,proxy.imageInfo.rotationDegrees))
                .addOnSuccessListener(executor) { codes ->
                    if(scanning && generation==cameraGeneration && !pairingDialog) {
                        val prefix=if(scanMode=="identity") "AGF1-ID|" else "AGF1|"
                        codes.mapNotNull { it.rawValue }.firstOrNull { it.startsWith(prefix) }?.let { consume(it) }
                    }
                }.addOnFailureListener(executor) { if(scanning && generation==cameraGeneration) status.text="Scanner error: ${it.message}" }
                .addOnCompleteListener(executor) { proxy.close() }
        } catch(e: Exception) { proxy.close(); status.text="Scanner error: ${e.message}" }
    }
    private fun consume(text: String) {
        runCatching {
            if(scanMode=="identity") {
                require(text.length <= 5500) { "Identity QR too large" }
                val peer=PublicBundle.parse(decode64(text.removePrefix("AGF1-ID|")).toString(Charsets.UTF_8))
                val own=requireNotNull(identity) { "Mobile identity unavailable" }
                stopCamera(); pairingDialog=true
                AlertDialog.Builder(this).setTitle("Verify desktop fingerprint")
                    .setMessage("${peer.label}\n\n${peer.fingerprint()}\n\nCompare all 64 characters against the fingerprint displayed by your actual desktop application. Trust only if they match.")
                    .setNegativeButton("Reject") { _,_ -> status.text="Peer not registered." }
                    .setPositiveButton("Full fingerprint matches") { _,_ ->
                        runCatching { own.pin(this,peer) }.onSuccess { status.text="Trusted desktop saved: ${peer.fingerprint()}" }.onFailure { status.text="Registration failed: ${it.message}" }
                    }.setOnDismissListener { pairingDialog=false }.show()
            } else {
                frames.add(text)
                status.text="Unique frames: ${frames.count}/${frames.total}"
                if(frames.complete) {
                    stopCamera(); verified=null; reconstructed=frames.finish()
                    status.text="Transport complete: ${frames.count}/${frames.total} frames\nEncrypted package: ${reconstructed!!.size} bytes\nPackage SHA-256: ${sha256Hex(reconstructed!!)}\nTransport digest matches. Not decrypted or authenticated yet."
                    transportInfo=status.text.toString(); verificationInfo="Evidence not verified."; updateResults()
                }
            }
        }.onFailure { status.text="Rejected: ${it.message}" }
    }
    private fun stopCamera() { scanning=false; cameraGeneration++; provider?.unbindAll(); provider=null }
    override fun onStop() { stopCamera(); super.onStop() }
    override fun onDestroy() { stopCamera(); scanner.close(); journal.close(); super.onDestroy() }
}
