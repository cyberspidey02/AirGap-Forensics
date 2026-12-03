package com.airgap.forensics

import android.app.Dialog
import android.content.Context
import android.graphics.Bitmap
import android.graphics.Color
import android.os.Handler
import android.os.Looper
import android.view.WindowManager
import android.widget.Button
import android.widget.ImageView
import android.widget.LinearLayout
import android.widget.TextView
import com.google.zxing.BarcodeFormat
import com.google.zxing.EncodeHintType
import com.google.zxing.qrcode.QRCodeWriter
import com.google.zxing.qrcode.decoder.ErrorCorrectionLevel

internal fun showReceiptQr(context:Context, receipt:String) {
    showOpticalDialog(context,ReceiptOptical.frames(receipt.toByteArray(Charsets.UTF_8)),"Signed receipt")
}
internal fun showForwardQr(context:Context, bytes:ByteArray) = showOpticalDialog(context,ForwardOptical.frames(bytes),"Encrypted evidence")
private fun showOpticalDialog(context:Context, frames:List<String>, title:String) {
    val dialog=Dialog(context)
    val dp=context.resources.displayMetrics.density
    val layout=LinearLayout(context).apply { orientation=LinearLayout.VERTICAL; setPadding((12*dp).toInt(),(12*dp).toInt(),(12*dp).toInt(),(12*dp).toInt()) }
    val caption=TextView(context).apply { textSize=16f; setTextColor(Color.WHITE) }
    val help=TextView(context).apply { text="Point this screen at the laptop webcam. Keep the full QR visible. Frames repeat every 900 ms."; setTextColor(Color.WHITE) }
    val image=ImageView(context).apply { scaleType=ImageView.ScaleType.FIT_CENTER; setBackgroundColor(Color.WHITE) }
    layout.setBackgroundColor(SpiderTheme.bg); layout.addView(caption); layout.addView(help)
    val width=(context.resources.displayMetrics.widthPixels-(60*dp).toInt()).coerceIn(240,1000)
    layout.addView(image,LinearLayout.LayoutParams(-1,width))
    val handler=Handler(Looper.getMainLooper()); var index=0; var playing=true
    val writer=QRCodeWriter()
    // Render at integer module scale; retain only the current bitmap.
    fun render(text:String):Bitmap {
        val m=writer.encode(text,BarcodeFormat.QR_CODE,1,1,mapOf(EncodeHintType.ERROR_CORRECTION to ErrorCorrectionLevel.M,EncodeHintType.MARGIN to 4))
        val scale=maxOf(1,width/m.width); val size=m.width*scale
        val pixels=IntArray(size*size) { i -> if(m[(i%size)/scale,(i/size)/scale]) Color.BLACK else Color.WHITE }
        return Bitmap.createBitmap(pixels,size,size,Bitmap.Config.ARGB_8888)
    }
    var bitmap:Bitmap?=null
    fun paint() { val next=render(frames[index]); val old=bitmap; bitmap=next; image.setImageBitmap(next); old?.recycle(); caption.text="$title • Frame ${index+1}/${frames.size} • ${if(playing) "playing" else "paused"}" }
    val tick=object:Runnable { override fun run() { if(playing && dialog.isShowing) { index=(index+1)%frames.size; paint(); handler.postDelayed(this,900) } } }
    fun button(label:String,action:()->Unit) { layout.addView(Button(context).apply { text=label; SpiderTheme.styleButton(this,label=="Pause / resume"); setOnClickListener { action() } }) }
    button("Pause / resume") { playing=!playing; handler.removeCallbacks(tick); paint(); if(playing) handler.postDelayed(tick,900) }
    button("Next frame") { playing=false; handler.removeCallbacks(tick); index=(index+1)%frames.size; paint() }
    button("Close") { dialog.dismiss() }
    dialog.setContentView(layout)
    dialog.setOnDismissListener { handler.removeCallbacks(tick); image.setImageDrawable(null); bitmap?.recycle(); bitmap=null }
    dialog.show(); dialog.window?.setLayout(WindowManager.LayoutParams.MATCH_PARENT,WindowManager.LayoutParams.WRAP_CONTENT)
    dialog.window?.addFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON)
    paint(); handler.postDelayed(tick,900)
}
