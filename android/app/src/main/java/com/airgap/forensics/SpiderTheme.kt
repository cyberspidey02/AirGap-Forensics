package com.airgap.forensics

import android.content.Context
import android.graphics.BitmapFactory
import android.graphics.RectF
import android.graphics.Canvas
import android.graphics.Color
import android.graphics.Paint
import android.graphics.Path
import android.graphics.Typeface
import android.graphics.drawable.GradientDrawable
import android.content.res.ColorStateList
import android.graphics.drawable.RippleDrawable
import android.view.View
import android.widget.Button
import kotlin.math.cos
import kotlin.math.sin

internal object SpiderTheme {
    val bg=Color.rgb(9,9,13)
    val panel=Color.rgb(20,20,25)
    val field=Color.rgb(32,32,39)
    val red=Color.rgb(239,35,60)
    val silver=Color.rgb(242,242,242)
    val muted=Color.rgb(182,182,194)
    val green=Color.rgb(101,230,154)
    fun dp(context:Context,n:Int)=(n*context.resources.displayMetrics.density).toInt()
    fun card(context:Context, fill:Int=panel, border:Int=Color.rgb(115,48,59)):GradientDrawable = GradientDrawable().apply {
        setColor(fill); cornerRadius=dp(context,10).toFloat(); setStroke(dp(context,1),border)
    }
    fun styleButton(button:Button,primary:Boolean=false) {
        val ctx=button.context
        val shape=GradientDrawable(GradientDrawable.Orientation.TOP_BOTTOM,
            if(primary) intArrayOf(Color.rgb(146,15,34),Color.rgb(55,7,15)) else intArrayOf(Color.rgb(38,38,43),Color.rgb(15,15,19))).apply {
            cornerRadius=dp(ctx,9).toFloat(); setStroke(dp(ctx,1),if(primary) red else Color.rgb(112,66,75))
        }
        button.background=RippleDrawable(ColorStateList.valueOf(0x33FFFFFF),shape,null)
        button.setTextColor(silver); button.textSize=13f; button.isAllCaps=false
        button.minHeight=dp(ctx,64); button.minimumHeight=dp(ctx,64)
        button.setPadding(dp(ctx,12),dp(ctx,8),dp(ctx,12),dp(ctx,8))
    }
}

/** Purely decorative original spider emblem and web; never drawn over QR or camera. */
internal class SpiderBanner(context:Context):View(context) {
    private val p=Paint(Paint.ANTI_ALIAS_FLAG or Paint.FILTER_BITMAP_FLAG)
    private val emblem=BitmapFactory.decodeResource(resources,R.drawable.agf_header_emblem)
    override fun onDraw(c:Canvas) {
        super.onDraw(c)
        val d=resources.displayMetrics.density
        c.save(); c.scale(d,d)
        val w=width/d; val h=height/d
        p.color=Color.rgb(75,29,40); p.strokeWidth=1f; p.style=Paint.Style.STROKE
        for(i in 0..4) {
            val a=i*Math.PI/8
            c.drawLine(w-2,0f,w-2-(100*cos(a)).toFloat(),(100*sin(a)).toFloat(),p)
        }
        for(r in listOf(20f,40f,65f,90f)) {
            val path=Path(); for(i in 0..4) { val a=i*Math.PI/8; val x=w-2-r*cos(a).toFloat(); val y=r*sin(a).toFloat(); if(i==0)path.moveTo(x,y)else path.lineTo(x,y) }; c.drawPath(path,p)
        }
        p.style=Paint.Style.FILL; p.color=Color.WHITE
        val logoSize=minOf(h-4f,53f).coerceAtLeast(1f)
        c.drawBitmap(emblem,null,RectF(1f,(h-logoSize)/2f,1f+logoSize,(h+logoSize)/2f),p)
        p.color=SpiderTheme.silver; p.textSize=20f; p.typeface=Typeface.create("sans-serif-condensed",Typeface.BOLD_ITALIC)
        val textX=logoSize+7f
        val available=(w-textX-7f).coerceAtLeast(1f)
        p.textSize=minOf(20f,20f*available/p.measureText("AIRGAP FORENSICS"))
        c.drawText("AIRGAP",textX,26f,p); val offset=p.measureText("AIRGAP "); p.color=SpiderTheme.red; c.drawText("FORENSICS",textX+offset,26f,p)
        p.typeface=Typeface.create("sans-serif",Typeface.NORMAL); p.textSize=10f; p.color=SpiderTheme.muted; p.textSize=minOf(10f,10f*available/p.measureText("TRANSFER  /  PROTECT  /  VERIFY")); c.drawText("TRANSFER  /  PROTECT  /  VERIFY",textX,43f,p)
        p.color=SpiderTheme.red; p.strokeWidth=2f; c.drawLine(0f,h-1,w,h-1,p); c.restore()
    }
}
