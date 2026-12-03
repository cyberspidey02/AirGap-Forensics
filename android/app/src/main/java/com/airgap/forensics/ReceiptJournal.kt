package com.airgap.forensics

import android.content.Context
import android.content.ContentValues
import android.database.sqlite.SQLiteOpenHelper
import android.database.sqlite.SQLiteDatabase

internal class ReceiptJournal(context:Context):SQLiteOpenHelper(context,"agf_receipts_v1.db",null,1) {
    override fun onCreate(db:SQLiteDatabase) {
        db.execSQL("CREATE TABLE accepted (session TEXT PRIMARY KEY NOT NULL, filename TEXT NOT NULL, case_id TEXT NOT NULL, sha256 TEXT NOT NULL, receipt TEXT NOT NULL, encrypted_package BLOB NOT NULL)")
    }
    override fun onUpgrade(db:SQLiteDatabase,oldVersion:Int,newVersion:Int) { error("Unsupported journal migration") }
    fun contains(session:String):Boolean = readableDatabase.rawQuery("SELECT 1 FROM accepted WHERE session=?",arrayOf(session)).use { it.moveToFirst() }
    fun accept(e:VerifiedEvidence, receipt:String, encryptedPackage:ByteArray) {
        require(encryptedPackage.size in 1..524288) { "Invalid package size" }
        val db=writableDatabase
        db.beginTransaction()
        try {
            require(!contains(e.session)) { "Session already accepted (replay). Use receipt history." }
            val values=ContentValues().apply { put("session",e.session); put("filename",e.filename); put("case_id",e.caseId); put("sha256",e.sha256); put("receipt",receipt); put("encrypted_package",encryptedPackage) }
            db.insertOrThrow("accepted",null,values)
            db.setTransactionSuccessful()
        } finally { db.endTransaction() }
    }
    fun packageFor(session:String):ByteArray = readableDatabase.rawQuery("SELECT encrypted_package FROM accepted WHERE session=?",arrayOf(session)).use { c ->
        require(c.moveToFirst()) { "Unknown session" }; c.getBlob(0)
    }
    data class Entry(val session:String,val filename:String,val caseId:String,val sha256:String,val receipt:String)
    fun history():List<Entry> = readableDatabase.rawQuery("SELECT session,filename,case_id,sha256,receipt FROM accepted ORDER BY rowid DESC",null).use { c ->
        buildList { while(c.moveToNext()) add(Entry(c.getString(0),c.getString(1),c.getString(2),c.getString(3),c.getString(4))) }
    }
}
