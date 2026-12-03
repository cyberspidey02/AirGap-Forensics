package com.airgap.forensics

// AGF1 signs exact UTF-8 bytes; ASCII JSON serialization keeps cross-platform fields stable.
internal object AgfWrite {
    fun bytes(value:Any):ByteArray=encode(value).toByteArray(Charsets.US_ASCII)
    private fun quote(s:String):String=buildString {
        append('"'); for(c in s) when(c) {
            '"' -> append("\\\""); '\\' -> append("\\\\")
            else -> if(c.code<32 || c.code>126) { append("\\u"); append(c.code.toString(16).padStart(4,'0')) } else append(c)
        }; append('"')
    }
    private fun encode(v:Any):String=when(v) {
        is String -> quote(v)
        is Int,is Long -> v.toString()
        is Map<*,*> -> v.entries.sortedBy { it.key as String }.joinToString(",","{","}") { quote(it.key as String)+":"+encode(requireNotNull(it.value)) }
        is List<*> -> v.joinToString(",","[","]") { encode(requireNotNull(it)) }
        else -> error("Unsupported JSON value")
    }
}
