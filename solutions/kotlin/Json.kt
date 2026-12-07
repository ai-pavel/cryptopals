/** A tiny JSON serializer: Map, List, String, integers, Boolean, null. Output is pure ASCII. */
object Json {
    fun write(value: Any?): String = buildString { value(value) }

    private fun StringBuilder.value(value: Any?) {
        when (value) {
            null -> append("null")
            is String -> string(value)
            is Number, is Boolean, is UInt, is ULong -> append(value.toString())
            is Map<*, *> -> {
                append('{')
                value.entries.forEachIndexed { i, (key, item) ->
                    if (i > 0) append(',')
                    string(key as String)
                    append(':')
                    value(item)
                }
                append('}')
            }
            is List<*> -> {
                append('[')
                value.forEachIndexed { i, item ->
                    if (i > 0) append(',')
                    value(item)
                }
                append(']')
            }
            else -> throw IllegalArgumentException("cannot serialize to JSON: ${value::class}")
        }
    }

    private fun StringBuilder.string(s: String) {
        append('"')
        for (c in s) {
            when (c) {
                '"' -> append("\\\"")
                '\\' -> append("\\\\")
                '\n' -> append("\\n")
                '\r' -> append("\\r")
                '\t' -> append("\\t")
                in ' '..'~' -> append(c)
                else -> append("\\u").append(c.code.toString(16).padStart(4, '0'))
            }
        }
        append('"')
    }
}
