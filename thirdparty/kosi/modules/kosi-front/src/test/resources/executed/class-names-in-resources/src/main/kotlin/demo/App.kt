package demo

import java.nio.charset.Charset
import java.util.Properties

internal class LivePlug { init { t() } }
internal class LivePlug2 { init { t() } }

private fun load(file: String, charset: Charset): Any {
    val properties = Properties()
    LivePlug::class.java.getResourceAsStream(file)!!.reader(charset).use { properties.load(it) }
    return Class.forName(properties.getProperty("p")).getDeclaredConstructor().newInstance()
}

fun main() {
    load("/out/plugins.properties", Charsets.UTF_8)
    load("/p16.properties", Charsets.UTF_16)
}
