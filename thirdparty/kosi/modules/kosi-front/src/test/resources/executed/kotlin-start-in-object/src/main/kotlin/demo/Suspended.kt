package demo.sub

import demo.sub.deeper.extended

suspend fun main() { println(waited()); println("a".extended()) }
private suspend fun waited() = "suspend"
