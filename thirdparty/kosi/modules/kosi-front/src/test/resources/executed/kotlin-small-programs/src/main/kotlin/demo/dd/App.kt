package demo.dd
private class Dead { init { dx() }; companion object { val z = dy() } }
private fun dx() {}
private fun dy() = 1
private class Dead2 { init { dx2() } }
private fun dx2() {}
private fun user() { Dead(); Dead2() }
fun main() {}
