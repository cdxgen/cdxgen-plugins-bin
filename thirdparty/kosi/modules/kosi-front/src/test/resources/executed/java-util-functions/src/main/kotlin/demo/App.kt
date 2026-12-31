package demo

internal class Upper : java.util.function.Function<String, String> {
    override fun apply(t: String) = converted(t)
    private fun converted(t: String) = t.uppercase()
}

fun main() {
    val found = Class.forName(System.getProperty("function", "demo.Upper")).getDeclaredConstructor().newInstance()
    println(java.util.stream.Stream.of("a").map(found as java.util.function.Function<String, String>).toList())
}
