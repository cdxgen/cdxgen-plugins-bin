package demo

internal val elsewhere = compute()
private fun compute() = "elsewhere"
internal var counted = 0
    get() { field += grow(); return field }
private fun grow() = 1
private val sideEffect = also()
private fun also() = 0
