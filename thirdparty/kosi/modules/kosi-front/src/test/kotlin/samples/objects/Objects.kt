package samples.objects

interface Engine

/** An object that a project passes on as a value. */
object Cio : Engine {
    const val NAME = "cio"
    val threads: Int get() = 1
    fun start(): Engine = this

    class Options
}

typealias Alias = Cio

class Format(val name: String) {
    companion object : Engine {
        const val DEFAULT = "default"
        fun of(name: String) = Format(name)
    }
}

class Client(val engine: Engine)
