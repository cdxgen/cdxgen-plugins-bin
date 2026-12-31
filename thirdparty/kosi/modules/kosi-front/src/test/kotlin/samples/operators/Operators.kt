package samples.operators

/**
 * Every operator as a member of [Member] and as an extension of [Extended].
 * The tests use this file both as a compiled library and, with another
 * package, as code of the project.
 */
class Member : Comparable<Member> {
    operator fun plus(other: Member) = other
    operator fun minus(other: Member) = other
    operator fun times(other: Member) = other
    operator fun div(other: Member) = other
    operator fun rem(other: Member) = other
    operator fun rangeTo(other: Member) = other
    operator fun rangeUntil(other: Member) = other
    operator fun unaryPlus() = this
    operator fun unaryMinus() = this
    operator fun not() = this
    operator fun inc() = this
    operator fun dec() = this
    override operator fun compareTo(other: Member) = 0
    override fun equals(other: Any?) = other is Member
    override fun hashCode() = 0
    operator fun contains(text: String) = text.isEmpty()
    operator fun get(index: Int) = index
    operator fun set(index: Int, value: Int) { check(index != value) }
    operator fun invoke(text: String) = text
    infix fun join(other: Member) = other
    operator fun iterator() = Cursor()
    operator fun component1() = ""
    operator fun component2() = ""
}

class Cursor {
    operator fun hasNext() = false
    operator fun next() = ""
}

/** Has only augmented assignments, which change the object. */
class Sum {
    operator fun plusAssign(text: String) { check(text.isEmpty()) }
}

class Extended

class ExtendedCursor

class ExtendedSum

operator fun Extended.plus(other: Extended) = other
operator fun Extended.minus(other: Extended) = other
operator fun Extended.times(other: Extended) = other
operator fun Extended.div(other: Extended) = other
operator fun Extended.rem(other: Extended) = other
operator fun Extended.rangeTo(other: Extended) = other
operator fun Extended.rangeUntil(other: Extended) = other
operator fun Extended.unaryPlus() = this
operator fun Extended.unaryMinus() = this
operator fun Extended.not() = this
operator fun Extended.inc() = this
operator fun Extended.dec() = this
operator fun Extended.compareTo(other: Extended) = 0
operator fun Extended.contains(text: String) = text.isEmpty()
operator fun Extended.get(index: Int) = index
operator fun Extended.set(index: Int, value: Int) { check(index != value) }
operator fun Extended.invoke(text: String) = text
infix fun Extended.join(other: Extended) = other
operator fun Extended.iterator() = ExtendedCursor()
operator fun Extended.component1() = ""
operator fun Extended.component2() = ""
operator fun ExtendedCursor.hasNext() = false
operator fun ExtendedCursor.next() = ""
operator fun ExtendedSum.plusAssign(text: String) { check(text.isEmpty()) }

data class Entry(val key: String, val value: String)
