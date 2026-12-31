package io.cdxgen.kosi.kir

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse

/** One rule for the way between a property and its accessors, whoever asks. */
class AccessorsTest {

    @Test
    fun anAccessorLeadsToItsPropertiesAndBack() {
        assertEquals(setOf("name", "Name"), Accessors.propertiesOf("getName"))
        assertEquals(setOf("name", "Name", "isName"), Accessors.propertiesOf("setName"))
        assertEquals(setOf("isOpen"), Accessors.propertiesOf("isOpen"))
        for (name in listOf("get", "issue", "settle", "getter", "name")) assertFalse(Accessors.isAccessor(name), name)
        assertEquals(listOf("a.B.name", "a.B.getName", "a.B.setName"), Accessors.functionsNamed("a.B.name"))
        assertEquals(listOf("a.B.isOpen", "a.B.getIsOpen", "a.B.setIsOpen"), Accessors.functionsNamed("a.B.isOpen"))
    }

    @Test
    fun theBytecodeHasItsOwnNameForTheSetterOfAFlag() {
        // The lowering calls it `setIsOpen`, and a text or Java says `setOpen`.
        assertEquals(setOf("setIsOpen", "isOpen", "IsOpen", "isIsOpen", "setOpen"), Accessors.allNames("setIsOpen"))
    }
}
