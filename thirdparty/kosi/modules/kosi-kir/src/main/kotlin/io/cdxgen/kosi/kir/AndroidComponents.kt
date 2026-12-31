package io.cdxgen.kosi.kir

/** The classes that the Android system creates and calls, told by what they extend. */
object AndroidComponents {

    /** In [KirFunction.ownerFlags] of a class that extends one of [SUPERTYPES], at any distance. */
    const val FLAG = "android-component"

    /**
     * The androidx classes extend those of the platform. They are listed
     * because the platform is no library of a build, and so the class path
     * often ends before it.
     */
    private val SUPERTYPES = setOf(
        "android.app.Activity",
        "android.app.Application",
        "android.app.Fragment",
        "android.app.Service",
        "android.content.BroadcastReceiver",
        "android.content.ContentProvider",
        "androidx.activity.ComponentActivity",
        "androidx.appcompat.app.AppCompatActivity",
        "androidx.core.app.ComponentActivity",
        "androidx.fragment.app.Fragment",
        "androidx.fragment.app.FragmentActivity",
        "androidx.lifecycle.LifecycleService",
        "androidx.work.ListenableWorker",
        "androidx.work.CoroutineWorker",
        "androidx.work.Worker",
    )

    fun isComponent(supertypes: Sequence<String>): Boolean = supertypes.any { it.substringBefore('<') in SUPERTYPES }
}
