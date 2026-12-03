// kosi-evidence: non-flow security evidence collectors (02-ARCHITECTURE.md
// §8). Adds the native-interop seam (JNI / external fun / cinterop) and the
// native-boundary memory-safety inventory. The pack reader is here because
// the untrusted arm of the boundary rules reads the same sources the taint
// engine seeds from.
dependencies {
    implementation(project(":kosi-schema"))
    implementation(project(":kosi-kir"))
    implementation(project(":kosi-models"))
    implementation(libs.kotlin.stdlib)
    testImplementation(libs.kotlin.test)
    testImplementation(libs.kotlin.test.junit5)
    testRuntimeOnly(libs.junit.platform.launcher)
}
