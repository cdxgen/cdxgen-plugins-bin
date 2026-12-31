package demo
fun t(): Int { println(Throwable().stackTrace[1].let { it.className + "." + it.methodName }); return 1 }

