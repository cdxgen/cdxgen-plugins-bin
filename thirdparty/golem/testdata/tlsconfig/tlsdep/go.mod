module example.com/golem/tlsdep

go 1.27

// A dependency's godebug lines have no effect on the program that imports
// it, so golem must not report this one.
godebug tlsmlkem=1
