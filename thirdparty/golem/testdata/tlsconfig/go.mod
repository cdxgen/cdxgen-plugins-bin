module example.com/golem/tlsconfig

go 1.27

godebug tlsmlkem=0 // the hybrid group is off for this program

godebug (
	tlssecpmlkem=0
)

require example.com/golem/tlsdep v0.0.0

replace example.com/golem/tlsdep => ./tlsdep
