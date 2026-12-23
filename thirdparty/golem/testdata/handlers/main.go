// Package main registers handlers the ways Go programs write them. Every
// route reaches one function named after it.
package main

import (
	"crypto/rand"
	"crypto/rsa"
	"net/http"
	"time"
)

func literalCalls() { rsa.GenerateKey(rand.Reader, 3072) }

func nestedCalls()    {}
func factoryCalls()   {}
func wrappedCalls()   {}
func wrappingCalls()  {}
func methodCalls()    {}
func serveCalls()     {}
func valueCalls()     {}
func variableCalls()  {}
func namedCalls()     {}
func goCalls()        {}
func deferCalls()     {}
func unreachedCalls() {}
func timeoutCalls()   {}
func immediateCalls() {}

func factory() http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) { factoryCalls() }
}

func logging(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		wrappingCalls()
		next.ServeHTTP(w, r)
	})
}

type server struct{}

func (server) handle(w http.ResponseWriter, r *http.Request) { methodCalls() }

type page struct{}

func (*page) ServeHTTP(w http.ResponseWriter, r *http.Request) { serveCalls() }

type value struct{}

func (value) ServeHTTP(w http.ResponseWriter, r *http.Request) { valueCalls() }

func named(w http.ResponseWriter, r *http.Request) { namedCalls() }

func unused() func() { return func() { unreachedCalls() } }

func main() {
	http.HandleFunc("/literal", func(w http.ResponseWriter, r *http.Request) { literalCalls() })
	http.HandleFunc("/nested", func(w http.ResponseWriter, r *http.Request) {
		func() { nestedCalls() }()
	})
	http.HandleFunc("/factory", factory())
	http.Handle("/wrapped", logging(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { wrappedCalls() })))
	s := server{}
	http.HandleFunc("/method", s.handle)
	http.Handle("/serve", &page{})
	http.Handle("/value", value{})
	variable := func(w http.ResponseWriter, r *http.Request) { variableCalls() }
	http.HandleFunc("/variable", variable)
	http.Handle("/named", http.HandlerFunc(named))
	http.Handle("/timeout", http.TimeoutHandler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { timeoutCalls() }), time.Second, ""))
	func() { immediateCalls() }()
	go func() { goCalls() }()
	defer func() { deferCalls() }()
	_ = http.ListenAndServe(":8080", nil)
}
