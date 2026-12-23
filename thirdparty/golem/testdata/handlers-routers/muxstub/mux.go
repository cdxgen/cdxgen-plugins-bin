// Package mux stands in for github.com/gorilla/mux, with the signatures of
// its registration calls.
package mux

import "net/http"

type Router struct{}

type Route struct{}

func NewRouter() *Router { return &Router{} }

func (r *Router) HandleFunc(path string, f func(http.ResponseWriter, *http.Request)) *Route {
	return &Route{}
}

func (r *Router) Handle(path string, handler http.Handler) *Route { return &Route{} }

func (r *Route) Methods(methods ...string) *Route { return r }
