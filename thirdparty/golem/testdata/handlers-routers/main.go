// Package main registers handlers with the routers golem knows. Every route
// reaches the functions named after it.
package main

import (
	"github.com/gin-gonic/gin"
	"github.com/go-chi/chi/v5"
	"github.com/gofiber/fiber/v2"
	"github.com/gorilla/mux"
	"github.com/labstack/echo/v4"
	"net/http"
)

func ginAuthCalls()    {}
func ginCalls()        {}
func ginGroupCalls()   {}
func chiCalls()        {}
func chiGroupCalls()   {}
func echoCalls()       {}
func echoAuthCalls()   {}
func fiberCalls()      {}
func gorillaCalls()    {}
func gorillaWebCalls() {}

func ginAuth() gin.HandlerFunc { return func(c *gin.Context) { ginAuthCalls() } }

func echoAuth(next echo.HandlerFunc) echo.HandlerFunc {
	return func(c echo.Context) error {
		echoAuthCalls()
		return next(c)
	}
}

type api struct{}

func (api) list(c *gin.Context) { ginGroupCalls() }

func main() {
	g := gin.Default()
	g.GET("/gin", ginAuth(), func(c *gin.Context) { ginCalls() })
	v1 := g.Group("/v1")
	v1.GET("/gin-group", api{}.list)

	c := chi.NewRouter()
	c.Get("/chi", func(w http.ResponseWriter, r *http.Request) { chiCalls() })
	c.Group(func(r *chi.Mux) {
		r.Get("/chi-group", func(w http.ResponseWriter, r *http.Request) { chiGroupCalls() })
	})

	e := echo.New()
	e.GET("/echo", func(c echo.Context) error { echoCalls(); return nil }, echoAuth)

	f := fiber.New()
	f.Get("/fiber", func(c *fiber.Ctx) error { fiberCalls(); return nil })

	m := mux.NewRouter()
	m.HandleFunc("/gorilla", func(w http.ResponseWriter, r *http.Request) { gorillaCalls() }).Methods("GET")
	m.Handle("/gorilla-web", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { gorillaWebCalls() }))
}
