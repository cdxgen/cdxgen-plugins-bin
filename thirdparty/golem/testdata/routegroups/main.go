// Package main registers routes under group prefixes. Each handler is named
// after the path it must be reported at.
package main

import (
	"net/http"

	"github.com/gin-gonic/gin"
	"github.com/go-chi/chi/v5"
	"github.com/gofiber/fiber/v2"
	"github.com/labstack/echo/v4"
)

func h(c *gin.Context)                         {}
func e(c echo.Context) error                   { return nil }
func f(c *fiber.Ctx) error                     { return nil }
func n(w http.ResponseWriter, r *http.Request) {}

func ginRoutes(g *gin.Engine) {
	g.Group("/gin-chain").GET("/a", h)
	g.Group("/gin-nested").Group("/inner").GET("/b", h)
	v1 := g.Group("/gin-var")
	v1.GET("/c", h)
	v1.Group("/deep").GET("/d", h)
	v2 := v1.Group("/more")
	v2.GET("", h)
	g.GET("/gin-root", h)
}

func echoRoutes(app *echo.Echo) {
	app.Group("/echo-chain").GET("/a", e)
	app.Group("/echo-nested").Group("/inner").GET("/b", e)
	v1 := app.Group("/echo-var")
	v1.GET("/c", e)
	app.GET("/echo-root", e)
}

func fiberRoutes(app *fiber.App) {
	app.Group("/fiber-chain").Get("/a", f)
	app.Group("/fiber-nested").Group("/inner").Get("/b", f)
	v1 := app.Group("/fiber-var")
	v1.Get("/c", f)
	app.Route("/fiber-route", func(r *fiber.Group) {
		r.Get("/d", f)
		r.Route("/inner", func(r *fiber.Group) { r.Get("/e", f) })
	})
	app.Get("/fiber-root", f)
}

func chiRoutes(r *chi.Mux) {
	r.Route("/chi-route", func(r *chi.Mux) {
		r.Get("/a", n)
		r.Route("/inner", func(r *chi.Mux) {
			r.Get("/b", n)
			r.With().Get("/c", n)
		})
		r.Group(func(r *chi.Mux) { r.Get("/d", n) })
		r.Get("/e", n)
	})
	// The parameter of the block above shares this name and nothing else.
	r.Get("/chi-root", n)
}

func main() {
	g := gin.Default()
	ginRoutes(g)
	echoRoutes(echo.New())
	fiberRoutes(fiber.New())
	chiRoutes(chi.NewRouter())
}
