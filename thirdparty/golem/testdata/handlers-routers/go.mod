module handlersrouters

go 1.27

require (
	github.com/gin-gonic/gin v0.0.0
	github.com/go-chi/chi/v5 v5.0.0
	github.com/gofiber/fiber/v2 v2.0.0
	github.com/gorilla/mux v0.0.0
	github.com/labstack/echo/v4 v4.0.0
)

replace (
	github.com/gin-gonic/gin => ../framework-stubs/gin
	github.com/go-chi/chi/v5 => ../framework-stubs/chi
	github.com/gofiber/fiber/v2 => ../framework-stubs/fiber
	github.com/gorilla/mux => ./muxstub
	github.com/labstack/echo/v4 => ../framework-stubs/echo
)
