package ui

import (
	"embed"
	"io/fs"
	"net/http"
)

//go:embed index.html g1_logo.jpg
var assets embed.FS

// Handler serves the embedded Pedigree Console UI and static assets.
func Handler() http.Handler {
	sub, _ := fs.Sub(assets, ".")
	return http.FileServer(http.FS(sub))
}
