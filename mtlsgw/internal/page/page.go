// Package page renders the small HTML error pages shown to end users.
package page

import (
	"html/template"
	"net/http"
)

var tpl = template.Must(template.New("p").Parse(`<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="robots" content="noindex"><title>{{.Title}}</title>
<style>
body{font-family:system-ui,-apple-system,Segoe UI,Roboto,sans-serif;background:#f4f5f7;color:#222;margin:0;display:flex;min-height:100vh;align-items:center;justify-content:center}
main{background:#fff;max-width:34rem;padding:2rem 2.25rem;border-radius:10px;box-shadow:0 2px 14px rgba(0,0,0,.08)}
h1{font-size:1.35rem;margin:0 0 .75rem}p{line-height:1.5}code{background:#eef;padding:.1rem .3rem;border-radius:4px}
.d{color:#666;font-size:.9rem}a{color:#2361d1}
@media (prefers-color-scheme:dark){body{background:#16181c;color:#ddd}main{background:#202329}code{background:#2c3140}.d{color:#999}}
</style></head><body><main>
<h1>{{.Title}}</h1>
<p>{{.Message}}</p>
{{if .Link}}<p><a href="{{.Link}}">{{.Link}}</a></p>{{end}}
{{if .Detail}}<p class="d">Reason: {{.Detail}}</p>{{end}}
<p class="d">HTTP {{.Status}}</p>
</main></body></html>`))

type Data struct {
	Status  int
	Title   string
	Message string
	Link    string
	Detail  string
}

func Render(w http.ResponseWriter, d Data) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(d.Status)
	_ = tpl.Execute(w, d)
}
