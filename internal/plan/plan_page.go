package plan

import (
	_ "embed"
	"html/template"
)

// HTML and styling ship together in the Plan binary.

//go:embed assets/plan.html
var planHTML string

//go:embed assets/plan.css
var planCSS []byte

//go:embed assets/plan.js
var planJS []byte

var planTmpl = template.Must(template.New("plan").Parse(planHTML))
