// SPDX-FileCopyrightText: 2026 The Struggle Tracker Authors
// SPDX-License-Identifier: AGPL-3.0-or-later
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU Affero General Public License as published
// by the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.
//
// This program is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
// GNU Affero General Public License for more details.
//
// You should have received a copy of the GNU Affero General Public License
// along with this program.  If not, see <https://www.gnu.org/licenses/>.

package web

import (
	"embed"
	"fmt"
	"html/template"
	"strings"
)

//go:embed templates/*.html
var templatesFS embed.FS

// ParsePages parses layout.html paired with each page template from the
// embedded filesystem so struggle-server compiles to a single static binary.
func ParsePages() (map[string]*template.Template, error) {
	funcs := template.FuncMap{
		"divf": func(a, b float64) float64 {
			if b == 0 {
				return 0
			}
			return a / b
		},
		"slice12": func(s string) string {
			if len(s) > 12 {
				return s[:12]
			}
			return s
		},
		"slice16": func(s string) string {
			if len(s) > 16 {
				return s[:16]
			}
			return s
		},
		"join": func(xs []string, sep string) string {
			return strings.Join(xs, sep)
		},
		"bucketColor": func(mult float64) string {
			switch {
			case mult >= 0.9:
				return "bg-emerald-500"
			case mult >= 0.3:
				return "bg-amber-400"
			default:
				return "bg-rose-500"
			}
		},
		"heatColor": func(lvl int) string {
			switch lvl {
			case 4:
				return "bg-emerald-400"
			case 3:
				return "bg-emerald-500"
			case 2:
				return "bg-emerald-700"
			case 1:
				return "bg-emerald-900"
			default:
				return "bg-slate-800/80"
			}
		},
	}

	pages := []string{"home", "profile", "audit"}
	out := make(map[string]*template.Template, len(pages))
	for _, name := range pages {
		t, err := template.New("layout.html").Funcs(funcs).ParseFS(
			templatesFS,
			"templates/layout.html",
			"templates/"+name+".html",
		)
		if err != nil {
			return nil, fmt.Errorf("web: parse template %s: %w", name, err)
		}
		out[name] = t
	}
	return out, nil
}
