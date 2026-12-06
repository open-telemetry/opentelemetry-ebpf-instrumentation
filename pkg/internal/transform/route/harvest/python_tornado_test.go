// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package harvest

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestTornadoRoute(t *testing.T) {
	for _, tc := range []struct {
		pattern string
		want    string
	}{
		{pattern: `/users/([0-9]+)`, want: "/users/{arg1}"},
		{pattern: `/teams/(\w+)/users/(\d+)`, want: "/teams/{arg1}/users/{arg2}"},
		{pattern: `^/articles/(?P<year>[0-9]{4})/$`, want: "/articles/{year}/"},
		{pattern: `^/status\.json$`, want: "/status.json"},
		{pattern: `/tags/([^/|]+)`, want: "/tags/{arg1}"},
		{pattern: `/users/(new|old)`},
		{pattern: `/tags/((?:a|b)+)`},
		{pattern: `/users/([0-9]+)?`},
		{pattern: `/files/(.+)`},
		{pattern: `/users/user-([0-9]+)`},
		{pattern: `/users/([0-9]+)\.html`},
		{pattern: `/teams/(?P<team>\w+)/users/(\d+)`},
	} {
		t.Run(tc.pattern, func(t *testing.T) {
			got, ok := tornadoRoute(tc.pattern)
			assert.Equal(t, tc.want != "", ok)
			assert.Equal(t, tc.want, got)
		})
	}
}

func TestScanTornado(t *testing.T) {
	for _, tc := range []struct {
		name  string
		stmts []string
		want  []string
	}{
		{
			name: "qualified application",
			stmts: []string{
				`import tornado.web`,
				`tornado.web.Application([(r"/users/([0-9]+)", User)]).listen(18104)`,
			},
			want: []string{"/users/{arg1}"},
		},
		{
			name: "module alias and keyword handlers",
			stmts: []string{
				`import tornado.web as web`,
				`app = web.Application(handlers=[web.URLSpec("/health", Health)])`,
				`app.add_handlers(host_handlers=[("/ready", Ready)], host_pattern=r".*$")`,
			},
			want: []string{"/health", "/ready"},
		},
		{
			name: "only registered literal paths",
			stmts: []string{
				`from tornado.web import Application`,
				`unused = [("/unused", Unused)]`,
				`example = 'Application([("/quoted", Quoted)])'`,
				`Application([(prefix + "/dynamic", Dynamic), ("/registered", Registered)])`,
			},
			want: []string{"/registered"},
		},
		{
			name: "rebound application alias",
			stmts: []string{
				`from tornado.web import Application as App`,
				`from another_framework import Application as App`,
				`App([("/unrelated", Other)])`,
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var file tornadoFile
			routes := map[string]struct{}{}
			for _, stmt := range tc.stmts {
				file.scan(stmt, routes)
			}
			assert.ElementsMatch(t, tc.want, routeKeys(routes))
		})
	}
}

func TestExtractPythonTornadoRoutes(t *testing.T) {
	dir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(dir, "app.py"), []byte(`
from tornado.web import (
    Application as App,
    url as route,
)

app = App([
    (r"/users/([0-9]+)", User),
])
app.add_handlers(
    r"api\.example\.com",
    [route(r"^/teams/(?P<slug>[^/]+)$", Team, name="team")],
)
`), 0o644))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "other.py"), []byte(`
def configure(App):
    return App([("/unrelated", Other)])
`), 0o644))

	result, err := extractPythonRoutes(t.Context(), dir, dir)
	require.NoError(t, err)
	require.NotNil(t, result)
	require.Equal(t, PartialRoutes, result.Kind)
	assert.ElementsMatch(t, []string{"/users/{arg1}", "/teams/{slug}"}, result.Routes)

	matcher := RouteMatcherFromResult(*result)
	assert.Equal(t, "/users/{arg1}", matcher.Find("/users/7"))
	assert.Equal(t, "/teams/{slug}", matcher.Find("/teams/platform"))
	assert.Empty(t, matcher.Find("/unrelated"))
}
