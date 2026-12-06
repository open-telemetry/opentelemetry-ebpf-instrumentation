// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package harvest

import (
	"maps"
	"path/filepath"
	"slices"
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
			name: "only the literal handler list",
			stmts: []string{
				`from tornado.web import Application`,
				`Application(extra_routes=[("/unused", Other)], handlers=[("/ready", Ready, {"label": "a,b"})])`,
				`Application(handlers=[("/computed", Other), ("/unused", Other)] + [("/extra", Other)])`,
				`app.add_handlers(r"example", [("/health", Health)])`,
				`Application([("/unfinished", Handler), ("/bad", Handler, "unterminated)])`,
			},
			want: []string{"/ready", "/health"},
		},
		{
			name: "spaced dotted import and wildcard import",
			stmts: []string{
				"import tornado . web\tas  web",
				`from tornado.web import *`,
				`web.Application([url("/health", Health)])`,
				`Application([("/ready", Ready)])`,
			},
			want: []string{"/health", "/ready"},
		},
		{
			name: "rebound package root",
			stmts: []string{
				`import tornado.web`,
				`import tornado.web as web`,
				`tornado.web.Application([("/before", Handler)])`,
				`import other as tornado`,
				`tornado.web.Application([("/unrelated", Handler)])`,
				`web.Application([tornado.web.URLSpec("/stale", Handler), web.URLSpec("/alias", Handler)])`,
				`import tornado.web`,
				`tornado.web.Application([("/restored", Handler)])`,
			},
			want: []string{"/before", "/alias", "/restored"},
		},
		{
			name: "dotted import rebinds module alias",
			stmts: []string{
				`import tornado.web as other`,
				`import other.module`,
				`other.Application([("/unrelated", Handler)])`,
			},
		},
		{
			name: "assignment shadows application alias",
			stmts: []string{
				`from tornado.web import Application as App`,
				`App == OtherApplication`,
				`App([("/before", Handler)])`,
				`App = OtherApplication`,
				`App([("/unrelated", Handler)])`,
			},
			want: []string{"/before"},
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
			routes := tornadoRoutes{}
			for _, stmt := range tc.stmts {
				file.scan(stmt, &routes)
			}
			assert.ElementsMatch(t, tc.want, slices.Collect(maps.Keys(routes.rulesByTemplate)))
		})
	}
}

func TestExtractPythonTornadoRoutes(t *testing.T) {
	dir := t.TempDir()
	writePythonFile(t, filepath.Join(dir, "app.py"), `
from tornado.web import (
    Application as App,
    url as route,
)

App = (
    App([
        (r"/users/([0-9]+)", User),
    ])
)
App.add_handlers(
    r"api\.example\.com",
    [route(r"^/teams/(?P<slug>[^/]+)$", Team, name="team")],
)
App([("/shadowed", Other)])
`)
	writePythonFile(t, filepath.Join(dir, "other.py"), `
def configure(App):
    return App([("/unrelated", Other)])
`)

	result, err := extractPythonRoutes(t.Context(), dir, dir)
	require.NoError(t, err)
	require.NotNil(t, result)
	require.Equal(t, CompleteRoutes, result.Kind)
	assert.ElementsMatch(t, []string{"/users/{arg1}", "/teams/{slug}"}, result.Routes)

	matcher := RouteMatcherFromResult(*result)
	assert.Equal(t, "/users/{arg1}", matcher.Find("/users/7"))
	assert.Empty(t, matcher.Find("/users/me"))
	assert.Equal(t, "/teams/{slug}", matcher.Find("/teams/platform"))
	assert.Empty(t, matcher.Find("/users/7/teams/platform"))
	assert.Empty(t, matcher.Find("/unrelated"))

	imported, err := extractImportRoots(t, t.TempDir(), dir)
	require.NoError(t, err)
	assert.Equal(t, result, imported)
}

func TestExtractPythonTornadoWithPartialRoutes(t *testing.T) {
	dir := t.TempDir()
	writePythonFile(t, filepath.Join(dir, "apps.py"), `
from fastapi import APIRouter, FastAPI
from flask import Blueprint, Flask
from tornado.web import Application

router = APIRouter(prefix="/api")
@router.get("/items/{item_id}")
def item(item_id):
    return item_id

api = FastAPI()
api.include_router(router)

@api.get("/users/me")
def current_user():
    return "me"

admin = Blueprint("admin", __name__, url_prefix="/admin")
@admin.route("/overview")
def overview():
    return "ok"

flask_app = Flask(__name__)
flask_app.register_blueprint(admin)

tornado_app = Application([
    ("/health", HealthHandler),
    (r"/users/([0-9]+)", UserHandler),
    (r"/users/([A-Z]{2})", UserHandler),
])
`)

	result, err := extractPythonRoutes(t.Context(), dir, dir)
	require.NoError(t, err)
	require.NotNil(t, result)
	matcher := RouteMatcherFromResult(*result)
	require.NotNil(t, matcher)
	assert.Equal(t, "/api/items/{item_id}", matcher.Find("/api/items/7"))
	assert.Equal(t, "/admin/overview", matcher.Find("/admin/overview"))
	assert.Equal(t, "/users/me", matcher.Find("/users/me"))
	assert.Equal(t, "/users/{arg1}", matcher.Find("/users/7"))
	assert.Equal(t, "/users/{arg1}", matcher.Find("/users/AB"))
	assert.Empty(t, matcher.Find("/users/7x"))
	assert.Equal(t, "/health", matcher.Find("/health"))
	assert.Empty(t, matcher.Find("/api/health"))
	assert.Empty(t, matcher.Find("/health/items/7"))

	imported, err := extractImportRoots(t, t.TempDir(), dir)
	require.NoError(t, err)
	assert.Equal(t, result, imported)
}

func TestExtractPythonTornadoRegistrationOrder(t *testing.T) {
	dir := t.TempDir()
	writePythonFile(t, filepath.Join(dir, "app.py"), `
from tornado.web import Application

app = Application([
    (r"/users/(?P<num>[0-9]+)", Number),
    (r"/users/(?P<code>[A-Z0-9]+)", Code),
    ("/users/42", Answer),
    ("/orders/42", Answer),
    (r"/orders/(?P<code>[A-Z0-9]+)", Code),
    (r"/orders/(?P<num>[0-9]+)", Number),
    (r"/shop/([^/]+)/([0-9]+)", Item),
    (r"/shop/sale/(?P<item>[0-9]+)", SaleItem),
])
`)

	result, err := extractPythonRoutes(t.Context(), dir, dir)
	require.NoError(t, err)
	require.NotNil(t, result)
	matcher := RouteMatcherFromResult(*result)
	assert.Equal(t, "/users/{num}", matcher.Find("/users/7"))
	assert.Equal(t, "/users/{num}", matcher.Find("/users/42"))
	assert.Equal(t, "/users/{code}", matcher.Find("/users/AB"))
	assert.Equal(t, "/orders/{code}", matcher.Find("/orders/7"))
	assert.Equal(t, "/orders/42", matcher.Find("/orders/42"))
	assert.Equal(t, "/shop/{arg1}/{arg2}", matcher.Find("/shop/sale/7"))
}

func TestExtractPythonTornadoAndFastAPITrailingSlash(t *testing.T) {
	dir := t.TempDir()
	writePythonFile(t, filepath.Join(dir, "app.py"), `
from fastapi import FastAPI
from tornado.web import Application

api = FastAPI()
@api.get("/health/")
def health():
    return "ok"

app = Application([("/health", Health), ("/ready/", Ready)])
`)

	result, err := extractPythonRoutes(t.Context(), dir, dir)
	require.NoError(t, err)
	require.NotNil(t, result)
	matcher := RouteMatcherFromResult(*result)
	assert.Equal(t, "/health", matcher.Find("/health"))
	assert.Equal(t, "/health/", matcher.Find("/health/"))
	assert.Equal(t, "/ready/", matcher.Find("/ready/"))
	assert.Empty(t, matcher.Find("/ready"))
}

func TestExtractPythonTornadoAddHandlersPriority(t *testing.T) {
	dir := t.TempDir()
	writePythonFile(t, filepath.Join(dir, "app.py"), `
from tornado.web import Application

app = Application([
    (r"/mounted/(?P<slug>[A-Z0-9]+)", Slug),
    ("/mounted/42", Exact),
    ("/pinned/7", Exact),
])
app.add_handlers(r".*", [
    (r"/mounted/(?P<num>[0-9]+)", Number),
    ("/pinned/7", Exact),
])
app.add_handlers(r".*", [
    (r"/mounted/(?P<later>[0-9]+)", Later),
    (r"/pinned/(?P<later>[0-9]+)", Later),
])
`)

	result, err := extractPythonRoutes(t.Context(), dir, dir)
	require.NoError(t, err)
	require.NotNil(t, result)
	matcher := RouteMatcherFromResult(*result)
	assert.Equal(t, "/mounted/{num}", matcher.Find("/mounted/7"))
	assert.Equal(t, "/mounted/{slug}", matcher.Find("/mounted/AB"))
	assert.Equal(t, "/mounted/{num}", matcher.Find("/mounted/42"))
	assert.Equal(t, "/pinned/7", matcher.Find("/pinned/7"))
}
