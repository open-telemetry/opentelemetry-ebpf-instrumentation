// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package harvest

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"go.opentelemetry.io/obi/pkg/internal/pythontools"
)

// extractPythonRoutes harvests a process whose import path adds no directory to
// its application directory, dir.
func extractPythonRoutes(ctx context.Context, root, dir string) (*RouteHarvesterResult, error) {
	return extractPythonProcessRoutes(ctx, root, pythontools.AppDirs{App: dir}, maxPythonFiles)
}

func TestParenDelta(t *testing.T) {
	for _, tc := range []struct {
		name string
		line string
		want int
	}{
		{name: "empty", line: "", want: 0},
		{name: "opening call", line: `path(`, want: 1},
		{name: "opening list", line: `urlpatterns = [`, want: 1},
		{name: "nested openings", line: `path("credit/", include([`, want: 3},
		{name: "closing delimiters", line: `]))`, want: -3},
		{name: "balanced", line: `[path("reports/", reports)]`, want: 0},
		{name: "double quoted delimiters", line: `path("[(", view)`, want: 0},
		{name: "single quoted delimiters", line: `path(')]', view)`, want: 0},
		{name: "escaped double quote", line: `path("a\"[(", view)`, want: 0},
		{name: "escaped single quote", line: `path('a\')]', view)`, want: 0},
		{name: "escaped backslash", line: `path("a\\", view)`, want: 0},
		{name: "comment", line: `# path([`, want: 0},
		{name: "trailing comment", line: `urlpatterns = [ # ])`, want: 1},
		{name: "quoted hash", line: `path("#", view`, want: 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, parenDelta(tc.line))
		})
	}
}

func TestExtractPythonRoutes(t *testing.T) {
	dir := t.TempDir()
	require.NoError(t, os.MkdirAll(filepath.Join(dir, "api"), 0o755))
	require.NoError(t, os.MkdirAll(filepath.Join(dir, ".venv"), 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "main.py"), []byte(`
@app.get(
    "/items/{item_id}",
    response_model=Item,
    response_model_exclude_none=True,
    tags=["items"],
)
	router = APIRouter(prefix="/api")
`), 0o644))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "api", "users.py"), []byte(`
@bp.route(
    '/users/<int:user_id>',
)
`), 0o644))
	require.NoError(t, os.WriteFile(filepath.Join(dir, ".venv", "dep.py"), []byte(`
@app.get("/dependency")
`), 0o644))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "notes.txt"), []byte(`
@app.get("/notes")
`), 0o644))

	result, err := extractPythonRoutes(t.Context(), dir, dir)

	require.NoError(t, err)
	assert.Equal(t, PartialRoutes, result.Kind)
	assert.Equal(t, []string{"/api", "/items/{item_id}", "/users/<int:user_id>"}, result.Routes)
}

func TestExtractPythonFalconRoutes(t *testing.T) {
	dir := t.TempDir()

	require.NoError(t, os.WriteFile(filepath.Join(dir, "falcon_app.py"), []byte(`
import falcon

class User:
    def on_get(self, req, resp, user_id):
        resp.text = "ok"

app = falcon.App()
app.add_route(
    "/users/{user_id}",
    User(),
)
app.add_route('/items/{item_id:int}', Item(), suffix='item')
`), 0o644))

	require.NoError(t, os.WriteFile(filepath.Join(dir, "asgi_app.py"), []byte(`
import falcon.asgi

app = falcon.asgi.App()
app.add_route(
    '/dates/{ts:dt("%Y-%m-%d")}',
    DateResource(),
)
`), 0o644))

	require.NoError(t, os.WriteFile(filepath.Join(dir, "unrelated.py"), []byte(`
app.add_route("/not-a-falcon-route", Resource())
`), 0o644))

	result, err := extractPythonRoutes(t.Context(), dir, dir)

	require.NoError(t, err)
	assert.Equal(t, []string{
		"/dates/{ts}",
		"/items/{item_id}",
		"/users/{user_id}",
	}, result.Routes)
}

func TestExtractPythonDjangoRoutes(t *testing.T) {
	dir := t.TempDir()
	require.NoError(t, os.MkdirAll(filepath.Join(dir, "checkout"), 0o755))
	require.NoError(t, os.MkdirAll(filepath.Join(dir, "orders"), 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "urls.py"), []byte(`
from django.urls import include, path

urlpatterns = [
    path("users/<int:user_id>/", user_detail),
    path("shop/", include("checkout.urls")),
]
`), 0o644))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "checkout", "urls.py"), []byte(`
from django.urls import include, path

urlpatterns = [
    path("orders/", include("orders.urls")),
]
`), 0o644))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "orders", "urls.py"), []byte(`
from django.urls import path

urlpatterns = [
    path("<int:order_id>/", order_detail),
]
`), 0o644))

	result, err := extractPythonRoutes(t.Context(), dir, dir)

	require.NoError(t, err)
	assert.Equal(t, []string{
		"/shop/orders/<int:order_id>/",
		"/users/<int:user_id>/",
	}, result.Routes)
}

func TestExtractPythonDjangoLiteralPrefixes(t *testing.T) {
	dir := t.TempDir()
	require.NoError(t, os.MkdirAll(filepath.Join(dir, "checkout"), 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "urls.py"), []byte(`
from django.urls import include, path

urlpatterns = [
    path(".", dot_view),
    path("", include("checkout.urls")),
    path("v1.", include("checkout.urls")),
]
`), 0o644))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "checkout", "urls.py"), []byte(`
from django.urls import path

urlpatterns = [path("orders/", orders)]
`), 0o644))

	result, err := extractPythonRoutes(t.Context(), dir, dir)

	require.NoError(t, err)
	assert.Equal(t, []string{"/.", "/orders/", "/v1.orders/"}, result.Routes)
}

func TestExtractPythonDjangoAdminRoutes(t *testing.T) {
	dir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(dir, "urls.py"), []byte(`
from django.contrib import admin
from django.urls import path

urlpatterns = [
    path("backoffice/", admin.site.urls),
]
`), 0o644))

	result, err := extractPythonRoutes(t.Context(), dir, dir)

	require.NoError(t, err)
	assert.Contains(t, result.Routes, "/backoffice/login/")
	assert.NotContains(t, result.Routes, "/admin/login/")

	matcher := RouteMatcherFromResult(*result)
	for _, tc := range []struct {
		path  string
		route string
	}{
		{path: "/backoffice/login/", route: "/backoffice/login/"},
		{path: "/backoffice/r/7/42/", route: "/backoffice/r/<path:content_type_id>/<path:object_id>/"},
		{path: "/backoffice/auth/user/add/", route: "/backoffice/<app_label>/<model_name>/add/"},
		{path: "/backoffice/auth/user/42/change/", route: "/backoffice/<app_label>/<model_name>/<path:object_id>/change/"},
		{path: "/backoffice/catalog/item/a/b/change/", route: "/backoffice/<app_label>/<model_name>/<path:object_id>/change/"},
	} {
		assert.Equal(t, tc.route, matcher.Find(tc.path), tc.path)
	}
}

func TestExtractPythonPyramidRoutes(t *testing.T) {
	dir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(dir, "app.py"), []byte(`
from pyramid.config import Configurator

with Configurator() as config:
    config.add_route("user", "/users/{user_id}")
    config.add_route(
        "order",
        pattern=r"/orders/{order_id:\d+}",
    )
    config.include(".routes")
    app = config.make_wsgi_app()
`), 0o644))
	// Routes declared in a module loaded with config.include().
	require.NoError(t, os.WriteFile(filepath.Join(dir, "routes.py"), []byte(`
def includeme(config):
    config.add_route("static", "/static/*subpath")
    config.add_route("item", "items/{item_id}")
`), 0o644))

	result, err := extractPythonRoutes(t.Context(), dir, dir)

	require.NoError(t, err)
	assert.Equal(t, PartialRoutes, result.Kind)
	assert.Equal(t, []string{"/items/{item_id}", "/orders/{order_id}", "/static/*", "/users/{user_id}"}, result.Routes)

	matcher := RouteMatcherFromResult(*result)
	for _, tc := range []struct {
		path  string
		route string
	}{
		{path: "/users/7", route: "/users/{user_id}"},
		{path: "/orders/42", route: "/orders/{order_id}"},
		{path: "/items/5", route: "/items/{item_id}"},
		{path: "/static/css/app.css", route: "/static/*"},
	} {
		assert.Equal(t, tc.route, matcher.Find(tc.path), tc.path)
	}
}

func TestExtractPythonPyramidCatchAllDoesNotShadowRoutes(t *testing.T) {
	dir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(dir, "app.py"), []byte(`
config.add_route("user", "/users/{id}")
config.add_route("home", "/*traverse")
`), 0o644))

	result, err := extractPythonRoutes(t.Context(), dir, dir)

	require.NoError(t, err)
	assert.Equal(t, []string{"/users/{id}"}, result.Routes)
	assert.Equal(t, "/users/{id}", RouteMatcherFromResult(*result).Find("/users/7"))
}

func TestExtractPythonRoutesSkipsLargeFiles(t *testing.T) {
	dir := t.TempDir()
	data := strings.Repeat("# filler\n", int(maxPythonFileBytes/9)+1) + `@app.get("/large")`
	require.NoError(t, os.WriteFile(filepath.Join(dir, "large.py"), []byte(data), 0o644))

	result, err := extractPythonRoutes(t.Context(), dir, dir)

	require.NoError(t, err)
	assert.Empty(t, result.Routes)
}

func TestExtractPythonRoutesMissingDir(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "missing")
	result, err := extractPythonRoutes(t.Context(), dir, dir)

	require.Error(t, err)
	assert.Nil(t, result)
}

func TestExtractPythonRoutesFromSymlinkRoot(t *testing.T) {
	dir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(dir, "main.py"), []byte(`
@app.get("/items/{item_id}")
`), 0o644))
	root := filepath.Join(t.TempDir(), "root")
	require.NoError(t, os.Symlink(dir, root))

	result, err := extractPythonRoutes(t.Context(), root, root)

	require.NoError(t, err)
	assert.Equal(t, []string{"/items/{item_id}"}, result.Routes)
}

func TestWalkPythonFilesStopsAtLimit(t *testing.T) {
	dir := t.TempDir()
	for _, name := range []string{"a.py", "b.py", "c.py"} {
		require.NoError(t, os.WriteFile(filepath.Join(dir, name), nil, 0o644))
	}

	count := 0
	scanned, err := walkPythonFiles(t.Context(), dir, 2, nil, func(string) error {
		count++
		return nil
	})

	require.NoError(t, err)
	assert.Equal(t, 2, count)
	assert.Equal(t, 2, scanned)
}

func TestWalkPythonFilesCancellation(t *testing.T) {
	dir := t.TempDir()
	for _, name := range []string{"a.py", "b.py", "nested/c.py"} {
		path := filepath.Join(dir, name)
		require.NoError(t, os.MkdirAll(filepath.Dir(path), 0o755))
		require.NoError(t, os.WriteFile(path, nil, 0o644))
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	visited := 0
	_, err := walkPythonFiles(ctx, dir, maxPythonFiles, nil, func(string) error {
		visited++
		cancel()
		return nil
	})
	require.ErrorIs(t, err, context.Canceled)
	assert.Equal(t, 1, visited)
}

func TestExtractPythonRoutesCanceled(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "server.py")
	require.NoError(t, os.WriteFile(path, []byte("@app.get('/users')\n"), 0o644))
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	extractor := pythonExtractor{completeRoutes: map[string]struct{}{}, partialRoutes: map[string]struct{}{}, djangoRoutes: map[string][]djangoRoute{}}
	require.ErrorIs(t, extractor.scanFile(ctx, path), context.Canceled)
	assert.Empty(t, extractor.completeRoutes)
	assert.Empty(t, extractor.partialRoutes)
	result, err := extractPythonRoutes(ctx, dir, dir)
	require.ErrorIs(t, err, context.Canceled)
	assert.Nil(t, result)
	result, err = ExtractPythonRoutes(ctx, nil)
	require.ErrorIs(t, err, context.Canceled)
	assert.Nil(t, result)
}

func TestPythonFileScanStopsAtDeadline(t *testing.T) {
	const lines = 100000
	var content strings.Builder
	for i := range lines {
		fmt.Fprintf(&content, "@app.get('/users/%d')\n", i)
	}
	path := filepath.Join(t.TempDir(), "server.py")
	require.NoError(t, os.WriteFile(path, []byte(content.String()), 0o644))
	extractor := pythonExtractor{completeRoutes: map[string]struct{}{}, partialRoutes: map[string]struct{}{}, djangoRoutes: map[string][]djangoRoute{}}
	ctx, cancel := context.WithTimeout(t.Context(), time.Millisecond)
	defer cancel()
	require.ErrorIs(t, extractor.scanFile(ctx, path), context.DeadlineExceeded)
	assert.Less(t, len(extractor.completeRoutes)+len(extractor.partialRoutes), lines)
}

func routeKeys(routes map[string]struct{}) []string {
	keys := make([]string, 0, len(routes))
	for route := range routes {
		keys = append(keys, route)
	}
	return keys
}

func TestExtractPythonFalconFromImports(t *testing.T) {
	dir := t.TempDir()

	require.NoError(t, os.WriteFile(filepath.Join(dir, "falcon_app.py"), []byte(`
from falcon import App

app = App()
app.add_route(uri_template="/users/{user_id}", resource=User())
app.add_route(  # user routes
    "/comments/{user_id}",
    User(),
)
`), 0o644))

	require.NoError(t, os.WriteFile(filepath.Join(dir, "falcon_asgi_app.py"), []byte(`
from falcon.asgi import App

app = App()
app.add_route('/files/{file_path:path}', FileResource())
`), 0o644))

	result, err := extractPythonRoutes(t.Context(), dir, dir)

	require.NoError(t, err)
	assert.Equal(t, []string{
		"/comments/{user_id}",
		"/files/{file_path:path}",
		"/users/{user_id}",
	}, result.Routes)

	assert.Equal(t, CompleteRoutes, result.Kind)

	matcher := RouteMatcherFromResult(*result)
	assert.Equal(t, "/files/{file_path:path}", matcher.Find("/files/a/b.txt"))
}

func TestExtractPythonFalconRoutesAreNotCombinedWithFastAPI(t *testing.T) {
	dir := t.TempDir()

	require.NoError(t, os.WriteFile(filepath.Join(dir, "fastapi_app.py"), []byte(`
from fastapi import FastAPI

app = FastAPI()
router = APIRouter(prefix="/api")
`), 0o644))

	require.NoError(t, os.WriteFile(filepath.Join(dir, "falcon_app.py"), []byte(`
import falcon

app = falcon.App()
app.add_route("/users/{user_id}", User())
`), 0o644))

	result, err := extractPythonRoutes(t.Context(), dir, dir)
	require.NoError(t, err)

	assert.Contains(t, result.Complete, "/users/{user_id}")
	assert.Contains(t, result.Partial, "/api")

	matcher := RouteMatcherFromResult(*result)
	assert.Equal(t, "/users/{user_id}", matcher.Find("/users/123"))
	assert.Empty(t, matcher.Find("/api/users/123"))
}

func TestExtractPythonRoutesComments(t *testing.T) {
	dir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(dir, "app.py"), []byte(`
from fastapi import FastAPI

app = FastAPI()


@app.get(  # users
    "/users/{user_id}"
)
def user(user_id: int):
    return {}


app.add_api_route("/real", real)  # app.add_api_route("/disabled", old)
`), 0o644))

	result, err := extractPythonRoutes(t.Context(), dir, dir)

	require.NoError(t, err)
	assert.Equal(t, []string{"/real", "/users/{user_id}"}, result.Routes)
}
