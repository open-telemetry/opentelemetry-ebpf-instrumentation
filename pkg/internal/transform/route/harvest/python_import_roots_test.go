// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package harvest

import (
	"context"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"go.opentelemetry.io/obi/pkg/internal/pythontools"
)

// extractImportRoots harvests a process whose application directory is dirs[0]
// and whose import roots are dirs.
func extractImportRoots(t *testing.T, dirs ...string) (*RouteHarvesterResult, error) {
	t.Helper()
	return extractPythonProcessRoutes(t.Context(), "/", pythontools.AppDirs{App: dirs[0], ImportRoots: dirs}, maxPythonFiles)
}

// writeEntryScript gives the application directory a script without routes, so
// the harvester falls back to the import roots.
func writeEntryScript(t *testing.T, app string) {
	t.Helper()
	writePythonFile(t, filepath.Join(app, "run.py"), "from webapp import app\n\napp.run()\n")
}

func TestExtractPythonProcessRoutesIgnoresImportRootsWhenTheAppHasRoutes(t *testing.T) {
	app := t.TempDir()
	lib := t.TempDir()
	writePythonFile(t, filepath.Join(app, "main.py"), `
@app.get("/items/{item_id}")
`)
	writePythonFile(t, filepath.Join(lib, "other.py"), `
@app.get("/other/{id}")
`)

	result, err := extractImportRoots(t, app, lib)

	require.NoError(t, err)
	assert.Equal(t, []string{"/items/{item_id}"}, result.Routes)
}

func TestExtractPythonProcessRoutesScansImportRootsWhenTheAppHasNoRoutes(t *testing.T) {
	app := t.TempDir()
	lib := t.TempDir()
	writeEntryScript(t, app)
	writePythonFile(t, filepath.Join(lib, "webapp.py"), `
@app.route("/users/<int:user_id>")
`)

	result, err := extractImportRoots(t, app, lib)

	require.NoError(t, err)
	assert.Equal(t, []string{"/users/<int:user_id>"}, result.Routes)
	assert.Equal(t, PartialRoutes, result.Kind)
}

func TestExtractPythonDjangoShadowedAppURLconfDoesNotCompleteRoutes(t *testing.T) {
	app := t.TempDir()
	lib := t.TempDir()
	writePythonFile(t, filepath.Join(app, "checkout", "__init__.py"), "")
	writeDjangoURLs(t, filepath.Join(app, "checkout", "urls.py"), `path("app/", include("orders.urls")),`)
	writePythonFile(t, filepath.Join(lib, "checkout", "__init__.py"), "")
	writePythonFile(t, filepath.Join(lib, "checkout", "urls.py"), "")
	writePythonFile(t, filepath.Join(lib, "webapp.py"), `
@app.get("/users/{user_id}")
`)

	result, err := extractPythonProcessRoutes(t.Context(), "/", pythontools.AppDirs{App: app, ImportRoots: []string{lib, app}}, maxPythonFiles)

	require.NoError(t, err)
	assert.Equal(t, []string{"/users/{user_id}"}, result.Routes)
	assert.Equal(t, PartialRoutes, result.Kind)
}

func writeRecord(t *testing.T, distInfo, content string) {
	t.Helper()
	require.NoError(t, os.MkdirAll(distInfo, 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(distInfo, "RECORD"), []byte(content), 0o644))
}

func writePythonFile(t *testing.T, path, content string) {
	t.Helper()
	require.NoError(t, os.MkdirAll(filepath.Dir(path), 0o755))
	require.NoError(t, os.WriteFile(path, []byte(content), 0o644))
}

func TestExtractPythonRoutesScansImportRoots(t *testing.T) {
	app := t.TempDir()
	lib := t.TempDir()
	writeEntryScript(t, app)
	writePythonFile(t, filepath.Join(lib, "webapp.py"), `
from flask import Flask

app = Flask(__name__)

@app.route("/users/<int:user_id>")
def user(user_id):
    return "ok"
`)

	result, err := extractImportRoots(t, app, lib)

	require.NoError(t, err)
	assert.Equal(t, []string{"/users/<int:user_id>"}, result.Routes)
}

func TestExtractPythonRoutesIgnoresMissingImportRoot(t *testing.T) {
	app := t.TempDir()
	lib := t.TempDir()
	writeEntryScript(t, app)
	writePythonFile(t, filepath.Join(lib, "webapp.py"), `
@app.get("/items/{item_id}")
`)

	result, err := extractImportRoots(t, app, filepath.Join(t.TempDir(), "missing"), lib)

	require.NoError(t, err)
	assert.Equal(t, []string{"/items/{item_id}"}, result.Routes)
}

func TestExtractPythonRoutesStillFailsForMissingAppDir(t *testing.T) {
	result, err := extractImportRoots(t, filepath.Join(t.TempDir(), "missing"), t.TempDir())

	require.Error(t, err)
	assert.Nil(t, result)
}

func TestPythonScanRoots(t *testing.T) {
	for _, tc := range []struct {
		name       string
		dirs       []string
		roots      []string
		boundaries []string
	}{
		{
			name:       "application directory first, duplicates dropped",
			dirs:       []string{"/srv/app", "/opt/lib", "/srv/app", "/opt/lib"},
			roots:      []string{"/srv/app", "/opt/lib"},
			boundaries: []string{"/srv/app", "/opt/lib"},
		},
		{
			name:       "nested roots are kept and bound each other",
			dirs:       []string{"/srv/zapp", "/srv", "/srv/lib"},
			roots:      []string{"/srv/zapp", "/srv", "/srv/lib"},
			boundaries: []string{"/srv/zapp", "/srv", "/srv/lib"},
		},
		{
			name:       "installation directories are boundaries, not roots",
			dirs:       []string{"/srv/app", "/usr/lib/python3/dist-packages", "/opt/venv/lib/python3.12/site-packages"},
			roots:      []string{"/srv/app"},
			boundaries: []string{"/srv/app", "/usr/lib/python3/dist-packages", "/opt/venv/lib/python3.12/site-packages"},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			roots, boundaries, err := pythonScanRoots(t.Context(), tc.dirs, "")
			require.NoError(t, err)
			assert.Equal(t, tc.roots, roots)
			assert.ElementsMatch(t, tc.boundaries, slices.Collect(maps.Keys(boundaries)))
		})
	}
}

func TestPythonScanRootsCancellation(t *testing.T) {
	lib := t.TempDir()
	writeRecord(t, filepath.Join(lib, "dep-1.0.dist-info"), "dep/__init__.py,sha256=x,0\n")
	ctx, cancel := context.WithCancel(t.Context())
	cancel()

	_, _, err := pythonScanRoots(ctx, []string{t.TempDir(), lib}, "")

	require.ErrorIs(t, err, context.Canceled)
}

func TestExtractPythonRoutesSkipsInstalledPackagesNestedInAnImportRoot(t *testing.T) {
	app := t.TempDir()
	lib := t.TempDir()
	vendor := filepath.Join(lib, "vendor")
	writeRecord(t, filepath.Join(vendor, "dep-1.0.dist-info"),
		"dep/__init__.py,sha256=x,0\ndep/routes.py,sha256=x,10\ndep-1.0.dist-info/RECORD,,\n../../bin/dep,sha256=x,5\n")
	writePythonFile(t, filepath.Join(lib, "webapp.py"), `
@app.get("/users/{user_id}")
`)
	writePythonFile(t, filepath.Join(vendor, "dep", "routes.py"), `
@app.get("/dependency/{id}")
`)

	result, err := extractImportRoots(t, app, lib, vendor)

	require.NoError(t, err)
	assert.Equal(t, []string{"/users/{user_id}"}, result.Routes)
}

func TestExtractPythonRoutesScansExplicitRootsSkippedByName(t *testing.T) {
	srv := t.TempDir()
	app := filepath.Join(srv, "lib")
	writeEntryScript(t, app)
	shared := filepath.Join(srv, "shared", "lib")
	writePythonFile(t, filepath.Join(shared, "users.py"), `
@app.get("/users/{user_id}")
`)

	result, err := extractImportRoots(t, app, srv, shared)

	require.NoError(t, err)
	assert.Equal(t, []string{"/users/{user_id}"}, result.Routes)
}

func TestExtractPythonRoutesScansARootInsideTheAppDirThatItsWalkSkips(t *testing.T) {
	app := t.TempDir()
	lib := filepath.Join(app, "lib")
	writeEntryScript(t, app)
	writePythonFile(t, filepath.Join(lib, "webapp.py"), `
@app.get("/users/{user_id}")
`)

	result, err := extractImportRoots(t, app, lib)

	require.NoError(t, err)
	assert.Equal(t, []string{"/users/{user_id}"}, result.Routes)
}

func TestExtractPythonRoutesFailsWhenTheRootCoveringTheAppDirFails(t *testing.T) {
	parent := filepath.Join(t.TempDir(), "missing")

	result, err := extractImportRoots(t, filepath.Join(parent, "entry"), parent)

	require.Error(t, err)
	assert.Nil(t, result)
}

func TestExtractPythonRoutesSkipsInstalledPackages(t *testing.T) {
	app := t.TempDir()
	lib := t.TempDir()
	deps := t.TempDir()
	writeEntryScript(t, app)
	writePythonFile(t, filepath.Join(lib, "webapp.py"), `
@app.get("/items/{item_id}")
`)
	writePythonFile(t, filepath.Join(deps, "django", "contrib", "auth", "urls.py"), `
from django.urls import path

urlpatterns = [
    path("login/", views.LoginView.as_view()),
]
`)
	writeRecord(t, filepath.Join(deps, "Django-5.2.dist-info"),
		"django/__init__.py,sha256=x,0\ndjango/contrib/auth/urls.py,sha256=x,10\n")

	result, err := extractImportRoots(t, app, lib, deps)

	require.NoError(t, err)
	assert.Equal(t, []string{"/items/{item_id}"}, result.Routes)
	assert.Equal(t, PartialRoutes, result.Kind)
}

func TestExtractPythonDjangoRoutesOnImportRootsArePartial(t *testing.T) {
	app := t.TempDir()
	lib := t.TempDir()
	writePythonFile(t, filepath.Join(app, "run.py"), `
import shop.wsgi
`)
	writePythonFile(t, filepath.Join(lib, "shop", "urls.py"), `
from django.urls import path

urlpatterns = [
    path("orders/<int:order_id>/", order_detail),
]
`)

	result, err := extractImportRoots(t, app, lib)

	require.NoError(t, err)
	assert.Equal(t, []string{"/orders/<int:order_id>/"}, result.Routes)
	assert.Equal(t, PartialRoutes, result.Kind)
}

func TestExtractPythonDjangoIncludeFromImportRootInsideAppDir(t *testing.T) {
	app := t.TempDir()
	lib := filepath.Join(app, "lib")
	writePythonFile(t, filepath.Join(lib, "proj", "urls.py"), `
from django.urls import include, path

urlpatterns = [
    path("shop/", include("checkout.urls")),
]
`)
	writePythonFile(t, filepath.Join(lib, "checkout", "urls.py"), `
from django.urls import path

urlpatterns = [
    path("orders/<int:order_id>/", order_detail),
]
`)

	result, err := extractImportRoots(t, app, lib)

	require.NoError(t, err)
	assert.Equal(t, []string{"/shop/orders/<int:order_id>/"}, result.Routes)
	assert.Equal(t, CompleteRoutes, result.Kind)
}

func TestExtractPythonDjangoIncludeAcrossImportRoots(t *testing.T) {
	app := t.TempDir()
	lib := t.TempDir()
	writePythonFile(t, filepath.Join(app, "urls.py"), `
from django.urls import include, path

urlpatterns = [
    path("shop/", include("checkout.urls")),
]
`)
	writePythonFile(t, filepath.Join(lib, "checkout", "urls.py"), `
from django.urls import path

urlpatterns = [
    path("orders/<int:order_id>/", order_detail),
]
`)

	result, err := extractImportRoots(t, app, lib)

	require.NoError(t, err)
	assert.Equal(t, []string{"/shop/orders/<int:order_id>/"}, result.Routes)
}

func importRootModule(t *testing.T, roots []string, files map[string][]djangoRoute, module string) string {
	t.Helper()
	modules, err := importRootDjangoModules(t.Context(), "/", roots, files)
	require.NoError(t, err)
	return modules[module]
}

func TestIndexDjangoModulesEarlierRootShadowsLater(t *testing.T) {
	app := t.TempDir()
	lib := t.TempDir()
	appURLs := filepath.Join(app, "checkout", "urls.py")
	libURLs := filepath.Join(lib, "checkout", "urls.py")
	files := map[string][]djangoRoute{
		appURLs: {{path: "app/"}},
		libURLs: {{path: "lib/"}},
	}

	assert.Equal(t, appURLs, importRootModule(t, []string{app, lib}, files, "checkout.urls"))
	assert.Equal(t, libURLs, importRootModule(t, []string{lib, app}, files, "checkout.urls"))
}

func TestIndexDjangoModulesRegularPackageBeatsEarlierNamespacePortion(t *testing.T) {
	app := t.TempDir()
	lib := t.TempDir()
	appURLs := filepath.Join(app, "checkout", "urls.py")
	libURLs := filepath.Join(lib, "checkout", "urls.py")
	files := map[string][]djangoRoute{
		appURLs: {{path: "app/"}},
		filepath.Join(lib, "checkout", "__init__.py"): nil,
		libURLs: {{path: "lib/"}},
	}

	assert.Equal(t, libURLs, importRootModule(t, []string{app, lib}, files, "checkout.urls"))
}

func TestImportRootDjangoModulesCancellation(t *testing.T) {
	lib := t.TempDir()
	files := map[string][]djangoRoute{filepath.Join(lib, "checkout", "urls.py"): {{path: "lib/"}}}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()

	_, err := importRootDjangoModules(ctx, "/", []string{lib}, files)

	require.ErrorIs(t, err, context.Canceled)
}

func TestExtractPythonDjangoShadowedModuleIsNotARoot(t *testing.T) {
	app := t.TempDir()
	first := t.TempDir()
	second := t.TempDir()
	writeEntryScript(t, app)
	writeDjangoURLs(t, filepath.Join(first, "project", "urls.py"), `path("shop/", include("checkout.urls")),`)
	for dir, route := range map[string]string{first: "first/", second: "second/"} {
		writePythonFile(t, filepath.Join(dir, "checkout", "__init__.py"), "")
		writeDjangoURLs(t, filepath.Join(dir, "checkout", "urls.py"), `path("`+route+`", view),`)
	}

	result, err := extractImportRoots(t, app, first, second)

	require.NoError(t, err)
	assert.Equal(t, []string{"/shop/first/"}, result.Routes)
}

func TestExtractPythonRoutesScansCodeNextToInstalledPackages(t *testing.T) {
	app := t.TempDir()
	lib := t.TempDir()
	writeEntryScript(t, app)
	writePythonFile(t, filepath.Join(lib, "webapp.py"), `
@app.get("/users/{user_id}")
`)
	writeRecord(t, filepath.Join(lib, "flask-3.1.dist-info"),
		"flask/__init__.py,sha256=x,0\nflask/app.py,sha256=x,10\n")
	writePythonFile(t, filepath.Join(lib, "flask", "app.py"), `
@app.get("/dependency/{id}")
`)

	result, err := extractImportRoots(t, app, lib)

	require.NoError(t, err)
	assert.Equal(t, []string{"/users/{user_id}"}, result.Routes)
}

func TestExtractPythonRoutesSharesTheFileLimitWithTheAppDir(t *testing.T) {
	app := t.TempDir()
	first := t.TempDir()
	second := t.TempDir()
	writeEntryScript(t, app)
	for _, name := range []string{"a", "b"} {
		writePythonFile(t, filepath.Join(first, name+".py"), "@app.get(\"/first/"+name+"\")\n")
	}
	writePythonFile(t, filepath.Join(second, "c.py"), `
@app.get("/second")
`)
	dirs := []string{app, first, second}

	result, err := extractPythonProcessRoutes(t.Context(), "/", pythontools.AppDirs{App: app, ImportRoots: dirs}, 3)

	require.NoError(t, err)
	assert.Equal(t, []string{"/first/a", "/first/b"}, result.Routes)
}

func TestExtractPythonRoutesDoesNotScanAppDirFilesTwice(t *testing.T) {
	app := t.TempDir()
	src := filepath.Join(app, "src")
	lib := t.TempDir()
	writeEntryScript(t, app)
	writePythonFile(t, filepath.Join(src, "models.py"), "class User:\n    pass\n")
	writePythonFile(t, filepath.Join(lib, "webapp.py"), `
@app.get("/users/{user_id}")
`)
	dirs := []string{app, src, lib}

	result, err := extractPythonProcessRoutes(t.Context(), "/", pythontools.AppDirs{App: app, ImportRoots: dirs}, 3)

	require.NoError(t, err)
	assert.Equal(t, []string{"/users/{user_id}"}, result.Routes)
}

func TestExtractPythonDjangoIncludeWithoutTheAppDirOnTheImportPath(t *testing.T) {
	app := t.TempDir()
	lib := t.TempDir()
	writeDjangoURLs(t, filepath.Join(app, "project", "urls.py"), `path("shop/", include("checkout.urls")),`)
	writePythonFile(t, filepath.Join(app, "checkout", "__init__.py"), "")
	writePythonFile(t, filepath.Join(app, "checkout", "urls.py"), "")
	writePythonFile(t, filepath.Join(lib, "checkout", "__init__.py"), "")
	writeDjangoURLs(t, filepath.Join(lib, "checkout", "urls.py"), `path("lib/", view),`)

	result, err := extractPythonProcessRoutes(t.Context(), "/", pythontools.AppDirs{App: app, ImportRoots: []string{lib}}, maxPythonFiles)

	require.NoError(t, err)
	assert.Equal(t, []string{"/shop/lib/"}, result.Routes)
}

func TestExtractPythonRoutesKeepsApplicationCodeInASharedNamespace(t *testing.T) {
	app := t.TempDir()
	lib := t.TempDir()
	writeEntryScript(t, app)
	writePythonFile(t, filepath.Join(lib, "acme", "web", "routes.py"), `
@app.get("/users/{user_id}")
`)
	writePythonFile(t, filepath.Join(lib, "acme", "util", "__init__.py"), "")
	writePythonFile(t, filepath.Join(lib, "acme", "util", "routes.py"), `
@app.get("/dependency/{id}")
`)
	writeRecord(t, filepath.Join(lib, "acme_util-1.0.dist-info"),
		"acme/util/__init__.py,sha256=x,0\nacme/util/routes.py,sha256=x,10\n")

	result, err := extractImportRoots(t, app, lib)

	require.NoError(t, err)
	assert.Equal(t, []string{"/users/{user_id}"}, result.Routes)
}

func TestExtractPythonDjangoInstalledPackageShadowsANamespacePortion(t *testing.T) {
	app := t.TempDir()
	src := t.TempDir()
	lib := t.TempDir()
	writeEntryScript(t, app)
	writeDjangoURLs(t, filepath.Join(src, "project", "urls.py"), `path("shop/", include("checkout.urls")),`)
	writeDjangoURLs(t, filepath.Join(src, "checkout", "urls.py"), `path("app/", app_view),`)
	writePythonFile(t, filepath.Join(lib, "checkout", "__init__.py"), "")
	writeDjangoURLs(t, filepath.Join(lib, "checkout", "urls.py"), `path("installed/", installed_view),`)
	writeRecord(t, filepath.Join(lib, "checkout-1.0.dist-info"),
		"checkout/__init__.py,sha256=x,0\ncheckout/urls.py,sha256=x,10\n")

	result, err := extractImportRoots(t, app, src, lib)

	require.NoError(t, err)
	assert.Empty(t, result.Routes)
}

func writeDjangoURLs(t *testing.T, path, patterns string) {
	t.Helper()
	writePythonFile(t, path, `
from django.urls import include, path

urlpatterns = [
    `+patterns+`
]
`)
}

func TestExtractPythonDjangoIncludeFollowsLauncherSearchOrder(t *testing.T) {
	app := t.TempDir()
	lib := t.TempDir()
	writeDjangoURLs(t, filepath.Join(app, "project", "urls.py"), `path("shop/", include("checkout.urls")),`)
	writePythonFile(t, filepath.Join(app, "checkout", "__init__.py"), "")
	writePythonFile(t, filepath.Join(app, "checkout", "urls.py"), "")
	writePythonFile(t, filepath.Join(lib, "checkout", "__init__.py"), "")
	writeDjangoURLs(t, filepath.Join(lib, "checkout", "urls.py"), `path("lib/", view),`)

	result, err := extractPythonProcessRoutes(t.Context(), "/", pythontools.AppDirs{App: app, ImportRoots: []string{lib, app}}, maxPythonFiles)

	require.NoError(t, err)
	assert.Equal(t, []string{"/shop/lib/"}, result.Routes)
}

func TestExtractPythonRoutesScansNestedRootsBeforeExternalOnes(t *testing.T) {
	app := t.TempDir()
	shared := t.TempDir()
	lib := filepath.Join(app, "lib")
	writeEntryScript(t, app)
	writePythonFile(t, filepath.Join(lib, "users.py"), `
@app.get("/lib")
`)
	for _, name := range []string{"a", "b"} {
		writePythonFile(t, filepath.Join(shared, name+".py"), "@app.get(\"/shared/"+name+"\")\n")
	}
	dirs := []string{app, shared, lib}

	result, err := extractPythonProcessRoutes(t.Context(), "/", pythontools.AppDirs{App: app, ImportRoots: dirs}, 3)

	require.NoError(t, err)
	assert.Equal(t, []string{"/lib", "/shared/a"}, result.Routes)
}

func TestExtractPythonRoutesScansThePackagedApplication(t *testing.T) {
	app := t.TempDir()
	lib := t.TempDir()
	target := filepath.Join(lib, "myapp", "__main__.py")
	writePythonFile(t, filepath.Join(lib, "myapp", "__init__.py"), "")
	writePythonFile(t, target, "")
	writePythonFile(t, filepath.Join(lib, "myapp", "routes.py"), `
@app.get("/users/{user_id}")
`)
	writeRecord(t, filepath.Join(lib, "myapp-1.0.dist-info"),
		"myapp/__init__.py,sha256=x,0\nmyapp/__main__.py,sha256=x,0\nmyapp/routes.py,sha256=x,10\n")

	result, err := extractPythonProcessRoutes(t.Context(), "/", pythontools.AppDirs{App: app, ImportRoots: []string{app, lib}, Target: target}, maxPythonFiles)

	require.NoError(t, err)
	assert.Equal(t, []string{"/users/{user_id}"}, result.Routes)
}

func TestExtractPythonDjangoBlockedModuleIsNotARoot(t *testing.T) {
	app := t.TempDir()
	lib := t.TempDir()
	writePythonFile(t, filepath.Join(app, "checkout.py"), "")
	writePythonFile(t, filepath.Join(lib, "checkout", "__init__.py"), "")
	writeDjangoURLs(t, filepath.Join(lib, "checkout", "urls.py"), `path("lib/", view),`)

	result, err := extractImportRoots(t, app, lib)

	require.NoError(t, err)
	assert.Empty(t, result.Routes)
}

func TestExtractPythonDjangoShadowedIncludeDoesNotHideARoot(t *testing.T) {
	app := t.TempDir()
	src := t.TempDir()
	lib := t.TempDir()
	writeEntryScript(t, app)
	writeDjangoURLs(t, filepath.Join(src, "project", "urls.py"), `path("shop/", include("checkout.urls")),`)
	writePythonFile(t, filepath.Join(src, "checkout", "__init__.py"), "")
	writeDjangoURLs(t, filepath.Join(src, "checkout", "urls.py"), `path("src/", view),`)
	writePythonFile(t, filepath.Join(lib, "checkout", "__init__.py"), "")
	writeDjangoURLs(t, filepath.Join(lib, "checkout", "urls.py"), `path("loop/", include("project.urls")),`)

	result, err := extractImportRoots(t, app, src, lib)

	require.NoError(t, err)
	assert.Equal(t, []string{"/shop/src/"}, result.Routes)
}
