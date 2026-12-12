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
)

func writeJSApp(t *testing.T, files map[string]string) string {
	t.Helper()

	dir := t.TempDir()
	for name, source := range files {
		path := filepath.Join(dir, name)
		require.NoError(t, os.MkdirAll(filepath.Dir(path), 0o755))
		require.NoError(t, os.WriteFile(path, []byte(source), 0o644))
	}

	return dir
}

func harvestJSApp(t *testing.T, files map[string]string) []string {
	t.Helper()

	extractor := NewRouteExtractor()
	require.NoError(t, extractor.ScanDirectory(t.Context(), writeJSApp(t, files)))

	routes, err := extractor.GetHarvestedRoutes(t.Context())
	require.NoError(t, err)

	return routes
}

func TestMountsAcrossFiles(t *testing.T) {
	bookRoutes := []string{"/health", "/book", "/book/:id", "/book/:id/duplicate"}

	tests := []struct {
		name   string
		files  map[string]string
		routes []string
	}{
		{
			name: "hono default import",
			files: map[string]string{
				"index.mjs": `
import { Hono } from 'hono'
import book from './routes/book.mjs'
const app = new Hono()
app.get('/health', (c) => c.text('ok'))
app.route('/book', book)
`,
				"routes/book.mjs": `
import { Hono } from 'hono'
const book = new Hono()
book.get('/', (c) => c.text('List Books'))
book.get('/:id', (c) => c.text('Get Book'))
book.post('/:id/duplicate', (c) => c.text('Duplicate'))
export default book
`,
			},
			routes: bookRoutes,
		},
		{
			name: "express inline require",
			files: map[string]string{
				"index.js": `
const app = express()
app.get('/health', handler)
app.use('/book', require('./routes/book'))
`,
				"routes/book.js": `
const router = express.Router()
router.get('/', handler)
router.get('/:id', handler)
router.post('/:id/duplicate', handler)
module.exports = router
`,
			},
			routes: bookRoutes,
		},
		{
			name: "express destructured require",
			files: map[string]string{
				"index.js": `
const { bookRouter } = require('./book')
app.get('/health', handler)
app.use('/book', bookRouter)
`,
				"book.js": `
const bookRouter = express.Router()
bookRouter.get('/', handler)
bookRouter.get('/:id', handler)
bookRouter.post('/:id/duplicate', handler)
module.exports = { bookRouter }
`,
			},
			routes: bookRoutes,
		},
		{
			name: "named import over several lines with an alias",
			files: map[string]string{
				"index.ts": `
import {
  bookRouter as books,
  unrelated,
} from './book'
app.get('/health', handler)
app.use('/book', books)
`,
				"book.ts": `
export const bookRouter = new Hono()
bookRouter.get('/', handler)
bookRouter.get('/:id', handler)
bookRouter.post('/:id/duplicate', handler)
`,
			},
			routes: bookRoutes,
		},
		{
			name: "typescript import with a js extension",
			files: map[string]string{
				"index.ts": `
import book from './book.js'
app.get('/health', handler)
app.route('/book', book)
`,
				"book.ts": `
const book = new Hono()
book.get('/', handler)
book.get('/:id', handler)
book.post('/:id/duplicate', handler)
export default book
`,
			},
			routes: bookRoutes,
		},
		{
			name: "directory index",
			files: map[string]string{
				"index.js": `
const book = require('./book')
app.get('/health', handler)
app.use('/book', book)
`,
				"book/index.js": `
const router = express.Router()
router.get('/', handler)
router.get('/:id', handler)
router.post('/:id/duplicate', handler)
module.exports = router
`,
			},
			routes: bookRoutes,
		},
		{
			name: "mounts nested across files",
			files: map[string]string{
				"index.js": `
import v1 from './v1'
app.use('/api', v1)
`,
				"v1.js": `
const v1 = Router()
v1.use('/book', require('./book'))
export default v1
`,
				"book.js": `
const router = Router()
router.get('/:id', handler)
module.exports = router
`,
			},
			routes: []string{"/api/book/:id"},
		},
		{
			name: "prefix held by a constant of the file",
			files: map[string]string{
				"index.js": `
const API = '/api'
app.use(API, require('./book'))
`,
				"book.js": `
const router = Router()
router.get('/:id', handler)
module.exports = router
`,
			},
			routes: []string{"/api/:id"},
		},
		{
			// the first argument is not a path, and not a router that would
			// mount at the root
			name: "middleware call before the router drops it",
			files: map[string]string{
				"index.js": `
app.use(express.json(), require('./book'))
`,
				"book.js": `
const router = Router()
router.get('/:id', handler)
module.exports = router
`,
			},
			routes: []string{},
		},
		{
			name: "app created by calling the required package",
			files: map[string]string{
				"index.js": `
const app = require('express')()
const book = require('./book')
app.use('/book', book)
`,
				"book.js": `
const router = Router()
router.get('/:id', handler)
module.exports = router
`,
			},
			routes: []string{"/book/:id"},
		},
		{
			name: "router exported through an alias of its route chain",
			files: map[string]string{
				"index.js": `
import book from './book'
app.use('/book', book)
`,
				"book.js": `
const router = Router()
const routes = router.get('/:id', handler)
export default routes
`,
			},
			routes: []string{"/book/:id"},
		},
		{
			name: "router in an array of callbacks",
			files: map[string]string{
				"index.js": `
const book = require('./book')
app.use('/book', [auth, book])
`,
				"book.js": `
const router = Router()
router.get('/:id', handler)
module.exports = router
`,
			},
			routes: []string{"/book/:id"},
		},
		{
			// Hono shares the routes of a router with its basePath aliases
			name: "base path alias mounted on another router",
			files: map[string]string{
				"index.ts": `
const app = new Hono()
const base = new Hono()
const v1 = base.basePath('/v1')
v1.get('/book/:id', handler)
app.route('/api', v1)
`,
			},
			routes: []string{"/api/v1/book/:id"},
		},
		{
			name: "mount chained after a route",
			files: map[string]string{
				"index.js": `
const book = require('./book')
app.get('/health', handler).use('/book', book)
`,
				"book.js": `
const router = Router()
router.get('/:id', handler)
module.exports = router
`,
			},
			routes: []string{"/health", "/book/:id"},
		},
		{
			name: "hono route chained after a route",
			files: map[string]string{
				"index.ts": `
const app = new Hono()
const book = new Hono()
book.get('/:id', handler)
app.get('/health', handler).route('/book', book)
`,
			},
			routes: []string{"/health", "/book/:id"},
		},
		{
			name: "router in nested arrays of callbacks",
			files: map[string]string{
				"index.js": `
const book = require('./book')
app.use('/book', [[auth, [book]]])
`,
				"book.js": `
const router = Router()
router.get('/:id', handler)
module.exports = router
`,
			},
			routes: []string{"/book/:id"},
		},
		{
			name: "array of callbacks mounted at the root",
			files: map[string]string{
				"index.js": `
const book = require('./book')
app.use([auth, book])
`,
				"book.js": `
const router = Router()
router.get('/book/:id', handler)
module.exports = router
`,
			},
			routes: []string{"/book/:id"},
		},
		{
			name: "empty path mounts at the root",
			files: map[string]string{
				"index.js": `
const book = require('./book')
app.use('', book)
`,
				"book.js": `
const router = Router()
router.get('/book/:id', handler)
module.exports = router
`,
			},
			routes: []string{"/book/:id"},
		},
		{
			name: "empty path held by a constant",
			files: map[string]string{
				"index.js": `
const ROOT = ''
const book = require('./book')
app.use(ROOT, book)
`,
				"book.js": `
const router = Router()
router.get('/book/:id', handler)
module.exports = router
`,
			},
			routes: []string{"/book/:id"},
		},
		{
			name: "base path held by a constant",
			files: map[string]string{
				"index.ts": `
const API = '/api'
const app = new Hono().basePath(API)
app.get('/book/:id', handler)
`,
			},
			routes: []string{"/api/book/:id"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.ElementsMatch(t, tt.routes, harvestJSApp(t, tt.files))
		})
	}
}

// A router mounted under a prefix that cannot be resolved has no better route
// than the unmatched one: any template would be wrong.
func TestUnresolvedMountsDropTheRoutes(t *testing.T) {
	router := "const router = Router()\nrouter.get('/:id', handler)\nmodule.exports = router\n"

	tests := []struct {
		name  string
		index string
		book  string
	}{
		{
			name:  "template literal prefix",
			index: "app.use(`${base}/book`, require('./book'))",
			book:  router,
		},
		{
			name:  "concatenated prefix",
			index: "app.use('/api' + version, require('./book'))",
			book:  router,
		},
		{
			name:  "prefix imported from another module",
			index: "const { API } = require('./config')\napp.use(API, require('./book'))",
			book:  router,
		},
		{
			// a path variable and a middleware cannot be told apart
			name:  "identifier that is not a constant of the file",
			index: "app.use(auth, require('./book'))",
			book:  router,
		},
		{
			name:  "prefix read from a member",
			index: "app.use(config.prefix, require('./book'))",
			book:  router,
		},
		{
			name:  "regular expression prefix",
			index: "app.use(/^\\/v[0-9]+/, require('./book'))",
			book:  router,
		},
		{
			name:  "hono route with a variable path",
			index: "app.route(path, require('./book'))",
			book:  router,
		},
		{
			name:  "export that is not a variable",
			index: "app.use('/book', require('./book'))",
			book:  "const router = Router()\nrouter.get('/:id', handler)\nmodule.exports = buildRouter(router)\n",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			routes := harvestJSApp(t, map[string]string{
				"index.js": "app.get('/health', handler)\n" + tt.index + "\n",
				"book.js":  tt.book,
			})

			assert.Equal(t, []string{"/health"}, routes)
		})
	}
}

func TestMountsOfModulesThatAreNotScanned(t *testing.T) {
	routes := harvestJSApp(t, map[string]string{
		"index.js": `
const { router } = require('some-package')
const local = require('./missing')
app.use('/package', router)
app.use('/missing', local)
app.get('/health', handler)
`,
		"orphan.js": "orphan.get('/:id', handler)\n",
	})

	assert.ElementsMatch(t, []string{"/health", "/:id"}, routes)
}

// A test that mounts the app under a prefix of its own does not change where
// the app is served
func TestMountsInTestFilesAreIgnored(t *testing.T) {
	app := "const app = express()\napp.get('/health', h)\nmodule.exports = app\napp.listen(3000)\n"
	mount := "const app = require('../index')\nconst server = express()\nserver.use('/prefix', app)\n"

	for _, test := range []string{"test/app.js", "tests/app.js", "__tests__/app.js", "spec/app.js", "src/app.test.js", "src/app.spec.ts"} {
		t.Run(test, func(t *testing.T) {
			routes := harvestJSApp(t, map[string]string{"index.js": app, test: mount})
			assert.Equal(t, []string{"/health"}, routes)
		})
	}
}

// A walk that meets a mount cycle is not memoized, but must still visit each
// router once rather than every path to it
func TestMountCycleThroughDiamond(t *testing.T) {
	var source strings.Builder
	for i := range 25 {
		fmt.Fprintf(&source, "r%d.route('/a', r%d)\nr%d.route('/b', r%d)\n", i, i+1, i, i+1)
	}
	source.WriteString("r25.get('/leaf', h)\nr25.route('/back', r0)\napp.get('/health', h)\n")

	extractor := NewRouteExtractor()
	require.NoError(t, extractor.ScanDirectory(t.Context(), writeJSApp(t, oneFile("index.ts", source.String()))))

	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	routes, err := extractor.GetHarvestedRoutes(ctx)
	require.NoError(t, err)
	assert.Equal(t, []string{"/health"}, routes)
}

// Mounts that spend the whole work budget must not drop the routes of a
// router that is not mounted, in a file scanned after them
func TestUnmountedRouterOutlivesTheWorkBudget(t *testing.T) {
	var ring strings.Builder
	ring.WriteString("r0.route('/a', r1)\nr1.route('/b', r0)\n")
	for i := range maxMountPrefixWork {
		fmt.Fprintf(&ring, "r1.get('/k%d', h)\n", i)
	}

	routes := harvestJSApp(t, map[string]string{
		"a_ring.ts": ring.String(),
		"z_app.ts":  "app.get('/health', h)\n",
	})
	assert.Equal(t, []string{"/health"}, routes)
}

// A walk cut by a cycle is repeated for each route of the router, so the
// mounts it follows must spend the budget, not only the routers it visits
func TestMountEdgesSpendTheWorkBudget(t *testing.T) {
	const mounts = 5000
	source := strings.Repeat("r.route('/a', r)\n", mounts) + "r.get('/leaf', h)\n"

	extractor := NewRouteExtractor()
	require.NoError(t, extractor.ScanDirectory(t.Context(), writeJSApp(t, oneFile("index.ts", source))))

	g := extractor.newMountGraph()
	for _, r := range extractor.routes {
		g.mountedRoutes(t.Context(), r, r.Path)
	}
	assert.GreaterOrEqual(t, g.work, mounts)
}

func TestCodeAfterBlockComment(t *testing.T) {
	routes := harvestJSApp(t, oneFile("index.js", `/*
 * app.get('/old', handler)
 */ app.get('/health', handler)
/* inline */ app.get('/users', handler)
`))
	assert.ElementsMatch(t, []string{"/health", "/users"}, routes)
}

// A mount quoted in a comment or a string is not made, and a regular
// expression is not read as a comment
func TestMountsInTextAreIgnored(t *testing.T) {
	app := "const app = express()\napp.get('/health', h)\n"
	books := "const books = express.Router()\nbooks.get('/:id', h)\n"

	for name, test := range map[string]struct {
		source string
		want   []string
	}{
		"inline block comment":       {app + "const ignored = 1 /* server.use('/test', app) */\n", []string{"/health"}},
		"block comment after code":   {app + "const ignored = 1 /*\n  server.use('/test', app)\n*/\n", []string{"/health"}},
		"comment opened by /*/":      {app + "const ignored = 1 /*/\n  server.use('/test', app)\n*/\n", []string{"/health"}},
		"multi-line template":        {app + "const doc = `\n  server.use('/test', app)\n`\n", []string{"/health"}},
		"mount after a template":     {app + books + "const doc = `\n  text\n`; app.use('/books', books)\n", []string{"/health", "/books/:id"}},
		"mount after a regex":        {app + books + "const trailing = /\\/*$/\napp.use('/books', books)\n", []string{"/health", "/books/:id"}},
		"mount after a division":     {app + books + "const half = (a + b) / 2 /* note */\napp.use('/books', books)\n", []string{"/health", "/books/:id"}},
		"single-line template mount": {app + books + "app.use(`/books`, books)\n", []string{"/health", "/books/:id"}},
	} {
		t.Run(name, func(t *testing.T) {
			assert.ElementsMatch(t, test.want, harvestJSApp(t, oneFile("index.js", test.source)))
		})
	}
}

// Inside a function, a parameter holds whatever router the function is called
// with, not the router of the file declared under the same name
func TestMountOfShadowingParameter(t *testing.T) {
	router := "const app = express()\nconst router = express.Router()\nrouter.get('/health', h)\nconst other = express.Router()\nother.get('/x', h)\n"

	for name, setup := range map[string]string{
		"function":       "function setup(router) {\n  app.use('/other', router)\n}\n",
		"arrow function": "const setup = (router) => {\n  app.use('/other', router)\n}\n",
		"typed method":   "class Routes {\n  setup(router: Router): void {\n    app.use('/other', router)\n  }\n}\n",
		"destructured":   "const setup = ({ router }) => {\n  app.use('/other', router)\n}\n",
	} {
		t.Run(name, func(t *testing.T) {
			routes := harvestJSApp(t, oneFile("index.ts", router+setup+"setup(other)\n"))
			assert.NotContains(t, routes, "/other/health")
		})
	}
}

func TestMountPrefixBytesAreBounded(t *testing.T) {
	prefix := "/" + strings.Repeat("x", 1024)
	var source strings.Builder
	for i := range 256 {
		fmt.Fprintf(&source, "r%d.route('%s', r%d)\n", i, prefix, i+1)
	}
	source.WriteString("r256.get('/leaf', h)\n")

	extractor := NewRouteExtractor()
	require.NoError(t, extractor.ScanDirectory(t.Context(), writeJSApp(t, oneFile("index.ts", source.String()))))

	g := extractor.newMountGraph()
	for _, r := range extractor.routes {
		g.mountedRoutes(t.Context(), r, r.Path)
	}
	assert.LessOrEqual(t, g.bytes, maxMountPrefixBytes)
}
