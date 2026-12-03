// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package harvest

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type mountPrefixCase struct {
	name     string
	files    map[string]string
	expected []string
}

func runMountPrefixCases(t *testing.T, cases []mountPrefixCase) {
	t.Helper()
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			result, err := extractJSRoutes(t.Context(), writeJSApp(t, tc.files))
			require.NoError(t, err)
			assert.Equal(t, tc.expected, slices.Sorted(slices.Values(result.Routes)))
		})
	}
}

func oneFile(name, source string) map[string]string {
	return map[string]string{name: source}
}

func TestMountPrefixTicketReproduction(t *testing.T) {
	expected := []string{"/book", "/book/:id", "/book/:id/duplicate", "/health"}
	runMountPrefixCases(t, []mountPrefixCase{
		{
			name: "hono",
			files: oneFile("index.mjs", `import { Hono } from 'hono'
import { serve } from '@hono/node-server'
const book = new Hono()
book.get('/', (c) => c.text('List Books'))
book.get('/:id', (c) => c.text('Get Book'))
book.post('/:id/duplicate', (c) => c.text('Duplicate'))
const app = new Hono()
app.get('/health', (c) => c.text('ok'))
app.route('/book', book)
serve({ fetch: app.fetch, port: 3001 })
`),
			expected: expected,
		},
		{
			name: "express",
			files: oneFile("index.mjs", `import express from 'express'
const book = express.Router()
book.get('/', (req, res) => res.send('List Books'))
book.get('/:id', (req, res) => res.send('Get Book'))
book.post('/:id/duplicate', (req, res) => res.send('Duplicate'))
const app = express()
app.get('/health', (req, res) => res.send('ok'))
app.use('/book', book)
app.listen(3001)
`),
			expected: expected,
		},
	})
}

func TestMountPrefixSameFileApps(t *testing.T) {
	runMountPrefixCases(t, []mountPrefixCase{
		{
			name: "hono",
			files: oneFile("index.ts", `import { Hono } from 'hono'
import { createFactory } from 'hono/factory'
import { logger } from 'hono/logger'
import { auth } from './auth'

const factory = createFactory()

const authors = new Hono()
authors.get('/', (c) => c.json('list authors'))
authors.post('/', (c) => c.json('create an author', 201))
authors.get('/:id', (c) => c.json('get author'))

const books = new Hono()
  .get('/', (c) => c.json('list books'))
  .post('/', (c) => c.json('create a book', 201))
  .get('/:id', (c) => {
    const id = c.req.param('id')
    return c.json(id)
  })
  .post(
    '/:id/duplicate',
    (c) => c.json('duplicated', 201),
  )

const orders = factory
	.createApp()
	.get('/', (c) => c.json([]))
	.get('/:id/file', (c) => c.body(null))

const adminUsers = new Hono().basePath('/users')
adminUsers.get('/', (c) => c.json([]))
adminUsers.get('/:id', (c) => c.json({}))

const products = new Hono().get(
	'/',
	(c) => c.json([]),
)
const carts = new Hono()
	.get('/', (c) => c.json([]))
	.get('/:id', (c) => c.json({}))
const cartItems = new Hono()
	.get(
		'/:id/items',
		(c) => c.json([]),
	)
const shop = new Hono()
	.route('/products', products)
	.route('/carts', carts)
	.route('/carts', cartItems)

const api = new Hono()
const v1 = api.basePath('/v1')
v1.get('/status', (c) => c.text('ok'))
api.route('/shop', shop)

const app = new Hono()
app.use('*', logger())
app.use('/books/*', auth)
app.get('/health', (c) => c.text('ok'))
app.route('/authors', authors)
app.route('/writers', authors)
app.route('/books', books)
app.route('/orders', orders)
app.route('/admin', adminUsers)
app.route('/api', api)

export default app
`),
			expected: []string{
				"/admin/users",
				"/admin/users/:id",
				"/api/shop/carts",
				"/api/shop/carts/:id",
				"/api/shop/carts/:id/items",
				"/api/shop/products",
				"/api/v1/status",
				"/authors",
				"/authors/:id",
				"/books",
				"/books/:id",
				"/books/:id/duplicate",
				"/health",
				"/orders",
				"/orders/:id/file",
				"/writers",
				"/writers/:id",
			},
		},
		{
			// conservative: flat is mounted after a middleware call and hidden
			// under a variable prefix, so /flat and /secret are dropped
			name: "express",
			files: oneFile("app.js", `const express = require('express')
const helmet = require('helmet')

const app = express()
const birds = express.Router()
const users = express.Router()
const admin = express.Router()
const api = express.Router()
const v1 = express.Router()
const legacy = express.Router()
const flat = express.Router()
const hidden = express.Router()
const PREFIX = process.env.PREFIX

function requireAuth(req, res, next) {
  next()
}

const timeLog = (req, res, next) => {
  console.log('Time: ', Date.now())
  next()
}
birds.use(timeLog)
birds.get('/', (req, res) => {
  res.send('Birds home page')
})
birds.get('/about', (req, res) => {
  res.send('About birds')
})

users.get('/:id', (req, res) => {
  res.json({ id: req.params.id })
})
admin.get('/dashboard', (req, res) => res.send('dashboard'))
v1.get('/items/:id', (req, res) => res.json({}))
api.use('/v1', v1)

app.use(express.json())
app.use(express.static('public'))

app.get('/health', (req, res) => {
  res.send('ok')
})

app
  .route('/book')
  .get((req, res) => res.send('Get a random book'))
  .post((req, res) => res.send('Add a book'))

legacy.get('/legacy/ping', (req, res) => res.send('pong'))
flat.get('/flat', (req, res) => res.send('flat'))
hidden.get('/secret', (req, res) => res.send('secret'))

app.use('/birds', birds)
app.use(['/users', '/people'], users)
app.use('/admin', requireAuth, admin)
app.use('/api', api)
app.use(legacy)
app.use(helmet(), flat)
app.use(PREFIX, hidden)

app.listen(3000)
`),
			expected: []string{
				"/admin/dashboard",
				"/api/v1/items/:id",
				"/birds",
				"/birds/about",
				"/book",
				"/health",
				"/legacy/ping",
				"/people/:id",
				"/users/:id",
			},
		},
	})
}

func TestMountPrefixShapes(t *testing.T) {
	runMountPrefixCases(t, []mountPrefixCase{
		{
			name:     "basePath on a new instance",
			files:    oneFile("index.ts", "const api = new Hono().basePath('/api')\napi.get('/book', h)\n"),
			expected: []string{"/api/book"},
		},
		{
			name:     "basePath on the line after the instance",
			files:    oneFile("index.ts", "export const api = new Hono()\n  .basePath('/api')\n  .get('/book', h)\n"),
			expected: []string{"/api/book"},
		},
		{
			name: "basePath grouping without changing base",
			files: oneFile("index.ts", `const book = new Hono()
book.get('/book', h)
const user = new Hono().basePath('/user')
user.get('/', h)
user.post('/', h)
const app = new Hono()
app.route('/', book)
app.route('/', user)
`),
			expected: []string{"/book", "/user"},
		},
		{
			name: "chained mounts on one line",
			files: oneFile("index.ts", `const authors = new Hono().get('/', h)
const books = new Hono().get('/:id', h)
const app = new Hono()
const routes = app.route('/authors', authors).route('/books', books)
`),
			expected: []string{"/authors", "/books/:id"},
		},
		{
			name:     "route on a new router declared on the same line",
			files:    oneFile("index.ts", "const books = new Hono().get('/:id', h)\nexport const app = new Hono().route('/books', books)\n"),
			expected: []string{"/books/:id"},
		},
		{
			name:     "receiver on the line before the route",
			files:    oneFile("index.ts", "const book = new Hono()\nbook\n  .get('/:id', h)\nconst app = new Hono()\napp.route('/book', book)\n"),
			expected: []string{"/book/:id"},
		},
		{
			name:     "commented mount",
			files:    oneFile("index.ts", "const book = new Hono()\nbook.get('/:id', h)\nconst app = new Hono()\n// app.route('/wrong', book)\napp.route('/book', book)\n"),
			expected: []string{"/book/:id"},
		},
		{
			name:     "hono use is a middleware",
			files:    oneFile("index.ts", "const app = new Hono()\napp.use('/admin/*', auth)\napp.get('/admin/stats', h)\n"),
			expected: []string{"/admin/stats"},
		},
		{
			name:     "non-literal hono prefix",
			files:    oneFile("index.ts", "const book = new Hono()\nbook.get('/:id', h)\nconst app = new Hono()\napp.get('/health', h)\napp.route(BOOK_PREFIX, book)\n"),
			expected: []string{"/health"},
		},
		{
			name:     "concatenated prefix",
			files:    oneFile("app.js", "const book = express.Router()\nbook.get('/:id', h)\nconst app = express()\napp.get('/health', h)\napp.use(base + '/book', book)\n"),
			expected: []string{"/health"},
		},
		{
			name: "non-literal basePath",
			files: oneFile("index.ts", "const api = new Hono().basePath(`/${version}`)\napi.get('/book', h)\n"+
				"const app = new Hono()\napp.get('/health', h)\n"),
			expected: []string{"/health"},
		},
		{
			// conservative: the mount may or may not pass a path first, so api is dropped
			name:     "use with a middleware variable first",
			files:    oneFile("app.ts", "import { authenticate } from './auth'\nconst app = express()\nconst api = express.Router()\napi.get('/items', h)\napp.get('/health', h)\napp.use(authenticate, api)\n"),
			expected: []string{"/health"},
		},
		{
			name:     "use with several routers",
			files:    oneFile("app.js", "const books = express.Router()\nbooks.get('/:id', h)\nconst users = express.Router()\nusers.get('/me', h)\nconst app = express()\napp.use('/api', books, users)\n"),
			expected: []string{"/api/:id", "/api/me"},
		},
		{
			name:     "use with a router only",
			files:    oneFile("app.js", "const book = express.Router()\nbook.get('/:id', h)\nconst v1 = express.Router()\nv1.use(book)\nconst app = express()\napp.use('/v1', v1)\n"),
			expected: []string{"/v1/:id"},
		},
		{
			name: "declaration after a block comment with an open parenthesis",
			files: oneFile("index.ts", `/**
 * Mounts the API (see books.ts
 */
export const app = new Hono()
  .get(
    '/health',
    (c) => c.text('ok'),
  )
  .route('/books', books)
/**
 * Books (see the RPC guide
 */
const books = new Hono().get(
  '/:id',
  (c) => c.json('get book'),
)
`),
			expected: []string{"/books/:id", "/health"},
		},
		{
			name: "router declared inside a handler body",
			files: oneFile("index.ts", `export const app = new Hono()
  .get('/a', (c) => {
    const sub = c.req.query('x')
    return c.json(sub)
  })
  .route('/books', books)
const books = new Hono().get('/:id', h)
`),
			expected: []string{"/a", "/books/:id"},
		},
		{
			name: "mount cycle",
			files: oneFile("index.ts", `const a = new Hono()
const b = new Hono()
a.get('/x', h)
b.get('/y', h)
a.route('/b', b)
b.route('/a', a)
const app = new Hono()
app.route('/a', a)
`),
			expected: []string{"/a/b/y", "/a/x"},
		},
	})
}

func TestMountPrefixMultiLineCalls(t *testing.T) {
	runMountPrefixCases(t, []mountPrefixCase{
		{
			name:     "express use broken by prettier",
			files:    oneFile("index.ts", "const app = express()\nconst router = express.Router()\nrouter.get('/items/:id', h)\napp.use(\n  \"/api/v1\",\n  authenticate,\n  router,\n);\n"),
			expected: []string{"/api/v1/items/:id"},
		},
		{
			name:     "express use on two lines",
			files:    oneFile("app.js", "const book = express.Router()\nbook.get('/:id', h)\nconst app = express()\napp.use('/book',\n  book)\n"),
			expected: []string{"/book/:id"},
		},
		{
			name:     "hono route broken by prettier",
			files:    oneFile("index.ts", "const orders = new Hono()\norders.get('/:id/file', h)\nconst app = new Hono()\napp.route(\n  \"/orders\",\n  orders,\n)\n"),
			expected: []string{"/orders/:id/file"},
		},
		{
			name: "chained route spanning lines",
			files: oneFile("index.ts", `const orders = new Hono().get('/:id/file', h)
const books = new Hono().get('/:id', h)
export const app = new Hono()
  .get('/health', h)
  .route(
    '/orders',
    orders,
  )
  .route('/books', books)
`),
			expected: []string{"/books/:id", "/health", "/orders/:id/file"},
		},
		{
			name: "parenthesis left open in a template literal",
			files: oneFile("index.ts", "const help = `\n  see (below\n`\n"+
				"const books = new Hono().get('/:id', h)\nexport const app = new Hono()\n  .route('/books', books)\n"),
			expected: []string{"/books/:id"},
		},
		{
			name:     "call left open in a comment",
			files:    oneFile("index.ts", "/**\n * Mount routers with router.use(\n */\nrouter.get('/a', h)\nrouter.get('/b', h)\nrouter.get('/c', h)\n"),
			expected: []string{"/a", "/b", "/c"},
		},
	})
}

// Each router here gets its real template or no route: never a wrong one.
func TestMountPrefixCallsOnAnotherObject(t *testing.T) {
	const books = "const books = new Hono()\nbooks.get('/:id', h)\n"
	const expressBooks = "const books = express.Router()\nbooks.get('/:id', h)\nconst app = express()\napp.get('/health', h)\n"
	runMountPrefixCases(t, []mountPrefixCase{
		{
			name:     "route after basePath",
			files:    oneFile("index.ts", books+"const app = new Hono()\napp.get('/health', h)\napp.basePath('/api').route('/books', books)\n"),
			expected: []string{"/health"},
		},
		{
			name:     "route on a new router in the argument",
			files:    oneFile("index.ts", books+"const app = new Hono()\n  .get('/health', h)\n  .route('/api', new Hono().route('/books', books))\n"),
			expected: []string{"/health"},
		},
		{
			name:     "use on a new router in the argument",
			files:    oneFile("index.ts", expressBooks+"app.use('/api', express.Router().use('/books', books))\n"),
			expected: []string{"/health"},
		},
		{
			// conservative: Hono shares the router across basePath, so the
			// routes before and after it cannot be told apart
			name:     "basePath after a route on one line",
			files:    oneFile("index.ts", "const app = new Hono().get('/health', h).basePath('/api').get('/books', h)\n"),
			expected: nil,
		},
		{
			// conservative: same as above
			name:     "basePath after a route on its own line",
			files:    oneFile("index.ts", "const app = new Hono()\n  .get('/health', h)\n  .basePath('/api')\n  .get('/books', h)\n"),
			expected: nil,
		},
		{
			name:     "route on the line after basePath",
			files:    oneFile("index.ts", books+"const app = new Hono()\napp.get('/health', h)\napp.basePath('/api')\n  .route('/books', books)\n"),
			expected: []string{"/health"},
		},
		{
			name:     "route after basePath on its own line",
			files:    oneFile("index.ts", books+"const app = new Hono()\napp.get('/health', h)\napp\n  .basePath('/api')\n  .route('/books', books)\n"),
			expected: []string{"/health"},
		},
		{
			name:     "basePath after constructor arguments",
			files:    oneFile("index.ts", books+"const app = new Hono(\n  opts\n).basePath('/api')\napp.get('/health', h)\napp.route('/books', books)\n"),
			expected: nil,
		},
		{
			name:     "route on a new router in an argument broken over lines",
			files:    oneFile("index.ts", books+"const app = new Hono()\napp.get('/health', h)\napp.route(\n  '/api',\n  new Hono()\n    .route('/books', books),\n)\n"),
			expected: []string{"/health"},
		},
		{
			name:     "route on a new router continued on the next line",
			files:    oneFile("index.ts", books+"const app = new Hono()\napp.get('/health', h)\napp.route('/api', new Hono()\n  .route('/books', books))\n"),
			expected: []string{"/health"},
		},
		{
			name:     "use on a new router in an argument broken over lines",
			files:    oneFile("index.ts", expressBooks+"app.use(\n  '/api',\n  express\n    .Router()\n    .use('/books', books),\n)\n"),
			expected: []string{"/health"},
		},
		{
			name:     "route on a new router in an argument of a chain",
			files:    oneFile("index.ts", books+"export const app = new Hono()\n  .get('/health', h)\n  .route(\n    '/api',\n    new Hono()\n      .route('/books', books),\n  )\n"),
			expected: []string{"/health"},
		},
		{
			name:     "route on a new router in an argument of another call",
			files:    oneFile("index.ts", books+"export const app = new Hono()\n  .get('/health', h)\n  .get('/x', wrap(\n    new Hono()\n      .route('/books', books)))\n"),
			expected: []string{"/health", "/x"},
		},
		{
			// /x belongs to no named router and is kept as declared
			name:     "route of a new router continued on the next line",
			files:    oneFile("index.ts", "const app = new Hono()\napp.route('/api', new Hono()\n  .get('/x', h))\nconst main = new Hono()\nmain.route('/v1', app)\n"),
			expected: []string{"/x"},
		},
	})
}

func TestMountPrefixCommentsStringsAndScopes(t *testing.T) {
	const books = "const books = express.Router()\nbooks.get('/:id', h)\nconst app = express()\n"
	runMountPrefixCases(t, []mountPrefixCase{
		{
			name:     "trailing comment",
			files:    oneFile("app.js", books+"app.use('/v2', books) // was app.use('/v1', books)\n"),
			expected: []string{"/v2/:id"},
		},
		{
			name:     "line comment in a call",
			files:    oneFile("app.js", books+"app.use(function (req, res, next) {\n  // old: app.use('/v1', books)\n  next()\n})\napp.use('/v2', books)\n"),
			expected: []string{"/v2/:id"},
		},
		{
			name:     "block comment in a call",
			files:    oneFile("app.js", books+"app.use(function (req, res, next) {\n  /* app.use('/v1', books) */\n  next()\n})\napp.use('/v2', books)\n"),
			expected: []string{"/v2/:id"},
		},
		{
			name:     "mount in a string",
			files:    oneFile("app.js", books+"console.log(\"usage: app.use('/x', books)\")\napp.use('/v2', books)\n"),
			expected: []string{"/v2/:id"},
		},
		{
			name: "block comment mounting the app",
			files: map[string]string{
				"app.js": `const express = require('express')
const users = require('./users')

/**
 * Mount this app in another server:
 * server.use('/test', app)
 */
const app = express()
app.get('/health', h)
app.use('/users', users)
module.exports = app
`,
				"users.js": "const router = express.Router()\nrouter.get('/:id', h)\nmodule.exports = router\n",
			},
			expected: []string{"/health", "/users/:id"},
		},
		{
			// conservative: the prefix variable is reassigned before the mount
			name:     "reassigned prefix",
			files:    oneFile("app.js", books+"let prefix = '/v1'\nprefix = '/v2'\napp.use(prefix, books)\n"),
			expected: nil,
		},
		{
			// conservative: two routers share a name, so neither gets a route
			name: "name declared in two scopes, mounted",
			files: oneFile("app.js", `const app = express()
app.get('/health', h)
function a(app) {
  const router = express.Router()
  router.get('/a', h)
  app.use('/one', router)
}
function b(app) {
  const router = express.Router()
  router.get('/b', h)
  app.use('/two', router)
}
`),
			expected: []string{"/health"},
		},
		{
			// conservative: same as above
			name: "name declared in two scopes, mounted, on one line",
			files: oneFile("app.js", `const app = express()
app.get('/health', h)
function a(app) { const router = express.Router(); router.get('/a', h); app.use('/one', router) }
function b(app) { const router = express.Router(); router.get('/b', h); app.use('/two', router) }
`),
			expected: []string{"/health"},
		},
		{
			name:     "name declared in two scopes, never mounted",
			files:    oneFile("app.js", "function a() {\n  const router = express.Router()\n  router.get('/a', h)\n}\nfunction b() {\n  const router = express.Router()\n  router.get('/b', h)\n}\n"),
			expected: []string{"/a", "/b"},
		},
		{
			// conservative: the base path may belong to one router only
			name:     "name declared in two scopes, one with a base path",
			files:    oneFile("index.ts", "function a() {\n  const api = new Hono().basePath('/api')\n  api.get('/a', h)\n}\nfunction b() {\n  const api = new Hono()\n  api.get('/b', h)\n}\n"),
			expected: nil,
		},
		{
			name:     "renamed import does not bind the exported name",
			files:    oneFile("app.js", "import { router as authRouter } from './auth'\nconst router = express.Router()\nrouter.get('/items', h)\nconst app = express()\napp.use('/api', router)\napp.use('/auth', authRouter)\n"),
			expected: []string{"/api/items"},
		},
	})
}

func TestMountPrefixAcrossFiles(t *testing.T) {
	const mountsAmbiguousBooks = "const app = new Hono()\napp.route('/books', books)\nfunction legacy() {\n  const books = new Hono()\n  books.get('/old', h)\n}\n"
	const exportedBooks = "export const books = new Hono().get('/:id', h)\n"
	runMountPrefixCases(t, []mountPrefixCase{
		{
			name: "hono app",
			files: map[string]string{
				"admin/index.ts": "import { Hono } from 'hono'\n\nexport const users = new Hono().basePath('/users')\n\nusers.get('/', (c) => c.json([]))\nusers.get('/:id', (c) => c.json({}))\n",
				"api.ts": `import { Hono } from 'hono'
import { shopApp } from './shop.ts'

export const api = new Hono()

const v1 = api.basePath('/v1')
v1.get('/status', (c) => c.text('ok'))

api.route('/shop', shopApp)
`,
				"auth.ts":    "import { createMiddleware } from 'hono/factory'\n\nexport const auth = createMiddleware(async (c, next) => {\n  await next()\n})\n",
				"authors.ts": "import { Hono } from 'hono'\n\nconst app = new Hono()\n\napp.get('/', (c) => c.json('list authors'))\napp.post('/', (c) => c.json('create an author', 201))\napp.get('/:id', (c) => c.json(`get ${c.req.param('id')}`))\n\nexport default app\n",
				"books.ts": `import { Hono } from 'hono'

export const books = new Hono()
  .get('/', (c) => c.json('list books'))
  .post('/', (c) => c.json('create a book', 201))
  .get('/:id', (c) => {
    const id = c.req.param('id')
    return c.json(id)
  })
  .post(
    '/:id/duplicate',
    (c) => c.json('duplicated', 201),
  )
`,
				"cart-items.ts": "import { Hono } from 'hono'\n\nexport const cartItemRoutes = new Hono()\n\t.get(\n\t\t'/:id/items',\n\t\t(c) => c.json([]),\n\t)\n",
				"carts.ts":      "import { Hono } from 'hono'\n\nexport const cartRoutes = new Hono()\n\t.get('/', (c) => c.json([]))\n\t.get('/:id', (c) => c.json({}))\n",
				"index.ts": `import { Hono } from 'hono'
import { logger } from 'hono/logger'
import authors from './authors'
import { books } from './books.js'
import { routes as orderRoutes } from './orders.ts'
import { users as adminUsers } from './admin'
import { api } from './api'
import { auth } from './auth'

const app = new Hono()

app.use('*', logger())
app.use('/books/*', auth)

app.get('/health', (c) => c.text('ok'))

app.route('/authors', authors)
app.route('/writers', authors)
app.route('/books', books)
app.route('/orders', orderRoutes)
app.route('/admin', adminUsers)
app.route('/api', api)

export default app
`,
				"orders.ts":   "import { createFactory } from 'hono/factory'\n\nconst factory = createFactory()\n\nexport const routes = factory\n\t.createApp()\n\t.get('/', (c) => c.json([]))\n\t.get('/:id/file', (c) => c.body(null))\n",
				"products.ts": "import { Hono } from 'hono'\n\nexport const productRoutes = new Hono().get(\n\t'/',\n\t(c) => c.json([]),\n)\n",
				"shop.ts": `import { Hono } from 'hono'
import { productRoutes } from './products.js'
import { cartRoutes } from './carts.js'
import { cartItemRoutes } from './cart-items.js'

export const shopApp = new Hono()
	.route('/products', productRoutes)
	.route('/carts', cartRoutes)
	.route('/carts', cartItemRoutes)
`,
			},
			expected: []string{
				"/admin/users",
				"/admin/users/:id",
				"/api/shop/carts",
				"/api/shop/carts/:id",
				"/api/shop/carts/:id/items",
				"/api/shop/products",
				"/api/v1/status",
				"/authors",
				"/authors/:id",
				"/books",
				"/books/:id",
				"/books/:id/duplicate",
				"/health",
				"/orders",
				"/orders/:id/file",
				"/writers",
				"/writers/:id",
			},
		},
		{
			// conservative: /flat (after a middleware call) and /secret (variable
			// prefix) are dropped
			name: "express app",
			files: map[string]string{
				"api.js": "const express = require('express')\nconst v1 = require('./v1')\n\nconst router = express.Router()\n\nrouter.use('/v1', v1)\n\nmodule.exports = router\n",
				"app.js": `const express = require('express')
const helmet = require('helmet')
const birds = require('./birds')
const users = require('./routes/users')
const admin = require('./routes/admin')
const api = require('./api')

const app = express()
const legacy = express.Router()
const flat = express.Router()
const hidden = express.Router()
const PREFIX = process.env.PREFIX

function requireAuth(req, res, next) {
  next()
}

app.use(express.json())
app.use(express.static('public'))

app.get('/health', (req, res) => {
  res.send('ok')
})

app
  .route('/book')
  .get((req, res) => res.send('Get a random book'))
  .post((req, res) => res.send('Add a book'))

legacy.get('/legacy/ping', (req, res) => res.send('pong'))
flat.get('/flat', (req, res) => res.send('flat'))
hidden.get('/secret', (req, res) => res.send('secret'))

app.use('/birds', birds)
app.use(['/users', '/people'], users)
app.use('/admin', requireAuth, admin)
app.use('/api', api)
app.use('/inline', require('./inline'))
app.use(legacy)
app.use(helmet(), flat)
app.use(PREFIX, hidden)

app.listen(3000)
`,
				"birds.js": `const express = require('express')
const router = express.Router()

// middleware that is specific to this router
const timeLog = (req, res, next) => {
  console.log('Time: ', Date.now())
  next()
}
router.use(timeLog)

// define the home page route
router.get('/', (req, res) => {
  res.send('Birds home page')
})
// define the about route
router.get('/about', (req, res) => {
  res.send('About birds')
})

module.exports = router
`,
				"inline.js":       "const express = require('express')\n\nconst router = express.Router()\n\nrouter.get('/ping', (req, res) => res.send('pong'))\n\nmodule.exports = router\n",
				"routes/admin.js": "const express = require('express')\n\nconst router = express.Router()\n\nrouter.get('/dashboard', (req, res) => {\n  res.send('dashboard')\n})\n\nmodule.exports = router\n",
				"routes/users.js": "const { Router } = require('express')\n\nconst router = Router()\n\nrouter.get('/:id', (req, res) => {\n  res.json({ id: req.params.id })\n})\n\nmodule.exports = router\n",
				"v1.js":           "const express = require('express')\n\nconst router = express.Router()\n\nrouter.get('/items/:id', (req, res) => {\n  res.json({ id: req.params.id })\n})\n\nmodule.exports = router\n",
			},
			expected: []string{
				"/admin/dashboard",
				"/api/v1/items/:id",
				"/birds",
				"/birds/about",
				"/book",
				"/health",
				"/inline/ping",
				"/legacy/ping",
				"/people/:id",
				"/users/:id",
			},
		},
		{
			name: "default export expression",
			files: map[string]string{
				"index.ts": "import books from './books'\nconst app = new Hono()\napp.route('/books', books)\n",
				"books.ts": "export default new Hono()\n  .get('/:id', h)\n",
			},
			expected: []string{"/books/:id"},
		},
		{
			name: "multi-line named import",
			files: map[string]string{
				"index.ts": "import {\n\tbooks,\n\ttype BookType,\n} from './books.ts'\nconst app = new Hono()\napp.route('/books', books)\n",
				"books.ts": "const bookRoutes = new Hono().get('/:id', h)\nexport { bookRoutes as books }\n",
			},
			expected: []string{"/books/:id"},
		},
		{
			name: "default export re-exported by another module",
			files: map[string]string{
				"index.js":  "import books from './routes'\nconst app = express()\napp.use('/books', books)\n",
				"routes.js": "import books from './books'\nexport default books\n",
				"books.js":  "const router = express.Router()\nrouter.get('/:id', h)\nexport default router\n",
			},
			expected: []string{"/books/:id"},
		},
		{
			// conservative: the alias is not resolved, so books keeps its routes as declared
			name: "child imported through a path alias",
			files: map[string]string{
				"index.ts": "import { books } from '@/books'\nconst app = new Hono()\napp.route('/books', books)\n",
				"books.ts": exportedBooks,
			},
			expected: []string{"/:id"},
		},
		{
			name: "require member is not the default export",
			files: map[string]string{
				"app.js": `const auth = require('./auth').requireLogin
const authRouter = require('./auth') // login routes
const api = express.Router()
api.get('/items', h)
const app = express()
app.use('/auth', authRouter)
app.use('/api', auth, api)
`,
				"auth.js": `const router = express.Router()
router.get('/login', h)
function requireLogin(req, res, next) { next() }
module.exports = router
module.exports.requireLogin = requireLogin
`,
			},
			expected: []string{"/api/items", "/auth/login"},
		},
		{
			name: "require inside an exported function",
			files: map[string]string{
				"index.js": "module.exports = function (app) {\n  const books = require('./books')\n  app.use('/books', books)\n}\n",
				"books.js": "const r = express.Router()\nr.get('/:id', h)\nmodule.exports = r\n",
			},
			expected: []string{"/books/:id"},
		},
		{
			name: "chain on an alias",
			files: map[string]string{
				"index.ts": "import posts from './posts'\nconst main = new Hono()\nmain.route('/api', posts)\n",
				"posts.ts": "const app = new Hono()\nconst route = app\n  .get('/posts', h)\nexport default app\n",
			},
			expected: []string{"/api/posts"},
		},
		{
			name: "chain on an alias after basePath",
			files: map[string]string{
				"index.ts": "import posts from './posts'\nconst main = new Hono()\nmain.route('/api', posts)\n",
				"posts.ts": "const app = new Hono()\nconst route = app\n  .basePath('/v1')\n  .get('/posts', h)\nexport default app\n",
			},
			expected: []string{"/api/v1/posts"},
		},
		{
			// conservative: the mount names an ambiguous books, so the local one
			// gets no route and the imported one keeps its route as declared
			name:     "imported name declared again, named import",
			files:    map[string]string{"index.ts": "import { books } from './books'\n" + mountsAmbiguousBooks, "books.ts": exportedBooks},
			expected: []string{"/:id"},
		},
		{
			name:     "imported name declared again, default import",
			files:    map[string]string{"index.ts": "import books from './books'\n" + mountsAmbiguousBooks, "books.ts": exportedBooks},
			expected: []string{"/:id"},
		},
		{
			name:     "imported name declared again, renamed import",
			files:    map[string]string{"index.ts": "import { bookRoutes as books } from './books'\n" + mountsAmbiguousBooks, "books.ts": exportedBooks},
			expected: []string{"/:id"},
		},
		{
			name:     "imported name declared again, multi-line import list",
			files:    map[string]string{"index.ts": "import {\n  type Book,\n  books,\n} from './books'\n" + mountsAmbiguousBooks, "books.ts": exportedBooks},
			expected: []string{"/:id"},
		},
	})
}

// Untrusted sources must not make the harvest run unbounded. The deadline is
// generous because CI runs the tests with -race.
func TestMountPrefixBoundedWork(t *testing.T) {
	var slashless strings.Builder
	for i := range 20000 {
		fmt.Fprintf(&slashless, "r.get('k%d', h)\n", i)
	}
	for i := range 1000 {
		fmt.Fprintf(&slashless, "app.use('/p%d', r)\n", i)
	}

	var cycle strings.Builder
	cycle.WriteString("import { x } from './b'\nexport { x }\napp.use('/api', x)\n")
	for i := range 10000 {
		fmt.Fprintf(&cycle, "x.get('/k%d', h)\n", i)
	}

	var diamond strings.Builder
	for i := range 25 {
		fmt.Fprintf(&diamond, "r%d.route('/a', r%d)\nr%d.route('/b', r%d)\n", i, i+1, i, i+1)
	}
	diamond.WriteString("r25.get('/leaf', h)\n")

	for _, tc := range []struct {
		name  string
		files map[string]string
	}{
		{"unclosed use calls", oneFile("server.js", strings.Repeat(strings.Repeat("a.use(", 10000)+"\n", 10)+"app.get('/users', h)\n")},
		{"slashless routes", oneFile("index.js", slashless.String())},
		{"import cycle", map[string]string{"a.js": cycle.String(), "b.js": "import { x } from './a'\nexport { x }\n"}},
		// last: an implementation that ignores the deadline keeps running after the failure
		{"diamond of mounts", oneFile("index.ts", diamond.String())},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := writeJSApp(t, tc.files)
			ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
			defer cancel()
			done := make(chan error, 1)
			go func() {
				_, err := extractJSRoutes(ctx, dir)
				done <- err
			}()
			select {
			case err := <-done:
				require.NoError(t, err, "harvest did not finish within 10 s")
			case <-time.After(15 * time.Second):
				t.Fatal("harvest ignored its deadline")
			}
		})
	}
}
