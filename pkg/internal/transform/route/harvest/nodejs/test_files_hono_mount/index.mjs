import { Hono } from 'hono'
import { serve } from '@hono/node-server'

const book = new Hono()
book.get('/', (c) => c.text('List Books'))
book.get('/:id', (c) => c.text('Get Book'))
book.post('/:id/duplicate', (c) => c.text('Duplicate'))

const app = new Hono()
app.get('/health', (c) => c.text('ok'))
app.route('/book', book)

serve({ fetch: app.fetch, port: 3001 })
