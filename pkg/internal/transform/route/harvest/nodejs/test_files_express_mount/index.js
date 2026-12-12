const express = require('express')

const book = express.Router()
book.get('/', (req, res) => res.send('List Books'))
book.get('/:id', (req, res) => res.send('Get Book'))
book.post('/:id/duplicate', (req, res) => res.send('Duplicate'))

const app = express()
app.get('/health', (req, res) => res.send('ok'))
app.use('/book', book)

app.listen(3001)
