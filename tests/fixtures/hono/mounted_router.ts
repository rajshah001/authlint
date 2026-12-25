import { bearerAuth } from 'hono/bearer-auth'
import { Hono } from 'hono'
import { logger } from 'hono/logger'

const app = new Hono()
const api = new Hono()
const v1 = new Hono()

const requireAuth = async (c, next) => {
  if (!c.get('user')) return c.text('Unauthorized', 401)
  await next()
}

api.use('/users/*', bearerAuth({ token: process.env.API_TOKEN }))
api.get('/users/:id', (c) => c.json(db.user.findUnique({ where: { id: c.req.param('id') } })))
api.post('/orders', (c) => c.json(db.order.create({ data: c.req.json() })))

v1.use(requireAuth)
v1.delete('/users/:id', (c) => c.json(db.user.delete({ where: { id: c.req.param('id') } })))

app.use('/api/*', logger())
app.route('/api', api)
app.route('/v1', v1)

export default app
