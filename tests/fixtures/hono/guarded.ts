import { basicAuth as guardAccount } from 'hono/basic-auth'
import { Hono } from 'hono'
import { jwt } from 'hono/jwt'
import { logger } from 'hono/logger'

const app = new Hono()

app.use('/api/*', logger(), jwt({ secret: process.env.JWT_SECRET }))
app.use('/account', guardAccount())
app.use('/shop/*', logger())

app.post('/api/users', async (c) => {
  const body = await c.req.json()
  return c.json(await db.user.create({ data: body }), 201)
})
app.on(['PUT', 'PATCH'], '/api/users/:id', async (c) => {
  const body = await c.req.json()
  return c.json(await db.user.update({ where: { id: c.req.param('id') }, data: body }))
})
app.get('/account', (c) => c.json(db.user.findMany()))
app.get('/account/orders', (c) => c.json(db.order.findMany()))
app.post('/shop/orders', createOrder)

export default app
