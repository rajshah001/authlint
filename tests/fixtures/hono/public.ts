import { Hono } from 'hono'

const app = new Hono()
  .get('/health', (c) => c.text('ok'))
  .get('/api/users/:id', async (c) => {
    const user = await db.user.findUnique({ where: { id: c.req.param('id') } })
    return c.json(user)
  })
  .post('/api/users', async (c) => {
    const body = await c.req.json()
    return c.json(await db.user.create({ data: body }), 201)
  })
  .put('/api/users/:id', updateUser)
  .patch('/api/users/:id', patchUser)
  .all('/api/projects', (c) => c.text('projects'))

export default app
