'use strict'

const { test } = require('node:test')
const Fastify = require('fastify')
const fastifyCookie = require('@fastify/cookie')
const fastifyCsrf = require('../')

const refused = {
  statusCode: 403,
  code: 'FST_CSRF_CROSS_ORIGIN_REQUEST',
  error: 'Forbidden',
  message: 'Cross-origin request refused'
}

// No cookie or session plugin is registered
async function load (opts, serverOpts) {
  const fastify = Fastify(serverOpts)
  await fastify.register(fastifyCsrf, opts)
  fastify.addHook('onRequest', fastify.crossOriginProtection)
  fastify.route({
    method: ['GET', 'HEAD', 'OPTIONS', 'POST', 'PUT', 'PATCH', 'DELETE'],
    url: '/',
    handler: async () => 'ok'
  })
  return fastify
}

async function check (t, fastify, { method = 'POST', headers, allowed }) {
  const response = await fastify.inject({ method, url: '/', headers: { host: 'example.com', ...headers } })
  if (allowed) {
    t.assert.strictEqual(response.statusCode, 200)
  } else {
    t.assert.strictEqual(response.statusCode, 403)
    t.assert.deepStrictEqual(response.json(), refused)
  }
}

test('Sec-Fetch-Site and Origin', async t => {
  const fastify = await load()
  const cases = [
    { name: 'same-origin', headers: { 'sec-fetch-site': 'same-origin' }, allowed: true },
    { name: 'none', headers: { 'sec-fetch-site': 'none' }, allowed: true },
    { name: 'same-site', headers: { 'sec-fetch-site': 'same-site' }, allowed: false },
    { name: 'cross-site', headers: { 'sec-fetch-site': 'cross-site' }, allowed: false },
    { name: 'unknown value', headers: { 'sec-fetch-site': 'unknown' }, allowed: false },
    { name: 'repeated header', headers: { 'sec-fetch-site': 'same-origin, cross-site' }, allowed: false },
    { name: 'same-origin wins over a different Origin', headers: { 'sec-fetch-site': 'same-origin', origin: 'https://public.example' }, allowed: true },
    { name: 'cross-site wins over a matching Origin', headers: { 'sec-fetch-site': 'cross-site', origin: 'https://example.com' }, allowed: false },
    { name: 'no headers', headers: {}, allowed: true },
    { name: 'matching Origin', headers: { origin: 'https://example.com' }, allowed: true },
    { name: 'matching Origin and port', headers: { host: 'example.com:3000', origin: 'http://example.com:3000' }, allowed: true },
    { name: 'empty Sec-Fetch-Site falls back to Origin', headers: { 'sec-fetch-site': '', origin: 'https://evil.example' }, allowed: false },
    { name: 'other Origin', headers: { origin: 'https://evil.example' }, allowed: false },
    { name: 'other port', headers: { origin: 'https://example.com:8443' }, allowed: false },
    { name: 'subdomain', headers: { origin: 'https://sub.example.com' }, allowed: false },
    { name: 'host as a prefix', headers: { origin: 'https://example.com.evil.example' }, allowed: false },
    { name: 'null Origin', headers: { origin: 'null' }, allowed: false },
    { name: 'null Origin and host', headers: { host: 'null', origin: 'null' }, allowed: false }
  ]

  for (const { name, ...options } of cases) {
    await t.test(name, t => check(t, fastify, options))
  }
})

test('methods', async t => {
  const fastify = await load()
  const headers = { 'sec-fetch-site': 'cross-site', origin: 'https://evil.example' }

  for (const method of ['GET', 'HEAD', 'OPTIONS']) {
    await t.test(`${method} is allowed`, t => check(t, fastify, { method, headers, allowed: true }))
  }
  for (const method of ['POST', 'PUT', 'PATCH', 'DELETE']) {
    await t.test(`${method} is refused`, t => check(t, fastify, { method, headers, allowed: false }))
  }
})

test('trustedOrigins', async t => {
  const fastify = await load({ trustedOrigins: ['https://pay.example.com', 'capacitor://localhost'] })
  const cases = [
    { origin: 'https://pay.example.com', allowed: true },
    { origin: 'capacitor://localhost', allowed: true },
    { origin: 'http://pay.example.com', allowed: false },
    { origin: 'https://pay.example.com:8443', allowed: false },
    { origin: 'https://pay.example.com.evil.example', allowed: false }
  ]

  for (const { origin, allowed } of cases) {
    await t.test(origin, async t => {
      await check(t, fastify, { headers: { origin, 'sec-fetch-site': 'cross-site' }, allowed })
      await check(t, fastify, { headers: { origin }, allowed })
    })
  }

  await t.test('without an Origin header', t =>
    check(t, fastify, { headers: { 'sec-fetch-site': 'cross-site' }, allowed: false }))
})

test('trustedOrigins validation', async t => {
  const invalid = [
    'https://example.com',
    [42],
    ['example.com'],
    ['null'],
    ['*'],
    ['file://'],
    ['https://example.com/'],
    ['https://example.com/path'],
    ['https://example.com:443'],
    ['https://user@example.com'],
    ['https://EXAMPLE.com']
  ]

  for (const trustedOrigins of invalid) {
    await t.test(JSON.stringify(trustedOrigins), async t => {
      await t.assert.rejects(load({ trustedOrigins }), {
        message: "trustedOrigins should be an array of origins, such as 'https://example.com'"
      })
    })
  }
})

test('x-forwarded-host is only used with trustProxy', async t => {
  const headers = { host: 'internal', 'x-forwarded-host': 'example.com', origin: 'https://example.com' }

  await check(t, await load(), { headers, allowed: false })
  await check(t, await load({}, { trustProxy: true }), { headers, allowed: true })
})

test('logLevel', async t => {
  const lines = []
  const logger = { level: 'info', stream: { write: line => lines.push(JSON.parse(line)) } }
  const fastify = await load({ logLevel: 'info' }, { logger })
  await check(t, fastify, { headers: { 'sec-fetch-site': 'cross-site' }, allowed: false })

  const line = lines.find(({ msg }) => msg === 'Cross-origin request refused')
  t.assert.strictEqual(line.level, 30)
})

test('can be combined with csrfProtection', async t => {
  const fastify = Fastify()
  await fastify.register(fastifyCookie)
  await fastify.register(fastifyCsrf)
  fastify.get('/', async (_req, reply) => reply.generateCsrf())
  fastify.post('/', {
    onRequest: [fastify.crossOriginProtection, fastify.csrfProtection]
  }, async () => 'ok')

  const generated = await fastify.inject('/')
  const cookies = { _csrf: generated.cookies[0].value }
  const post = async headers => {
    const response = await fastify.inject({ method: 'POST', url: '/', cookies, headers })
    return response.statusCode === 200 ? 'ok' : response.json().code
  }

  t.assert.strictEqual(await post({ 'csrf-token': generated.body, 'sec-fetch-site': 'same-origin' }), 'ok')
  t.assert.strictEqual(await post({ 'csrf-token': generated.body, 'sec-fetch-site': 'cross-site' }), 'FST_CSRF_CROSS_ORIGIN_REQUEST')
  t.assert.strictEqual(await post({ 'sec-fetch-site': 'same-origin' }), 'FST_CSRF_INVALID_TOKEN')
})
