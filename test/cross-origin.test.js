'use strict'

// The first part mirrors Go's own tests, with the same names, so that the two are easy to compare:
// https://github.com/golang/go/blob/go1.25.0/src/net/http/csrf_test.go
// Not mirrored: adding bypasses while requests are in flight, as options are fixed once the plugin is registered, and
// how Go matches and redirects paths.

const { test } = require('node:test')
const http = require('node:http')
const net = require('node:net')
const Fastify = require('fastify')
const fastifyCookie = require('@fastify/cookie')
const fastifyCsrf = require('../')

const OK = 200
const FORBIDDEN = 403
const fromSecFetchSite = 'Cross-origin request detected from Sec-Fetch-Site header'
const fromOrigin = 'Cross-origin request detected, and/or browser is out of date: Sec-Fetch-Site is missing, and Origin does not match Host'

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

function toHeaders (secFetchSite, origin, host = 'example.com') {
  return {
    host,
    ...(secFetchSite && { 'sec-fetch-site': secFetchSite }),
    ...(origin && { origin })
  }
}

test('TestCrossOriginProtectionSecFetchSite', async t => {
  const fastify = await load()
  const tests = [
    ['same-origin allowed', 'POST', 'same-origin', '', OK],
    ['none allowed', 'POST', 'none', '', OK],
    ['cross-site blocked', 'POST', 'cross-site', '', FORBIDDEN],
    ['same-site blocked', 'POST', 'same-site', '', FORBIDDEN],

    ['no header with no origin', 'POST', '', '', OK],
    ['no header with matching origin', 'POST', '', 'https://example.com', OK],
    ['no header with mismatched origin', 'POST', '', 'https://attacker.example', FORBIDDEN],
    ['no header with null origin', 'POST', '', 'null', FORBIDDEN],

    ['GET allowed', 'GET', 'cross-site', '', OK],
    ['HEAD allowed', 'HEAD', 'cross-site', '', OK],
    ['OPTIONS allowed', 'OPTIONS', 'cross-site', '', OK],
    ['PUT blocked', 'PUT', 'cross-site', '', FORBIDDEN]
  ]

  for (const [name, method, secFetchSite, origin, expected] of tests) {
    await t.test(name, async t => {
      const response = await fastify.inject({ method, url: '/', headers: toHeaders(secFetchSite, origin) })
      t.assert.strictEqual(response.statusCode, expected)
      if (expected === FORBIDDEN) {
        t.assert.deepStrictEqual(response.json(), {
          statusCode: 403,
          code: 'FST_CSRF_CROSS_ORIGIN_REQUEST',
          error: 'Forbidden',
          message: secFetchSite ? fromSecFetchSite : fromOrigin
        })
      }
    })
  }
})

test('TestCrossOriginProtectionTrustedOriginBypass', async t => {
  const fastify = await load({ trustedOrigins: ['https://trusted.example'] })
  const tests = [
    ['trusted origin without sec-fetch-site', 'https://trusted.example', '', OK],
    ['trusted origin with cross-site', 'https://trusted.example', 'cross-site', OK],
    ['untrusted origin without sec-fetch-site', 'https://attacker.example', '', FORBIDDEN],
    ['untrusted origin with cross-site', 'https://attacker.example', 'cross-site', FORBIDDEN]
  ]

  for (const [name, origin, secFetchSite, expected] of tests) {
    await t.test(name, async t => {
      const response = await fastify.inject({ method: 'POST', url: '/', headers: toHeaders(secFetchSite, origin) })
      t.assert.strictEqual(response.statusCode, expected)
    })
  }
})

// Go lists the paths to skip. In Fastify those are the routes that do not get the hook.
test('TestCrossOriginProtectionPatternBypass', async t => {
  const fastify = Fastify()
  await fastify.register(fastifyCsrf)
  fastify.register(async bypass => {
    bypass.post('/bypass/', async () => 'ok')
    bypass.post('/only/:foo', async () => 'ok')
  })
  fastify.register(async api => {
    api.addHook('onRequest', api.crossOriginProtection)
    api.post('/api/', async () => 'ok')
    api.put('/bypass/', async () => 'ok')
  })
  const tests = [
    ['bypass path without sec-fetch-site', 'POST', '/bypass/', '', OK],
    ['bypass path with cross-site', 'POST', '/bypass/', 'cross-site', OK],
    ['non-bypass path without sec-fetch-site', 'POST', '/api/', '', FORBIDDEN],
    ['non-bypass path with cross-site', 'POST', '/api/', 'cross-site', FORBIDDEN],
    ['wildcard bypass', 'POST', '/only/123', '', OK],
    ['method-specific miss (PUT)', 'PUT', '/bypass/', '', FORBIDDEN]
  ]

  for (const [name, method, url, secFetchSite, expected] of tests) {
    await t.test(name, async t => {
      const response = await fastify.inject({ method, url, headers: toHeaders(secFetchSite, 'https://attacker.example') })
      t.assert.strictEqual(response.statusCode, expected)
    })
  }
})

// Go has its own deny handler. In Fastify that is the error handler.
test('TestCrossOriginProtectionSetDenyHandler', async t => {
  const fastify = Fastify()
  await fastify.register(fastifyCsrf)
  fastify.setErrorHandler((error, _req, reply) => {
    t.assert.strictEqual(error.code, 'FST_CSRF_CROSS_ORIGIN_REQUEST')
    return reply.code(418).send('custom error')
  })
  fastify.addHook('onRequest', fastify.crossOriginProtection)
  fastify.all('/', async () => 'ok')

  const refused = await fastify.inject({ method: 'POST', url: '/', headers: toHeaders('cross-site') })
  t.assert.strictEqual(refused.statusCode, 418)
  t.assert.strictEqual(refused.body, 'custom error')

  const allowed = await fastify.inject({ method: 'GET', url: '/', headers: toHeaders() })
  t.assert.strictEqual(allowed.statusCode, OK)
})

test('TestCrossOriginProtectionAddTrustedOriginErrors', async t => {
  const tests = [
    ['valid origin', 'https://example.com', false],
    ['valid origin with port', 'https://example.com:8080', false],
    ['http origin', 'http://example.com', false],
    ['missing scheme', 'example.com', true],
    ['missing host', 'https://', true],
    ['with empty userinfo', 'https://@example.com', true],
    ['with nonempty userinfo', 'https://foo:bar@example.com', true],
    ['trailing slash', 'https://example.com/', true],
    ['with path', 'https://example.com/path', true],
    ['with query', 'https://example.com?query=value', true],
    ['with fragment', 'https://example.com#fragment', true],
    ['invalid url', 'https://ex ample.com', true],
    ['empty string', '', true],
    ['null', 'null', true]
  ]

  for (const [name, origin, wantErr] of tests) {
    await t.test(name, t => checkOption(t, [origin], wantErr))
  }
})

test('TestCrossOriginProtectionServer', async t => {
  const fastify = await load({ trustedOrigins: ['https://trusted.example'] })
  t.after(() => fastify.close())
  const url = await fastify.listen({ host: '127.0.0.1', port: 0 })
  const tests = [
    ['cross-site', 'https://attacker.example', 'cross-site', FORBIDDEN],
    ['same-origin', '', 'same-origin', OK],
    ['origin matches host', url, '', OK],
    ['trusted origin', 'https://trusted.example', '', OK],
    ['untrusted origin', 'https://attacker.example', '', FORBIDDEN]
  ]

  for (const [name, origin, secFetchSite, expected] of tests) {
    await t.test(name, async t => {
      const { host, ...headers } = toHeaders(secFetchSite, origin)
      const statusCode = await new Promise((resolve, reject) => {
        http.request(url, { method: 'POST', headers }, response => {
          response.resume()
          resolve(response.statusCode)
        }).on('error', reject).end()
      })
      t.assert.strictEqual(statusCode, expected)
    })
  }
})

// From here on: what Go does not test, or what is specific to this plugin

async function checkOption (t, trustedOrigins, wantErr) {
  if (wantErr) {
    await t.assert.rejects(load({ trustedOrigins }), {
      message: "trustedOrigins should be an array of origins, such as 'https://example.com'"
    })
  } else {
    await t.assert.doesNotReject(load({ trustedOrigins }))
  }
}

test('more headers', async t => {
  const fastify = await load({ trustedOrigins: ['https://trusted.example'] })
  const tests = [
    ['unknown sec-fetch-site', 'unknown', '', 'example.com', FORBIDDEN],
    ['repeated sec-fetch-site', 'same-origin, cross-site', '', 'example.com', FORBIDDEN],
    ['same-origin wins over a different origin', 'same-origin', 'https://public.example', 'example.com', OK],
    ['cross-site wins over a matching origin', 'cross-site', 'https://example.com', 'example.com', FORBIDDEN],
    ['matching port', '', 'http://example.com:3000', 'example.com:3000', OK],
    ['other port', '', 'https://example.com:8443', 'example.com', FORBIDDEN],
    ['other scheme is not detected', '', 'http://example.com', 'example.com', OK],
    ['subdomain', '', 'https://sub.example.com', 'example.com', FORBIDDEN],
    ['host as a prefix', '', 'https://example.com.attacker.example', 'example.com', FORBIDDEN],
    ['null origin and host', '', 'null', 'null', FORBIDDEN],
    ['trusted origin with another scheme', 'cross-site', 'http://trusted.example', 'example.com', FORBIDDEN]
  ]

  for (const [name, secFetchSite, origin, host, expected] of tests) {
    await t.test(name, async t => {
      const response = await fastify.inject({ method: 'POST', url: '/', headers: toHeaders(secFetchSite, origin, host) })
      t.assert.strictEqual(response.statusCode, expected)
    })
  }
})

// HTTP/1.0 allows this. It is written by hand, because inject() and http.request() always add a Host header.
test('no host in the origin and the request', async t => {
  const fastify = await load()
  t.after(() => fastify.close())
  await fastify.listen({ host: '127.0.0.1', port: 0 })

  const answer = await new Promise((resolve, reject) => {
    const socket = net.connect(fastify.server.address().port, '127.0.0.1')
    let text = ''
    socket.setEncoding('utf8')
    socket.on('data', chunk => { text += chunk })
    socket.on('end', () => resolve(text))
    socket.on('error', reject)
    socket.write('POST / HTTP/1.0\r\nOrigin: https://\r\nContent-Length: 0\r\n\r\n')
  })
  t.assert.match(answer, /^HTTP\/1\.1 403 /)
})

// Go accepts the ones with a default port or capitals, but a browser never sends them, so they would never match
test('more trustedOrigins', async t => {
  const tests = [
    ['app scheme', ['capacitor://localhost'], false],
    ['not an array', 'https://example.com', true],
    ['not a string', [42], true],
    ['wildcard', ['*'], true],
    ['no host', ['file://'], true],
    ['default port', ['https://example.com:443'], true],
    ['capitals', ['https://EXAMPLE.com'], true]
  ]

  for (const [name, trustedOrigins, wantErr] of tests) {
    await t.test(name, t => checkOption(t, trustedOrigins, wantErr))
  }
})

test('x-forwarded-host is only used with trustProxy', async t => {
  const headers = { ...toHeaders('', 'https://example.com', 'internal'), 'x-forwarded-host': 'example.com' }
  const post = async fastify => (await fastify.inject({ method: 'POST', url: '/', headers })).statusCode

  t.assert.strictEqual(await post(await load()), FORBIDDEN)
  t.assert.strictEqual(await post(await load({}, { trustProxy: true })), OK)
})

test('logLevel', async t => {
  const lines = []
  const logger = { level: 'info', stream: { write: line => lines.push(JSON.parse(line)) } }
  const fastify = await load({ logLevel: 'info' }, { logger })
  await fastify.inject({ method: 'POST', url: '/', headers: toHeaders('cross-site') })

  t.assert.strictEqual(lines.find(({ msg }) => msg === fromSecFetchSite).level, 30)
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
    return response.statusCode === OK ? 'ok' : response.json().code
  }

  t.assert.strictEqual(await post({ 'csrf-token': generated.body, 'sec-fetch-site': 'same-origin' }), 'ok')
  t.assert.strictEqual(await post({ 'csrf-token': generated.body, 'sec-fetch-site': 'cross-site' }), 'FST_CSRF_CROSS_ORIGIN_REQUEST')
  t.assert.strictEqual(await post({ 'sec-fetch-site': 'same-origin' }), 'FST_CSRF_INVALID_TOKEN')
})
