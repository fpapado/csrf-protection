'use strict'

const assert = require('node:assert')
const fp = require('fastify-plugin')
const CSRF = require('@fastify/csrf')
const createError = require('@fastify/error')

const MissingCSRFSecretError = createError('FST_CSRF_MISSING_SECRET', 'Missing csrf secret', 403)
const InvalidCSRFTokenError = createError('FST_CSRF_INVALID_TOKEN', 'Invalid csrf token', 403)
const CrossOriginRequestError = createError('FST_CSRF_CROSS_ORIGIN_REQUEST', '%s', 403)

const defaultOptions = {
  cookieKey: '_csrf',
  cookieOpts: { path: '/', sameSite: true, httpOnly: true },
  sessionKey: '_csrf',
  getToken: getTokenDefault,
  getUserInfo: getUserInfoDefault,
  sessionPlugin: '@fastify/cookie',
  logLevel: 'warn',
  trustedOrigins: []
}

async function fastifyCsrfProtection (fastify, opts) {
  const {
    cookieKey,
    cookieOpts,
    sessionKey,
    getToken,
    getUserInfo,
    sessionPlugin,
    logLevel,
    trustedOrigins
  } = Object.assign({}, defaultOptions, opts)

  const csrfOpts = opts?.csrfOpts ? opts.csrfOpts : {}

  assert(typeof cookieKey === 'string', 'cookieKey should be a string')
  assert(typeof sessionKey === 'string', 'sessionKey should be a string')
  assert(typeof getToken === 'function', 'getToken should be a function')
  assert(typeof getUserInfo === 'function', 'getUserInfo should be a function')
  assert(typeof cookieOpts === 'object', 'cookieOpts should be a object')
  assert(typeof logLevel === 'string', 'logLevel should be a string')
  assert(
    Array.isArray(trustedOrigins) && trustedOrigins.every(isOrigin),
    "trustedOrigins should be an array of origins, such as 'https://example.com'"
  )
  assert(
    ['@fastify/cookie', '@fastify/session', '@fastify/secure-session'].includes(sessionPlugin),
    "sessionPlugin should be one of the following: '@fastify/cookie', '@fastify/session', '@fastify/secure-session'"
  )

  if (opts.getUserInfo) {
    csrfOpts.userInfo = true
  }

  if (sessionPlugin === '@fastify/cookie' && csrfOpts.userInfo) {
    assert(csrfOpts.hmacKey, 'csrfOpts.hmacKey is required')
  }

  const tokens = new CSRF(csrfOpts)

  const isCookieSigned = cookieOpts?.signed

  if (sessionPlugin === '@fastify/secure-session') {
    fastify.decorateReply('generateCsrf', generateCsrfSecureSession)
  } else if (sessionPlugin === '@fastify/session') {
    fastify.decorateReply('generateCsrf', generateCsrfSession)
  } else {
    fastify.decorateReply('generateCsrf', generateCsrfCookie)
  }

  fastify.decorate('csrfProtection', csrfProtection)

  const trusted = new Set(trustedOrigins)
  fastify.decorate('crossOriginProtection', crossOriginProtection)

  let getSecret

  if (sessionPlugin === '@fastify/secure-session') {
    getSecret = function getSecret (req, _reply) { return req.session.get(sessionKey) }
  } else if (sessionPlugin === '@fastify/session') {
    getSecret = function getSecret (req, _reply) { return req.session[sessionKey] }
  } else {
    getSecret = function getSecret (req, reply) {
      return isCookieSigned
        ? reply.unsignCookie(req.cookies[cookieKey] || '').value
        : req.cookies[cookieKey]
    }
  }

  function generateCsrfCookie (opts) {
    let secret = isCookieSigned
      ? this.unsignCookie(this.request.cookies[cookieKey] || '').value
      : this.request.cookies[cookieKey]
    const userInfo = opts ? opts.userInfo : undefined
    if (!secret) {
      secret = tokens.secretSync()
      this.setCookie(cookieKey, secret, Object.assign({}, cookieOpts, opts))
    }
    return tokens.create(secret, userInfo)
  }

  function generateCsrfSecureSession (opts) {
    let secret = this.request.session.get(sessionKey)
    if (!secret) {
      secret = tokens.secretSync()
      this.request.session.set(sessionKey, secret)
    }
    const userInfo = opts ? opts.userInfo : undefined
    if (opts) {
      this.request.session.options(opts)
    }
    return tokens.create(secret, userInfo)
  }

  function generateCsrfSession (opts) {
    let secret = this.request.session[sessionKey]
    const userInfo = opts ? opts.userInfo : undefined
    if (!secret) {
      secret = tokens.secretSync()
      this.request.session[sessionKey] = secret
    }
    return tokens.create(secret, userInfo)
  }

  function csrfProtection (req, reply, next) {
    const secret = getSecret(req, reply)
    if (!secret) {
      req.log[logLevel]('Missing csrf secret')
      return reply.send(new MissingCSRFSecretError())
    }
    if (!tokens.verify(secret, getToken(req), getUserInfo(req))) {
      req.log[logLevel]('Invalid csrf token')
      return reply.send(new InvalidCSRFTokenError())
    }
    next()
  }

  // Follows CrossOriginProtection.Check in Go: https://github.com/golang/go/blob/go1.25.0/src/net/http/csrf.go
  function crossOriginProtection (req, reply, next) {
    const problem = findCrossOriginProblem(req)
    if (problem && !trusted.has(req.headers.origin)) {
      req.log[logLevel](problem)
      return reply.send(new CrossOriginRequestError(problem))
    }
    next()
  }
}

function findCrossOriginProblem ({ method, headers, host }) {
  if (method === 'GET' || method === 'HEAD' || method === 'OPTIONS') {
    // Safe methods are always allowed
    return
  }

  const site = headers['sec-fetch-site']
  if (site) {
    // 'none' is a request that the user started, for example from a bookmark
    return site === 'same-origin' || site === 'none'
      ? undefined
      : 'Cross-origin request detected from Sec-Fetch-Site header'
  }

  const origin = headers.origin
  if (!origin) {
    // Either the request is same-origin or not a browser request
    return
  }

  // Host does not include the scheme, so an HTTP to HTTPS request is not detected here. This fails open, because all
  // browsers since 2023 send Sec-Fetch-Site. HTTP Strict Transport Security (HSTS) mitigates it.
  const schemeEnd = origin.indexOf('://')
  if (schemeEnd === -1 || !host || origin.slice(schemeEnd + 3) !== host) {
    return 'Cross-origin request detected, and/or browser is out of date: Sec-Fetch-Site is missing, and Origin does not match Host'
  }
}

// Origins are compared as strings, so anything that a browser would not send verbatim is a mistake
function isOrigin (value) {
  if (typeof value !== 'string' || !URL.canParse(value)) {
    return false
  }
  const { protocol, host } = new URL(value)
  return host !== '' && `${protocol}//${host}` === value
}

function getTokenDefault (req) {
  return req.body?._csrf ||
    req.headers['csrf-token'] ||
    req.headers['xsrf-token'] ||
    req.headers['x-csrf-token'] ||
    req.headers['x-xsrf-token']
}

function getUserInfoDefault (_req) {
  return undefined
}

module.exports = fp(fastifyCsrfProtection, {
  fastify: '5.x',
  name: '@fastify/csrf-protection'
})
module.exports.default = fastifyCsrfProtection
module.exports.fastifyCsrfProtection = fastifyCsrfProtection
