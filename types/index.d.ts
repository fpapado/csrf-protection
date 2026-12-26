/// <reference types="node" />

import { FastifyPluginAsync, FastifyRequest } from 'fastify'
import { Options as CSRFOptions } from '@fastify/csrf'
import { CookieSerializeOptions as FastifyCookieSerializeOptions } from '@fastify/cookie'

declare module 'fastify' {
  interface FastifyInstance {
    csrfProtection(req: FastifyRequest, reply: FastifyReply, done: () => void): void;
    /**
     * Refuse unsafe cross-origin browser requests, based on the `Sec-Fetch-Site` and `Origin` headers.
     * Does not need a token, a cookie or a session.
     */
    crossOriginProtection(req: FastifyRequest, reply: FastifyReply, done: () => void): void;
  }

  interface FastifyReply {
    /**
     * Generate a token and configure the secret if needed
     * @param options Serialize options and userInfo
     */
    generateCsrf(
      options?: fastifyCsrfProtection.CookieSerializeOptions & { userInfo?: string }
    ): string;
  }
}

type FastifyCsrfProtection =
  FastifyPluginAsync<fastifyCsrfProtection.FastifyCsrfProtectionOptions>

declare namespace fastifyCsrfProtection {
  export type CookieSerializeOptions = FastifyCookieSerializeOptions

  export type GetTokenFn = (req: FastifyRequest) => string | void

  interface FastifyCsrfProtectionOptionsBase {
    cookieKey?: string;
    cookieOpts?: CookieSerializeOptions;
    sessionKey?: string;
    getUserInfo?: (req: FastifyRequest) => string;
    getToken?: GetTokenFn;
    /**
     * Other origins that `crossOriginProtection` lets through, such as `https://example.com`
     */
    trustedOrigins?: string[];
  }

  type RequiredCSRFHmac = Omit<CSRFOptions, 'hmacKey' | 'userInfo'> &
    Required<Pick<CSRFOptions, 'hmacKey'>> & { userInfo: true }

  type OptionalCSRFNoUserInfo = Omit<CSRFOptions, 'userInfo'> & {
    userInfo?: false;
  }

  interface FastifyCsrfProtectionOptionsFastifyCookie {
    sessionPlugin?: '@fastify/cookie';
    csrfOpts?: OptionalCSRFNoUserInfo | RequiredCSRFHmac;
  }

  interface FastifyCsrfProtectionOptionsFastifySession {
    sessionPlugin: '@fastify/session';
    csrfOpts?: CSRFOptions;
  }

  interface FastifyCsrfProtectionOptionsFastifySecureSession {
    sessionPlugin: '@fastify/secure-session';
    csrfOpts?: CSRFOptions;
  }

  export type FastifyCsrfProtectionOptions = FastifyCsrfProtectionOptionsBase & (
    FastifyCsrfProtectionOptionsFastifyCookie |
    FastifyCsrfProtectionOptionsFastifySession |
    FastifyCsrfProtectionOptionsFastifySecureSession
  )

  export const fastifyCsrfProtection: FastifyCsrfProtection
  export { fastifyCsrfProtection as default }
}

declare function fastifyCsrfProtection (...params: Parameters<FastifyCsrfProtection>): ReturnType<FastifyCsrfProtection>
export = fastifyCsrfProtection
