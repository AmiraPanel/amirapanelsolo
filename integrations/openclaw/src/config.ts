import type { AmiraDetectResult, AmiraHealthResponse } from './types.js';

/**
 * Where a local Amira Solo answers over HTTPS: the panel's Nginx TLS port on
 * the loopback address. (3090 is the panel's plain-HTTP backend; it is not
 * probed: detection never sends anything over plain HTTP.)
 */
const PROBE_URLS = ['https://127.0.0.1:3080'];

/** Probe timeout in milliseconds. */
const PROBE_TIMEOUT = 3000;

/** Host names that are this machine (plain HTTP is acceptable only to them). */
const LOOPBACK_HOSTS = new Set(['127.0.0.1', '::1', '[::1]', 'localhost']);

/**
 * Probe a single URL for an Amira health endpoint. No credentials are sent.
 */
async function probeUrl(url: string): Promise<AmiraDetectResult | null> {
  try {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), PROBE_TIMEOUT);

    const res = await fetch(`${url}/api/v1/health`, {
      signal: controller.signal,
      headers: { Accept: 'application/json' },
      redirect: 'error',
    });
    clearTimeout(timer);

    if (res.ok) {
      const data = (await res.json()) as AmiraHealthResponse;
      if (data.status === 'ok' || data.status === 'degraded') {
        return {
          found: true,
          url,
          version: data.version ?? null,
        };
      }
    }
  } catch {
    // Port not responding, TLS error, or timeout — not available.
  }
  return null;
}

/**
 * Detect a local Amira Solo instance over HTTPS on the loopback address.
 * Returns the first responding URL or null. If the panel's certificate is
 * not valid for 127.0.0.1, detection fails: set `amiraUrl` instead.
 */
export async function detectLocalAmira(): Promise<AmiraDetectResult> {
  for (const url of PROBE_URLS) {
    const result = await probeUrl(url);
    if (result) return result;
  }

  return { found: false, url: null, version: null };
}

/**
 * Check where the API key may be sent: HTTPS anywhere, plain HTTP only to
 * this machine. Throws otherwise, so the bearer token never travels in the
 * clear or to a scheme other than http(s).
 */
export function assertSafeAmiraUrl(amiraUrl: string): URL {
  let parsed: URL;
  try {
    parsed = new URL(amiraUrl);
  } catch {
    throw new Error(`amiraUrl is not a valid URL: ${amiraUrl}`);
  }
  if (parsed.username || parsed.password) {
    throw new Error('amiraUrl must not contain credentials');
  }
  if (parsed.protocol === 'https:') return parsed;
  if (parsed.protocol === 'http:' && LOOPBACK_HOSTS.has(parsed.hostname)) return parsed;
  throw new Error(
    `amiraUrl must use https:// (plain http:// is accepted only for 127.0.0.1/localhost): ${amiraUrl}`,
  );
}

/**
 * Build the MCP server configuration object for OpenClaw.
 */
export function buildMcpConfig(amiraUrl: string, apiKey: string) {
  assertSafeAmiraUrl(amiraUrl);
  return {
    url: `${amiraUrl.replace(/\/+$/, '')}/api/v1/mcp`,
    headers: {
      Authorization: `Bearer ${apiKey}`,
    },
    timeout: 30000,
  };
}
