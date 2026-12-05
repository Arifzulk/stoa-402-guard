/**
 * A fetch wrapper that forces a fresh connection per request.
 *
 * Some egress proxies close reused keep-alive sockets ("other side
 * closed"), so a second fetch in one process fails unless each
 * request sends `Connection: close`. Verified live 1 Dec 2026.
 *
 * CAREFUL: `init.headers` may be a `Headers` instance. Spreading one
 * (`{...headers}`) yields `{}` — Headers entries are not own
 * enumerable properties — so a spread silently drops every header,
 * including `X-Stoa-Pay` on the paid retry (this exact bug cost a
 * 0.01 USDG payment its service result on 5 Dec 2026: the retry
 * arrived with no proof header and the service answered a fresh 402).
 * Always rebuild headers with `new Headers(...)`.
 */
export function createFreshFetch(fetchImpl: typeof fetch = fetch): typeof fetch {
  return (input, init) => {
    const headers = new Headers(init?.headers);
    headers.set("connection", "close");
    return fetchImpl(input, { ...init, headers });
  };
}
