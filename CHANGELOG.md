# Changelog

All notable changes to this project are documented in this file.

## lkrequest-js 0.1.1

Built on lkrequest 0.3.1, it adds the Chrome 159 fingerprint and two ways of working from a captured
ClientHello: `TlsProfile.extract()`, an editable profile with notes on what one capture cannot
establish, and `TlsMirror`, which sends the capture again byte for byte, its key shares aside. From
lkrequest as well, the Chrome presets encode HTTP/2 pseudo-headers as Chrome does, and the Rust
dependencies RustSec has advisories against are upgraded.

One change is visible from JavaScript and worth reading before upgrading:
`TlsProfile.fromClientHello()` takes exactly one whole ClientHello and throws for a truncated one or
for bytes after it, which it used to turn into a profile without a word.

### 🚀 Features

- **Chrome 159** — `preset: "chrome_159"` presents Chrome 159, HTTP/3 and QUIC included, as the
  `chrome_159` and `chrome_159_quic` TLS profiles and the `chrome_159` HTTP/2 and QUIC profiles;
  `listPresets()` now lists 22 presets. Captured from Chrome 159.0.8154.59 on Windows, it matches
  Chrome 158 apart from the names. A client without a preset still presents Chrome 155.
- **Editable Profiles From A Captured ClientHello** — `TlsProfile.extract(data, { name })` takes one
  captured ClientHello apart: `profile`, an editable `TlsProfile`; `observed`, the ClientHello's
  fields as sent, GREASE values and extension order included; and `requiresReview`, the fields that
  rest on a guess, since one capture does not show whether a browser shuffles its extensions, how
  its padding varies or whether its ECH is GREASE. The profile is the one `fromClientHello()`
  builds, except that the trust anchor IDs extension holds the IDs as a list, in their captured
  order, where `fromClientHello()` keeps its bytes.
- **Strict Mirroring Of A Captured ClientHello** — `TlsMirror.fromClientHello(data, { hostname,
  scope, clientHelloStyle, confirmedEchGrease, confirmedStaticExtensions })` prepares a captured
  ClientHello to be sent again as it was. Its `profile`, given as `tlsProfile`, makes every
  handshake send the captured bytes, ClientRandom, session ID, GREASE values, padding and extension
  order included, except the public keys of the key shares, which are generated afresh; a server can
  link the connections by them. `scope: "initial_records"` keeps the TLS record headers and
  fragmentation as well. `report` lists the byte ranges a handshake replaces, and
  `verifyOutbound(data)` checks the bytes seen on a connection against the capture. A capture strict
  mirroring cannot send throws `ERR_LK_INVALID_CONFIG`: one offering a pre-shared key or early data,
  one with delegated credentials, as the Firefox presets send, one whose ECH is not confirmed to be
  GREASE, or one whose server name is not `hostname`. A client given the profile refuses
  `tls.trustAnchorIds`, and fails with a `TlsError` a request that would change the ClientHello: one
  to another host, over an `http1_only` session, or with `randomize` or `sessionResumption`. It
  covers TCP only: as `quicFingerprint` it fails every HTTP/3 connection. `TlsProfile.fromJSON()`
  and `PresetBundle.fromJSON()` refuse a profile holding a mirror template.

### 🔧 Changes

- **`fromClientHello()` Takes One Whole ClientHello** — lkrequest's ClientHello parser became
  strict. `TlsProfile.fromClientHello()` takes exactly one ClientHello, as the bare handshake
  message or in complete TLS records, and throws `ERR_LK_INVALID_CONFIG` for anything else. A
  truncated ClientHello, such as the first TCP segment of one too large for a packet (Chrome's is
  about 2,000 bytes), used to give a profile of what was there, and one split across TLS records a
  profile that read the second record's header as ClientHello bytes; the first now throws, and the
  second reads correctly. Bytes after the ClientHello, which were ignored, throw too, so pass its
  records alone rather than a whole TCP payload.

### 🐛 Bug Fixes

- **Chrome's HPACK Indexing For Pseudo-Headers** — The Chrome presets now encode a request's
  pseudo-headers as Chrome does: one whose name and value are in the HPACK tables goes as its index,
  `:authority` otherwise goes into the dynamic table, and any other pseudo-header the tables lack,
  such as a `:path` other than `/` or `/index.html`, goes as a literal kept out of the dynamic
  table, where it was added to it and shifted the indices of what came after. The Akamai
  fingerprint, which does not look at HPACK, is unchanged.

### 🔒 Security

- **Dependencies Without Known Advisories** — The addons now build with cookie 0.18.3 (0.1.0:
  0.18.2), url 2.5.9 (2.5.8), serde_json 1.0.157 (1.0.151) and hpke 0.15.2 (0.13.0), which brings
  curve25519-dalek 5.1.0 (4.1.3) and the current RustCrypto AEAD crates with it. When this was
  written, `cargo audit` found no advisory against the `Cargo.lock` the addons build from, and six
  against 0.1.0's: RUSTSEC-2026-0594 (cookie), RUSTSEC-2026-0592 (url), RUSTSEC-2026-0649,
  RUSTSEC-2026-0650 and RUSTSEC-2026-0659 (serde_json) and RUSTSEC-2026-0620 (curve25519-dalek).
  serde 1.0.230 and pin-project-lite 0.2.19 also replace releases yanked since 0.1.0 shipped them:
  pin-project-lite withdrew every release before 0.2.19 for a soundness bug in its `pin_project!`
  macro, and the build compiles under 0.2.19 unchanged.

## lkrequest-js 0.1.0

The first release of lkrequest-js, the Node.js binding of lkrequest 0.3.0, a Rust HTTP client.
It reproduces the TLS handshake, HTTP/2 settings, HTTP/3 and QUIC parameters and TCP options of
a real browser, or sends a fingerprint you build yourself, behind a `fetch`-style API with
sessions, cookies, proxies, WebSocket and typed errors. Requests run on a Rust async runtime, so
they do not block the event loop. It needs Node.js 22.12 or later and is an ES module package
that CommonJS code can load with `import()` or `require()`. TypeScript types are included, and
prebuilt addons cover Linux (glibc 2.28 or later, and musl), macOS and Windows, on x64 and arm64.

### 🚀 Features

- **Browser Presets** — `preset` takes one of 21 browser fingerprints: Chrome 131 and 144–158,
  Firefox 133, 147 and 156, and Safari 18 and 26. Each sets the TLS handshake, the HTTP/2
  settings and the TCP fingerprint together, and the Chrome presets add HTTP/3 and QUIC;
  `listPresets()` names them. A client without a preset presents Chrome 155's TLS and HTTP/2,
  with HTTP/3 off. `PresetBundle` exports a preset as lkrequest's preset JSON and reads one back,
  edited or of your own, for `preset` to take in place of a name; a bundle carries no TCP
  fingerprint, so give `tcpFingerprint` with it. `features()` and `version` report the compiled
  capabilities and the version.
- **Clients And Sessions** — A `Client` holds the fingerprint and the connection settings:
  default headers, header and cookie order, HTTP/1.1 header case (`h1.titleCaseHeaders`), phase
  timeouts (`timeouts`, among them `readIdle` for a body that stops arriving; `null` turns one
  off), resource limits, HTTP/2 dispatch batching and fallbacks (all off by default). Its
  sessions each keep their own cookies, connection pool, redirect mode (`follow`, `manual` or
  `error`, with `maxRedirects`), `baseUrl`, retries, middleware and hooks, and send `get`,
  `post`, `put`, `delete`, `head`, `patch`, `options` and `request`. `client.get()` and the other
  methods use a session of their own, closed afterwards. `attemptLimits`, on a client, a session
  or a request, caps the retries and recoveries of a request and the connections it starts.
  `preconnect()`, `preconnectMany()` and `prefetch()` open connections ahead of the requests;
  `poolStats()`, `clearPool()`, `close()` and `Symbol.dispose` manage them, and a request on a
  closed session fails with `ERR_LK_SESSION_CLOSED`.
- **Requests** — Headers keep the order you give them, and a name repeated among the pairs is
  sent once per value. The options cover `params`, `json`, `cookies`, `cookieOverride`, `auth`,
  `timeout`, `decompress` and `acceptEncoding` (gzip, Brotli, deflate and zstd), the RFC 9218
  `priority`, `h2PriorityWeight`, `idempotency`, a `proxy` for one request (refused when invalid
  rather than ignored), and `signal` to cancel with an `AbortSignal`. Bodies follow the Fetch
  standard: strings, binary data, `Blob`, `URLSearchParams`, `FormData` with a Chrome-style
  multipart boundary, and streams (`ReadableStream`, `Readable`, async iterables) pulled with
  backpressure.
- **Responses** — A `fetch`-style `Response` with `status`, `ok`, `headers` and `redirected`,
  zero-copy `bytes()`, `arrayBuffer()`, `blob()` and `body`, charset-aware `text()` and `json()`,
  and beyond fetch, `headerList` (duplicates kept), `httpVersion`, `cookies`, `history`,
  `diagnostics`, `attemptSummary` (what the request did, also on its error when it fails),
  `elapsed` and `throwForStatus()`. `session.stream()` returns a `StreamingResponse` whose
  decompressed body is pulled from the network as you read it, and released when cancelled,
  disposed or garbage collected. A `deflate` body is decoded in zlib or raw form, and one cut
  short fails rather than coming back shorter.
- **Redirects** — A redirect filters the client's `defaultHeaders` as it filters the request's
  own headers: one to another origin drops a default `Authorization`, `Cookie` or `Host`, one
  from https to http a default `Referer`, and one that turns a POST into a GET the default
  `Content-Type`, `Content-Encoding`, `Content-Language`, `Content-Location` and
  `Content-Length`. A `Location` written in raw UTF-8 is followed, percent-encoded.
- **Cookies** — `session.cookies` is a `CookieJar` in the Playwright and Puppeteer cookie format,
  which also takes raw `Set-Cookie` values through `setRaw()`. An empty `Max-Age` counts as
  absent, so a past `Expires` still deletes the cookie.
- **Errors** — Failures are `RequestError` and its subclasses (`ConnectionError`,
  `TimeoutError`, `TlsError`, `ProxyError`, `HttpStatusError`, `TooManyRedirectsError`,
  `ResourceLimitError`), which carry a `code` (`ERR_LK_*`), upstream's `kind`, the `phase` that
  failed and the `retryable` and `safeToReplay` hints. A cancelled request rejects with
  `AbortError`, and `json()` on a body that is not JSON with `JsonDecodeError`.
- **WebSocket** — `session.websocket()` opens a connection that keeps the session's fingerprint
  and proxy, with handshake `headers`, `protocols`, `extensions` (`permessage-deflate` compresses
  the messages) and `signal`. Cookies in the jar are not sent; pass a `cookie` header to send
  some. The `WebSocketConnection` sends, receives, pings, pongs and closes, iterates
  asynchronously and supports `Symbol.asyncDispose`; a send or a close does not wait for a
  pending receive.
- **Retries, Middleware And Hooks** — The session's `retry` takes the `exponential` or `fixed`
  strategy, or a function, possibly async, that decides each retry from
  `{ attempt, error, status }`. `middleware` on the client and the session runs `onRequest` and
  `onResponse` interceptors in onion order, which may change the method, URL, headers, body and
  status. The `onRequest` and `onResponse` event hooks observe each request and return an
  unsubscribe function.
- **HTTP/2 And HTTP/3** — `preferredHttpVersion` and `httpIntent` per session or request, and
  `protocolPolicy`: a preset, or an object that adjusts the policy in force axis by axis
  (`intent`, `acquisition` with a TCP/QUIC `race`, `upgrade`, `fallback`) on the client, the
  session or the request; contradictory combinations are refused. HTTP/3 comes with
  `brokenQuicPolicy` (and its cooldowns), `disableHttp3`, `timeouts.quicConnect`,
  `h3HeaderOrder`, and `h3RetryMode: "chrome_155_protocol_errors"`, which retries HTTP/3
  protocol errors as Chrome 155 does. An HTTP/2 request that is aborted, times out or has its
  streamed body cancelled resets its stream, so it frees its slot on the connection.
- **Proxies** — `ProxyConfig` for HTTP CONNECT, SOCKS5 and SOCKS5h proxies and multi-hop chains,
  with a user name and password, a static HTTP credential (`withHttpAuth`, in the header
  `withAuthHeader` picks) or one your code computes on every connection (`withCustomAuth`, for
  one-time tokens, with `onChallenge` to answer a `407` challenge in a scheme such as Digest).
  `healthCheck()` measures how long a tunnel takes to open. When a proxy refuses the retry after
  a 407 challenge, the `ProxyError` names the status it answered. A request falls back to a
  direct connection only with `fallback.proxyToDirect`.
- **Pools** — `ProxyPool` rotates proxies, cools bad ones down and checks their health, leasing
  them with `acquire()` and `acquireFresh()` under a `maxConcurrent` limit. `SessionPool` leases
  ready sessions (`release()`, `Symbol.dispose`, or returned when garbage collected), and
  `ClientPool` rotates clients round robin or at random. `ProxyPool` and `SessionPool` also take
  a function in place of the proxy list, with `proxyBuffer` keeping a few proxies ready. A pool
  given proxies never leases without one: while every proxy cools down or the function fails,
  `acquire()` waits, and takes a `signal` to give up.
- **DNS And Addresses** — `dns` takes a preset (the system resolver, cached, public resolvers and
  DNS over HTTPS), `{ server }` for a DNS server of your own, or `{ resolve, lookupHttps? }` for
  your own functions, which may also return HTTPS records that make a request try HTTP/3.
  `dnsCache` caches the answers, `family` (`0`, `4` or `6`) limits the address family,
  `connectTo` pins the address dialled for a host, and `timeouts.dns` limits every DNS query,
  whichever resolver answers it (5 seconds by default).
- **TLS And HSTS** — `ca`, `caDer`, `rejectUnauthorized`, `useNativeCerts`, `ech` and
  `requireCloseNotify`; session resumption (`sessionResumption`, `tls.sessionResumptionPolicy`),
  its cache partitioned by `tls.sessionCachePartitionPolicy` and the session's
  `networkPartitionContext`, with `tls.sessionCacheTtl` for how long a session is kept; Trust
  Anchor Identifiers over TCP and QUIC (`tls.trustAnchorIds`); and `keylog` to a file or a
  function, for Wireshark. HSTS policies (`Hsts.none()`, `static()`, `dynamic()` or `custom()`)
  are shared between the sessions they are given to, next to `httpsOnly`.
- **Fingerprint Profiles** — `TlsProfile`, `H2Profile`, `TcpFingerprint` and `QuicProfile`, from
  a preset, built by hand or loaded from upstream's JSON format, override a preset's layers
  (`tlsProfile`, `h2Profile`, `tcpFingerprint`, `quicFingerprint`, `quicProfile`).
  `TlsProfile.fromClientHello()` and `H2Profile.fromH2Frames()` rebuild profiles from captured
  traffic, and `parseH3ControlStream()` reads a captured HTTP/3 control stream. `H2Profile` sets
  the first stream id and the stream dependency policy, `TcpFingerprint` takes JA4T, TCP options
  and keepalive, `H2Profile` and `QuicProfile` validate themselves, and the 62-bit values of a
  `QuicProfile` stay exact through JSON. `randomize` shuffles the TLS extension order on every
  connection or synthesizes whole fingerprints, and `client.fingerprintInfo()`,
  `randomizeFingerprint()` and `validateFingerprintConsistency()` inspect, vary and check them.
- **MASQUE (Experimental)** — `masque://` proxies (RFC 9298 CONNECT-UDP) carry HTTP/3, with the
  client's `masque` option for the outer hop (its own trust anchors, verification and tunnel
  limits) and the `tunnelProbe` health check. MASQUE is experimental upstream, so it may change
  in any release. A TCP request through a MASQUE proxy fails rather than going direct.
- **Observability** — Phase timings on every response (`diagnostics`), `node:diagnostics_channel`
  events (`lkrequest:request:start`, `end` and `error`) for tracing and APM tools,
  `enableMetrics()` with per-host counts and a latency histogram in Prometheus format,
  `metricsSnapshot()` for the transport counters, and the Rust log events through
  `setLogLevel()` and `onLog()`. `pendingRequests()` and `drainPending()` help a graceful
  shutdown.
