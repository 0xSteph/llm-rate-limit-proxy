# Changelog

Notable changes, newest first. Versions follow [semver](https://semver.org).

## Unreleased

### Added

- **Static per-model concurrency caps.** `POST /api/settings/limits` takes
  `model_max_inflight`, a map of model name to the number of upstream requests
  allowed in flight at once, and a named model is gated to that number
  independently of the adaptive governor. Validation happens before anything is
  applied: a value of `0` is refused with HTTP 400 and
  `model_max_inflight must be at least 1`, and the rejected update leaves the
  stored settings unchanged.
- Two gauges on `/metrics` for global-admission backpressure, read at scrape
  time: `llm_rate_limit_proxy_waiters` for the requests currently waiting for a
  `max_inflight` slot, and `llm_rate_limit_proxy_max_waiters` for the waiter cap
- A bounded shutdown drain: on `SIGTERM` or `SIGINT` the proxy stops accepting
  connections and drains in-flight requests and admission waiters for at most
  `DRAIN_TIMEOUT_SECS` (default 30) before exiting anyway

### Changed

- **A full global cap makes a request wait instead of failing.** When
  `max_inflight` requests are already running, a new request polls for a freed
  slot (`ADMIT_POLL`, 250 ms) rather than being shed immediately, honouring the
  request's deadline header, and a streaming request keeps its client alive with
  SSE heartbeats while it waits. The wait itself is bounded: at most
  `MAX_WAITERS` (64) requests may wait at once, any one client may hold at most
  `MAX_WAITERS_PER_CLIENT` (16) of those places, and a request that sent no
  deadline header is bounded server-side by `DEFAULT_WAIT_MS` (30 s).
- The static per-model cap acts as a ceiling on the adaptive governor: while the
  model is ungoverned the cap is exactly the configured number, and once the
  adaptive governor has indicted it the effective cap is the smaller of the two,
  so growth never climbs past the configured value. The governor tracks at most
  `MAX_MODEL_ENTRIES` (500) distinct model names; names beyond that are served
  ungoverned rather than growing the map without bound.

## 0.2.0

First public release.

### Added

- **Anthropic protocol support.** A provider now declares whether it speaks
  `openai` or `anthropic`, and clients are authenticated by either
  `Authorization: Bearer` or `x-api-key`. Claude Code and other Anthropic-native
  clients work by pointing `ANTHROPIC_BASE_URL` at the proxy.

  Bodies are forwarded unchanged rather than translated, so a request is only
  routed to a provider speaking its own shape and is refused with `503` when
  none does. Both protocols can run behind one endpoint and one client key, with
  `/v1/models` merging their catalogs.

  Accounting follows each protocol: Anthropic's `input_tokens`/`output_tokens`
  are read alongside OpenAI's `prompt_tokens`/`completion_tokens`, including the
  nesting Anthropic uses when streaming, and truncation counts both `length` and
  `max_tokens`.
- Dual MIT OR Apache-2.0 licensing
- A savings view backed by a persisted usage ledger, priced at configurable
  per-model rates
- Context windows learned from providers that refuse over-long requests, then
  published through `/v1/models` and `/v1/props` so clients stop guessing
- Source-address allowlist, managed through the settings API
- One-line installer: checksum-verified binary and a hardened systemd unit
- Container images on GHCR, and a native Windows binary on each release
- `CONTRIBUTING.md` and `SECURITY.md`

### Fixed

- An upstream returning an empty `200` is now reported as an honest `400`
  rather than passed through as a success
- Generation time is measured across the whole buffered exchange
- `529` and `408` are retried; queue wait is recorded for streaming requests
