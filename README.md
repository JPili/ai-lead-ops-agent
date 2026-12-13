# Meridian AI Lead Ops - Multi-Channel Qualification & TCPA Guardrail Agent

[![CI](https://github.com/JPili/ai-lead-ops-agent/actions/workflows/ci.yml/badge.svg)](https://github.com/JPili/ai-lead-ops-agent/actions/workflows/ci.yml)

Live zero-login demo: **[ai-lead-ops-demo.statutorytelemetry.workers.dev](https://ai-lead-ops-demo.statutorytelemetry.workers.dev)**

A serverless Cloudflare Worker demonstrating production AI lead qualification across **Voice, Web Form, SMS, and Email** channels with deterministic pre-LLM TCPA opt-out suppression, prompt-injection blocking, verified-vs-inferred fact separation, dynamic upcoming business-day calendar holds, and structured CRM and webhook JSON payloads.

## Architecture

```text
Inbound Voice / Web / SMS / Email Payload
                  |
                  v
+--------------------------------------------------------+
|  Cloudflare Worker (src/index.js + src/core.js)        |
|  1. Native Cloudflare Rate Limiting (25 req / 60s)     |
|  2. 16 KB Payload Cap + Strict Type/Sender Hygiene     |
|  3. Deterministic TCPA & Prompt-Injection Gate         |
|     -> Short-circuits BEFORE LLM (0 LLM tokens)        |
|  4. Gemini 3.6 Flash -> 3.5 Flash Lite Failover        |
|     -> Strict JSON responseSchema, x-goog-api-key hdr  |
|  5. Post-LLM Permission Gate + Slot Reconciliation     |
+--------------------------------------------------------+
                  |
                  v
  Qualification Score + Verified Hold + CRM/Webhook JSON
```

## Key Production Patterns

- **Pre-LLM Deterministic Compliance & Security Gate:** CTIA/FCC opt-out keywords (`STOP`, `UNSUBSCRIBE`, `CANCEL`, `END`, `QUIT`, `REVOKE`, `DNC`, `DO NOT CALL`, `REMOVE MY NUMBER`) and prompt-injection payloads in either sender metadata or message text short-circuit deterministically in server code before Gemini is called. Business phrases such as "stop a refrigerant leak" or "one-stop shop" are protected against false positives.
- **Automatic Gemini Failover:** Calls `gemini-3.6-flash` with `thinkingLevel: "minimal"`, strict JSON `responseSchema`, and `x-goog-api-key` header authentication, automatically failing over to `gemini-3.5-flash-lite` on timeout, 429, 404, 5xx, `MAX_TOKENS`, blocked finish reasons, or malformed output while failing fast on 400/401/403/422.
- **Native Cloudflare Workers Rate Limiting:** Uses Cloudflare's `ratelimits` binding (`25 requests / 60s` per client IP) with an automatic in-isolate fallback window for local testing.
- **Verified vs. Inferred Fact Separation:** Separates explicitly stated customer facts from missing or inferred underwriting fields and reconciles calendar holds against dynamic upcoming Mon-Fri business-day owner availability.

## Local Development & Verification

Create a `.dev.vars` file in the project root (ignored by Git):

```env
GEMINI_API_KEY=your_gemini_api_key_here
```

Then run locally, validate the Worker bundle, or execute the offline test suite:

```bash
npm install
npx wrangler dev
npm test
npm run dry-run
```

To run an optional live smoke check against a deployed Worker URL:

```bash
npm run test:live
```

## Related Repositories

- [JPili/ecom-agent-orchestrator](https://github.com/JPili/ecom-agent-orchestrator) - Cloudflare Workers multi-store AI supervisor with single-use `HMAC-SHA256` write approvals
- [JPili/idempotent-webhook-ledger](https://github.com/JPili/idempotent-webhook-ledger) - Clean-room Python 3 idempotent payment webhook and integer-cent ledger engine
- [JPili/ecom-ai-triage-agent](https://github.com/JPili/ecom-ai-triage-agent) - Cloudflare Workers e-commerce support triage desk with anti-leakage retrieval and structured webhooks

## License

MIT - Built by [Joshua Pili](https://github.com/JPili). Portfolio & engineering notes: [jpili.github.io](https://jpili.github.io/).
