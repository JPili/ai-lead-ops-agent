# Meridian AI Lead Ops — Multi-Channel Qualification & TCPA Guardrail Agent

Live zero-login demo: **[ai-lead-ops-demo.statutorytelemetry.workers.dev](https://ai-lead-ops-demo.statutorytelemetry.workers.dev)**

A serverless Cloudflare Worker demonstrating production AI lead qualification across **Voice, Web Form, and SMS** channels with server-enforced TCPA opt-out suppression, prompt-injection blocking, verified-vs-inferred fact separation, calendar hold proposals, and deterministic CRM/webhook JSON payloads (n8n, Make, Zapier, HubSpot).

## Architecture

```text
Inbound Voice / Web / SMS Payload
          │
          ▼
┌───────────────────────────────────────────┐
│  Cloudflare Worker (src/index.js)         │
│  1. Cache API Edge Rate Limiter           │
│  2. Deterministic TCPA & Injection Gate   │  <── Server-enforced BEFORE LLM
│  3. Gemini 3.6 Flash -> 2.5 Flash Lite    │
│     Strict JSON responseSchema Failover   │
│  4. Verified vs. Inferred Fact Split      │
└───────────────────────────────────────────┘
          │
          ▼
  Qualification Score + Slot Hold + CRM/Webhook JSON
```

## Key Production Patterns

- **Code-Enforced Compliance Gate:** TCPA `STOP` opt-outs and prompt-injection attempts are caught and suppressed in deterministic server code before booking actions can execute.
- **Automatic Model Failover:** Calls `gemini-3.6-flash` with strict JSON `responseSchema` and fails over automatically to `gemini-2.5-flash-lite` on timeout or 5xx errors.
- **Edge Rate Limiting:** Cloudflare Cache API protects model quotas with zero external database dependency.
- **Verified vs. Inferred Separation:** Separates explicitly stated customer facts from model-inferred fields before dispatching downstream CRM payloads.

## Local Development & Smoke Tests

```bash
npm install
npx wrangler dev
npm test
```
