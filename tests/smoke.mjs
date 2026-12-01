import assert from "node:assert/strict";
import fs from "node:fs";

const src = fs.readFileSync(new URL("../src/index.js", import.meta.url), "utf8");
assert.ok(src.includes("callGeminiWithFallback"), "Expected Gemini failover helper");
assert.ok(src.includes("SUPPRESSED_OPT_OUT"), "Expected server-enforced TCPA opt-out state");
assert.ok(src.includes("/api/process"), "Expected /api/process route");

console.log("ai-lead-ops-agent static smoke checks passed (3/3).");
