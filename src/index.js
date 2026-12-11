import HTML_PAGE from "./ui.html";
import { handleRequest } from "./core.js";

/**
 * Meridian AI Ops - Multi-Channel Lead-to-Meeting & Workflow Automation Console
 * Cloudflare Worker HTTP entrypoint (export default only for strict workerd compatibility).
 * Built by Joshua Pili (https://github.com/JPili)
 */

export default {
  async fetch(request, env = {}) {
    return handleRequest(request, env, HTML_PAGE);
  }
};
