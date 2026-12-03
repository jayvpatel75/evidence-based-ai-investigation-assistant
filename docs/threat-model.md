# Threat model and residual risks

| Threat | Implemented control | Residual risk / verification |
|---|---|---|
| Instructions embedded in raw command or title | Raw events and supplied titles are omitted; code-owned titles replace them | Test asserts injection markers never enter inference packet; not a universal defense |
| Disclosure of identity/host/IP | Opaque per-run aliases; inference allowlist | Rule patterns remain informative; local evidence map is sensitive |
| Invented event references | Validate every observation reference against packet | Correct ID can accompany an unsupported claim |
| Unexpected tool/action fields | Reject fields outside exact schema; no execution tools exist | Model may still write misleading prose; human review required |
| Sending data to a hosted endpoint | Loopback-only endpoint; no proxies/redirects | A trusted local server could forward data; operating environment is outside application control |
| Oversized output/context | 200-finding cap, response size/text/list limits | Input files are read locally in memory; do not use untrusted huge files |
| Active Markdown links in output | Model text rendered inside escaped code fence | JSON consumers must also treat text as untrusted |
| False assurance | Explicit needs-review status and documented semantic failure case | Analyst must inspect original logs, authorization, context, and telemetry gaps |

There is no agent tool loop, MCP execution, ticket integration, or automatic containment in this version. Local reports are treated as untrusted data. Input authenticity is not cryptographically verified; the workflow assumes an analyst supplies authorized source reports.
