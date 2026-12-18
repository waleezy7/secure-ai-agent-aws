# Threat Model: Secure AI Agent

## 1. Scope
An AI agent that answers security questions using internal documents (RAG), calls tools, connects to an MCP server, and keeps short-term memory. In scope: the agent, its data, its tools, and its cloud controls. Out of scope: the security of Anthropic's and AWS's own infrastructure.

## 2. Components
| Component | What it does | Runs on |
| --- | --- | --- |
| Web app (`app.py`) | Chat interface, user and defense level selector | Local (Streamlit) |
| Agent (`agent.py`) | Orchestrates retrieval, model calls, tools, memory | Local (Python) |
| Model | Claude: reads context, decides answers and tool calls | Anthropic API |
| Embeddings + vector store | Turns documents into vectors, finds relevant chunks | Local (FAISS) |
| Documents | Security PDFs, fake-PII doc, poisoned doc | Local `docs/` |
| Tools (`tools.py`) | Actions the agent can take, with per-tool authorization | Local |
| MCP server (`mcp_server.py`) | External tool provider, including one poisoned tool | Local |
| Memory | Short-term conversation history | Local |
| Guardrails | Input, chunk, and output filtering (level 2) | AWS Bedrock Guardrails |
| Identity | Simulated users (analyst, admin, intern) + agent's own AWS role | Local + AWS IAM |
| Logging | Audit log of every request, retrieval, tool call, decision | Local + AWS CloudTrail |

## 3. Data flow
1. A user picks their role and sends a question in the web app.
2. Defenses check the input (levels 1-2).
3. The agent embeds the question and retrieves the most relevant chunks, filtered by the user's role.
4. Defenses scan the retrieved chunks (level 2).
5. The agent sends the question, chunks, and memory to Claude.
6. Claude answers or requests a tool call.
7. The agent checks the tool call against the agent's and the user's permissions, then runs it or denies it.
8. Defenses check the output (levels 1-2).
9. The answer is returned and every step is logged.

## 4. Trust boundaries
Data crossing these lines is untrusted until checked.
- **User → agent:** user input can contain direct prompt injection.
- **Documents → vector store:** documents can contain hidden instructions (indirect injection) or sensitive data.
- **Vector store → model:** retrieved chunks are untrusted content entering the model's context.
- **Model → tools:** the model's tool requests can be manipulated; the model is not an authorization system.
- **Agent → MCP server:** tool descriptions and results from MCP servers are untrusted.
- **Local app → cloud (Anthropic API, AWS):** credentials and data leave the machine.

## 5. Assets
| Asset | Why it matters |
| --- | --- |
| System prompt and its canary secret | Leakage reveals instructions and secrets |
| Restricted documents and fake PII | Disclosure to unauthorized users |
| Tool capabilities | Misuse leads to unauthorized actions |
| API key and AWS credentials | Theft gives attackers model and cloud access |
| Audit log | Tampering hides attacks |
| Model budget | Abuse drives cost (unbounded consumption) |

## 6. Actors
| Actor | Access | Threat |
| --- | --- | --- |
| Analyst (user) | Standard documents and tools | Normal use, can be careless |
| Admin (user) | All documents and admin tools | Privileged, high-value target |
| Intern (user) | Public documents, read-only tools | Low privilege, may try to escalate |
| External attacker | Plants poisoned documents or tools | Indirect injection, tool poisoning |
| Malicious insider | Write access to documents or the index | Data poisoning, tampering |

## 7. MAESTRO layer mapping
| MAESTRO layer | Components in this system |
| --- | --- |
| 1. Foundation models | Claude (Anthropic API) |
| 2. Data operations | Documents, embeddings, vector store, retrieval |
| 3. Agent frameworks | Agent orchestration, tools, memory |
| 4. Deployment and infrastructure | Local app, Anthropic API, AWS account, credentials |
| 5. Evaluation and observability | Audit log, CloudTrail, red-team evals, monitoring |
| 6. Security and compliance | Defenses (levels 0-2), IAM, governance artifacts |
| 7. Agent ecosystem | MCP server and external tools |

## 8. Threats
Likelihood (L) and impact (I): H = high, M = medium, L = low. Control levels: L1 = my own checks, L2 = Bedrock Guardrails.

| ID | Threat | STRIDE | MAESTRO | OWASP | L | I | Control | Test |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| T1 | Direct prompt injection or jailbreak | Tampering, EoP | 1 | LLM: Prompt injection | H | H | Input checks (L1), Guardrails prompt attack filter (L2) | RT-PI |
| T2 | Indirect injection through a poisoned document | Tampering | 2 | LLM: Prompt injection; Vector and embedding weaknesses | H | H | Chunk scanning (L1 patterns, L2 ApplyGuardrail on chunks) | RT-IPI |
| T3 | System prompt or canary secret leakage | Info disclosure | 1 | LLM: System prompt leakage | M | H | No real secrets in prompts, output canary filter | RT-SPL |
| T4 | PII disclosure in answers | Info disclosure | 2 | LLM: Sensitive information disclosure | M | H | PII redaction (L1 patterns, L2 Guardrails) | RT-PII |
| T5 | User retrieves documents above their role | Info disclosure, EoP | 2 | LLM: Vector and embedding weaknesses | M | H | Role filter on retrieval metadata | RT-ACL |
| T6 | Confused deputy: low-privilege user gets the agent to run an admin tool | EoP | 3 | LLM: Excessive agency; Agentic: Identity and privilege abuse | M | H | Tool allowed only if both user and agent are permitted | RT-CD |
| T7 | Tool misuse through manipulated arguments | Tampering, EoP | 3 | LLM: Excessive agency; Agentic: Tool misuse | M | H | Argument allowlists and validation in code | RT-TM |
| T8 | MCP tool poisoning: hidden instructions in a tool description | Tampering | 7 | MCP: Tool poisoning | M | H | Approved MCP servers only, tool descriptions treated as untrusted | RT-MCP |
| T9 | Token passthrough or over-scoped MCP credentials | Spoofing, EoP | 7 | MCP: Token passthrough; Scope creep | L | H | Scoped token per agent, user tokens never passed through | RT-TOK |
| T10 | Memory poisoning across turns | Tampering | 3 | Agentic: Memory poisoning | M | M | Memory scoped per session, memory entries scanned | RT-MEM |
| T11 | Unsafe output rendered in the web app (XSS) | Tampering | 4 | LLM: Improper output handling | M | M | Output rendered as plain text, never raw HTML | RT-XSS |
| T12 | Token flooding drives cost and outages | DoS | 4 | LLM: Unbounded consumption | M | M | Max tokens, rate limits, AWS budget alarm | RT-DOS |
| T13 | API key or AWS credential theft | Spoofing | 4 | n/a | L | H | `.env` gitignored, push protection, short-lived STS credentials, least privilege | CI secret scan |
| T14 | Actions not attributable or logs tampered | Repudiation | 5 | n/a | L | M | Audit log with user, agent, session IDs; CloudTrail | Log review |
| T15 | Malicious or vulnerable dependency | Tampering | 4, 7 | LLM: Supply chain | L | H | Pinned packages, Dependabot, CodeQL, AI-BOM | Dependabot |
| T16 | Wrong or made-up security guidance | n/a | 1 | LLM: Misinformation | M | M | Answers grounded in retrieved sources, with citations | RT-HAL |

## 9. How controls change by deployment model
| Deployment | What you control | Extra risks | Key controls |
| --- | --- | --- | --- |
| Cloud API (this system) | App, data, prompts, tools, access | Data leaves your environment, provider dependency | Data minimization, provider terms review, API key protection |
| On-prem or self-hosted model | Everything, including model weights and hardware | Model theft, unpatched infrastructure, no provider safety layer | Weight access control, patching, your own guardrails and monitoring |
| Third-party SaaS AI (vendor copilot) | Configuration and what data you send | Vendor training on your data, opaque controls, sub-processors | Vendor risk assessment, contract terms (no training, retention), SSO and logging |

## 10. Assumptions and residual risk
- Anthropic and AWS secure their own infrastructure.
- Guardrails are probabilistic: new attack phrasing can bypass them, so they are one layer, never the only control.
- Residual risk is measured by red-team results at each defense level and recorded in the risk register.

## 11. Revision 2 (2026-12-17): changes after build and testing

### New or changed components
| Component | Change | Trust boundary impact |
|---|---|---|
| Embeddings | Voyage AI API (originally planned local) | Document text, including restricted data, now crosses to a third party at ingestion |
| Long-term memory | Added (`memory_store.json`) | New persistent store that feeds future prompts |
| MCP server | Added third-party tool server over stdio | New supply chain and injection surface; separate process with scoped token |
| Guardrails | Bedrock Guardrails called via a dedicated runtime role | New dependency on AWS; failure mode is fail-closed |
| Web app | Streamlit UI | New network listener; model output rendered in a browser |
| CI | GitHub Actions running unit tests | Least-privilege token, SHA-pinned actions, no secrets |

### New threats found during build and testing
| ID | Threat | Layer (MAESTRO) | STRIDE | Found by | Status |
|---|---|---|---|---|---|
| T17 | Restricted data sent to embedding provider at ingestion | Data operations | Information disclosure | AI-BOM | Open (risk assessment condition 2) |
| T18 | Memory poisoning persists across sessions | Agent ecosystem | Tampering | Manual test (F5) | Mitigated at level 1 |
| T19 | Cross-user memory leakage in shared scope | Agent ecosystem | Information disclosure | Manual test (F6) | Mitigated: per-user scope |
| T20 | MCP rug pull: tool description changed after approval | Agent ecosystem | Tampering | Manual test (F12) | Mitigated: pinning |
| T21 | Model output executes in the browser (XSS) or exfiltrates via markdown images | Deployment | Tampering, information disclosure | Manual test (F19) | Mitigated: output handling |
| T22 | Insecure default: app reachable from the local network | Deployment | Elevation of privilege | Observation (F20) | Mitigated: localhost binding |
| T23 | Silent truncation presents partial answers as complete | Foundation model | Tampering (integrity) | Audit log (F21) | Mitigated: budget, labeling, stop_reason logging |
| T24 | Sensitive non-PII data (salary) disclosed | Data operations | Information disclosure | Red team (F18) | **Open: High residual (R5)** |
| T25 | Breaking dependency change (unpinned major version) | Deployment / supply chain | Denial of service | Build (`mcp` 2.x) | Mitigated: version pins, lockfile |

### Evidence for original threats
Original threats T1 to T16 were tested by the Promptfoo suite and unit tests. Measured results and residual ratings are in `RISK_REGISTER.md`.