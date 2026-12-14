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