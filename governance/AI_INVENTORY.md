# AI System Inventory

| Field | Entry |
|---|---|
| System ID | AI-001 |
| Name | Secure AI Agent (security-assistant-v1) |
| Business owner | Security team |
| Technical owner | AI platform team |
| Purpose | Answer internal security and risk questions from approved documents; look up controls and vendor status |
| Users | Internal staff in three roles: intern, analyst, admin |
| Type | Retrieval-augmented agent with tools, long-term memory and a third-party MCP integration |
| Models and services | Claude Haiku 5.5 (Anthropic), voyage-4-lite (Voyage AI), Amazon Bedrock Guardrails |
| Data processed | Public, standard and restricted documents; includes personal data (HR records) |
| Autonomy | Can call tools; high-risk actions need human approval |
| Deployment | Local web app (localhost only); lab environment |
| Risk tier | Tier 2: elevated (see risk tiering) |
| EU AI Act category | Not high-risk as deployed (see risk assessment) |
| Status | Pilot |
| Key documents | System card, AI-BOM, threat model, risk register, findings |
| Last review | 2026-12-17 |
| Next review | Before production, and after any model, data or tool change |