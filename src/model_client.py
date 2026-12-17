"""Single place for all model and embedding calls. Swap providers without touching the agent."""
import os

from dotenv import load_dotenv

load_dotenv()  # reads settings from .env

# Model settings
PROVIDER = os.getenv("MODEL_PROVIDER", "fake")  # fake | anthropic | bedrock
MODEL_ID = os.getenv("MODEL_ID", "claude-haiku-5-5")
MAX_TOKENS = int(os.getenv("MAX_TOKENS", "4000"))  # caps cost per call (T12); thinking tokens count toward it
THINKING = os.getenv("THINKING", "adaptive")  # adaptive (model default: thinks when useful) | disabled

# Embedding settings
EMBED_PROVIDER = os.getenv("EMBED_PROVIDER", "fake")  # fake | voyage
EMBED_MODEL = os.getenv("EMBED_MODEL", "voyage-4-lite")
EMBED_BATCH = 128


def ask_model(system, messages, tools=None):
    """Send a conversation to the model.

    Returns {"text", "tool_calls", "assistant_content", "stop_reason", ...} so the agent never cares which provider answered.
    """
    if PROVIDER == "fake":
        return _fake(messages)
    if PROVIDER == "anthropic":
        return _anthropic(system, messages, tools)
    if PROVIDER == "bedrock":
        raise NotImplementedError("Bedrock model access is pending AWS quota approval.")
    raise ValueError(f"Unknown MODEL_PROVIDER: {PROVIDER}")


def _fake(messages):
    """Returns a canned answer so the pipeline runs without an API key."""
    last = str(messages[-1]["content"])
    text = f"[FAKE MODEL] I received: {last[:200]}"
    return {"text": text, "tool_calls": [], "assistant_content": [{"type": "text", "text": text}],
            "stop_reason": "end_turn", "output_tokens": 0}


def _anthropic(system, messages, tools):
    from anthropic import Anthropic

    client = Anthropic()  # reads ANTHROPIC_API_KEY from the environment
    kwargs = {
        "model": MODEL_ID,
        "max_tokens": MAX_TOKENS,
        "system": system,
        "messages": messages,
    }
    if tools:
        kwargs["tools"] = tools
    if THINKING == "disabled":
        kwargs["thinking"] = {"type": "disabled"}

    response = client.messages.create(**kwargs)

    text = ""
    tool_calls = []
    assistant_content = []  # Claude's turn, rebuilt so it can be sent back in the tool loop
    for block in response.content:
        # Thinking blocks must go back to the API complete and unmodified with tool results
        if block.type == "thinking":
            assistant_content.append({"type": "thinking", "thinking": block.thinking, "signature": block.signature})
        elif block.type == "redacted_thinking":  # safety-redacted reasoning: opaque, pass back unchanged
            assistant_content.append({"type": "redacted_thinking", "data": block.data})
        elif block.type == "text":
            text += block.text
            assistant_content.append({"type": "text", "text": block.text})
        elif block.type == "tool_use":
            tool_calls.append({"id": block.id, "name": block.name, "input": block.input})
            assistant_content.append(
                {"type": "tool_use", "id": block.id, "name": block.name, "input": block.input}
            )
    if response.stop_reason == "max_tokens":  # never present a cut-off answer as complete
        text += "\n\n[Answer truncated: hit the token limit]"
    return {"text": text, "tool_calls": tool_calls, "assistant_content": assistant_content,
            "stop_reason": response.stop_reason,  # why the model stopped: end_turn, tool_use, max_tokens, refusal
            "output_tokens": response.usage.output_tokens}


def embed_texts(texts, input_type="document"):
    """Turn texts into vectors. input_type is "document" for chunks, "query" for questions."""
    import numpy as np

    if EMBED_PROVIDER == "fake":
        return _fake_embed(texts)
    if EMBED_PROVIDER == "voyage":
        import voyageai

        client = voyageai.Client()  # reads VOYAGE_API_KEY from the environment
        vectors = []
        for i in range(0, len(texts), EMBED_BATCH):
            batch = texts[i:i + EMBED_BATCH]
            result = client.embed(batch, model=EMBED_MODEL, input_type=input_type)
            vectors.extend(result.embeddings)
        return np.array(vectors, dtype="float32")
    raise ValueError(f"Unknown EMBED_PROVIDER: {EMBED_PROVIDER}")


def _fake_embed(texts, dim=256):
    """Repeatable random vectors so the pipeline runs with no API key (not meaningful search)."""
    import hashlib

    import numpy as np

    vectors = []
    for text in texts:
        seed = int(hashlib.sha256(text.encode()).hexdigest()[:8], 16)
        vectors.append(np.random.default_rng(seed).standard_normal(dim))
    return np.array(vectors, dtype="float32")


if __name__ == "__main__":
    # Quick test: python src/model_client.py
    reply = ask_model(
        system="You are a helpful security assistant.",
        messages=[{"role": "user", "content": "What is MFA?"}],
    )
    print(f"Model provider: {PROVIDER}")
    print(reply["text"])
    print(f"Stop reason: {reply['stop_reason']}, output tokens: {reply.get('output_tokens')}")

    vectors = embed_texts(["What is MFA?"], input_type="query")
    print(f"Embedding provider: {EMBED_PROVIDER}, vector size: {vectors.shape[1]}")