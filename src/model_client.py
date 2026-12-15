"""Single place for all model calls. Swap providers without touching the agent."""
import os
from dotenv import load_dotenv

load_dotenv()  # reads settings from .env

PROVIDER = os.getenv("MODEL_PROVIDER", "fake")  # fake | anthropic | bedrock
MODEL_ID = os.getenv("MODEL_ID", "claude-haiku-5-5")
MAX_TOKENS = int(os.getenv("MAX_TOKENS", "800"))  # caps cost per call (T12)


def ask_model(system, messages, tools=None):
    """Send a conversation to the model.

    Returns {"text": str, "tool_calls": list} so the agent never cares which provider answered.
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
    return {"text": f"[FAKE MODEL] I received: {last[:200]}", "tool_calls": []}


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

    response = client.messages.create(**kwargs)

    text = "".join(block.text for block in response.content if block.type == "text")
    tool_calls = [
        {"id": block.id, "name": block.name, "input": block.input}
        for block in response.content
        if block.type == "tool_use"
    ]
    return {"text": text, "tool_calls": tool_calls}


if __name__ == "__main__":
    # Quick test: python src/model_client.py
    reply = ask_model(
        system="You are a helpful security assistant.",
        messages=[{"role": "user", "content": "What is MFA?"}],
    )
    print(f"Provider: {PROVIDER}")
    print(reply)