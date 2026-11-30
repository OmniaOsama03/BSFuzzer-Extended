"""Minimal OpenAI-compatible chat call (stdlib only, no langchain).

Key: the OPENAI_API_KEY environment variable, or else "gpt_api_key" in the BSFuzz key file
($BSFUZZ_KEY_FILE, default config/model_key.json, format {"llm_key": {"gpt_api_key": "..."}};
the same file srcs/llm_model/ModConf.py reads). Optional: OPENAI_BASE_URL (default
https://api.openai.com/v1) and OPENAI_MODEL (default gpt-4o-mini).
"""

import json
import os
import urllib.request

DEFAULT_MODEL = "gpt-4o-mini"
DEFAULT_KEY_FILE = os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(
    os.path.abspath(__file__)))), "config", "model_key.json")


class LLMError(RuntimeError):
    pass


def default_model():
    return os.environ.get("OPENAI_MODEL") or DEFAULT_MODEL


def api_key():
    """OPENAI_API_KEY if set, otherwise llm_key.gpt_api_key from the key file."""
    key = os.environ.get("OPENAI_API_KEY")
    if key:
        return key
    path = os.environ.get("BSFUZZ_KEY_FILE") or DEFAULT_KEY_FILE
    if not os.path.exists(path):
        raise LLMError("no OpenAI key: set OPENAI_API_KEY or put it in %s as "
                       '{"llm_key": {"gpt_api_key": "..."}} (or point $BSFUZZ_KEY_FILE at your file)'
                       % path)
    try:
        with open(path, "r", encoding="utf-8") as fh:
            key = (json.load(fh).get("llm_key") or {}).get("gpt_api_key")
    except (OSError, ValueError, AttributeError) as exc:
        raise LLMError("cannot read key file %s: %s" % (path, exc))
    if not key:
        raise LLMError('key file %s has no "llm_key" -> "gpt_api_key" entry' % path)
    return key


def openai_chat(messages, model, timeout=120):
    """Send one chat request and return the reply text."""
    key = api_key()
    base = (os.environ.get("OPENAI_BASE_URL") or "https://api.openai.com/v1").rstrip("/")
    body = json.dumps({"model": model, "messages": messages, "temperature": 0,
                       "response_format": {"type": "json_object"}}).encode("utf-8")
    req = urllib.request.Request(base + "/chat/completions", data=body, method="POST",
                                 headers={"Content-Type": "application/json",
                                          "Authorization": "Bearer " + key})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            data = json.loads(resp.read().decode("utf-8"))
    except Exception as exc:                        # network, HTTP or decoding failure
        raise LLMError("LLM request failed: %s" % exc)
    try:
        return data["choices"][0]["message"]["content"]
    except (KeyError, IndexError, TypeError):
        raise LLMError("unexpected LLM response: %r" % (data,))
