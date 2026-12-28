"""The one place that calls Gemini. Retries follow docs/06; failures come back as a status."""
import os
import time
from collections.abc import Callable
from dataclasses import dataclass

from google import genai
from google.genai import errors, types

MAX_RETRY_DELAY_SECONDS = 20


@dataclass(frozen=True)
class CallResult:
    status: str  # ok, timeout, rate_limited, unavailable
    response: types.GenerateContentResponse | None
    meta: dict  # safe to log: never holds the key, the prompt or a raw error message


def _retry_delay(error: errors.APIError, attempt: int) -> float:
    try:
        for detail in error.details["error"]["details"]:
            if "retryDelay" in detail:
                return min(float(detail["retryDelay"].rstrip("s")), MAX_RETRY_DELAY_SECONDS)
    except (KeyError, TypeError, ValueError, AttributeError):
        pass
    return 2.0 ** attempt


class GeminiClient:
    def __init__(self, timeout_seconds: int = 20, sleep: Callable[[float], None] = time.sleep):
        self._sleep = sleep
        self.last: dict | None = None  # the latest call, for the status line
        key = os.getenv("GEMINI_API_KEY", "").strip()
        self._sdk = genai.Client(api_key=key, http_options=types.HttpOptions(
            timeout=timeout_seconds * 1000,
            retry_options=types.HttpRetryOptions(attempts=1),  # retries are handled below
        )) if key else None

    @property
    def configured(self) -> bool:
        return self._sdk is not None

    def generate(self, role: str, model: str, contents, config: types.GenerateContentConfig) -> CallResult:
        started, attempts, timeouts, limits = time.perf_counter(), 0, 0, 0
        response, status, http_code = None, "unavailable", None
        while self._sdk:
            attempts += 1
            try:
                response = self._sdk.models.generate_content(model=model, contents=contents, config=config)
                status = "ok"
                break
            except errors.APIError as e:
                http_code = e.code
                if e.code == 429:
                    status, limits = "rate_limited", limits + 1
                    if limits <= 2:
                        self._sleep(_retry_delay(e, limits))
                        continue
                else:
                    status = "timeout" if e.code == 504 else "unavailable"
                break
            except Exception as e:
                if "timeout" in type(e).__name__.lower():
                    status, timeouts = "timeout", timeouts + 1
                    if timeouts <= 1:
                        continue
                else:
                    status = "unavailable"
                break
        usage = response.usage_metadata if response else None
        meta = {
            "role": role, "model": model, "status": status, "attempts": attempts, "http_code": http_code,
            "latency_ms": round((time.perf_counter() - started) * 1000),
            "input_tokens": usage.prompt_token_count if usage else None,
            "output_tokens": usage.candidates_token_count if usage else None,
        }
        if attempts:
            self.last = {"status": status, "model": model, "role": role, "http_code": http_code, "at": time.time()}
        return CallResult(status, response, meta)


def answer_text(response: types.GenerateContentResponse) -> str:
    """Visible text only: skips function calls and thinking."""
    if not response.candidates or not response.candidates[0].content:
        return ""
    return "".join(p.text for p in response.candidates[0].content.parts or [] if p.text and not p.thought)


def generate_model(client: GeminiClient, role: str, model: str, prompt: str, contents: str, schema):
    """Structured output with one repair retry. Returns (status, parsed or None, [meta])."""
    config = types.GenerateContentConfig(
        system_instruction=prompt, response_mime_type="application/json", response_schema=schema)
    metas = []
    for _ in range(2):
        call = client.generate(role, model, contents, config)
        metas.append(call.meta)
        if call.status != "ok":
            return call.status, None, metas
        try:
            return "ok", schema.model_validate_json(answer_text(call.response)), metas
        except ValueError:
            call.meta["status"] = "invalid_output"
    return "invalid_output", None, metas
