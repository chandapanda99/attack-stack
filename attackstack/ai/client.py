"""Talks to whichever provider a connection names. Only this file knows Pydantic AI."""

from __future__ import annotations

import re
from collections.abc import Callable
from urllib.parse import urlparse

from pydantic import BaseModel
from pydantic_ai import Agent, ModelRetry, PromptedOutput
from pydantic_ai import exceptions as errors
from pydantic_ai.models import Model
from pydantic_ai.settings import ModelSettings

from .connections import NEEDS_KEY, Connection

ANSWER_LIMIT = 8000
CLOUD_TIMEOUT = 90.0
LOCAL_TIMEOUT = 240.0

# Reasoning counts towards the answer limit, so high effort needs more room and more time
HIGH_EFFORT = {"high", "xhigh", "max"}
HIGH_EFFORT_ANSWER_LIMIT = 20000
HIGH_EFFORT_TIMEOUT = 240.0


class AIUnavailable(Exception):
    """The AI gave no usable answer. The message is written for the user."""


class AIRefused(AIUnavailable):
    """A safety check at the service blocked the request."""


class InvalidAnswer(ValueError):
    """Raised by a check to make the AI try again, with the reason."""


def build_model(connection: Connection, key: str | None) -> Model:
    match connection.kind:
        case "openai":
            from pydantic_ai.models.openai import OpenAIResponsesModel
            from pydantic_ai.providers.openai import OpenAIProvider

            return OpenAIResponsesModel(connection.model, provider=OpenAIProvider(api_key=key))
        case "azure":
            from pydantic_ai.models.openai import OpenAIChatModel, OpenAIResponsesModel
            from pydantic_ai.providers.azure import AzureProvider

            provider = AzureProvider(azure_endpoint=azure_address(connection), api_version=connection.api_version, api_key=key)
            if uses_azure_responses(connection):
                return OpenAIResponsesModel(connection.model, provider=provider)
            return OpenAIChatModel(connection.model, provider=provider)
        case "claude":
            from pydantic_ai.models.anthropic import AnthropicModel
            from pydantic_ai.providers.anthropic import AnthropicProvider

            return AnthropicModel(connection.model, provider=AnthropicProvider(api_key=key))
        case "ollama":
            from pydantic_ai.models.ollama import OllamaModel
            from pydantic_ai.providers.ollama import OllamaProvider

            provider = OllamaProvider(base_url=ollama_address(connection), api_key=key)
            return OllamaModel(connection.model, provider=provider)
        case "compatible":
            from pydantic_ai.models.openai import OpenAIChatModel
            from pydantic_ai.providers.openai_compatible import OpenAICompatibleProvider

            provider = OpenAICompatibleProvider("compatible", base_url=connection.address, api_key=key)
            return OpenAIChatModel(connection.model, provider=provider)


def azure_address(connection: Connection) -> str:
    """Accept the plain resource address and add the path Azure's current API needs."""
    address = (connection.address or "").rstrip("/")
    if connection.api_version or urlparse(address).path.strip("/"):
        return address + "/"
    return f"{address}/openai/v1/"


def uses_azure_responses(connection: Connection) -> bool:
    """Azure's current API has the Responses API. Newer models only combine reasoning with a fixed answer format there.

    Dated API versions and other addresses keep the older chat API, as they may not have it.
    """
    return not connection.api_version and azure_address(connection).endswith("/openai/v1/")


def ollama_address(connection: Connection) -> str:
    address = (connection.address or "").rstrip("/")
    return address if urlparse(address).path.strip("/") else f"{address}/v1"


def model_settings(connection: Connection) -> ModelSettings:
    effort = connection.reasoning_effort
    limit = HIGH_EFFORT_ANSWER_LIMIT if effort in HIGH_EFFORT else ANSWER_LIMIT
    if connection.kind == "azure" and uses_azure_responses(connection):
        from pydantic_ai.models.openai import OpenAIResponsesModelSettings

        # This API keeps every reply for 30 days unless told not to. The app never looks them up again.
        settings = OpenAIResponsesModelSettings(max_tokens=limit, openai_store=False)
        if effort is not None:
            settings["openai_reasoning_effort"] = effort
        return settings
    if effort is None:
        return ModelSettings(max_tokens=limit)
    if connection.kind in ("azure", "ollama", "compatible"):
        # Pydantic AI drops `thinking` for models it does not recognise, such as Azure deployments.
        from pydantic_ai.models.openai import OpenAIChatModelSettings

        return OpenAIChatModelSettings(max_tokens=limit, openai_reasoning_effort=effort)
    return ModelSettings(max_tokens=limit, thinking=effort)


def time_limit(connection: Connection) -> float:
    if connection.kind == "ollama":
        return LOCAL_TIMEOUT
    return HIGH_EFFORT_TIMEOUT if connection.reasoning_effort in HIGH_EFFORT else CLOUD_TIMEOUT


class AIClient:
    """Asks a connection for an answer in a fixed format and checks it."""

    def __init__(self, make_model: Callable[[Connection, str | None], Model] = build_model):
        self._make_model = make_model
        # Models that only manage the fixed format when it is described in the prompt.
        self._needs_prompted_format: set[tuple[str, str | None, str]] = set()
        # Models known to manage the fixed format. If one rejects a request, the format is not the reason.
        self._manages_format: set[tuple[str, str | None, str]] = set()

    async def ask[T: BaseModel](
        self,
        connection: Connection,
        key: str | None,
        *,
        instructions: str,
        prompt: str,
        answer: type[T],
        check: Callable[[T], None] | None = None,
    ) -> T:
        if connection.kind in NEEDS_KEY and not key:
            raise AIUnavailable(f"{connection.name} has no key. Look in AI settings.")
        identity = (connection.kind, connection.address, connection.model)
        try:
            model = self._make_model(connection, key)
            if identity not in self._needs_prompted_format:
                try:
                    reply = await self._run(connection, model, instructions, prompt, answer, check)
                    self._manages_format.add(identity)
                    return reply
                except _FORMAT_PROBLEMS as problem:
                    if isinstance(problem, _NOT_FORMAT_PROBLEMS) or refused(problem):
                        raise
                    if identity in self._manages_format and isinstance(problem, errors.ModelRequestRejectedError):
                        raise
            reply = await self._run(connection, model, instructions, prompt, answer, check, prompted=True)
            self._needs_prompted_format.add(identity)
            return reply
        except Exception as problem:
            failure = AIRefused if refused(problem) else AIUnavailable
            raise failure(describe(problem, connection)) from problem

    async def _run[T: BaseModel](
        self,
        connection: Connection,
        model: Model,
        instructions: str,
        prompt: str,
        answer: type[T],
        check: Callable[[T], None] | None,
        prompted: bool = False,
    ) -> T:
        agent = Agent(
            model,
            output_type=PromptedOutput(answer) if prompted else answer,
            instructions=instructions,
            retries=2,
            model_settings=model_settings(connection),
        )

        if check is not None:

            @agent.output_validator
            def validate(value: T) -> T:
                try:
                    check(value)
                except InvalidAnswer as problem:
                    raise ModelRetry(str(problem)) from problem
                return value

        result = await agent.run(prompt, timeout=time_limit(connection))
        return result.output


_FORMAT_PROBLEMS = (errors.UnexpectedModelBehavior, errors.ModelRequestRejectedError)
_NOT_FORMAT_PROBLEMS = (
    errors.ContentFilterError,
    errors.ModelAuthenticationError,
    errors.ModelNotFoundError,
    errors.ModelContextWindowExceededError,
)


def error_code(body: object) -> str | None:
    """The short code a service gives for an error. Its full message is left out, as it could repeat what was sent."""
    if isinstance(body, dict):
        inner = body.get("error")
        code = (inner if isinstance(inner, dict) else body).get("code")
        if isinstance(code, str) and re.fullmatch(r"[A-Za-z][A-Za-z_]{2,39}", code):
            return code
    return None


# The codes that OpenAI and Azure give when a safety check blocks a request.
SAFETY_CODES = {"content_filter", "cyber_policy"}


def refused(problem: Exception) -> bool:
    """A safety check blocked this request. Do not send it again: repeated blocks can limit the account."""
    if isinstance(problem, errors.ContentFilterError):
        return True
    return isinstance(problem, errors.ModelHTTPError) and error_code(problem.body) in SAFETY_CODES


def describe(problem: Exception, connection: Connection) -> str:
    """Say what went wrong and what to do about it."""
    name = connection.name
    match problem:
        case errors.ContentFilterError():
            return f"{name} declined to answer."
        case _ if refused(problem):
            return f"A safety check at {name} blocked this request ({error_code(problem.body)})."
        case errors.ModelAuthenticationError():
            return f"{name} did not accept the key. Check the key in AI settings."
        case errors.ModelNotFoundError():
            return f'{name} has no model called "{connection.model}". Check the model name.'
        case errors.ModelQuotaExceededError():
            return f"The account for {name} has run out of credit or quota."
        case errors.ModelRateLimitError():
            return f"{name} is limiting requests. Wait a minute, then try again."
        case errors.ModelTimeoutError() | errors.ModelRequestTimeout() | errors.RunTimedOut():
            return f"{name} took too long to answer."
        case errors.ModelConnectionError():
            return f"Could not reach {name}. Check the address and that the service is running."
        case errors.ModelUnavailableError() | errors.ModelServerError():
            return f"{name} is having problems right now. Try again later."
        case errors.UnexpectedModelBehavior():
            return f"{name} did not answer in the format the app needs. Try a more capable model."
        case errors.ModelHTTPError(status_code=status):
            code = error_code(problem.body)
            return f"{name} rejected the request (error {status}{f', {code}' if code else ''})."
        case _:
            return f"{name} could not be used ({type(problem).__name__})."
