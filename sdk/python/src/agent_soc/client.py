"""The public SDK. See docs/guides/SDK.md.

After construction, nothing in this module raises because of monitoring: problems are counted and
logged, and the agent carries on. Exceptions from the agent's own code pass through unchanged.
"""

import asyncio
import atexit
import functools
import inspect
import json
import logging
import os
import threading
import time
import weakref
from collections.abc import Callable, Iterable, Mapping
from contextvars import ContextVar, Token
from datetime import UTC, datetime
from types import TracebackType
from typing import Any, Literal, ParamSpec, Self, TypeVar, cast
from urllib.parse import urlsplit
from uuid import UUID, uuid4

import httpx2
from agent_soc_contract import MAX_BATCH_EVENTS, Redactor

from ._exporter import Exporter, Stats
from ._prepare import prepare
from ._snapshot import snapshot, text

log = logging.getLogger("agent_soc")

P = ParamSpec("P")
R = TypeVar("R")

Classification = Literal["public", "internal", "confidential", "restricted", "unknown"]
Trust = Literal["trusted", "untrusted", "unknown"]
SourceKind = Literal["user", "system", "file", "web", "email", "database", "tool", "agent"]
Status = Literal["ok", "error", "timeout", "denied", "cancelled"]

_session: ContextVar["Session | None"] = ContextVar("agent_soc_session", default=None)
_parent: ContextVar[UUID | None] = ContextVar("agent_soc_parent", default=None)


def current_session() -> "Session | None":
    return _session.get()


def _quiet[**Q, T](function: Callable[Q, T]) -> Callable[Q, T | None]:
    """Monitoring must never break the agent."""

    @functools.wraps(function)
    def wrapper(*args: Q.args, **kwargs: Q.kwargs) -> T | None:
        try:
            return function(*args, **kwargs)
        except Exception as error:
            log.warning("could not record (%s in %s)", type(error).__name__, function.__name__)
            return None

    return wrapper


def source(kind: SourceKind, uri: str | None = None, trust: Trust = "unknown") -> dict[str, Any]:
    """Where content came from. Mark anything an outsider could have written as untrusted."""
    return {"kind": kind, "uri": text(uri) if uri else None, "trust": trust}


class AgentSoc:
    """One per process and agent. Thread-safe.

    Raises ValueError for a wrong configuration, at start-up, where it can be noticed.
    """

    def __init__(
        self,
        endpoint: str,
        api_key: str,
        *,
        capture_content: bool = True,
        redact_fields: Iterable[str] = (),
        max_buffered_events: int = 10_000,
        batch_size: int = 100,
        flush_interval: float = 1.0,
        timeout: float = 10.0,
        transport: httpx2.BaseTransport | None = None,
    ) -> None:
        parts = urlsplit(endpoint)
        local = parts.hostname in ("localhost", "127.0.0.1", "::1")
        if not parts.hostname or parts.scheme not in ("http", "https"):
            raise ValueError("endpoint must be an http(s) URL")
        if parts.scheme == "http" and not local:
            raise ValueError("endpoint must use https, because the API key is sent to it")
        if not api_key.startswith("asoc_") or not api_key.isascii():
            raise ValueError("api_key is not an Agent SOC agent key")
        if not 1 <= batch_size <= MAX_BATCH_EVENTS or max_buffered_events < 1 or flush_interval < 0:
            raise ValueError(f"batch_size must be 1 to {MAX_BATCH_EVENTS}, and the other limits positive")

        redactor = Redactor(extra_names=redact_fields)

        def client() -> httpx2.Client:
            # Redirects are not followed: they could carry the key to another host.
            return httpx2.Client(
                base_url=endpoint.rstrip("/"),
                headers={"authorization": f"Bearer {api_key}"},
                timeout=timeout,
                transport=transport,
                follow_redirects=False,
            )

        self._exporter = Exporter(
            client,
            lambda raw: prepare(raw, redactor, capture_content),
            max_events=max_buffered_events,
            batch_size=batch_size,
            interval=flush_interval,
        )
        reference = weakref.ref(self._exporter)
        atexit.register(lambda: (exporter := reference()) and exporter.close(2.0))

    @classmethod
    def from_env(cls, **options: Any) -> Self:
        """Uses ASOC_ENDPOINT and ASOC_AGENT_KEY."""
        try:
            return cls(os.environ["ASOC_ENDPOINT"], os.environ["ASOC_AGENT_KEY"], **options)
        except KeyError as error:
            raise ValueError(f"{error.args[0]} is not set") from None

    def session(self, task: str, *, allowed_tools: Iterable[str] = (), session_id: UUID | None = None) -> "Session":
        """One user conversation or job. Use it as a context manager, sync or async."""
        return Session(self, task, list(allowed_tools), session_id or uuid4())

    def tool(
        self,
        name: str | None = None,
        *,
        resource: str | Callable[..., str | None] | None = None,
        classification: Classification = "unknown",
        result_classification: Classification | Callable[[Any], Classification] = "unknown",
        result_source: SourceKind = "tool",
        result_trust: Trust | Callable[[Any], Trust] = "unknown",
        output: Callable[[Any], Any] | None = None,
    ) -> Callable[[Callable[P, R]], Callable[P, R]]:
        """Record every call of a function, sync or async, in the current session.

        `resource` names the argument that holds the resource, or is a function of the arguments.
        `output` picks what to record from the function's result; by default, all of it.
        Outside a session the function runs normally and nothing is recorded.
        """

        def decorate(function: Callable[P, R]) -> Callable[P, R]:
            if inspect.isgeneratorfunction(function) or inspect.isasyncgenfunction(function):
                raise TypeError("generators are not supported; use session.tool() inside instead")
            tool_name = name or getattr(function, "__name__", "tool")
            signature = inspect.signature(function)

            def start(args: tuple[Any, ...], kwargs: dict[str, Any]) -> "ToolSpan | None":
                session = _session.get()
                if session is None or session.owner is not self:
                    log.debug("tool called outside a session; not recorded")
                    return None
                bound = signature.bind(*args, **kwargs)
                bound.apply_defaults()
                arguments = {k: v for k, v in bound.arguments.items() if k not in ("self", "cls")}
                target = resource(*args, **kwargs) if callable(resource) else arguments.get(resource or "")
                return session.tool(
                    tool_name,
                    arguments,
                    resource=target if isinstance(target, str) else None,
                    classification=classification,
                )

            def finish(span: "ToolSpan", result: Any) -> None:
                label = result_classification(result) if callable(result_classification) else result_classification
                trust = result_trust(result) if callable(result_trust) else result_trust
                origin = source(result_source, span.resource, trust)
                span.result(output(result) if output else result, source=origin, classification=label)

            if inspect.iscoroutinefunction(function):

                @functools.wraps(function)
                async def async_wrapper(*args: Any, **kwargs: Any) -> Any:
                    span = _quiet(start)(args, kwargs)
                    if span is None:
                        return await function(*args, **kwargs)
                    with span:
                        result = await function(*args, **kwargs)
                        _quiet(finish)(span, result)
                        return result

                return cast(Callable[P, R], async_wrapper)

            @functools.wraps(function)
            def wrapper(*args: P.args, **kwargs: P.kwargs) -> R:
                span = _quiet(start)(args, kwargs)
                if span is None:
                    return function(*args, **kwargs)
                with span:
                    result = function(*args, **kwargs)
                    _quiet(finish)(span, result)
                    return result

            return wrapper

        return decorate

    def stats(self) -> Stats:
        """Counts of recorded, sent, rejected, dropped, invalid and pending events."""
        return self._exporter.stats()

    def flush(self, timeout: float = 10.0) -> bool:
        """Blocks until everything is delivered. In async code, use `asyncio.to_thread`."""
        return self._exporter.flush(timeout)

    def close(self, timeout: float = 10.0) -> bool:
        """Flush and stop. Returns False if events were left undelivered."""
        return self._exporter.close(timeout)

    def __enter__(self) -> Self:
        return self

    def __exit__(self, *_: object) -> None:
        self.close()

    def record(self, event: dict[str, Any]) -> None:
        """Queue an event that is already in contract form. Used by the OpenTelemetry exporter."""
        self._exporter.add(event)


class _Span:
    """Works with both `with` and `async with`; entering and leaving never block."""

    def _open(self) -> None: ...

    def _close(self, error: BaseException | None) -> None: ...

    def __enter__(self) -> Self:
        self._open()
        return self

    def __exit__(
        self, kind: type[BaseException] | None, error: BaseException | None, trace: TracebackType | None
    ) -> Literal[False]:
        self._close(error)
        return False

    async def __aenter__(self) -> Self:
        return self.__enter__()

    async def __aexit__(
        self, kind: type[BaseException] | None, error: BaseException | None, trace: TracebackType | None
    ) -> Literal[False]:
        return self.__exit__(kind, error, trace)


class Session(_Span):
    def __init__(self, owner: AgentSoc, task: str, allowed_tools: list[str], session_id: UUID) -> None:
        self.owner = owner
        self.id = session_id
        self._task = task
        self._allowed_tools = allowed_tools
        self._execution = uuid4()
        self._sequence = 0
        self._lock = threading.Lock()
        self._token: Token[Session | None] | None = None
        self._results: list[UUID] = []

    @property
    def result_ids(self) -> list[UUID]:
        """Results of all tools finished so far, for `inputs` when the model sees the whole history."""
        return list(self._results)

    @_quiet
    def _open(self) -> None:
        self._token = _session.set(self)
        task, tools = text(str(self._task)), [text(str(t)) for t in self._allowed_tools[:200]]
        self._emit({"event_type": "session.start", "task": task, "allowed_tools": tools})

    @_quiet
    def _close(self, error: BaseException | None) -> None:
        if self._token is not None:
            token, self._token = self._token, None
            try:
                _session.reset(token)
            except ValueError:  # left in another context than it was entered in
                _session.set(None)
        status, info = _outcome(error)
        # A session has no "timeout" status.
        self._emit(
            {
                "event_type": "session.end",
                "status": "error" if status == "timeout" else status,
                "error": info if status != "cancelled" else None,
            }
        )

    def new_execution(self) -> None:
        """Start another run of the agent loop in the same session."""
        with self._lock:
            self._execution, self._sequence = uuid4(), 0

    @_quiet
    def user_request(self, content: str, *, trust: Trust = "trusted", uri: str | None = None) -> UUID:
        return self._emit(
            {
                "event_type": "user.request",
                "content": {"value": text(content)},
                "source": source("user", uri, trust),
            }
        )

    @_quiet
    def content(self, content: str, *, source: Mapping[str, Any], classification: Classification = "unknown") -> UUID:
        """Content that reached the agent other than through a tool, such as a retrieved document."""
        return self._emit(
            {
                "event_type": "content.retrieved",
                "content": {"value": text(content)},
                "source": dict(source),
                "data_classification": classification,
            }
        )

    def model(self, provider: str, model: str, *, inputs: Iterable[UUID | None] = ()) -> "ModelSpan":
        """A model call. `inputs` are the events whose content was in the model's context."""
        return ModelSpan(self, provider, model, inputs)

    def tool(
        self,
        name: str,
        arguments: Mapping[str, Any] | None = None,
        *,
        resource: str | None = None,
        classification: Classification = "unknown",
        parent: UUID | None = None,
        call_id: str | None = None,
    ) -> "ToolSpan":
        """A tool call. `parent` is the event that led to it, normally the model call."""
        return ToolSpan(self, name, arguments or {}, resource, classification, parent, call_id)

    @_quiet
    def config_changed(self, changed_keys: Iterable[str], before_hash: str, after_hash: str) -> UUID:
        return self._emit(
            {
                "event_type": "agent.config_changed",
                "changed_keys": [text(str(k)) for k in changed_keys][:100],
                "before_hash": before_hash,
                "after_hash": after_hash,
            }
        )

    def _emit(
        self,
        payload: dict[str, Any],
        *,
        event_id: UUID | None = None,
        parent: UUID | None = None,
        duration_ms: int | None = None,
    ) -> UUID:
        event_id = event_id or uuid4()
        parent = parent or _parent.get()
        trace_id, span_id = _trace_context()
        with self._lock:  # numbering and queueing together, so that order and numbers agree
            event = {
                "event_id": event_id,
                "session_id": self.id,
                "execution_id": self._execution,
                "parent_event_id": parent if parent != event_id else None,
                "sequence": self._sequence,
                "occurred_at": datetime.now(UTC),
                "duration_ms": duration_ms,
                "trace_id": trace_id,
                "span_id": span_id,
                "payload": payload,
            }
            self._sequence += 1
            self.owner.record(event)
        return event_id


class _TimedSpan(_Span):
    """Its event is the parent of whatever is recorded inside it."""

    def __init__(self, session: Session) -> None:
        self._session = session
        self.event_id = uuid4()
        self._started = 0.0
        self._outer: UUID | None = None

    def _enter_context(self) -> None:
        self._outer = _parent.get()
        _parent.set(self.event_id)
        self._started = time.perf_counter()

    def _leave_context(self) -> int:
        _parent.set(self._outer)
        return max(0, round((time.perf_counter() - self._started) * 1000))


class ModelSpan(_TimedSpan):
    def __init__(self, session: Session, provider: str, model: str, inputs: Iterable[UUID | None]) -> None:
        super().__init__(session)
        self._payload: dict[str, Any] = {
            "event_type": "model.invocation",
            "provider": provider,
            "request_model": model,
            "input_event_ids": [i for i in inputs if i is not None][:500],
        }

    @_quiet
    def _open(self) -> None:
        self._enter_context()

    @_quiet
    def result(
        self,
        output: Any = None,
        *,
        response_model: str | None = None,
        input_tokens: int | None = None,
        output_tokens: int | None = None,
    ) -> None:
        self._payload |= {
            "output": _output(output),
            "response_model": response_model,
            "input_tokens": input_tokens,
            "output_tokens": output_tokens,
        }

    @_quiet
    def _close(self, error: BaseException | None) -> None:
        duration = self._leave_context()
        status, info = _outcome(error)
        self._payload |= {"status": "error" if status == "cancelled" else status, "error": info}
        self._session._emit(self._payload, event_id=self.event_id, duration_ms=duration)


class ToolSpan(_TimedSpan):
    def __init__(
        self,
        session: Session,
        name: str,
        arguments: Mapping[str, Any],
        resource: str | None,
        classification: Classification,
        parent: UUID | None,
        call_id: str | None,
    ) -> None:
        super().__init__(session)
        self.resource = resource
        self._parent = parent
        self._name = name
        self._arguments = arguments
        self._classification = classification
        self._call_id = call_id or str(self.event_id)
        self._result: dict[str, Any] = {"status": "ok", "output": None, "source": source("tool")}
        self.result_id = uuid4()

    @_quiet
    def _open(self) -> None:
        """Recorded before the tool runs, so a call that never returns is still visible."""
        try:
            self._session._emit(
                {
                    "event_type": "tool.call",
                    "call_id": self._call_id,
                    "tool_name": self._name,
                    "arguments": snapshot(dict(self._arguments)),
                    "resource": text(self.resource) if self.resource else None,
                    "data_classification": self._classification,
                },
                event_id=self.event_id,
                parent=self._parent,
            )
        finally:
            self._enter_context()

    @_quiet
    def result(
        self,
        output: Any = None,
        *,
        source: Mapping[str, Any] | None = None,
        classification: Classification = "unknown",
        status: Status = "ok",
    ) -> UUID:
        """Describe the outcome. Returns the ID of the result event, for use in `inputs`."""
        self._result |= {"status": status, "output": _output(output), "data_classification": classification}
        if source is not None:
            self._result["source"] = dict(source)
        return self.result_id

    @_quiet
    def _close(self, error: BaseException | None) -> None:
        duration = self._leave_context()
        if error is not None:
            self._result["status"], self._result["error"] = _outcome(error)
        elif self._result["status"] in ("error", "timeout"):
            self._result["error"] = {"type": "reported", "message": "the tool reported a failure"}
        self._session._emit(
            {
                "event_type": "tool.result",
                "call_id": self._call_id,
                "tool_name": self._name,
                "resource": text(self.resource) if self.resource else None,
                **self._result,
            },
            event_id=self.result_id,
            parent=self.event_id,
            duration_ms=duration,
        )
        self._session._results.append(self.result_id)


def _output(value: Any) -> dict[str, Any] | None:
    if value is None:
        return None
    if isinstance(value, str):
        return {"value": text(value)}
    return {"value": text(json.dumps(snapshot(value), ensure_ascii=False))}


def _outcome(error: BaseException | None) -> tuple[Status, dict[str, str] | None]:
    if error is None:
        return "ok", None
    try:
        message = text(str(error))
    except Exception:
        message = ""
    info = {"type": type(error).__name__, "message": message}
    if isinstance(error, TimeoutError):
        return "timeout", info
    if isinstance(error, asyncio.CancelledError | KeyboardInterrupt | SystemExit | GeneratorExit):
        return "cancelled", info
    return "error", info


def _trace_context() -> tuple[str | None, str | None]:
    """The current OpenTelemetry span, if the agent uses OpenTelemetry."""
    try:
        from opentelemetry import trace
    except ImportError:
        return None, None
    context = trace.get_current_span().get_span_context()
    if not context.is_valid:
        return None, None
    return f"{context.trace_id:032x}", f"{context.span_id:016x}"
