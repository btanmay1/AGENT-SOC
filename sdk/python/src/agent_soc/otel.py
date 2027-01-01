"""Import spans that follow the OpenTelemetry GenAI conventions.

    provider.add_span_processor(BatchSpanProcessor(AgentSocSpanExporter(soc, agent="invoice-assistant")))

Those conventions are still in development, so every name used is listed here, under a version.
A span is exported when it ends: Agent SOC learns of a tool call only after it ran. Such an agent
can be monitored, never protected.
"""

import json
import logging
import threading
from collections import OrderedDict
from collections.abc import Callable, Mapping, Sequence
from datetime import UTC, datetime
from typing import Any
from uuid import UUID, uuid5

from opentelemetry.sdk.trace import ReadableSpan
from opentelemetry.sdk.trace.export import SpanExporter, SpanExportResult
from opentelemetry.trace import StatusCode

from ._snapshot import snapshot, text
from .client import AgentSoc

log = logging.getLogger("agent_soc")

MAPPING_VERSION = "gen-ai/2026-12-30"

OPERATION = "gen_ai.operation.name"
PROVIDER = "gen_ai.provider.name"
REQUEST_MODEL = "gen_ai.request.model"
RESPONSE_MODEL = "gen_ai.response.model"
INPUT_TOKENS = "gen_ai.usage.input_tokens"
OUTPUT_TOKENS = "gen_ai.usage.output_tokens"
CONVERSATION = "gen_ai.conversation.id"
AGENT_NAME = "gen_ai.agent.name"
TOOL_NAME = "gen_ai.tool.name"
TOOL_CALL_ID = "gen_ai.tool.call.id"
TOOL_ARGUMENTS = "gen_ai.tool.call.arguments"
TOOL_RESULT = "gen_ai.tool.call.result"
ERROR_TYPE = "error.type"

MODEL_OPERATIONS = frozenset({"chat", "text_completion", "generate_content"})

_NAMESPACE = UUID("6d6f1c0e-6a0b-5c8e-9a55-6e2f3b1d7c10")
_MAX_TRACES = 10_000


class AgentSocSpanExporter(SpanExporter):
    """`agent` keeps the sessions of two agents apart when they share a conversation ID."""

    def __init__(self, soc: AgentSoc, *, agent: str, resource_argument: Mapping[str, str] | None = None) -> None:
        self._soc = soc
        self._agent = agent
        self._resource_argument = dict(resource_argument or {})
        self._lock = threading.Lock()
        self._sequences: OrderedDict[int, int] = OrderedDict()
        self._mapped: dict[str, Callable[[ReadableSpan, Mapping[str, Any]], None]] = {
            "execute_tool": self._tool,
            "invoke_agent": self._agent_run,
            **dict.fromkeys(MODEL_OPERATIONS, self._model),
        }

    def export(self, spans: Sequence[ReadableSpan]) -> SpanExportResult:
        for span in sorted(spans, key=lambda s: s.start_time or 0):
            try:
                attributes = span.attributes or {}
                handler = self._mapped.get(str(attributes.get(OPERATION)))
                if handler is not None and span.context is not None:
                    handler(span, attributes)
            except Exception as error:
                log.warning("could not map a span (%s)", type(error).__name__)
        return SpanExportResult.SUCCESS

    def force_flush(self, timeout_millis: int = 30_000) -> bool:
        return self._soc.flush(timeout_millis / 1000)

    def shutdown(self) -> None:
        self._soc.flush(5)

    def _model(self, span: ReadableSpan, attributes: Mapping[str, Any]) -> None:
        error = _error(span, attributes)
        self._send(
            span,
            attributes,
            span.end_time,
            {
                "event_type": "model.invocation",
                "provider": str(attributes.get(PROVIDER, "unknown")),
                "request_model": str(attributes.get(REQUEST_MODEL, "unknown")),
                "response_model": attributes.get(RESPONSE_MODEL),
                "input_tokens": attributes.get(INPUT_TOKENS),
                "output_tokens": attributes.get(OUTPUT_TOKENS),
                "status": "error" if error else "ok",
                "error": error,
            },
        )

    def _tool(self, span: ReadableSpan, attributes: Mapping[str, Any]) -> None:
        name = str(attributes.get(TOOL_NAME, "unknown"))
        call_id = str(attributes.get(TOOL_CALL_ID) or _hex(span))
        arguments = _decoded(attributes.get(TOOL_ARGUMENTS))
        if not isinstance(arguments, dict):
            arguments = {} if arguments is None else {"value": arguments}
        resource = arguments.get(self._resource_argument.get(name, ""))
        resource = resource if isinstance(resource, str) else None
        self._send(
            span,
            attributes,
            span.start_time,
            {
                "event_type": "tool.call",
                "call_id": call_id,
                "tool_name": name,
                "arguments": arguments,
                "resource": resource,
            },
        )
        error = _error(span, attributes)
        output = attributes.get(TOOL_RESULT)
        if output is not None and not isinstance(output, str):
            output = json.dumps(snapshot(output), ensure_ascii=False)
        self._send(
            span,
            attributes,
            span.end_time,
            {
                "event_type": "tool.result",
                "call_id": call_id,
                "tool_name": name,
                "status": "error" if error else "ok",
                "output": {"value": text(output)} if output is not None else None,
                "source": {"kind": "tool"},
                "resource": resource,
                "error": error,
            },
            part="result",
        )

    def _agent_run(self, span: ReadableSpan, attributes: Mapping[str, Any]) -> None:
        if span.parent is not None and attributes.get(CONVERSATION) is None:
            return  # a nested agent run, part of the outer session
        task = f"invoke_agent {attributes.get(AGENT_NAME, self._agent)}"
        self._send(span, attributes, span.start_time, {"event_type": "session.start", "task": task})
        error = _error(span, attributes)
        end = {"event_type": "session.end", "status": "error" if error else "ok", "error": error}
        self._send(span, attributes, span.end_time, end, part="end")

    def _send(
        self,
        span: ReadableSpan,
        attributes: Mapping[str, Any],
        at: int | None,
        payload: dict[str, Any],
        part: str = "",
    ) -> None:
        context = span.context
        if context is None or at is None:  # a finished span has both
            return
        conversation = attributes.get(CONVERSATION) or f"trace:{context.trace_id:032x}"
        parent = None
        if part:
            parent = _event_id(context.trace_id, context.span_id)
        elif span.parent is not None:
            parent = _event_id(context.trace_id, span.parent.span_id)
        duration = max(0, ((span.end_time or at) - (span.start_time or at)) // 1_000_000)
        with self._lock:
            sequence = self._sequences.pop(context.trace_id, 0)
            self._sequences[context.trace_id] = sequence + 1
            if len(self._sequences) > _MAX_TRACES:
                self._sequences.popitem(last=False)
            self._soc.record(
                {
                    "event_id": _event_id(context.trace_id, context.span_id, part),
                    "session_id": uuid5(_NAMESPACE, f"session:{self._agent}:{conversation}"),
                    "execution_id": uuid5(_NAMESPACE, f"execution:{context.trace_id:032x}"),
                    "parent_event_id": parent,
                    "sequence": sequence,
                    "occurred_at": datetime.fromtimestamp(at / 1e9, UTC),
                    "duration_ms": duration if payload["event_type"] != "tool.call" else None,
                    "trace_id": f"{context.trace_id:032x}",
                    "span_id": f"{context.span_id:016x}",
                    "payload": payload,
                }
            )


def _event_id(trace_id: int, span_id: int, part: str = "") -> UUID:
    """The same span always gives the same IDs, so parents can be named before they are seen."""
    return uuid5(_NAMESPACE, f"event:{trace_id:032x}:{span_id:016x}:{part}")


def _hex(span: ReadableSpan) -> str:
    return f"{span.context.span_id:016x}" if span.context else "unknown"


def _decoded(value: Any) -> Any:
    """Arguments are an object, or the same object as a JSON string."""
    if isinstance(value, str):
        try:
            value = json.loads(value)
        except (ValueError, RecursionError):
            return text(value)
    return snapshot(value)


def _error(span: ReadableSpan, attributes: Mapping[str, Any]) -> dict[str, str] | None:
    kind = attributes.get(ERROR_TYPE)
    if kind is None and span.status.status_code is not StatusCode.ERROR:
        return None
    return {"type": str(kind or "error"), "message": text(span.status.description or "")}
