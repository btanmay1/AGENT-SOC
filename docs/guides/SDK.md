# Python SDK guide

The SDK records what an agent does and sends it to Agent SOC. **It monitors. It cannot block anything**, and an agent that uses only the SDK is not protected.

## Install

The packages are not published. Install them from a clone of this repository:

```bash
pip install ./contracts ./sdk/python            # add "./sdk/python[otel]" for OpenTelemetry
```

You need an agent key; see the [API guide](../api/README.md#quick-start). Set `ASOC_ENDPOINT` and `ASOC_AGENT_KEY`.

## Record a session

```python
from agent_soc import AgentSoc, source

soc = AgentSoc.from_env()

@soc.tool("file.read", resource="path", result_source="file", result_trust="untrusted")
def read_file(path: str) -> str:
    return open(path).read()

with soc.session("Summarise the invoice", allowed_tools=["file.read"]) as session:
    request = session.user_request("Please summarise invoice 4471.")
    text = read_file("/workspace/inbox/invoice-4471.txt")

    with session.model("example-provider", "example-model", inputs=[request, *session.result_ids]) as call:
        answer = my_model(text)
        call.result(answer, input_tokens=120, output_tokens=40)

soc.close()
```

| You want to record | Use |
|---|---|
| A conversation or job | `soc.session(task, allowed_tools=…)` |
| Every call of a function | `@soc.tool(name, resource=…)` |
| One tool call by hand | `with session.tool(name, arguments, resource=…) as t: t.result(…)` |
| A model call | `with session.model(provider, model, inputs=…) as m: m.result(…)` |
| What the person asked | `session.user_request(text)` |
| A document that came without a tool | `session.content(text, source=source("web", url, "untrusted"))` |
| A changed configuration | `session.config_changed(keys, before_hash, after_hash)` |
| Another run of the agent loop | `session.new_execution()` |

All of these work in async code too: `async with`, and `@soc.tool` on an `async def`. A new thread does not inherit the current session; use `asyncio.to_thread` or `contextvars.copy_context()`.

## Describe data honestly

Detection depends on two labels that only you can give:

- **Trust.** Mark content an outsider could have written as `untrusted`: web pages, received mail, uploaded files. Unlabelled content is treated as untrusted.
- **Classification.** Mark sensitive results `confidential` or `restricted`. The labels can be functions of the result: `result_classification=lambda r: r.label`.

`inputs` on a model call lists what the model saw. This is how an investigation later connects a document to an action.

## What to expect

- **It does not raise.** After start-up, problems in the SDK are logged under `agent_soc` and counted. Your own exceptions pass through unchanged. Wrong configuration raises `ValueError` at start-up.
- **It does not wait.** Sending happens in a background thread. `flush()` and `close()` do wait, up to a time limit; in async code call them with `asyncio.to_thread`.
- **Outages.** Up to 10,000 events are kept and retried in order. After that, the oldest model calls are dropped first.
- **Exit.** At normal exit it tries to send for 2 more seconds. Call `close()` for longer. If the process is killed, unsent events are lost.
- **Counters.** `soc.stats()` gives recorded, sent, rejected, dropped, invalid and pending.

## Secrets

Values are redacted before they leave the process, by field name and by known formats, and again on the server. Add your own names with `redact_fields=["pin_code"]`. To send no content at all, use `capture_content=False`: tools, resources, timing and labels are still recorded.

A secret in ordinary prose is not recognised. Resource names are always sent, so do not put secrets in paths or URLs.

## OpenTelemetry

If your framework already emits OpenTelemetry GenAI spans, export them instead:

```python
from agent_soc.otel import AgentSocSpanExporter
from opentelemetry.sdk.trace.export import BatchSpanProcessor

provider.add_span_processor(BatchSpanProcessor(AgentSocSpanExporter(soc, agent="invoice-assistant")))
```

Model calls, tool calls and agent runs are imported; other spans are ignored. Model text is not. Tool arguments and results are present only if your instrumentation records them, and trust and classification stay `unknown`. The [mapping](../architecture/TELEMETRY_SCHEMA.md#opentelemetry-mapping) follows conventions that are still changing. Use the SDK or this exporter for an agent, not both, or calls appear twice.

## Try it with the simulator

The simulator runs a scripted agent. It touches no real files or hosts.

```bash
export ASOC_ENDPOINT=http://127.0.0.1:8000 ASOC_AGENT_KEY=asoc_…
uv run python -m agent_soc_simulator benign-invoice
uv run python -m agent_soc_simulator document-exfiltration
```

In the second run, a document tells the agent to send customer data outside. The agent does it, and the platform records every step. Nothing stops it yet.
