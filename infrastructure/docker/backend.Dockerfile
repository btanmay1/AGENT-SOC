# One image for the API, the worker and the migration job.
FROM python:3.12-slim AS build
RUN pip install --no-cache-dir --root-user-action=ignore uv==0.11.32
ENV UV_COMPILE_BYTECODE=1 UV_LINK_MODE=copy UV_PYTHON_DOWNLOADS=never
WORKDIR /app
COPY pyproject.toml uv.lock ./
COPY contracts contracts
COPY backend backend
# uv checks the lock file against every workspace member, so their metadata must be present.
COPY sdk/python/pyproject.toml sdk/python/
COPY simulator/pyproject.toml simulator/
RUN uv sync --locked --no-dev --no-editable --package agent-soc-backend

FROM python:3.12-slim
RUN useradd --system --uid 10001 --no-create-home asoc
WORKDIR /app/backend
COPY --from=build /app/.venv /app/.venv
COPY backend/alembic.ini ./
COPY backend/alembic alembic
COPY backend/app app
ENV PATH=/app/.venv/bin:$PATH PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1
USER asoc
EXPOSE 8000
CMD ["uvicorn", "--factory", "app.main:create_app", "--host", "0.0.0.0", "--port", "8000", "--no-access-log", "--no-server-header"]
