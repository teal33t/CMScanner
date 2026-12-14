# syntax=docker/dockerfile:1
FROM python:3.12-slim

WORKDIR /app

# Non-root runtime
RUN useradd --create-home --uid 10001 scanner

COPY pyproject.toml README.md LICENSE ./
COPY src ./src

RUN pip install --no-cache-dir -U pip && pip install --no-cache-dir .

USER scanner
ENTRYPOINT ["cmscanner"]
CMD ["--help"]
