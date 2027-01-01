FROM python:3.13.17-slim-bookworm

ARG SOURCE_REVISION=unknown
LABEL org.opencontainers.image.revision=${SOURCE_REVISION} \
      org.opencontainers.image.base.name="python:3.13.17-slim-bookworm"
ENV PYTHONPATH=/app/src \
    PYTHONUNBUFFERED=1 \
    DEMO_IMAGE_BASE=python:3.13.17-slim-bookworm \
    DEMO_IMAGE_REVISION=${SOURCE_REVISION}

RUN apt-get update \
 && apt-get install -y --no-install-recommends iptables libgomp1 \
 && rm -rf /var/lib/apt/lists/*

WORKDIR /app
COPY docker/demo/gateway/requirements.txt /app/requirements.txt
RUN pip install --no-cache-dir --no-deps --only-binary=:all: -r requirements.txt \
 && pip check \
 && printf '#!/bin/sh\nexec python -m anchorgate.cli "$@"\n' > /usr/local/bin/anchorgate \
 && chmod 0755 /usr/local/bin/anchorgate

COPY src /app/src
COPY docker/demo/gateway/gateway.py docker/demo/gateway/claude_gateway.py /app/
ENTRYPOINT ["python", "/app/gateway.py"]
