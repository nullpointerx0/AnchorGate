# One image for every service (gateway, API, mock services, lab clients).
# Multi-arch: builds on x86_64 laptops and on a Raspberry Pi (arm64).
FROM python:3.12-slim

# iptables: NAT on the lab gateway. Nothing else from apt is needed
# (capture uses raw sockets, routing uses pyroute2).
RUN apt-get update \
 && apt-get install -y --no-install-recommends iptables \
 && rm -rf /var/lib/apt/lists/*

WORKDIR /app
COPY requirements/base.txt requirements/base.txt
RUN pip install --no-cache-dir -r requirements/base.txt

COPY pyproject.toml README.md ./
COPY src ./src
RUN pip install --no-cache-dir --no-deps .

ENV PYTHONUNBUFFERED=1
CMD ["anchorgate", "--help"]
