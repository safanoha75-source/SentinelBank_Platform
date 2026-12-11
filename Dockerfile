FROM python:3.14-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PYTHONPATH=/app \
    TZ=Africa/Cairo

WORKDIR /app

RUN apt-get update && apt-get install -y --no-install-recommends \
    libgomp1 \
    curl \
    gnupg2 \
    ca-certificates \
    tzdata \
    unixodbc \
    unixodbc-dev \
    gcc \
    g++ \
    && . /etc/os-release \
    && (curl -fsSL -O "https://packages.microsoft.com/config/debian/${VERSION_ID}/packages-microsoft-prod.deb" \
        || curl -fsSL -O "https://packages.microsoft.com/config/debian/12/packages-microsoft-prod.deb") \
    && dpkg -i packages-microsoft-prod.deb \
    && rm -f packages-microsoft-prod.deb \
    && apt-get update \
    && ACCEPT_EULA=Y apt-get install -y --no-install-recommends msodbcsql18 \
    && rm -rf /var/lib/apt/lists/*

COPY requirements-docker.txt /app/requirements-docker.txt
RUN pip install --no-cache-dir -r /app/requirements-docker.txt

COPY agents /app/agents
COPY api /app/api
COPY configs /app/configs
COPY dashboard /app/dashboard
COPY simulator /app/simulator
COPY src /app/src

EXPOSE 5000 8000 8050
