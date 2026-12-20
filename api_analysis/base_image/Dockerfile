FROM ubuntu:24.04
ENV DEBIAN_FRONTEND=noninteractive

# Multi-runtime base image for language/framework-agnostic API sandbox verification (api-qa-base)
RUN apt-get update && apt-get install -y \
    curl jq git ca-certificates \
    python3 python3-pip python3-venv \
    nodejs npm \
    golang-go \
    openjdk-21-jdk-headless \
    php-cli \
    ruby \
    && rm -rf /var/lib/apt/lists/*

# Default Python packages for API unit/mock testing
RUN pip3 install --no-cache-dir --break-system-packages \
    pytest httpx requests fastapi starlette "flask[async]" pydantic \
    flask-jwt-extended PyJWT flask-cors sqlalchemy

WORKDIR /app
