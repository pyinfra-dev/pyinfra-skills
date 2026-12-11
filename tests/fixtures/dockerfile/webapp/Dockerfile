# syntax=docker/dockerfile:1
FROM ubuntu:24.04

ARG APP_VERSION=1.2.3
ENV APP_HOME=/opt/webapp \
    PORT=8080 \
    PYTHONUNBUFFERED=1

LABEL org.opencontainers.image.title="webapp"

RUN apt-get update \
    && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
        python3 python3-venv ca-certificates curl \
    && rm -rf /var/lib/apt/lists/*

RUN groupadd --system webapp && useradd --system -g webapp -d $APP_HOME -s /usr/sbin/nologin webapp

WORKDIR $APP_HOME
COPY requirements.txt .
COPY app/ ./app/
COPY --chown=webapp:webapp config.ini /etc/webapp/config.ini

RUN mkdir -p /var/lib/webapp && chown webapp:webapp /var/lib/webapp
RUN python3 -m venv venv && ./venv/bin/pip install --no-cache-dir -r requirements.txt
RUN echo "version=$APP_VERSION" > /opt/webapp/VERSION

USER webapp
EXPOSE 8080
VOLUME /var/lib/webapp
HEALTHCHECK CMD curl -f http://localhost:8080/ || exit 1
CMD ["./venv/bin/python", "-m", "app.main"]
