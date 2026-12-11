FROM golang:1.23 AS build
WORKDIR /src
COPY . .
RUN go build -o /out/server ./cmd/server

FROM debian:12-slim
RUN apt-get update && apt-get install -y ca-certificates && apt-get clean
ADD https://example.com/static.tar.gz /srv/
ADD https://example.com/tool /usr/local/bin/tool
COPY --from=build /out/server /usr/local/bin/server
RUN set -eux; ln -s /usr/local/bin/server /usr/bin/server; server --version
ENTRYPOINT ["/usr/local/bin/docker-entrypoint.sh"]
CMD ["server", "--port", "9000"]
