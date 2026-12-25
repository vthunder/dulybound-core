# syntax=docker/dockerfile:1
# The record's witness: litewitness (filippo.io/torchwood), as it comes, at a
# pinned version. It checks that each state of the log extends the last and
# countersigns it with an ML-DSA-44 key. Build context = repo root.
FROM golang:1.27-bookworm AS build
ENV CGO_ENABLED=0
ARG TORCHWOOD=v0.11.0
RUN go install filippo.io/torchwood/cmd/litewitness@${TORCHWOOD} \
               filippo.io/torchwood/cmd/witnessctl@${TORCHWOOD} \
               filippo.io/torchwood/cmd/liteagent@${TORCHWOOD}

FROM debian:bookworm-slim
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && mkdir -p /data
COPY --from=build /go/bin/litewitness /go/bin/witnessctl /go/bin/liteagent /usr/local/bin/
COPY deploy/witness/start.sh /usr/local/bin/start-witness
RUN chmod +x /usr/local/bin/start-witness
WORKDIR /app
# Dokku reads its health check from here.
COPY deploy/witness/app.json app.json
ENV WITNESS_DATA=/data PORT=5000
EXPOSE 5000
CMD ["start-witness"]
