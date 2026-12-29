# Build a static Linux x86-64 benign beacon for the controlled scenario.
# Build context: scenario/beacon
FROM debian:bookworm-slim AS build
RUN apt-get update && apt-get install -y --no-install-recommends gcc libc6-dev make \
    && rm -rf /var/lib/apt/lists/*
WORKDIR /src
COPY beacon.c Makefile ./
RUN make && sha256sum beacon > beacon.sha256

FROM scratch
COPY --from=build /src/beacon /beacon
COPY --from=build /src/beacon.sha256 /beacon.sha256
ENTRYPOINT ["/beacon"]
