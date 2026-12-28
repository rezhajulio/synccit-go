# SPDX-License-Identifier: GPL-3.0-or-later
FROM golang:1.27.3-alpine AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 go build -trimpath -o /out/synccit ./cmd/synccit

FROM alpine:3.21
RUN addgroup -g 1000 -S synccit && adduser -u 1000 -S -G synccit -H synccit && mkdir -p /data && chown synccit:synccit /data
COPY --from=build /out/synccit /usr/local/bin/synccit
USER synccit
ENV SYNCCIT_DB=/data/synccit.db SYNCCIT_ADDR=:8080
VOLUME /data
EXPOSE 8080
HEALTHCHECK --interval=30s --timeout=5s --start-period=5s --retries=3 CMD ["synccit", "healthcheck"]
ENTRYPOINT ["synccit"]
CMD ["serve"]
