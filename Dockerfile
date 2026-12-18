FROM golang:1.25-alpine AS builder
WORKDIR /src
COPY go.mod ./
COPY internal ./internal
COPY cmd/authorizer ./cmd/authorizer
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /bin/plane ./cmd/authorizer

FROM scratch
COPY --from=builder /bin/plane /plane
USER 65532:65532
EXPOSE 8443 9090
ENTRYPOINT ["/plane"]
