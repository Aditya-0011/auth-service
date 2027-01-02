ARG GO_VERSION=1.27.5
FROM --platform=$BUILDPLATFORM golang:${GO_VERSION}-alpine3.25 AS builder

RUN apk add --no-cache git tzdata ca-certificates

WORKDIR /app
ENV GOPRIVATE="github.com/Aditya-0011/*"

COPY go.mod go.sum ./
RUN go mod download

COPY . .

ARG TARGETOS TARGETARCH
RUN CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH \
    go build -ldflags "-s -w" -trimpath -tags netgo -o bin-auth main.go

FROM scratch
COPY --from=builder /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/
COPY --from=builder /usr/share/zoneinfo /usr/share/zoneinfo
COPY --from=builder /app/bin-auth /auth

EXPOSE 7295

ENV GOMAXPROCS=1 \
    GOMEMLIMIT=300MiB \
    GOGC=100

ARG VERSION=dev
ENV APP_VERSION=$VERSION

USER 65532:65532

ENTRYPOINT ["/auth"]
