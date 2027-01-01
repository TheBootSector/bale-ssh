FROM golang:1.26-alpine AS builder

WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download

COPY . .
RUN CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" -o /out/bale-ssh ./cmd/bale-ssh

FROM gcr.io/distroless/static-debian12:nonroot

COPY --from=builder /out/bale-ssh /bale-ssh
USER nonroot:nonroot
ENTRYPOINT ["/bale-ssh"]
