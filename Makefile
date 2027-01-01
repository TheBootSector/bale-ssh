.PHONY: build test vet fmt lint vuln

build:
	CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o bale-ssh ./cmd/bale-ssh

test:
	go test -race -count=1 ./...

vet:
	go vet ./...

fmt:
	gofmt -l -w .

lint:
	golangci-lint run ./...
	gosec ./...

vuln:
	govulncheck ./...
