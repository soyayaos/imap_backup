.SILENT:

backup:
	reset && \
	rm -rf imap_backup && \
	go mod tidy && \
	go run .

build: check
	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags="-s -w" -o imap_backup.elf .

check:
	reset && \
	golangci-lint run && \
	govulncheck ./... && \
	staticcheck ./... && \
	gosec ./...

update:
	go get -u ./...
	go mod tidy
