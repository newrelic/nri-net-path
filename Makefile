.PHONY: all build clean lint macos-arm macos-intel linux-arm linux-intel windows

MAIN=cmd/main.go
BIN=bin/
OUT=nri-net-path

all: macos-arm macos-intel linux-arm linux-intel windows

macos-arm:
	GOOS=darwin GOARCH=arm64 go build -o $(BIN)/macos-arm64/$(OUT) $(MAIN)

macos-intel:
	GOOS=darwin GOARCH=amd64 go build -o $(BIN)/macos-amd64/$(OUT) $(MAIN)

linux-arm:
	GOOS=linux GOARCH=arm64 go build -o $(BIN)/linux-arm64/$(OUT) $(MAIN)

linux-intel:
	GOOS=linux GOARCH=amd64 go build -o $(BIN)/linux-amd64/$(OUT) $(MAIN)

windows:
	GOOS=windows GOARCH=amd64 go build -o $(BIN)/windows-amd64/$(OUT).exe $(MAIN)

clean:
	rm -rf $(BIN)

lint:
	golangci-lint run ./...

deps:
	go mod download
	go mod tidy

# Development helpers
run:
	TARGETS_FILE=./config/targets.yml sudo -E go run ./cmd/nri-net-path

run-debug:
	TARGETS_FILE=./config/targets.yml VERBOSE=true sudo -E go run ./cmd/nri-net-path
