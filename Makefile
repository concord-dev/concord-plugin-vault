BIN := bin/concord-plugin-vault
VERSION ?= v0.1.0
INSTALL_DIR := $(HOME)/.concord/plugins/vault/$(VERSION)

.PHONY: build install clean test

build:
	go build -o $(BIN) ./cmd/concord-plugin-vault

install: build
	mkdir -p $(INSTALL_DIR)
	cp $(BIN) $(INSTALL_DIR)/concord-plugin-vault

test:
	go test ./...

clean:
	rm -rf bin
