REMOTE ?= ubuntu@13.206.33.17
REMOTE_DIR ?= goa-testing
BINARY ?= dist/goa-linux

.PHONY: run upload run-remote build-linux

run:
	@go run .

build-linux:
	@mkdir -p dist
	GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go build -o $(BINARY) .

upload: build-linux
	ssh $(REMOTE) "mkdir -p $(REMOTE_DIR)"
	rsync -avz --delete \
		--exclude '.git/' \
		--exclude '*.json' \
		--exclude 'dist/' \
		--exclude 'goa' \
		--exclude 'goa-linux' \
		./ $(REMOTE):$(REMOTE_DIR)/
	rsync -avz $(BINARY) $(REMOTE):$(REMOTE_DIR)/goa
	ssh $(REMOTE) "chmod +x $(REMOTE_DIR)/goa"
	@echo "Uploaded to $(REMOTE):$(REMOTE_DIR)/"

run-remote:
	ssh $(REMOTE) "cd $(REMOTE_DIR) && ./goa"
