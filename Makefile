.PHONY: setup lint clean help

# Default target
all: help

setup:
	@echo "Setting up virtual environment and installing dependencies..."
	python3 -m venv .venv
	.venv/bin/pip install --extra-index-url https://pypi.org/simple --upgrade pip
	mkdir -p rpc-client/generated
	.venv/bin/pip install --extra-index-url https://pypi.org/simple --config-settings editable_mode=compat -e ".[dev]"
	@if [ ! -f .env ]; then \
		cp .env.example .env; \
		echo "Created .env from .env.example. Please edit it with your GCP settings."; \
	fi
	$(MAKE) compile-protos
	@echo "Setup complete."

compile-protos:
	@echo "Cloning googleapis (shallow, sparse clone)..."
	rm -rf .cache/googleapis
	git clone --depth 1 --filter=blob:none --sparse https://github.com/googleapis/googleapis.git .cache/googleapis
# NOTE: google/rpc is required because the upstream universalledger protos
# import google/rpc/code.proto for their status codes.
	cd .cache/googleapis && git sparse-checkout set google/cloud/universalledger/v1 google/api google/rpc
	@echo "Creating output directory..."
	mkdir -p rpc-client/generated
	@echo "Compiling GCUL Protocol Buffers..."
	.venv/bin/python -m grpc_tools.protoc \
		-I.cache/googleapis \
		--python_out=rpc-client/generated \
		--pyi_out=rpc-client/generated \
		--grpc_python_out=rpc-client/generated \
		.cache/googleapis/google/cloud/universalledger/v1/universalledger.proto
	@for file in query accounts common transactions types status_event; do \
		.venv/bin/python -m grpc_tools.protoc \
			-I.cache/googleapis \
			--python_out=rpc-client/generated \
			--pyi_out=rpc-client/generated \
			.cache/googleapis/google/cloud/universalledger/v1/$$file.proto; \
	done
	@echo "Cleaning up temporary files..."
	rm -rf .cache/googleapis
	@echo "Installing generated protos in editable mode..."
	.venv/bin/pip install --extra-index-url https://pypi.org/simple --no-deps --config-settings editable_mode=compat -e .
	@echo "Protos compiled successfully."

lint:
	@echo "Running ruff linter..."
	.venv/bin/ruff check .


clean:
	rm -rf .venv
	rm -rf .cache
	rm -rf .ruff_cache
	rm -rf .pytest_cache
	rm -rf rpc-client/generated
	rm -rf *.egg-info
	find . -type d -name "__pycache__" -exec rm -rf {} +

help:
	@echo "Available commands:"
	@echo "  setup  - Set up a virtual environment and install dependencies"
	@echo "  lint   - Run the ruff linter"
	@echo "  clean  - Remove virtual environment and temporary cache files"
