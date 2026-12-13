.PHONY: install dev lab-up lab-down lab-verify test test-integration lint format clean \
       lab-pathinfo-up lab-pathinfo-down lab-pathinfo-verify lab-all-up lab-all-down

install:
	pip install -e .

dev:
	pip install -e ".[dev]"

# --- CVE-2024-4577 Lab ---
lab-up:
	docker compose -f lab/docker-compose.yml up -d --build vulnerable patched

lab-down:
	docker compose -f lab/docker-compose.yml down -v

lab-verify:
	bash lab/scripts/verify-lab.sh

# --- CVE-2026-129538 Lab ---
lab-pathinfo-up:
	docker compose -f lab/docker-compose.yml up -d --build pathinfo-vuln pathinfo-patched

lab-pathinfo-down:
	docker compose -f lab/docker-compose.yml stop pathinfo-vuln pathinfo-patched

lab-pathinfo-verify:
	bash lab/scripts/verify-pathinfo-lab.sh

# --- All Labs ---
lab-all-up:
	docker compose -f lab/docker-compose.yml up -d --build

lab-all-down:
	docker compose -f lab/docker-compose.yml down -v

test:
	pytest -v --tb=short -m "not integration"

test-integration:
	pytest -v --tb=short -m integration

lint:
	ruff check src/ tests/

format:
	ruff format src/ tests/

clean:
	rm -rf build/ dist/ *.egg-info .pytest_cache .mypy_cache .ruff_cache htmlcov/
	find . -type d -name __pycache__ -exec rm -rf {} + 2>/dev/null || true
