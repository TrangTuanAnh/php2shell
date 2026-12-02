.PHONY: install dev lab-up lab-down lab-verify test test-integration lint format clean

install:
	pip install -e .

dev:
	pip install -e ".[dev]"

lab-up:
	docker compose -f lab/docker-compose.yml up -d --build

lab-down:
	docker compose -f lab/docker-compose.yml down -v

lab-verify:
	bash lab/scripts/verify-lab.sh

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
