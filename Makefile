UV ?= uv
PYTEST_FLAGS ?=

.PHONY: install test coverage lint format typecheck check build clean

install:  ## Install runtime and development dependencies into .venv
	$(UV) sync --extra dev

test:  ## Run the offline test suite
	$(UV) run pytest $(PYTEST_FLAGS)

coverage:  ## Run tests with branch coverage (fails under 90%)
	$(UV) run pytest --cov --cov-report=term-missing $(PYTEST_FLAGS)

lint:  ## Check lint rules and formatting
	$(UV) run ruff check .
	$(UV) run ruff format --check .

format:  ## Auto-fix lint issues and format code
	$(UV) run ruff check . --fix
	$(UV) run ruff format .

typecheck:  ## Run strict mypy over src/
	$(UV) run mypy

check: lint typecheck coverage  ## Everything CI runs

build:  ## Build sdist and wheel into dist/
	$(UV) build

clean:  ## Remove caches and build artifacts
	rm -rf build dist .coverage htmlcov .pytest_cache .ruff_cache .mypy_cache
	find . -type d -name __pycache__ -not -path './.venv/*' -prune -exec rm -rf {} +
