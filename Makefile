.PHONY: install install-dev test lint typecheck build clean install-smoke

install:
	./install.sh

install-dev:
	python3 -m pip install -e '.[dev]'

test:
	PYTHONPATH=src python3 -m pytest -q

lint:
	python3 -m ruff check .

typecheck:
	python3 -m mypy src

build:
	python3 -m build

clean:
	rm -rf build dist *.egg-info .pytest_cache .mypy_cache .ruff_cache

install-smoke:
	./tests/install_smoke.sh
