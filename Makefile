.PHONY: db dev test migrate

PYTHON ?= backend/venv/bin/python
UVICORN ?= backend/venv/bin/uvicorn
PYTEST ?= backend/venv/bin/pytest
ALEMBIC ?= backend/venv/bin/alembic

ifeq ($(OS),Windows_NT)
	PYTHON := backend/venv/Scripts/python.exe
	UVICORN := backend/venv/Scripts/uvicorn.exe
	PYTEST := backend/venv/Scripts/pytest.exe
	ALEMBIC := backend/venv/Scripts/alembic.exe
endif

db:
	docker compose up -d postgres

dev:
	@echo "Starting Marma backend (http://localhost:8000) and frontend (http://localhost:5173)..."
	(cd backend && ../$(UVICORN) app.main:app --reload --host 127.0.0.1 --port 8000) & \
	(cd frontend && npm run dev) & \
	wait

test:
	cd backend && ../$(PYTEST)
	cd frontend && npm run lint && npm run format:check && npm run build

migrate:
	cd backend && ../$(ALEMBIC) upgrade head
