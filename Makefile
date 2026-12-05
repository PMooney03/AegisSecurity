.PHONY: test api web

test:
	cd backend && python -m pytest
	cd frontend && npm test

api:
	cd backend && python -m uvicorn app.main:app --host 127.0.0.1 --port 8000

web:
	cd frontend && npm run dev
