FROM python:3.12-slim
RUN useradd --create-home --uid 10001 sentinel
WORKDIR /app
COPY pyproject.toml .
COPY app ./app
COPY alembic.ini alembic.ini
COPY alembic ./alembic
RUN pip install --no-cache-dir .
USER sentinel
EXPOSE 8000
HEALTHCHECK CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/api/health')"
CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000"]
