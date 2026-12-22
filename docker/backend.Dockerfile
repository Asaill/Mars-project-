# The MARS server with the six agents.
FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
WORKDIR /srv

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY agent_one agent_one
COPY agent_two agent_two
COPY agent_three agent_three
COPY agent_four agent_four
COPY agent_five agent_five
COPY agent_six agent_six
COPY app app
COPY database database
COPY tools tools
COPY examples examples
COPY data/reports data/reports

# The server needs no write access to its own files: results go to PostgreSQL.
RUN useradd --system --uid 10001 --no-create-home mars
USER mars

EXPOSE 8000
HEALTHCHECK --interval=10s --timeout=3s --retries=6 CMD ["python", "-c", "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/api/health', timeout=2)"]
CMD ["uvicorn", "app.server:app", "--host", "0.0.0.0", "--port", "8000"]
