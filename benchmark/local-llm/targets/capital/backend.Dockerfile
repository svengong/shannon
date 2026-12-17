FROM python:3.9-slim-bookworm
COPY app /capital/app
COPY requirements.txt /capital
COPY alembic.ini /capital
COPY main.py /capital
WORKDIR /capital
RUN apt-get update -y \
 && apt-get install -y --no-install-recommends procps build-essential libffi-dev libpq-dev \
 && rm -rf /var/lib/apt/lists/*
RUN pip install --no-cache-dir -r requirements.txt
CMD ["python3", "main.py"]
