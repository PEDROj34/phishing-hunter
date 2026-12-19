FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

WORKDIR /app
COPY pyproject.toml README.md ./
COPY phishing_hunter ./phishing_hunter
RUN pip install --no-cache-dir --root-user-action=ignore ".[api]" \
    && useradd --create-home hunter
USER hunter

EXPOSE 8000
HEALTHCHECK --interval=30s --timeout=3s --start-period=5s \
    CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/health', timeout=2)" || exit 1
ENTRYPOINT ["phishing-hunter"]
CMD ["serve", "--host", "0.0.0.0", "--port", "8000"]
