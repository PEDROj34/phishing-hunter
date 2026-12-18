FROM python:3.12-slim

WORKDIR /app
COPY pyproject.toml README.md ./
COPY phishing_hunter ./phishing_hunter
RUN pip install --no-cache-dir --root-user-action=ignore ".[api]" \
    && useradd --create-home hunter
USER hunter

EXPOSE 8000
ENTRYPOINT ["phishing-hunter"]
CMD ["serve", "--host", "0.0.0.0", "--port", "8000"]
