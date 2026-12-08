FROM python:3.12-slim
RUN useradd -r -u 10001 app && pip install --no-cache-dir flask==3.0.3
WORKDIR /app
COPY app.py .
USER 10001
EXPOSE 5000
CMD ["python", "app.py"]
