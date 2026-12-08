FROM python:3.12-slim

WORKDIR /app
COPY server.py .
COPY index.html .

ENV PORT=8080
ENV SANTA_DB_PATH=/data/santa.db
RUN mkdir -p /data

EXPOSE 8080
CMD ["python", "server.py"]
