FROM python:3.11-slim

WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY ip_info_app.py .

CMD ["python", "ip_info_app.py", "--cli"]
