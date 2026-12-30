FROM python:3.12-slim
WORKDIR /app
COPY requirements.txt /app/requirements.txt
RUN pip install --no-cache-dir -r /app/requirements.txt
COPY smtp_saver_lan.py /app/smtp_saver.py
ENV OUTPUT_DIR=/scans
EXPOSE 8025
CMD ["python", "/app/smtp_saver.py"]
