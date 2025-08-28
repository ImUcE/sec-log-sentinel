FROM python:3.12-slim
WORKDIR /app
COPY requirements.txt .
RUN pip install -r requirements.txt
COPY sec_log_sentinel ./sec_log_sentinel
COPY config.yaml .
ENTRYPOINT ["python","-m","sec_log_sentinel","--log","/logs/access.log","--config","config.yaml"]
