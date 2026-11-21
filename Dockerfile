FROM python:3.11-slim
WORKDIR /app
RUN apt-get update && apt-get install -y git curl
COPY requirements.txt .
RUN pip install -r requirements.txt
COPY . .
EXPOSE 8501
CMD ["streamlit", "run", "frontend/app.py", "--server.address=0.0.0.0"]
