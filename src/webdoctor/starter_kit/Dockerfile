# The image already has the browsers. Its version must match playwright in requirements.txt.
FROM mcr.microsoft.com/playwright/python:v1.66.1-noble
WORKDIR /e2e
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY pytest.ini .
COPY tests tests
ENTRYPOINT ["pytest"]
