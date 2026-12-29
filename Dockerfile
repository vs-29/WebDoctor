FROM python:3.13-slim
WORKDIR /app
COPY pyproject.toml README.md LICENSE ./
COPY src src
RUN pip install --no-cache-dir . && useradd --create-home webdoctor
USER webdoctor
# Mount files here, such as: docker run --rm -v "$PWD:/data" webdoctor har site.har
WORKDIR /data
ENTRYPOINT ["webdoctor"]
