FROM python:3.10-slim

WORKDIR /opt/lian

COPY pyproject.toml README.md ./
COPY src/ ./src/
COPY lib/ ./lib/
COPY default_settings/ ./default_settings/

RUN pip install --no-cache-dir .

ENV LIAN_LIB_DIR=/opt/lian/lib
ENV LIAN_DEFAULT_SETTINGS=/opt/lian/default_settings

WORKDIR /work

ENTRYPOINT ["lian"]
CMD ["--help"]
