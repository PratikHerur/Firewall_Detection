# Campus Network Access Survey - container image
# Build (basic tests):       docker build -t netsurvey .
# Build (with browser test): docker build -t netsurvey-app --build-arg WITH_BROWSER=1 .
FROM python:3.12-slim

ARG WITH_BROWSER=0
ENV PYTHONUNBUFFERED=1 PIP_NO_CACHE_DIR=1

# iputils-ping: fallback ping; ca-certificates: trusted roots for the TLS test;
# libatomic1: needed by the Node.js program inside Playwright (browser test)
RUN apt-get update && apt-get install -y --no-install-recommends iputils-ping ca-certificates libatomic1 \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /survey
COPY requirements.txt .
RUN python -m pip install -r requirements.txt \
 && if [ "$WITH_BROWSER" = "1" ]; then \
      python -m pip install playwright && python -m playwright install --with-deps chromium; \
    fi

COPY websites.csv ./
COPY data_sheets ./data_sheets
COPY src ./src

# Results are written to src/results; mount a folder there to keep them.
WORKDIR /survey/src
ENTRYPOINT ["python", "main.py"]
CMD ["--help"]
