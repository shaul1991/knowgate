FROM node:22-alpine AS web-builder

WORKDIR /build/web
COPY web/package.json web/package-lock.json ./
RUN npm ci --no-audit --no-fund
COPY web ./
RUN npm run build

FROM python:3.12-slim

# 실행 중에는 바이트코드를 쓰지 않는다(아래에서 빌드 때 미리 컴파일). 읽기 전용 루트 파일시스템에서도 동작한다.
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

WORKDIR /app
COPY pyproject.toml README.md LICENSE ./
COPY src ./src
COPY --from=web-builder /build/src/knowgate/status/dist ./src/knowgate/status/dist
COPY seed ./seed
COPY eval_suites/answer_targeting/01_wrong_target.jsonl eval_suites/answer_targeting/gate.json ./eval_suites/answer_targeting/

# 코드는 root 소유(읽기 전용)로 두고, 실행은 권한 없는 사용자(uid 10001)로 한다.
# 호스트 umask가 엄격(예: 077)해도 uid 10001이 /app/src·/app/seed를 읽을 수 있도록 a+rX 권한을 명시한다.
RUN pip install --no-cache-dir -e ".[all]" \
    && python -m compileall -q /app/src \
    && chmod -R a+rX /app/src /app/seed /app/eval_suites \
    && useradd --system --uid 10001 --no-create-home --shell /usr/sbin/nologin knowgate

USER 10001:10001

EXPOSE 8000
CMD ["uvicorn", "knowgate.api.app:app", "--host", "0.0.0.0", "--port", "8000"]
