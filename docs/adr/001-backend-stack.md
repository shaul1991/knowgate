# ADR-001: 단일 백엔드 API 스택으로 Python (FastAPI) 선택

- 상태: 승인됨 (2026-12-02)
- 결정자: 프로젝트 오너 (김지훈)

## 맥락
`knowgate`는 사내 지식 자산(정책·런북·스펙·보안 기준)을 지식 계층(`L0`~`L4`)과 권한(Pre-filtering RLS)으로 통제하고, 출처 인용·기권·Code–Doc Drift·평가 하네스를 제공하는 프로덕션 RAG Support Assistant이다.
프론트엔드(Web UI), MCP 서버, Slack 봇 등은 표현 계층(Delivery)의 차이일 뿐이며, 핵심은 **단일 백엔드 API와 확장 가능한 도메인 코어**다.

## 검토한 대안과 트레이드오프

| 후보 | 얻는 것 | 의도적으로 포기하는 것 |
| --- | --- | --- |
| **Python (FastAPI)** *(채택)* | 문서 파싱·하이브리드 검색·리랭킹·평가 하네스(`pytest`/DeepEval/RAGAS)를 **단일 런타임·단일 API 서버**로 완결. 사이드카 네트워크 홉과 배포 복잡도 제거. FDE/AX 현장 검증 속도 최상. | 컴파일 타임 엄격 타입 안전성(`Pydantic` + 타입 힌트로 보완), 프론트엔드와의 단일 언어, CPU 바운드 대량 처리량(필요 시 워커/Rust 모듈로 분리). |
| TypeScript (NestJS) | Next.js와 단일 언어 풀스택, 강한 DI/모듈 경계. | PDF 표 파싱·표준 RAG 평가 생태계가 약해 결국 Python 사이드카/워커 분리 필요(멀티 런타임 운영 부담). |
| Kotlin + Spring Boot | 한국 대기업 커머스/금융 백엔드 스택 일치, 엔터프라이즈 안정성. | 파싱·평가용 Python 워커 분리 필요 + 초기 보일러플레이트 증가. |
| Rust (Axum) | 메모리 안전·초저지연·단일 바이너리. | RAG 병목이 외부 LLM API I/O(1~2초)라 이점이 희석되고 생태계 제약. **향후 실제 CPU 병목이 측정된 구간에만 부분 도입**. |

## 결정
1. **포지셔닝**: `knowgate`는 **FDE(Forward Deployed Engineer) / AX 엔지니어 전용 대표 포트폴리오 무기**로 구성한다. 단순 기능 구현이 아니라 "지식 계층·권한 격리·Code–Doc Drift·평가 하네스·실패 분류·운영 관측"을 숫자로 증명하는 데 집중한다.
2. 1차 MVP는 **Python 3.12 + FastAPI 단일 백엔드 API**로 구현한다.
3. 코어는 5대 Extension Port(`AuthorizationPort`, `ConnectorPort`, `FreshnessSignalPort`, `ToolRegistryPort`, `ModelAdapterPort`)로 분리해, 향후 인증·커넥터·모델·실시간 도구(MCP)·성능 모듈(Rust 등)을 코어 수정 없이 교체/확장할 수 있게 유지한다.
4. 기본 AI 모델 어댑터는 **Gemini API**로 연결하되, API 키 없이도 CI에서 결정적 검증이 가능하도록 `DeterministicModelAdapter`를 함께 제공한다.
