from __future__ import annotations

import re
import unicodedata
from collections.abc import Mapping

from knowgate.domain.knowledge_engine import LiveReading, LiveToolError, LiveToolSpec
from knowgate.domain.models import Principal

# 한글은 조사가 붙으므로 뒤 경계를 두지 않고, 영어는 known·deliver 같은 낱말 속을 피한다.
_NOW = re.compile(
    r"지금|현재|실시간|라이브|이\s?시각"
    r"|(?<![a-z0-9])(?:now|current(?:ly)?|live|real[- ]?time|at the moment)(?![a-z0-9])")
_METRIC = (
    r"(?:(?:에러|오류|실패|성공|사용)\s?율|가용\s?[률율]|사용\s?률|응답\s?(?:시간|속도)|레이턴시|지연|트래픽|처리량"
    r"|건수|메모리|상태|장애|헬스|지표|메트릭|모니터링|몇\s?(?:%|퍼센트|프로|건|ms|초)"
    r"|(?<![a-z0-9])(?:cpu|qps|tps|rps|p9[059]|error\s?rates?|latency|throughput|traffic|uptime|status|health|metrics?)"
    r"(?![a-z0-9]))")
_LIVE_LOOKUP = re.compile(r"실시간.*(?:조회|확인|에러)|현재.*(?:라이브|실시간)")
# "주문 상태 전환 방법"처럼 문서를 가리키는 말. 그 안의 지표나 대상 이름은 값을 묻는 말이 아니다.
_DOCUMENT = re.compile(
    r"(?:" + _METRIC + r"\s?(?:(?:대응|복구|처리|보고|전파|전환|관리|알림|저장|임계[치값]|response|alert)\s?)?)?"
    r"(?:절차|런북|가이드|정책|방법|매뉴얼|프로세스|runbooks?|procedures?|polic(?:y|ies)|guides?)")
_NOT_ITS_NAME = re.compile(_NOW.pattern + "|" + _METRIC + r"|조회|확인|에러|[.!?,;]")  # 문서 이름은 이 뒤에서 시작한다


def normalized(query: str) -> str:
    """대소문자·전각·공백·줄바꿈·보이지 않는 문자의 차이를 없앤다."""
    text = unicodedata.normalize("NFKC", query).casefold()
    return " ".join("".join(char for char in text if unicodedata.category(char) != "Cf").split())


def live_part(query: str) -> str:
    """문서를 가리키는 구절을 뺀 질문. 실시간 여부와 도구 선택은 둘 다 이것만 본다."""
    text, kept, done = normalized(query), [], 0
    for document in _DOCUMENT.finditer(text):
        start = done
        for other in _NOT_ITS_NAME.finditer(text, done, document.start()):
            start = other.end()
        kept.append(text[done:start])
        done = document.end()
    return " ".join([*kept, text[done:]])


def asks_about_now(query: str) -> bool:
    return bool(_NOW.search(live_part(query)))


def is_live_query(query: str) -> bool:
    """지금을 가리키는 말과 운영 지표가 어순·조사와 무관하게 함께 있으면 실시간 질문이다. 등록된 도구는 보지 않는다."""
    text = live_part(query)
    return bool(_NOW.search(text) and re.search(_METRIC, text) or _LIVE_LOOKUP.search(text))


class EmptyToolRegistry:
    """Port 4 기본 구현체: 등록 도구 0개. L4_LIVE 실시간 질의만 감지해 Non-Goal 안내."""

    def is_live_query(self, query: str) -> bool:
        return is_live_query(query)

    def available_tools(self) -> list[str]:
        return []

    def find_live_tool(self, principal: Principal, query: str) -> LiveToolSpec | None:
        return None

    def read_live(self, principal: Principal, name: str, args: Mapping[str, str]) -> LiveReading:
        raise LiveToolError("no_tool")
