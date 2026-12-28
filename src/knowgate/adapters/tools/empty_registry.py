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
    r"(?:(?:에러|오류|실패|성공|사용|가용)\s?[율률]|응답\s?(?:시간|속도)|레이턴시|지연|트래픽|처리량"
    r"|건수|메모리|상태|장애|헬스|지표|메트릭|모니터링|몇\s?(?:%|퍼센트|프로|건|ms|초)"
    r"|(?<![a-z0-9])(?:cpu|qps|tps|rps|p9[059]|error\s?rates?|latency|throughput|traffic|uptime|status|health|metrics?)"
    r"(?![a-z0-9]))")
_LIVE_LOOKUP = re.compile(r"실시간.*(?:조회|확인|에러)|현재.*(?:라이브|실시간)")
_BREAK = re.compile(
    r"[;&]|,(?!\d)|[.!?。]+(?=\s|$)|그리고|(?<=하)고\s|(?<=\S)이?랑\s|(?<=[^\s결경부성초통효])과\s|(?<=\S)와\s"
    r"|(?:^|\s)(?:및|또한|또는|and|or|but|also|then)(?=\s)")
_NAME = r"(?:방법|절차|가이드(?:라인)?|정책|문서|매뉴얼|체크리스트|규정|지침|런북|프로세스)"
MAX_DOCUMENTS = 20  # 한 절에서 빼는 문서 요청 수. 넘으면 남겨 두므로 실시간 쪽으로 판정한다
# 문서나 안내를 찾는 말. 영어는 뒤에서 꾸미기도 하므로(guide for ...) 그때는 절 끝까지가 문서 이름이다.
_DOCUMENT = re.compile(
    _NAME + r"(?P<particle>(?:을|를|은|는|이|가|도|만|과|와|의|에서|에|으로|로)(?=\s|$))?"
    r"|(?<![a-z])how to(?![a-z]).*"
    r"|(?<![a-z])(?:guide(?:line)?|polic(?:y|ie)|runbook|procedure|manual|checklist|doc(?:ument(?:ation)?)?)s?(?![a-z])"
    r"(?:\s(?:for|on|of|about|to)\s.*)?")
# 문서를 찾는 말 바로 앞에서 그 문서가 무엇인지 말하는 낱말들: "상태 전환", "에러율 알림", "상태 바꾸는"
_ACTION = (
    r"(?:대응|응대|복구|처리|보고|전파|전환|관리|알림|저장|임계[치값]|조회|확인|점검|취소|변경|발생|측정|산정|계산|분석|설정|등록"
    r"|수정|삭제|구축|모니터링|개선|해결|예방|방지|추적|진단|운영|파악|검증|완화|response|alert|check)")
_TOPIC = re.compile(
    r"(?:" + _METRIC + r"\s?(?=" + _ACTION + r"|\S{1,20}[는할된]\s?$|$))?"
    r"(?:(?:상태|장애|오류|에러|지연|incident|status|" + _ACTION + "|" + _NAME + r")(?:의|별|용)?\s?)*"
    r"(?:(?<!\S)\S{1,20}[는할된]\s?)?$")
_LIVE_WORD = re.compile(_NOW.pattern + "|" + _METRIC + "|조회|확인")
_CONDITION = re.compile(r"^(?:이|가|을|를|의|에|로|으로)\s|때\s|(?:^|\s)(?:시|경우)\s")  # "에러율이 높을 때 …"
_VALUE_ASKED = re.compile(r"몇\s?\S+|얼마\S*|(?:알려|보여)\s?(?:줘|주세요|주고|달라)\S*|어때\S*|how (?:many|much)")


def normalized(query: str) -> str:
    """대소문자·전각·공백·줄바꿈·보이지 않는 문자의 차이를 없앤다."""
    text = unicodedata.normalize("NFKC", query).casefold()
    return " ".join("".join(char for char in text if unicodedata.category(char) != "Cf").split())


def _asked_before(text: str) -> int:
    """문서 요청 앞에서 실시간 값을 물은 말이 끝나는 위치. 없으면 0이고, 앞말은 모두 그 문서를 꾸미는 말이다."""
    asked = max((match.end() for match in _VALUE_ASKED.finditer(text)), default=0)
    text = text[:_TOPIC.search(text).start()]
    words = list(_LIVE_WORD.finditer(text, asked))
    if words and names_live_value(text[:words[-1].end()]) and not _CONDITION.search(text[words[-1].end():]):
        return words[-1].end()
    return asked


def _without_document(clause: str) -> str:
    """절에서 문서 요청과 그것을 꾸미는 대상·시간·지표를 뺀 나머지.

    앞에서 따로 물은 값("지금 결제 에러율 주문 장애 대응 절차")과 뒤에 이어진 지표는 남긴다. 이것까지 빼면 실시간
    질문에 문서로 답하게 된다.
    """
    rest = ""
    for document in reversed(list(_DOCUMENT.finditer(clause))[-MAX_DOCUMENTS:]):
        if document.end() > len(clause):
            continue  # 뒤쪽 문서를 꾸미는 말로 이미 뺐다
        before, after = clause[:document.start()], clause[document.end():]
        if not _NOW.search(after) and re.search(_METRIC, after):
            if not document["particle"]:  # "문서 서버 상태"는 문서를 찾는 말이 아니다
                return f"{clause} {rest}".strip()
            after = " ".join([*_NOW.findall(before), after])
        rest = f"{after} {rest}".strip()
        clause = before[:_asked_before(before)]
    return f"{clause} {rest}".strip()


def live_clauses(query: str) -> list[str]:
    """문서 요청을 뺀 질문의 절들. 실시간 여부와 도구 선택은 둘 다 이것만 본다."""
    return [left for clause in _BREAK.split(normalized(query)) if (left := _without_document(clause.strip()))]


def asks_about_now(text: str) -> bool:
    return bool(_NOW.search(text))


def names_live_value(text: str) -> bool:
    """지금을 가리키는 말과 운영 지표가 어순·조사와 무관하게 함께 있는지."""
    return bool(_NOW.search(text) and re.search(_METRIC, text) or _LIVE_LOOKUP.search(text))


def is_live_query(query: str) -> bool:
    """실시간 질문인지. 등록된 도구는 보지 않으며, 시간과 지표가 다른 절에 나뉘어 있어도 실시간으로 본다."""
    return names_live_value(" ".join(live_clauses(query)))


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
