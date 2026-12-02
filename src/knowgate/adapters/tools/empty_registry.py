from __future__ import annotations

import re

LIVE_QUERY_PATTERNS = [
    r"지금\s.*(에러율|트래픽|장애|상태|CPU|메모리|주문\s*건수|지연)",
    r"현재\s.*(에러율|트래픽|라이브|실시간|모니터링|주문\s*상태)",
    r"실시간\s.*(조회|확인|지표|에러)",
    r"\b(current|live|real-?time)\b.*(error\s*rate|latency|traffic|metrics|status)",
]


class EmptyToolRegistry:
    """Port 4 구현체 (1차 MVP): 등록 도구 0개. L4_LIVE 실시간 질의만 감지해 Non-Goal 안내."""

    def is_live_query(self, query: str) -> bool:
        return any(re.search(pat, query, re.I) for pat in LIVE_QUERY_PATTERNS)

    def available_tools(self) -> list[str]:
        return []
