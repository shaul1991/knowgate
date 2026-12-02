# ERR_COUPON_LOCK_TIMEOUT
선착순 쿠폰 발급 시 Redis 분산 락 대기 시간(500ms)을 초과하면 ERR_COUPON_LOCK_TIMEOUT 에러가 발생합니다.
관련 테이블은 tb_coupon_issue_lock이며, 클라이언트는 지수 백오프(100ms, 200ms)로 최대 2회까지만 재시도해야 합니다.

# ERR_ORDER_STOCK_CONFLICT
재고 차감 낙관적 락 버전 충돌 시 ERR_ORDER_STOCK_CONFLICT가 반환됩니다.
