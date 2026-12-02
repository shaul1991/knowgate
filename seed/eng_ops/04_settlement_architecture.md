# 정산 원장 테이블 구조
정산 배치는 tb_settlement_ledger와 tb_settlement_adj 두 테이블을 기준으로 일 단위 복식부기 검증을 수행합니다.
모든 정산 적재는 멱등키(settlement_tx_key) 기반으로 중복 적재를 차단합니다.
