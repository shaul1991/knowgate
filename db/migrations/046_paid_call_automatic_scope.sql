-- What a paid call is for, and the monthly approval of an automatic one (knowgate/improve/budget.py).
-- The defaults describe every row of the previous version, which keeps working. The row security, policy and
-- privileges of 043 cover new columns as well. Additive only; safe to apply repeatedly.

ALTER TABLE public.paid_call_reservations
    ADD COLUMN IF NOT EXISTS is_automatic boolean NOT NULL DEFAULT false,
    ADD COLUMN IF NOT EXISTS budget_scope text NOT NULL DEFAULT 'general'
        CHECK (budget_scope IN ('general', 'improve', 'metabolism')),
    ADD COLUMN IF NOT EXISTS pre_approval_month_kst text
        CHECK (pre_approval_month_kst ~ '^[0-9]{4}-(0[1-9]|1[0-2])$')
        CHECK (NOT is_automatic OR (budget_scope = 'metabolism' AND pre_approval_month_kst IS NOT NULL)),
    ADD COLUMN IF NOT EXISTS pre_approval_cap_krw numeric(18, 6)
        CHECK (pre_approval_cap_krw > 0 AND pre_approval_cap_krw <= 50000)
        CHECK ((pre_approval_cap_krw IS NULL) = (pre_approval_month_kst IS NULL));
