-- Only manual quarantine sets this time. Settlement keeps it for the life of the reservation.
ALTER TABLE public.paid_call_reservations
    ADD COLUMN IF NOT EXISTS owner_quarantined_at timestamptz;
