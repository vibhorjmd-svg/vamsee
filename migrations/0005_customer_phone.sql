-- Add optional customer phone numbers for dashboard click-to-call.
ALTER TABLE tickets ADD COLUMN customer_phone TEXT;
