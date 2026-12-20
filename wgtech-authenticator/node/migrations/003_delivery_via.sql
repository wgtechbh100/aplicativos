-- Qual motor da WhatsApp API aceitou o envio (ex.: "Bar (principal)" ou "Casa (reserva)").
ALTER TABLE wga_auth_requests ADD COLUMN delivery_via VARCHAR(40) NULL AFTER delivery_error
