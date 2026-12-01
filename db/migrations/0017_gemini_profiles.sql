-- Extend the llm_profiles format CHECK for the native Gemini provider
-- (format 'gemini': Google generateContent REST API with the thoughtSignature
-- cache). The idempotent schema supplies the same DDL for fresh installs.
ALTER TABLE llm_profiles DROP CONSTRAINT IF EXISTS llm_profiles_format_check;
ALTER TABLE llm_profiles ADD CONSTRAINT llm_profiles_format_check
    CHECK (format IN ('openai','anthropic','openai-responses','ollama','bedrock-gateway','gemini'));
