-- Repair Ollama model rows registered with a dead-end inference endpoint.
--
-- ollamaDiscovery stored `http://host:11434/api/generate` — Ollama's NATIVE
-- completion route — in ai_models.endpoint, but every consumer of that column
-- (aiModelProvider → OpenAI SDK baseURL, aiService, logGate, the
-- test-connection route) treats it as an OpenAI-compatible BASE and appends
-- /chat/completions-style paths, producing .../api/generate/v1/chat/completions
-- → 404 on every call. Discovery now stores `${base}/v1`; rewrite the rows the
-- old code left behind so existing installs stop failing all local inference.
UPDATE ai_models
SET endpoint = regexp_replace(endpoint, '/api/generate/?$', '/v1')
WHERE model_type = 'ollama'
  AND endpoint ~ '/api/generate/?$';
