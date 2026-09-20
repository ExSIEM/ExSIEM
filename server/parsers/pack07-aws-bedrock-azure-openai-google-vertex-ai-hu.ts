// AUTO-SPLIT (mechanical) from server/logParsers.ts (pack07-aws-bedrock-azure-openai-google-vertex-ai-hu).
// Parser bodies are byte-verbatim; only `export` was added. Dispatch ORDER is
// defined solely by server/logParsers.ts — adding a parser here does nothing
// until the barrel's dispatch chain calls it.
import { NormalizedLog, _isJsonDoc, _kvq, safeIp, safePort, safeProto, safeUser, vendorTime } from "./common";


// ── Batch 101 — AWS Bedrock, Azure OpenAI, Google Vertex AI, Hugging Face, Cohere ───────────────

// AWS Bedrock syslog
//   aws-bedrock-gateway: account_id=BDR-acct001 user=dev@corp.com model_id=anthropic.claude-3-sonnet input_tokens=800 output_tokens=400 latency_ms=1200 status=200 bedrock_version=2024-02 bedrock_alert=0
export function parseAWSBedrockSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\b(?:aws[.\-]bedrock[.\-]gateway|aws[.\-]bedrock[.\-]proxy|aws[.\-]bedrock[.\-]audit|bedrock[.\-]runtime)\b/i.test(line)) return null;
  if (!/\b(?:account_id=BDR-|bedrock_alert=|model_id=anthropic\.|model_id=amazon\.|model_id=meta\.|input_tokens=|bedrock_version=|status=429|status=403)\b/i.test(line)) return null;
  const ts = line.match(/\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2}(?!\d))?/)?.[0] ?? new Date().toISOString();
  const accountId = line.match(/account_id=(BDR-\S+)/)?.[1] ?? line.match(/account_id=(\S+)/)?.[1];
  const user = line.match(/user=(\S+)/)?.[1];
  const modelId = line.match(/model_id=(\S+)/)?.[1];
  const inputTokens = line.match(/input_tokens=(\d+)/)?.[1];
  const outputTokens = line.match(/output_tokens=(\d+)/)?.[1];
  const latency = line.match(/latency_ms=(\d+)/)?.[1];
  const status = line.match(/status=(\d+)/)?.[1];
  const level = /429|403|401/.test(status ?? "") ? "warn" : "info";
  return {
    timestamp: ts,
    source: "aws-bedrock",
    level,
    category: "ai-platform",
    message: `AWSBedrock: account=${accountId ?? "?"}${user ? ` user=${user}` : ""}${modelId ? ` model=${modelId}` : ""}${inputTokens ? ` in=${inputTokens}tok` : ""}${outputTokens ? ` out=${outputTokens}tok` : ""}${latency ? ` lat=${latency}ms` : ""} status=${status ?? "?"}`,
    user: safeUser(user),
    rawLine: line,
    parserUsed: "aws-bedrock-syslog",
  };
}

// Azure OpenAI syslog
//   azure-openai-gateway: resource_id=AOA-res001 user=engineer@corp.com deployment=gpt-4o-prod model=gpt-4o tokens_used=1500 region=eastus status=200 aoai_version=2024-02 azure_openai_alert=0
export function parseAzureOpenAISyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\b(?:azure[.\-]openai[.\-]gateway|azure[.\-]openai[.\-]proxy|azure[.\-]openai[.\-]audit|aoai[.\-]server)\b/i.test(line)) return null;
  if (!/\b(?:resource_id=AOA-|azure_openai_alert=|deployment=|aoai_version=|tokens_used=|region=eastus|region=westus|status=429)\b/i.test(line)) return null;
  const ts = line.match(/\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2}(?!\d))?/)?.[0] ?? new Date().toISOString();
  const resourceId = line.match(/resource_id=(AOA-\S+)/)?.[1] ?? line.match(/resource_id=(\S+)/)?.[1];
  const user = line.match(/user=(\S+)/)?.[1];
  const deployment = line.match(/deployment=(\S+)/)?.[1];
  const model = line.match(/model=(\S+)/)?.[1];
  const tokens = line.match(/tokens_used=(\d+)/)?.[1];
  const region = line.match(/region=(\S+)/)?.[1];
  const status = line.match(/status=(\d+)/)?.[1];
  const level = /429|403|401/.test(status ?? "") ? "warn" : "info";
  return {
    timestamp: ts,
    source: "azure-openai",
    level,
    category: "ai-platform",
    message: `AzureOpenAI: resource=${resourceId ?? "?"}${user ? ` user=${user}` : ""}${deployment ? ` deploy=${deployment}` : ""}${model ? ` model=${model}` : ""}${tokens ? ` tokens=${tokens}` : ""}${region ? ` region=${region}` : ""} status=${status ?? "?"}`,
    user: safeUser(user),
    rawLine: line,
    parserUsed: "azure-openai-syslog",
  };
}

// Google Vertex AI syslog
//   vertex-ai-gateway: project_id=VAI-proj001 user=ml@corp.com model=gemini-1.5-pro input_tokens=600 output_tokens=200 latency_ms=900 region=us-central1 status=200 vertex_version=v1 vertex_alert=0
export function parseVertexAISyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\b(?:vertex[.\-]ai[.\-]gateway|vertex[.\-]ai[.\-]proxy|vertex[.\-]ai[.\-]audit|vertexai[.\-]server)\b/i.test(line)) return null;
  if (!/\b(?:project_id=VAI-|vertex_alert=|model=gemini|model=text-bison|model=chat-bison|vertex_version=|input_tokens=|region=us-central)\b/i.test(line)) return null;
  const ts = line.match(/\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2}(?!\d))?/)?.[0] ?? new Date().toISOString();
  const projectId = line.match(/project_id=(VAI-\S+)/)?.[1] ?? line.match(/project_id=(\S+)/)?.[1];
  const user = line.match(/user=(\S+)/)?.[1];
  const model = line.match(/model=(\S+)/)?.[1];
  const inputTokens = line.match(/input_tokens=(\d+)/)?.[1];
  const outputTokens = line.match(/output_tokens=(\d+)/)?.[1];
  const latency = line.match(/latency_ms=(\d+)/)?.[1];
  const region = line.match(/region=(\S+)/)?.[1];
  const status = line.match(/status=(\d+)/)?.[1];
  const level = /429|403|401/.test(status ?? "") ? "warn" : "info";
  return {
    timestamp: ts,
    source: "vertex-ai",
    level,
    category: "ai-platform",
    message: `VertexAI: project=${projectId ?? "?"}${user ? ` user=${user}` : ""}${model ? ` model=${model}` : ""}${inputTokens ? ` in=${inputTokens}tok` : ""}${outputTokens ? ` out=${outputTokens}tok` : ""}${latency ? ` lat=${latency}ms` : ""}${region ? ` region=${region}` : ""} status=${status ?? "?"}`,
    user: safeUser(user),
    rawLine: line,
    parserUsed: "vertex-ai-syslog",
  };
}

// Hugging Face Inference API syslog
//   huggingface-inference: org_id=HF-org001 user=researcher@corp.com model=mistralai/Mistral-7B-Instruct input_tokens=400 latency_ms=2100 endpoint=dedicated status=200 hf_version=2024-01 huggingface_alert=0
export function parseHuggingFaceSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\b(?:huggingface[.\-]inference|huggingface[.\-]api|hf[.\-]inference[.\-]server|huggingface[.\-]proxy)\b/i.test(line)) return null;
  if (!/\b(?:org_id=HF-|huggingface_alert=|model=mistralai\/|model=meta-llama\/|endpoint=dedicated|hf_version=|input_tokens=)\b/i.test(line)) return null;
  const ts = line.match(/\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2}(?!\d))?/)?.[0] ?? new Date().toISOString();
  const orgId = line.match(/org_id=(HF-\S+)/)?.[1] ?? line.match(/org_id=(\S+)/)?.[1];
  const user = line.match(/user=(\S+)/)?.[1];
  const model = line.match(/model=(\S+)/)?.[1];
  const inputTokens = line.match(/input_tokens=(\d+)/)?.[1];
  const latency = line.match(/latency_ms=(\d+)/)?.[1];
  const endpoint = line.match(/endpoint=(\S+)/)?.[1];
  const status = line.match(/status=(\d+)/)?.[1];
  const level = /429|403|401/.test(status ?? "") ? "warn" : "info";
  return {
    timestamp: ts,
    source: "huggingface",
    level,
    category: "ai-platform",
    message: `HuggingFace: org=${orgId ?? "?"}${user ? ` user=${user}` : ""}${model ? ` model=${model}` : ""}${inputTokens ? ` in=${inputTokens}tok` : ""}${latency ? ` lat=${latency}ms` : ""}${endpoint ? ` endpoint=${endpoint}` : ""} status=${status ?? "?"}`,
    user: safeUser(user),
    rawLine: line,
    parserUsed: "huggingface-syslog",
  };
}

// Cohere API syslog
//   cohere-api-gateway: org_id=COH-org001 user=nlp@corp.com model=command-r-plus input_tokens=500 output_tokens=250 latency_ms=800 endpoint=chat status=200 cohere_version=2024-02 cohere_alert=0
export function parseCohereSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\b(?:cohere[.\-]api[.\-]gateway|cohere[.\-]proxy|cohere[.\-]inference|cohere[.\-]server)\b/i.test(line)) return null;
  if (!/\b(?:org_id=COH-|cohere_alert=|model=command-r|model=command-light|endpoint=chat|endpoint=embed|cohere_version=|input_tokens=)\b/i.test(line)) return null;
  const ts = line.match(/\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2}(?!\d))?/)?.[0] ?? new Date().toISOString();
  const orgId = line.match(/org_id=(COH-\S+)/)?.[1] ?? line.match(/org_id=(\S+)/)?.[1];
  const user = line.match(/user=(\S+)/)?.[1];
  const model = line.match(/model=(\S+)/)?.[1];
  const inputTokens = line.match(/input_tokens=(\d+)/)?.[1];
  const outputTokens = line.match(/output_tokens=(\d+)/)?.[1];
  const latency = line.match(/latency_ms=(\d+)/)?.[1];
  const endpoint = line.match(/endpoint=(\S+)/)?.[1];
  const status = line.match(/status=(\d+)/)?.[1];
  const level = /429|403|401/.test(status ?? "") ? "warn" : "info";
  return {
    timestamp: ts,
    source: "cohere",
    level,
    category: "ai-platform",
    message: `Cohere: org=${orgId ?? "?"}${user ? ` user=${user}` : ""}${model ? ` model=${model}` : ""}${inputTokens ? ` in=${inputTokens}tok` : ""}${outputTokens ? ` out=${outputTokens}tok` : ""}${latency ? ` lat=${latency}ms` : ""}${endpoint ? ` endpoint=${endpoint}` : ""} status=${status ?? "?"}`,
    user: safeUser(user),
    rawLine: line,
    parserUsed: "cohere-syslog",
  };
}

// ── Batch 100 — OpenAI API, LangSmith, Pinecone, Weaviate, Qdrant ────────────────────────────────

// OpenAI API Gateway syslog
//   openai-api-gateway: org_id=OAI-org001 user=alice@corp.com model=gpt-4o tokens_used=2500 cost_usd=0.05 status=200 error=none openai_version=2024-01 openai_alert=0
export function parseOpenAIAPISyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\b(?:openai[.\-]api[.\-]gateway|openai[.\-]proxy|openai[.\-]audit|openai[.\-]router)\b/i.test(line)) return null;
  if (!/\b(?:org_id=OAI-|openai_alert=|model=gpt-|model=text-|tokens_used=|openai_version=|status=429|status=401)\b/i.test(line)) return null;
  const ts = line.match(/\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2}(?!\d))?/)?.[0] ?? new Date().toISOString();
  const orgId = line.match(/org_id=(OAI-\S+)/)?.[1] ?? line.match(/org_id=(\S+)/)?.[1];
  const user = line.match(/user=(\S+)/)?.[1];
  const model = line.match(/model=(\S+)/)?.[1];
  const tokens = line.match(/tokens_used=(\d+)/)?.[1];
  const cost = line.match(/cost_usd=([\d.]+)/)?.[1];
  const status = line.match(/status=(\d+)/)?.[1];
  const level = /429|401|403/i.test(status ?? "") ? "warn" : "info";
  return {
    timestamp: ts,
    source: "openai-api",
    level,
    category: "ai-platform",
    message: `OpenAI: org=${orgId ?? "?"}${user ? ` user=${user}` : ""}${model ? ` model=${model}` : ""}${tokens ? ` tokens=${tokens}` : ""}${cost ? ` cost=$${cost}` : ""} status=${status ?? "?"}`,
    user: safeUser(user),
    rawLine: line,
    parserUsed: "openai-api-syslog",
  };
}

// LangSmith (LangChain) syslog
//   langsmith-server: run_id=LSM-run001 project=customer-support chain=qa-chain model=gpt-4o latency_ms=1250 tokens=1800 feedback_score=0.85 langsmith_version=0.1 langsmith_alert=0
export function parseLangSmithSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\b(?:langsmith[.\-]server|langsmith[.\-]api|langchain[.\-]server|langsmith[.\-]tracer)\b/i.test(line)) return null;
  if (!/\b(?:run_id=LSM-|langsmith_alert=|project=|chain=|feedback_score=|langsmith_version=|latency_ms=)\b/i.test(line)) return null;
  const ts = line.match(/\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2}(?!\d))?/)?.[0] ?? new Date().toISOString();
  const runId = line.match(/run_id=(LSM-\S+)/)?.[1] ?? line.match(/run_id=(\S+)/)?.[1];
  const project = line.match(/project=(\S+)/)?.[1];
  const chain = line.match(/chain=(\S+)/)?.[1];
  const model = line.match(/model=(\S+)/)?.[1];
  const latency = line.match(/latency_ms=(\d+)/)?.[1];
  const tokens = line.match(/tokens=(\d+)/)?.[1];
  const feedbackScore = line.match(/feedback_score=([\d.]+)/)?.[1];
  return {
    timestamp: ts,
    source: "langsmith",
    level: "info",
    category: "ai-platform",
    message: `LangSmith: project=${project ?? "?"}${chain ? ` chain=${chain}` : ""}${model ? ` model=${model}` : ""}${latency ? ` lat=${latency}ms` : ""}${tokens ? ` tokens=${tokens}` : ""}${feedbackScore ? ` score=${feedbackScore}` : ""}${runId ? ` run=${runId}` : ""}`,
    rawLine: line,
    parserUsed: "langsmith-syslog",
  };
}

// Pinecone Vector DB syslog
//   pinecone-server: index_id=PIN-idx001 index_name=embeddings-prod namespace=default operation=upsert vectors_count=1000 latency_ms=120 api_key_prefix=pc-abc pinecone_version=3.0 pinecone_alert=0
export function parsePineconeSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\b(?:pinecone[.\-]server|pinecone[.\-]api|pinecone[.\-]index|pinecone[.\-]proxy)\b/i.test(line)) return null;
  if (!/\b(?:index_id=PIN-|pinecone_alert=|operation=upsert|operation=query|operation=delete|pinecone_version=|api_key_prefix=)\b/i.test(line)) return null;
  const ts = line.match(/\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2}(?!\d))?/)?.[0] ?? new Date().toISOString();
  const indexId = line.match(/index_id=(PIN-\S+)/)?.[1] ?? line.match(/index_id=(\S+)/)?.[1];
  const indexName = line.match(/index_name=(\S+)/)?.[1];
  const namespace = line.match(/namespace=(\S+)/)?.[1];
  const operation = line.match(/operation=(\S+)/)?.[1];
  const vectorsCount = line.match(/vectors_count=(\d+)/)?.[1];
  const latency = line.match(/latency_ms=(\d+)/)?.[1];
  return {
    timestamp: ts,
    source: "pinecone",
    level: "info",
    category: "vector-database",
    message: `Pinecone: index=${indexName ?? indexId ?? "?"}${namespace ? ` ns=${namespace}` : ""} op=${operation ?? "?"}${vectorsCount ? ` vectors=${vectorsCount}` : ""}${latency ? ` lat=${latency}ms` : ""}`,
    rawLine: line,
    parserUsed: "pinecone-syslog",
  };
}

// Weaviate Vector DB syslog
//   weaviate-server: class=Document operation=batch_import objects_count=500 latency_ms=300 src_ip=10.2.3.4 auth_required=true weaviate_version=1.23 weaviate_alert=0
export function parseWeaviateSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\b(?:weaviate[.\-]server|weaviate[.\-]node|weaviate[.\-]cluster|weaviate[.\-]proxy)\b/i.test(line)) return null;
  if (!/\b(?:weaviate_alert=|operation=batch_import|operation=graphql|operation=near_vector|weaviate_version=|auth_required=|objects_count=)\b/i.test(line)) return null;
  const ts = line.match(/\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2}(?!\d))?/)?.[0] ?? new Date().toISOString();
  const weaviateClass = line.match(/class=(\S+)/)?.[1];
  const operation = line.match(/operation=(\S+)/)?.[1];
  const objectsCount = line.match(/objects_count=(\d+)/)?.[1];
  const latency = line.match(/latency_ms=(\d+)/)?.[1];
  const srcIp = line.match(/src_ip=(\S+)/)?.[1];
  const authRequired = line.match(/auth_required=(\S+)/)?.[1];
  return {
    timestamp: ts,
    source: "weaviate",
    level: "info",
    category: "vector-database",
    message: `Weaviate: class=${weaviateClass ?? "?"}${operation ? ` op=${operation}` : ""}${objectsCount ? ` objects=${objectsCount}` : ""}${latency ? ` lat=${latency}ms` : ""}${srcIp ? ` src=${srcIp}` : ""}${authRequired ? ` auth=${authRequired}` : ""}`,
    sourceIp: safeIp(srcIp),
    rawLine: line,
    parserUsed: "weaviate-syslog",
  };
}

// Qdrant Vector DB syslog
//   qdrant-server: collection=QDR-col001 operation=search top_k=10 filter_applied=true latency_ms=45 src_ip=10.3.4.5 api_key_used=true qdrant_version=1.7 qdrant_alert=0
export function parseQdrantSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\b(?:qdrant[.\-]server|qdrant[.\-]node|qdrant[.\-]cluster|qdrant[.\-]proxy)\b/i.test(line)) return null;
  if (!/\b(?:collection=QDR-|qdrant_alert=|operation=search|operation=upsert|operation=delete|qdrant_version=|top_k=)\b/i.test(line)) return null;
  const ts = line.match(/\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2}(?!\d))?/)?.[0] ?? new Date().toISOString();
  const collection = line.match(/collection=(QDR-\S+)/)?.[1] ?? line.match(/collection=(\S+)/)?.[1];
  const operation = line.match(/operation=(\S+)/)?.[1];
  const topK = line.match(/top_k=(\d+)/)?.[1];
  const latency = line.match(/latency_ms=(\d+)/)?.[1];
  const srcIp = line.match(/src_ip=(\S+)/)?.[1];
  const filterApplied = /filter_applied=true/i.test(line);
  return {
    timestamp: ts,
    source: "qdrant",
    level: "info",
    category: "vector-database",
    message: `Qdrant: collection=${collection ?? "?"}${operation ? ` op=${operation}` : ""}${topK ? ` top_k=${topK}` : ""}${filterApplied ? " filtered" : ""}${latency ? ` lat=${latency}ms` : ""}${srcIp ? ` src=${srcIp}` : ""}`,
    sourceIp: safeIp(srcIp),
    rawLine: line,
    parserUsed: "qdrant-syslog",
  };
}

// ── Batch 99 — ProxySQL, PgBouncer, CockroachDB, TiDB, ScyllaDB ──────────────────────────────────

// ProxySQL syslog
//   proxysql-admin: user=app_user src_ip=10.1.2.3 query_digest=SELECT FROM users query_time_ms=250 hostgroup=10 error=1045 access_denied=true proxysql_version=2.5 proxysql_alert=1
export function parseProxySQLSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\b(?:proxysql[.\-]admin|proxysql[.\-]server|proxysql[.\-]monitor|proxysql[.\-]cluster)\b/i.test(line)) return null;
  if (!/\b(?:proxysql_alert=|query_digest=|hostgroup=|error=1045|access_denied=true|proxysql_version=|query_time_ms=)\b/i.test(line)) return null;
  const ts = line.match(/\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2}(?!\d))?/)?.[0] ?? new Date().toISOString();
  const user = line.match(/user=(\S+)/)?.[1];
  const srcIp = line.match(/src_ip=(\S+)/)?.[1];
  const queryDigest = line.match(/query_digest=([^\s]+(?:\s+[^\s]+){0,3})/)?.[1]?.split(/\s+/).slice(0, 3).join(" ");
  const queryTime = line.match(/query_time_ms=(\d+)/)?.[1];
  const hostgroup = line.match(/hostgroup=(\d+)/)?.[1];
  const error = line.match(/error=(\d+)/)?.[1];
  const level = error === "1045" || /access_denied/i.test(line) ? "warn" : "info";
  return {
    timestamp: ts,
    source: "proxysql",
    level,
    category: "database-proxy",
    message: `ProxySQL: user=${user ?? "?"}${srcIp ? ` src=${srcIp}` : ""}${queryDigest ? ` query=${queryDigest}` : ""}${queryTime ? ` time=${queryTime}ms` : ""}${hostgroup ? ` hg=${hostgroup}` : ""}${error ? ` err=${error}` : ""}`,
    user: safeUser(user),
    sourceIp: safeIp(srcIp),
    rawLine: line,
    parserUsed: "proxysql-syslog",
  };
}

// PgBouncer syslog
//   pgbouncer: user=app_user database=production client_addr=10.1.2.3 pool_mode=transaction login_failed=yes reason=auth_failed pgbouncer_version=1.21 pgbouncer_alert=1
export function parsePgBouncerSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\b(?:pgbouncer[.\-]pool|pgbouncer[.\-]server|pgbouncer[.\-]admin|pgbouncer[.\-]stats)\b/i.test(line)) return null;
  if (!/\b(?:pgbouncer_alert=|pool_mode=|login_failed=yes|reason=auth_failed|pgbouncer_version=|client_addr=|database=)\b/i.test(line)) return null;
  const ts = line.match(/\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2}(?!\d))?/)?.[0] ?? new Date().toISOString();
  const user = line.match(/user=(\S+)/)?.[1];
  const database = line.match(/database=(\S+)/)?.[1];
  const clientAddr = line.match(/client_addr=(\S+)/)?.[1];
  const poolMode = line.match(/pool_mode=(\S+)/)?.[1];
  const reason = line.match(/reason=(\S+)/)?.[1];
  const loginFailed = /login_failed=yes/i.test(line);
  const level = loginFailed ? "warn" : "info";
  return {
    timestamp: ts,
    source: "pgbouncer",
    level,
    category: "database-proxy",
    message: `PgBouncer: user=${user ?? "?"}${database ? ` db=${database}` : ""}${clientAddr ? ` client=${clientAddr}` : ""}${poolMode ? ` mode=${poolMode}` : ""}${loginFailed ? " login_failed=yes" : ""}${reason ? ` reason=${reason}` : ""}`,
    user: safeUser(user),
    sourceIp: safeIp(clientAddr),
    rawLine: line,
    parserUsed: "pgbouncer-syslog",
  };
}

// CockroachDB syslog
//   cockroachdb-node: node_id=CRDB-node001 user=root src_ip=10.5.6.7 event_type=client_authentication_failed reason=password_invalid database=defaultdb crdb_version=23.2 cockroachdb_alert=1
export function parseCockroachDBSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\b(?:cockroachdb[.\-]node|cockroachdb[.\-]server|cockroachdb[.\-]cluster|crdb[.\-]node)\b/i.test(line)) return null;
  if (!/\b(?:node_id=CRDB-|cockroachdb_alert=|event_type=client_authentication_failed|event_type=slow_query|crdb_version=|reason=password_invalid)\b/i.test(line)) return null;
  const ts = line.match(/\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2}(?!\d))?/)?.[0] ?? new Date().toISOString();
  const nodeId = line.match(/node_id=(CRDB-\S+)/)?.[1] ?? line.match(/node_id=(\S+)/)?.[1];
  const user = line.match(/user=(\S+)/)?.[1];
  const srcIp = line.match(/src_ip=(\S+)/)?.[1];
  const eventType = line.match(/event_type=(\S+)/)?.[1] ?? "unknown";
  const reason = line.match(/reason=(\S+)/)?.[1];
  const database = line.match(/database=(\S+)/)?.[1];
  const level = /failed|invalid/i.test(eventType + (reason ?? "")) ? "warn" : "info";
  return {
    timestamp: ts,
    source: "cockroachdb",
    level,
    category: "database",
    message: `CockroachDB: event=${eventType}${user ? ` user=${user}` : ""}${srcIp ? ` src=${srcIp}` : ""}${database ? ` db=${database}` : ""}${reason ? ` reason=${reason}` : ""}${nodeId ? ` node=${nodeId}` : ""}`,
    user: safeUser(user),
    sourceIp: safeIp(srcIp),
    rawLine: line,
    parserUsed: "cockroachdb-syslog",
  };
}

// TiDB syslog
//   tidb-server: conn_id=TDB-conn001 user=root src_ip=10.2.3.4 event=slow_query duration_ms=5000 query=SELECT db=tidb_test tidb_version=7.5 tidb_alert=1
export function parseTiDBSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\b(?:tidb[.\-]server|tidb[.\-]cluster|tidb[.\-]monitor|tidb[.\-]dashboard)\b/i.test(line)) return null;
  if (!/\b(?:conn_id=TDB-|tidb_alert=|event=slow_query|event=auth_failed|tidb_version=|duration_ms=\d{4})\b/i.test(line)) return null;
  const ts = line.match(/\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2}(?!\d))?/)?.[0] ?? new Date().toISOString();
  const connId = line.match(/conn_id=(TDB-\S+)/)?.[1] ?? line.match(/conn_id=(\S+)/)?.[1];
  const user = line.match(/user=(\S+)/)?.[1];
  const srcIp = line.match(/src_ip=(\S+)/)?.[1];
  const event = line.match(/event=(\S+)/)?.[1] ?? "unknown";
  const duration = line.match(/duration_ms=(\d+)/)?.[1];
  const db = line.match(/\bdb=(\S+)/)?.[1];
  const level = /auth_failed|slow_query/i.test(event) ? "warn" : "info";
  return {
    timestamp: ts,
    source: "tidb",
    level,
    category: "database",
    message: `TiDB: event=${event}${user ? ` user=${user}` : ""}${srcIp ? ` src=${srcIp}` : ""}${db ? ` db=${db}` : ""}${duration ? ` dur=${duration}ms` : ""}${connId ? ` conn=${connId}` : ""}`,
    user: safeUser(user),
    sourceIp: safeIp(srcIp),
    rawLine: line,
    parserUsed: "tidb-syslog",
  };
}

// ScyllaDB syslog
//   scylladb-node: node_id=SDB-node001 keyspace=prod_ks table=orders operation=READ latency_ms=450 src_ip=10.3.4.5 error=read_timeout scylladb_version=5.4 scylladb_alert=1
export function parseScyllaDBSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\b(?:scylladb[.\-]node|scylladb[.\-]server|scylladb[.\-]cluster|scylla[.\-]server)\b/i.test(line)) return null;
  if (!/\b(?:node_id=SDB-|scylladb_alert=|keyspace=|operation=READ|operation=WRITE|error=read_timeout|scylladb_version=|latency_ms=\d{3})\b/i.test(line)) return null;
  const ts = line.match(/\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2}(?!\d))?/)?.[0] ?? new Date().toISOString();
  const nodeId = line.match(/node_id=(SDB-\S+)/)?.[1] ?? line.match(/node_id=(\S+)/)?.[1];
  const keyspace = line.match(/keyspace=(\S+)/)?.[1];
  const table = line.match(/table=(\S+)/)?.[1];
  const operation = line.match(/operation=(\S+)/)?.[1];
  const latency = line.match(/latency_ms=(\d+)/)?.[1];
  const srcIp = line.match(/src_ip=(\S+)/)?.[1];
  const error = line.match(/error=(\S+)/)?.[1];
  const level = error ? "warn" : "info";
  return {
    timestamp: ts,
    source: "scylladb",
    level,
    category: "database",
    message: `ScyllaDB: node=${nodeId ?? "?"}${keyspace ? ` ks=${keyspace}` : ""}${table ? `.${table}` : ""}${operation ? ` op=${operation}` : ""}${latency ? ` lat=${latency}ms` : ""}${srcIp ? ` src=${srcIp}` : ""}${error ? ` err=${error}` : ""}`,
    sourceIp: safeIp(srcIp),
    rawLine: line,
    parserUsed: "scylladb-syslog",
  };
}

// ── Batch 98 — Pingdom, Uptime Robot, Checkly, Better Uptime, Robusta ───────────────────────────

// Pingdom syslog
//   pingdom-alert: check_id=PDM-check001 check_name=api-health check_type=HTTP status=DOWN response_time=0 location=us-east alert_type=outage pingdom_version=3.1 pingdom_alert=1
export function parsePingdomSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\b(?:pingdom[.\-]alert|pingdom[.\-]server|pingdom[.\-]monitor|pingdom[.\-]probe)\b/i.test(line)) return null;
  if (!/\b(?:check_id=PDM-|pingdom_alert=|status=DOWN|status=UP|alert_type=outage|check_type=HTTP|pingdom_version=)\b/i.test(line)) return null;
  const ts = line.match(/\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2}(?!\d))?/)?.[0] ?? new Date().toISOString();
  const checkId = line.match(/check_id=(PDM-\S+)/)?.[1] ?? line.match(/check_id=(\S+)/)?.[1];
  const checkName = line.match(/check_name=(\S+)/)?.[1] ?? "unknown";
  const checkType = line.match(/check_type=(\S+)/)?.[1];
  const status = line.match(/status=(\S+)/)?.[1] ?? "unknown";
  const responseTime = line.match(/response_time=(\d+)/)?.[1];
  const location = line.match(/location=(\S+)/)?.[1];
  const level = /DOWN|outage/i.test(status + (line.match(/alert_type=(\S+)/)?.[1] ?? "")) ? "error" : "info";
  return {
    timestamp: ts,
    source: "pingdom",
    level,
    category: "synthetic-monitoring",
    message: `Pingdom: check=${checkName}${checkType ? ` type=${checkType}` : ""} status=${status}${responseTime ? ` rtt=${responseTime}ms` : ""}${location ? ` from=${location}` : ""}${checkId ? ` id=${checkId}` : ""}`,
    rawLine: line,
    parserUsed: "pingdom-syslog",
  };
}

// Uptime Robot syslog
//   uptimerobot-alert: monitor_id=UTR-mon001 monitor_name=main-website status=down alert_type=2 reason=Connection_timed_out response_code=0 uptime_robot_version=2.0 uptimerobot_alert=1
export function parseUptimeRobotSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\b(?:uptimerobot[.\-]alert|uptimerobot[.\-]server|uptimerobot[.\-]monitor|uptime[.\-]robot)\b/i.test(line)) return null;
  if (!/\b(?:monitor_id=UTR-|uptimerobot_alert=|status=down|status=up|alert_type=2|reason=Connection_timed|uptime_robot_version=)\b/i.test(line)) return null;
  const ts = line.match(/\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2}(?!\d))?/)?.[0] ?? new Date().toISOString();
  const monitorId = line.match(/monitor_id=(UTR-\S+)/)?.[1] ?? line.match(/monitor_id=(\S+)/)?.[1];
  const monitorName = line.match(/monitor_name=(\S+)/)?.[1] ?? "unknown";
  const status = line.match(/status=(\S+)/)?.[1] ?? "unknown";
  const reason = line.match(/reason=(\S+)/)?.[1];
  const responseCode = line.match(/response_code=(\d+)/)?.[1];
  const level = /down/i.test(status) ? "error" : "info";
  return {
    timestamp: ts,
    source: "uptimerobot",
    level,
    category: "synthetic-monitoring",
    message: `UptimeRobot: monitor=${monitorName} status=${status}${reason ? ` reason=${reason}` : ""}${responseCode ? ` code=${responseCode}` : ""}${monitorId ? ` id=${monitorId}` : ""}`,
    rawLine: line,
    parserUsed: "uptimerobot-syslog",
  };
}

// Checkly syslog
//   checkly-runner: check_id=CHK-check001 check_name=api-create-user check_type=API location=eu-central-1 status=FAILED error=assertion_failed duration_ms=450 checkly_version=4.5 checkly_alert=1
export function parseChecklySyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\b(?:checkly[.\-]runner|checkly[.\-]agent|checkly[.\-]monitor|checkly[.\-]server)\b/i.test(line)) return null;
  if (!/\b(?:check_id=CHK-|checkly_alert=|status=FAILED|status=PASSED|error=assertion_failed|check_type=API|checkly_version=)\b/i.test(line)) return null;
  const ts = line.match(/\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2}(?!\d))?/)?.[0] ?? new Date().toISOString();
  const checkId = line.match(/check_id=(CHK-\S+)/)?.[1] ?? line.match(/check_id=(\S+)/)?.[1];
  const checkName = line.match(/check_name=(\S+)/)?.[1] ?? "unknown";
  const checkType = line.match(/check_type=(\S+)/)?.[1];
  const status = line.match(/status=(\S+)/)?.[1] ?? "unknown";
  const error = line.match(/error=(\S+)/)?.[1];
  const duration = line.match(/duration_ms=(\d+)/)?.[1];
  const location = line.match(/location=(\S+)/)?.[1];
  const level = /FAILED/i.test(status) ? "error" : "info";
  return {
    timestamp: ts,
    source: "checkly",
    level,
    category: "synthetic-monitoring",
    message: `Checkly: check=${checkName}${checkType ? ` type=${checkType}` : ""} status=${status}${error ? ` err=${error}` : ""}${duration ? ` dur=${duration}ms` : ""}${location ? ` loc=${location}` : ""}${checkId ? ` id=${checkId}` : ""}`,
    rawLine: line,
    parserUsed: "checkly-syslog",
  };
}

// Better Uptime syslog
//   betteruptime-alert: monitor_id=BUT-mon001 monitor_name=prod-api url=https://api.corp.com status=down incident_id=INC-123 acknowledged=false betteruptime_version=2.1 betteruptime_alert=1
export function parseBetterUptimeSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\b(?:betteruptime[.\-]alert|betteruptime[.\-]server|better[.\-]uptime[.\-]monitor|betteruptime[.\-]worker)\b/i.test(line)) return null;
  if (!/\b(?:monitor_id=BUT-|betteruptime_alert=|status=down|status=up|incident_id=INC-|acknowledged=false|betteruptime_version=)\b/i.test(line)) return null;
  const ts = line.match(/\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2}(?!\d))?/)?.[0] ?? new Date().toISOString();
  const monitorId = line.match(/monitor_id=(BUT-\S+)/)?.[1] ?? line.match(/monitor_id=(\S+)/)?.[1];
  const monitorName = line.match(/monitor_name=(\S+)/)?.[1] ?? "unknown";
  const url = _kvq(line, "url");
  const status = line.match(/status=(\S+)/)?.[1] ?? "unknown";
  const incidentId = line.match(/incident_id=(INC-\S+)/)?.[1];
  const acked = line.match(/acknowledged=(\S+)/)?.[1];
  const level = /down/i.test(status) ? "error" : "info";
  return {
    timestamp: ts,
    source: "betteruptime",
    level,
    category: "synthetic-monitoring",
    message: `BetterUptime: monitor=${monitorName} status=${status}${url ? ` url=${url}` : ""}${incidentId ? ` incident=${incidentId}` : ""}${acked ? ` acked=${acked}` : ""}${monitorId ? ` id=${monitorId}` : ""}`,
    rawLine: line,
    parserUsed: "betteruptime-syslog",
  };
}

// Robusta Kubernetes Alert Manager syslog
//   robusta-runner: alert_name=KubePodCrashLooping namespace=production pod=frontend-xyz severity=critical fingerprint=ROB-fp001 generator=prometheusrule robusta_version=0.10 robusta_alert=1
export function parseRobustaSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\b(?:robusta[.\-]runner|robusta[.\-]relay|robusta[.\-]forwarder|robusta[.\-]server)\b/i.test(line)) return null;
  if (!/\b(?:fingerprint=ROB-|robusta_alert=|alert_name=KubePod|alert_name=KubeNode|severity=critical|severity=warning|robusta_version=|generator=prometheusrule)\b/i.test(line)) return null;
  const ts = line.match(/\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2}(?!\d))?/)?.[0] ?? new Date().toISOString();
  const alertName = line.match(/alert_name=(\S+)/)?.[1] ?? "unknown";
  const namespace = line.match(/namespace=(\S+)/)?.[1];
  const pod = line.match(/pod=(\S+)/)?.[1];
  const severity = line.match(/severity=(\S+)/)?.[1];
  const fingerprint = line.match(/fingerprint=(ROB-\S+)/)?.[1] ?? line.match(/fingerprint=(\S+)/)?.[1];
  const level = /critical|error/i.test(severity ?? "") ? "error" : "warn";
  return {
    timestamp: ts,
    source: "robusta",
    level,
    category: "kubernetes-monitoring",
    message: `Robusta: alert=${alertName}${namespace ? ` ns=${namespace}` : ""}${pod ? ` pod=${pod}` : ""} severity=${severity ?? "?"}${fingerprint ? ` fp=${fingerprint}` : ""}`,
    rawLine: line,
    parserUsed: "robusta-syslog",
  };
}

// ── Batch 97 — Menlo Security, Perimeter 81, Appgate SDP, Versa Networks SASE, Akamai ETP ────────

// Menlo Security syslog
//   menlo-security: user=alice@corp.com src_ip=10.1.2.3 dst_url=https://malware.example.com action=blocked threat=phishing isolation_mode=cloud_isolation menlo_version=8.2 menlo_alert=1
export function parseMenloSecuritySyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\b(?:menlo[.\-]security|menlo[.\-]cloud|menlo[.\-]isolation|menlo[.\-]proxy)\b/i.test(line)) return null;
  if (!/\b(?:menlo_alert=|isolation_mode=|action=blocked|threat=phishing|threat=malware|menlo_version=|dst_url=)\b/i.test(line)) return null;
  const ts = line.match(/\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2}(?!\d))?/)?.[0] ?? new Date().toISOString();
  const user = line.match(/user=(\S+)/)?.[1];
  const srcIp = line.match(/src_ip=(\S+)/)?.[1];
  const dstUrl = _kvq(line, "dst_url");
  const action = line.match(/action=(\S+)/)?.[1] ?? "unknown";
  const threat = line.match(/threat=(\S+)/)?.[1];
  const isolationMode = line.match(/isolation_mode=(\S+)/)?.[1];
  const level = /blocked|threat/i.test(action) ? "warn" : "info";
  return {
    timestamp: ts,
    source: "menlo-security",
    level,
    category: "sase",
    message: `Menlo: action=${action}${user ? ` user=${user}` : ""}${srcIp ? ` src=${srcIp}` : ""}${dstUrl ? ` url=${dstUrl}` : ""}${threat ? ` threat=${threat}` : ""}${isolationMode ? ` isolation=${isolationMode}` : ""}`,
    user: safeUser(user),
    sourceIp: safeIp(srcIp),
    rawLine: line,
    parserUsed: "menlo-security-syslog",
  };
}

// Perimeter 81 / NordLayer syslog
//   perimeter81-gateway: user=bob@corp.com src_ip=192.168.1.100 network=Engineering tunnel_id=P81-tun001 action=connected vpn_protocol=WireGuard p81_version=5.3 perimeter81_alert=0
export function parsePerimeter81Syslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\b(?:perimeter81[.\-]gateway|perimeter81[.\-]agent|nordlayer[.\-]gateway|p81[.\-]server)\b/i.test(line)) return null;
  if (!/\b(?:tunnel_id=P81-|perimeter81_alert=|network=|vpn_protocol=WireGuard|vpn_protocol=OpenVPN|action=connected|action=disconnected|p81_version=)\b/i.test(line)) return null;
  const ts = line.match(/\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2}(?!\d))?/)?.[0] ?? new Date().toISOString();
  const user = line.match(/user=(\S+)/)?.[1];
  const srcIp = line.match(/src_ip=(\S+)/)?.[1];
  const network = line.match(/network=(\S+)/)?.[1];
  const tunnelId = line.match(/tunnel_id=(P81-\S+)/)?.[1] ?? line.match(/tunnel_id=(\S+)/)?.[1];
  const action = line.match(/action=(\S+)/)?.[1] ?? "unknown";
  const protocol = line.match(/vpn_protocol=(\S+)/)?.[1];
  return {
    timestamp: ts,
    source: "perimeter81",
    level: "info",
    category: "ztna",
    message: `Perimeter81: action=${action}${user ? ` user=${user}` : ""}${srcIp ? ` src=${srcIp}` : ""}${network ? ` network=${network}` : ""}${protocol ? ` proto=${protocol}` : ""}${tunnelId ? ` tunnel=${tunnelId}` : ""}`,
    user: safeUser(user),
    sourceIp: safeIp(srcIp),
    rawLine: line,
    parserUsed: "perimeter81-syslog",
  };
}

// Appgate SDP syslog
//   appgate-controller: user=carol@corp.com src_ip=10.5.6.7 entitlement=production-servers action=authorized policy=least_privilege device_id=AG-dev001 appgate_version=6.3 appgate_alert=0
export function parseAppgateSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\b(?:appgate[.\-]controller|appgate[.\-]gateway|appgate[.\-]client|appgate[.\-]sdp)\b/i.test(line)) return null;
  if (!/\b(?:device_id=AG-|appgate_alert=|entitlement=|action=authorized|action=denied|policy=least_privilege|appgate_version=)\b/i.test(line)) return null;
  const ts = line.match(/\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2}(?!\d))?/)?.[0] ?? new Date().toISOString();
  const user = line.match(/user=(\S+)/)?.[1];
  const srcIp = line.match(/src_ip=(\S+)/)?.[1];
  const entitlement = line.match(/entitlement=(\S+)/)?.[1];
  const action = line.match(/action=(\S+)/)?.[1] ?? "unknown";
  const policy = _kvq(line, "policy");
  const deviceId = line.match(/device_id=(AG-\S+)/)?.[1] ?? line.match(/device_id=(\S+)/)?.[1];
  const level = /denied/i.test(action) ? "warn" : "info";
  return {
    timestamp: ts,
    source: "appgate-sdp",
    level,
    category: "ztna",
    message: `Appgate SDP: action=${action}${user ? ` user=${user}` : ""}${srcIp ? ` src=${srcIp}` : ""}${entitlement ? ` entitlement=${entitlement}` : ""}${policy ? ` policy=${policy}` : ""}${deviceId ? ` device=${deviceId}` : ""}`,
    user: safeUser(user),
    sourceIp: safeIp(srcIp),
    rawLine: line,
    parserUsed: "appgate-syslog",
  };
}

// Versa Networks SASE syslog
//   versa-director: tenant=corp site=branch-ny user=dave@corp.com action=deny src_ip=192.168.2.10 dst_ip=8.8.8.8 app=youtube category=streaming versa_version=22.1 versa_alert=1
export function parseVersaNetworksSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\b(?:versa[.\-]director|versa[.\-]analytics|versa[.\-]gateway|versa[.\-]flexvnf)\b/i.test(line)) return null;
  if (!/\b(?:versa_alert=|tenant=|site=|action=deny|action=allow|category=streaming|versa_version=|app=)\b/i.test(line)) return null;
  const ts = line.match(/\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2}(?!\d))?/)?.[0] ?? new Date().toISOString();
  const tenant = line.match(/tenant=(\S+)/)?.[1];
  const site = line.match(/site=(\S+)/)?.[1];
  const user = line.match(/user=(\S+)/)?.[1];
  const action = line.match(/action=(\S+)/)?.[1] ?? "unknown";
  const srcIp = line.match(/src_ip=(\S+)/)?.[1];
  const dstIp = line.match(/dst_ip=(\S+)/)?.[1];
  const app = line.match(/app=(\S+)/)?.[1];
  const category = line.match(/category=(\S+)/)?.[1];
  const level = /deny|block/i.test(action) ? "warn" : "info";
  return {
    timestamp: ts,
    source: "versa-networks",
    level,
    category: "sase",
    message: `Versa SASE: action=${action}${tenant ? ` tenant=${tenant}` : ""}${site ? ` site=${site}` : ""}${user ? ` user=${user}` : ""}${srcIp ? ` src=${srcIp}` : ""}${dstIp ? ` dst=${dstIp}` : ""}${app ? ` app=${app}` : ""}${category ? ` cat=${category}` : ""}`,
    user: safeUser(user),
    sourceIp: safeIp(srcIp),
    destinationIp: safeIp(dstIp),
    rawLine: line,
    parserUsed: "versa-networks-syslog",
  };
}

// Akamai Enterprise Threat Protector (ETP) syslog
//   akamai-etp: user=eve@corp.com src_ip=10.0.0.50 domain=malware.badactor.com threat_id=AKM-threat001 threat_type=botnet action=blocked confidence=high etp_version=24.1 akamai_etp_alert=1
// Akamai ETP has only ever had a SYSLOG parser, so the JSON its Security Events
// API returns reached the generic handler unparsed — and then, once the
// over-broad gates ahead of it were tightened, bounced between Cisco Umbrella,
// Google Cloud IDS and IriusRisk, each of which claimed it on a single generic
// field. A blocked Emotet C2 lookup is a DNS-security record and should be read
// by the product that produced it.
export function parseAkamaiEtpJson(obj: any): NormalizedLog | null {
  if (!obj || typeof obj !== "object") return null;
  if (!obj.akamai_etp && !obj.akamai_etp_alert && !obj.etp_version
      && !/^akamai(?:[-_ ]etp)?$/i.test(String(obj.vendor ?? obj.source ?? ""))) return null;
  const blocked = /block|deny|drop/i.test(String(obj.action ?? ""));
  return {
    timestamp: obj.timestamp ? vendorTime(obj.timestamp) : new Date(),
    source: "akamai-etp",
    level: blocked ? "warn" : "info",
    category: "dns",
    message: [`Akamai ETP ${obj.action ?? obj.eventType ?? "event"}`,
              obj.domain ? `domain=${obj.domain}` : "",
              (obj.threatName ?? obj.threat_type) ? `threat=${obj.threatName ?? obj.threat_type}` : "",
              obj.listName ? `list=${obj.listName}` : "",
              obj.confidence ? `confidence=${obj.confidence}` : ""].filter(Boolean).join(" "),
    sourceIp: safeIp(obj.clientIp ?? obj.src_ip ?? obj.client_ip),
    user: safeUser(obj.deviceOwner ?? obj.user ?? obj.username),
    hostname: typeof obj.domain === "string" ? obj.domain : undefined,
    action: typeof obj.action === "string" ? obj.action : undefined,
    rawLine: JSON.stringify(obj).substring(0, 500),
    parserUsed: "akamai-etp-json",
  };
}

export function parseAkamaiETPSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\b(?:akamai[.\-]etp|akamai[.\-]enterprise|akamai[.\-]threat[.\-]protector|etp[.\-]gateway)\b/i.test(line)) return null;
  if (!/\b(?:akamai_etp_alert=|threat_id=AKM-|threat_type=botnet|threat_type=phishing|action=blocked|confidence=high|etp_version=)\b/i.test(line)) return null;
  const ts = line.match(/\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2}(?!\d))?/)?.[0] ?? new Date().toISOString();
  const user = line.match(/user=(\S+)/)?.[1];
  const srcIp = line.match(/src_ip=(\S+)/)?.[1];
  const domain = line.match(/domain=(\S+)/)?.[1];
  const threatId = line.match(/threat_id=(AKM-\S+)/)?.[1] ?? line.match(/threat_id=(\S+)/)?.[1];
  const threatType = line.match(/threat_type=(\S+)/)?.[1];
  const action = line.match(/action=(\S+)/)?.[1] ?? "unknown";
  const confidence = line.match(/confidence=(\S+)/)?.[1];
  const level = /blocked|botnet|phishing/i.test(action + (threatType ?? "")) ? "warn" : "info";
  return {
    timestamp: ts,
    source: "akamai-etp",
    level,
    category: "dns-security",
    message: `AkamaiETP: action=${action}${user ? ` user=${user}` : ""}${srcIp ? ` src=${srcIp}` : ""}${domain ? ` domain=${domain}` : ""}${threatType ? ` threat=${threatType}` : ""}${confidence ? ` confidence=${confidence}` : ""}${threatId ? ` id=${threatId}` : ""}`,
    user: safeUser(user),
    sourceIp: safeIp(srcIp),
    rawLine: line,
    parserUsed: "akamai-etp-syslog",
  };
}

// ── Batch 96 — FleetDM, MobileIron/Ivanti Neurons, VMware Workspace ONE, IBM MaaS360, BlackBerry UEM ─

// FleetDM syslog
//   fleetdm-server: host_id=FDM-host001 hostname=laptop01.corp policy_name=cis_level1 policy_result=fail platform=darwin fleet_version=4.45 fleetdm_alert=1
export function parseFleetDMSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\b(?:fleetdm[.\-]server|fleetdm[.\-]agent|fleet[.\-]osquery|fleetdm[.\-]orbit)\b/i.test(line)) return null;
  if (!/\b(?:host_id=FDM-|policy_name=|fleetdm_alert=|policy_result=fail|policy_result=pass|fleet_version=|osquery_version=)\b/i.test(line)) return null;
  const ts = line.match(/\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2}(?!\d))?/)?.[0] ?? new Date().toISOString();
  const hostId = line.match(/host_id=(FDM-\S+)/)?.[1] ?? line.match(/host_id=(\S+)/)?.[1];
  const hostname = line.match(/hostname=(\S+)/)?.[1];
  const policy = _kvq(line, "policy_name") ?? "unknown";
  const result = line.match(/policy_result=(\S+)/)?.[1] ?? "unknown";
  const platform = line.match(/platform=(\S+)/)?.[1];
  const level = /fail/i.test(result) ? "warn" : "info";
  return {
    timestamp: ts,
    source: "fleetdm",
    level,
    category: "mdm",
    message: `FleetDM: host=${hostname ?? hostId ?? "?"} policy=${policy} result=${result}${platform ? ` platform=${platform}` : ""}`,
    hostname,
    rawLine: line,
    parserUsed: "fleetdm-syslog",
  };
}

// MobileIron / Ivanti Neurons MDM syslog
//   mobileiron-core: device_id=MI-dev001 device_name=iPhone-john user=john@corp.com policy_violation=non_compliant action=quarantine mdm_version=11.9 mobileiron_alert=1
export function parseMobileIronSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\b(?:mobileiron[.\-]core|mobileiron[.\-]sentry|ivanti[.\-]neurons[.\-]mdm|mobileiron[.\-]cloud)\b/i.test(line)) return null;
  if (!/\b(?:device_id=MI-|mobileiron_alert=|policy_violation=|action=quarantine|action=wipe|action=lock|mdm_version=|compliance_status=)\b/i.test(line)) return null;
  const ts = line.match(/\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2}(?!\d))?/)?.[0] ?? new Date().toISOString();
  const deviceId = line.match(/device_id=(MI-\S+)/)?.[1] ?? line.match(/device_id=(\S+)/)?.[1];
  const deviceName = line.match(/device_name=(\S+)/)?.[1];
  const user = line.match(/user=(\S+)/)?.[1];
  const violation = _kvq(line, "policy_violation");
  const action = line.match(/action=(\S+)/)?.[1];
  const level = /quarantine|wipe|non_compliant/i.test(line) ? "warn" : "info";
  return {
    timestamp: ts,
    source: "mobileiron",
    level,
    category: "mdm",
    message: `MobileIron: device=${deviceName ?? deviceId ?? "?"}${user ? ` user=${user}` : ""}${violation ? ` violation=${violation}` : ""}${action ? ` action=${action}` : ""}`,
    user: safeUser(user),
    rawLine: line,
    parserUsed: "mobileiron-syslog",
  };
}

// VMware Workspace ONE (AirWatch) syslog
//   workspace-one-uem: device_id=WS1-dev002 device_model=Samsung_Galaxy user=jane@corp.com event_type=compliance_check compliance_status=non_compliant enrollment_status=enrolled ws1_alert=1
export function parseWorkspaceONESyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\b(?:workspace[.\-]one[.\-]uem|airwatch[.\-]server|workspace[.\-]one[.\-]intelligence|airwatch[.\-]agent)\b/i.test(line)) return null;
  if (!/\b(?:device_id=WS1-|ws1_alert=|event_type=compliance|compliance_status=non_compliant|enrollment_status=|airwatch_version=|action=enterprise_wipe)\b/i.test(line)) return null;
  const ts = line.match(/\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2}(?!\d))?/)?.[0] ?? new Date().toISOString();
  const deviceId = line.match(/device_id=(WS1-\S+)/)?.[1] ?? line.match(/device_id=(\S+)/)?.[1];
  const deviceModel = line.match(/device_model=(\S+)/)?.[1];
  const user = line.match(/user=(\S+)/)?.[1];
  const eventType = line.match(/event_type=(\S+)/)?.[1];
  const complianceStatus = line.match(/compliance_status=(\S+)/)?.[1];
  const action = line.match(/action=(\S+)/)?.[1];
  const level = /non_compliant|enterprise_wipe/i.test(line) ? "warn" : "info";
  return {
    timestamp: ts,
    source: "workspace-one",
    level,
    category: "mdm",
    message: `WorkspaceONE: device=${deviceId ?? "?"}${deviceModel ? ` model=${deviceModel}` : ""}${user ? ` user=${user}` : ""}${eventType ? ` event=${eventType}` : ""}${complianceStatus ? ` compliance=${complianceStatus}` : ""}${action ? ` action=${action}` : ""}`,
    user: safeUser(user),
    rawLine: line,
    parserUsed: "workspace-one-syslog",
  };
}

// IBM MaaS360 syslog
//   maas360-server: device_id=M360-dev003 device_name=iPad-hr user=hr@corp.com event=policy_violation policy=encrypt_storage severity=high maas360_version=10.80 maas360_alert=1
export function parseMaaS360Syslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\b(?:maas360[.\-]server|maas360[.\-]agent|ibm[.\-]maas360|maas360[.\-]gateway)\b/i.test(line)) return null;
  if (!/\b(?:device_id=M360-|maas360_alert=|event=policy_violation|event=device_wipe|event=compliance_fail|maas360_version=|severity=high)\b/i.test(line)) return null;
  const ts = line.match(/\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2}(?!\d))?/)?.[0] ?? new Date().toISOString();
  const deviceId = line.match(/device_id=(M360-\S+)/)?.[1] ?? line.match(/device_id=(\S+)/)?.[1];
  const deviceName = line.match(/device_name=(\S+)/)?.[1];
  const user = line.match(/user=(\S+)/)?.[1];
  const event = line.match(/event=(\S+)/)?.[1] ?? "unknown";
  const policy = _kvq(line, "policy");
  const severity = line.match(/severity=(\S+)/)?.[1];
  const level = /high|critical|wipe/i.test(line) ? "warn" : "info";
  return {
    timestamp: ts,
    source: "ibm-maas360",
    level,
    category: "mdm",
    message: `MaaS360: device=${deviceName ?? deviceId ?? "?"}${user ? ` user=${user}` : ""} event=${event}${policy ? ` policy=${policy}` : ""}${severity ? ` severity=${severity}` : ""}`,
    user: safeUser(user),
    rawLine: line,
    parserUsed: "maas360-syslog",
  };
}

// BlackBerry UEM syslog

// ── Batch 95 — CodeQL, GitHub Advanced Security, Horusec, Gosec, Brakeman ───────────────────────

// CodeQL syslog
//   codeql-runner: repo=myorg/myapp language=javascript alert_id=CQL-js-001 rule_id=js/sql-injection severity=high status=new codeql_version=2.15 codeql_alert=1
export function parseCodeQLSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\b(?:codeql[.\-]runner|codeql[.\-]cli|codeql[.\-]action|codeql[.\-]server)\b/i.test(line)) return null;
  if (!/\b(?:alert_id=CQL-|codeql_alert=|rule_id=|language=javascript|language=python|severity=high|severity=critical|status=new|codeql_version=)\b/i.test(line)) return null;
  const ts = line.match(/\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2}(?!\d))?/)?.[0] ?? new Date().toISOString();
  const alertId = line.match(/alert_id=(CQL-\S+)/)?.[1] ?? line.match(/alert_id=(\S+)/)?.[1];
  const repo = line.match(/repo=(\S+)/)?.[1] ?? "unknown";
  const language = line.match(/language=(\S+)/)?.[1];
  const ruleId = line.match(/rule_id=(\S+)/)?.[1];
  const severity = line.match(/severity=(\S+)/)?.[1];
  const status = line.match(/status=(\S+)/)?.[1];
  const level = /critical|high/i.test(severity ?? "") ? "error" : "warn";
  return {
    timestamp: ts,
    source: "codeql",
    level,
    category: "sast",
    message: `CodeQL: repo=${repo}${language ? ` lang=${language}` : ""}${ruleId ? ` rule=${ruleId}` : ""} severity=${severity ?? "?"}${alertId ? ` alert=${alertId}` : ""}${status ? ` status=${status}` : ""}`,
    rawLine: line,
    parserUsed: "codeql-syslog",
  };
}

// GitHub Advanced Security (GHAS) syslog
//   ghas-action: repo=myorg/myapp alert_type=code_scanning tool=CodeQL rule_id=js/sql-injection severity=high alert_number=42 state=open ghas_alert=1
export function parseGHASSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\b(?:ghas[.\-]action|github[.\-]advanced[.\-]security|ghas[.\-]server|github[.\-]advsec)\b/i.test(line)) return null;
  if (!/\b(?:ghas_alert=|alert_type=code_scanning|alert_type=secret_scanning|alert_type=dependabot|alert_number=|state=open|state=dismissed)\b/i.test(line)) return null;
  const ts = line.match(/\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2}(?!\d))?/)?.[0] ?? new Date().toISOString();
  const repo = line.match(/repo=(\S+)/)?.[1] ?? "unknown";
  const alertType = line.match(/alert_type=(\S+)/)?.[1] ?? "unknown";
  const tool = line.match(/tool=(\S+)/)?.[1];
  const ruleId = line.match(/rule_id=(\S+)/)?.[1];
  const severity = line.match(/severity=(\S+)/)?.[1];
  const alertNum = line.match(/alert_number=(\d+)/)?.[1];
  const state = line.match(/state=(\S+)/)?.[1];
  const level = /critical|high/i.test(severity ?? "") ? "error" : "warn";
  return {
    timestamp: ts,
    source: "github-advanced-security",
    level,
    category: "sast",
    message: `GHAS: repo=${repo} type=${alertType}${tool ? ` tool=${tool}` : ""}${ruleId ? ` rule=${ruleId}` : ""} severity=${severity ?? "?"}${alertNum ? ` #${alertNum}` : ""} state=${state ?? "?"}`,
    rawLine: line,
    parserUsed: "ghas-syslog",
  };
}

// Horusec syslog
//   horusec-cli: repo=myapp language=Go severity=CRITICAL rule_id=HS-GOLANG-1 file_path=cmd/server/main.go line=42 commit=abc123 horusec_version=2.9 horusec_alert=1
export function parseHorusecSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\b(?:horusec[.\-]cli|horusec[.\-]runner|horusec[.\-]manager|horusec[.\-]server)\b/i.test(line)) return null;
  if (!/\b(?:horusec_alert=|rule_id=HS-|severity=CRITICAL|severity=HIGH|horusec_version=|file_path=|language=Go|language=Java|language=Python)\b/i.test(line)) return null;
  const ts = line.match(/\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2}(?!\d))?/)?.[0] ?? new Date().toISOString();
  const repo = line.match(/repo=(\S+)/)?.[1] ?? "unknown";
  const language = line.match(/language=(\S+)/)?.[1];
  const severity = line.match(/severity=(\S+)/)?.[1];
  const ruleId = line.match(/rule_id=(\S+)/)?.[1];
  const filePath = _kvq(line, "file_path");
  const lineNum = line.match(/line=(\d+)/)?.[1];
  const level = /CRITICAL|HIGH/i.test(severity ?? "") ? "error" : "warn";
  return {
    timestamp: ts,
    source: "horusec",
    level,
    category: "sast",
    message: `Horusec: repo=${repo}${language ? ` lang=${language}` : ""}${ruleId ? ` rule=${ruleId}` : ""} severity=${severity ?? "?"}${filePath ? ` file=${filePath}` : ""}${lineNum ? `:${lineNum}` : ""}`,
    rawLine: line,
    parserUsed: "horusec-syslog",
  };
}

// Gosec syslog
//   gosec-runner: repo=myapp package=./cmd/server rule_id=G401 severity=HIGH confidence=HIGH issue=use_of_weak_cryptographic_primitive gosec_version=2.18 gosec_alert=1
export function parseGosecSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\b(?:gosec[.\-]runner|gosec[.\-]cli|go[.\-]security|gosec[.\-]scan)\b/i.test(line)) return null;
  if (!/\b(?:gosec_alert=|rule_id=G\d{3}|gosec_version=|severity=HIGH|severity=MEDIUM|confidence=HIGH|issue=use_of_weak)\b/i.test(line)) return null;
  const ts = line.match(/\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2}(?!\d))?/)?.[0] ?? new Date().toISOString();
  const repo = line.match(/repo=(\S+)/)?.[1] ?? "unknown";
  const pkg = line.match(/package=(\S+)/)?.[1];
  const ruleId = line.match(/rule_id=(G\d{3})/)?.[1] ?? line.match(/rule_id=(\S+)/)?.[1];
  const severity = line.match(/severity=(\S+)/)?.[1];
  const issue = line.match(/issue=(\S+)/)?.[1];
  const confidence = line.match(/confidence=(\S+)/)?.[1];
  const level = /HIGH/i.test(severity ?? "") ? "warn" : "info";
  return {
    timestamp: ts,
    source: "gosec",
    level,
    category: "sast",
    message: `Gosec: repo=${repo}${pkg ? ` pkg=${pkg}` : ""}${ruleId ? ` rule=${ruleId}` : ""} severity=${severity ?? "?"}${issue ? ` issue=${issue}` : ""}${confidence ? ` conf=${confidence}` : ""}`,
    rawLine: line,
    parserUsed: "gosec-syslog",
  };
}

// Brakeman syslog
//   brakeman-scanner: app=myapp warning_type=SQL_Injection file=app/models/user.rb line=45 confidence=High check_name=SQL brakeman_version=6.1 brakeman_alert=1
export function parseBrakemanSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\b(?:brakeman[.\-]scanner|brakeman[.\-]cli|brakeman[.\-]runner|brakeman[.\-]report)\b/i.test(line)) return null;
  if (!/\b(?:brakeman_alert=|warning_type=SQL|warning_type=Cross-Site|check_name=|brakeman_version=|confidence=High|confidence=Medium|file=app\/)\b/i.test(line)) return null;
  const ts = line.match(/\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2}(?!\d))?/)?.[0] ?? new Date().toISOString();
  const app = line.match(/app=(\S+)/)?.[1] ?? "unknown";
  const warningType = line.match(/warning_type=(\S+)/)?.[1];
  const file = _kvq(line, "file");
  const lineNum = line.match(/line=(\d+)/)?.[1];
  const confidence = line.match(/confidence=(\S+)/)?.[1];
  const checkName = line.match(/check_name=(\S+)/)?.[1];
  const level = /High/i.test(confidence ?? "") ? "warn" : "info";
  return {
    timestamp: ts,
    source: "brakeman",
    level,
    category: "sast",
    message: `Brakeman: app=${app}${warningType ? ` type=${warningType}` : ""}${checkName ? ` check=${checkName}` : ""}${file ? ` file=${file}` : ""}${lineNum ? `:${lineNum}` : ""} confidence=${confidence ?? "?"}`,
    rawLine: line,
    parserUsed: "brakeman-syslog",
  };
}

// ── Batch 94 — Syft SBOM, Cosign/Sigstore, In-Toto, Rekor, Chainguard Enforce ───────────────────

// Syft SBOM syslog
//   syft-scanner: image=nginx:1.25.3 sbom_format=spdx packages_count=142 vuln_count=3 syft_version=1.1 scan_status=completed syft_alert=1
export function parseSyftSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\b(?:syft[.\-]scanner|syft[.\-]sbom|anchore[.\-]syft|syft[.\-]cli)\b/i.test(line)) return null;
  if (!/\b(?:sbom_format=|packages_count=|syft_alert=|scan_status=|syft_version=|vuln_count=)\b/i.test(line)) return null;
  const ts = line.match(/\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2}(?!\d))?/)?.[0] ?? new Date().toISOString();
  const image = line.match(/image=(\S+)/)?.[1] ?? "unknown";
  const sbomFormat = line.match(/sbom_format=(\S+)/)?.[1] ?? "unknown";
  const pkgCount = line.match(/packages_count=(\d+)/)?.[1];
  const vulnCount = line.match(/vuln_count=(\d+)/)?.[1];
  const status = line.match(/scan_status=(\S+)/)?.[1] ?? "unknown";
  const level = vulnCount && parseInt(vulnCount) > 0 ? "warn" : "info";
  return {
    timestamp: ts,
    source: "syft",
    level,
    category: "supply-chain-security",
    message: `Syft SBOM: image=${image} format=${sbomFormat} status=${status}${pkgCount ? ` packages=${pkgCount}` : ""}${vulnCount ? ` vulns=${vulnCount}` : ""}`,
    rawLine: line,
    parserUsed: "syft-syslog",
  };
}

// Cosign/Sigstore syslog
//   cosign-verify: image=registry.corp.com/app:v1.2.3@sha256:abc123 signature_status=verified keyless=true issuer=https://token.actions.githubusercontent.com subject=repo:myorg/myapp cosign_alert=0
export function parseCosignSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\b(?:cosign[.\-]verify|cosign[.\-]sign|sigstore[.\-]verify|cosign[.\-]cli)\b/i.test(line)) return null;
  if (!/\b(?:signature_status=|cosign_alert=|keyless=|issuer=https|subject=repo:|verification_failed|cosign_version=)\b/i.test(line)) return null;
  const ts = line.match(/\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2}(?!\d))?/)?.[0] ?? new Date().toISOString();
  const image = line.match(/image=(\S+)/)?.[1] ?? "unknown";
  const sigStatus = line.match(/signature_status=(\S+)/)?.[1] ?? "unknown";
  const issuer = line.match(/issuer=(\S+)/)?.[1];
  const subject = line.match(/subject=(\S+)/)?.[1];
  const keyless = /keyless=true/i.test(line);
  const level = /failed|unverified/i.test(sigStatus) ? "warn" : "info";
  return {
    timestamp: ts,
    source: "cosign",
    level,
    category: "supply-chain-security",
    message: `Cosign: image=${image} sig=${sigStatus}${keyless ? " keyless=true" : ""}${issuer ? ` issuer=${issuer}` : ""}${subject ? ` subject=${subject}` : ""}`,
    rawLine: line,
    parserUsed: "cosign-syslog",
  };
}

// In-Toto syslog
//   in-toto-verify: layout=root.layout link_name=build-product functionary=alice@corp.com status=PASS threshold=1 intoto_alert=0
export function parseInTotoSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\b(?:in[.\-]toto[.\-]verify|in[.\-]toto[.\-]run|intoto[.\-]cli|in[.\-]toto[.\-]record)\b/i.test(line)) return null;
  if (!/\b(?:layout=|link_name=|intoto_alert=|functionary=|threshold=|status=PASS|status=FAIL|in_toto_version=)\b/i.test(line)) return null;
  const ts = line.match(/\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2}(?!\d))?/)?.[0] ?? new Date().toISOString();
  const layout = line.match(/layout=(\S+)/)?.[1] ?? "unknown";
  const linkName = line.match(/link_name=(\S+)/)?.[1];
  const functionary = line.match(/functionary=(\S+)/)?.[1];
  const status = line.match(/status=(\S+)/)?.[1] ?? "unknown";
  const threshold = line.match(/threshold=(\d+)/)?.[1];
  const level = /FAIL/i.test(status) ? "warn" : "info";
  return {
    timestamp: ts,
    source: "in-toto",
    level,
    category: "supply-chain-security",
    message: `In-Toto: layout=${layout}${linkName ? ` link=${linkName}` : ""} status=${status}${functionary ? ` by=${functionary}` : ""}${threshold ? ` threshold=${threshold}` : ""}`,
    user: safeUser(functionary),
    rawLine: line,
    parserUsed: "in-toto-syslog",
  };
}

// Rekor Transparency Log syslog
//   rekor-server: log_id=REK-abc123 artifact_type=hashedrekord status=entry_added entry_index=12345678 artifact_hash=sha256:def456 rekor_alert=0
export function parseRekorSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\b(?:rekor[.\-]server|rekor[.\-]cli|sigstore[.\-]rekor|rekor[.\-]transparency)\b/i.test(line)) return null;
  if (!/\b(?:log_id=REK-|artifact_type=|rekor_alert=|status=entry_added|entry_index=|artifact_hash=sha256:|rekor_version=)\b/i.test(line)) return null;
  const ts = line.match(/\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2}(?!\d))?/)?.[0] ?? new Date().toISOString();
  const logId = line.match(/log_id=(REK-\S+)/)?.[1] ?? line.match(/log_id=(\S+)/)?.[1];
  const artifactType = line.match(/artifact_type=(\S+)/)?.[1] ?? "unknown";
  const status = line.match(/status=(\S+)/)?.[1] ?? "unknown";
  const entryIndex = line.match(/entry_index=(\d+)/)?.[1];
  const hash = line.match(/artifact_hash=(\S+)/)?.[1];
  return {
    timestamp: ts,
    source: "rekor",
    level: "info",
    category: "supply-chain-security",
    message: `Rekor: type=${artifactType} status=${status}${entryIndex ? ` index=${entryIndex}` : ""}${logId ? ` id=${logId}` : ""}${hash ? ` hash=${hash.slice(0, 20)}...` : ""}`,
    rawLine: line,
    parserUsed: "rekor-syslog",
  };
}

// Chainguard Enforce syslog
//   chainguard-enforce: cluster=prod-cluster policy=require-signed-images image=nginx:1.25 status=VIOLATION reason=unsigned_image severity=high chainguard_alert=1
export function parseChainguardEnforceSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\b(?:chainguard[.\-]enforce|chainguard[.\-]agent|chainctl[.\-]enforce|chainguard[.\-]policy)\b/i.test(line)) return null;
  if (!/\b(?:chainguard_alert=|policy=require|status=VIOLATION|status=PASS|reason=unsigned|reason=unverified|chainguard_version=)\b/i.test(line)) return null;
  const ts = line.match(/\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2}(?!\d))?/)?.[0] ?? new Date().toISOString();
  const cluster = line.match(/cluster=(\S+)/)?.[1] ?? "unknown";
  const policy = _kvq(line, "policy") ?? "unknown";
  const image = line.match(/image=(\S+)/)?.[1];
  const status = line.match(/status=(\S+)/)?.[1] ?? "unknown";
  const reason = line.match(/reason=(\S+)/)?.[1];
  const severity = line.match(/severity=(\S+)/)?.[1];
  const level = /VIOLATION/i.test(status) ? "warn" : "info";
  return {
    timestamp: ts,
    source: "chainguard-enforce",
    level,
    category: "supply-chain-security",
    message: `Chainguard: cluster=${cluster} policy=${policy} status=${status}${image ? ` image=${image}` : ""}${reason ? ` reason=${reason}` : ""}${severity ? ` severity=${severity}` : ""}`,
    rawLine: line,
    parserUsed: "chainguard-enforce-syslog",
  };
}

// ── Batch 93 — Flux CD, Argo Rollouts, OpenShift, Rancher, Crossplane ────────────────────────────

// Flux CD syslog
//   flux-source-controller: namespace=production name=podinfo-kustomization kind=Kustomization revision=main/abc123 status=reconciliation_failed error=context_deadline_exceeded flux_alert=1
export function parseFluxCDSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\b(?:flux[.\-]source[.\-]controller|flux[.\-]kustomize[.\-]controller|flux[.\-]helm[.\-]controller|flux[.\-]notification[.\-]controller)\b/i.test(line)) return null;
  if (!/\b(?:flux_alert=|revision=|kind=Kustomization|kind=HelmRelease|status=reconciliation_failed|status=reconciled|error=context_deadline)\b/i.test(line)) return null;
  const ts = line.match(/\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2}(?!\d))?/)?.[0] ?? new Date().toISOString();
  const name = line.match(/name=(\S+)/)?.[1] ?? "unknown";
  const kind = line.match(/kind=(\S+)/)?.[1] ?? "unknown";
  const namespace = line.match(/namespace=(\S+)/)?.[1];
  const revision = line.match(/revision=(\S+)/)?.[1];
  const status = line.match(/status=(\S+)/)?.[1] ?? "unknown";
  const errMsg = line.match(/error=(\S+)/)?.[1];
  const level = /failed|error/i.test(status) ? "error" : "info";
  return {
    timestamp: ts,
    source: "flux-cd",
    level,
    category: "gitops",
    message: `FluxCD: ${kind}/${name}${namespace ? ` ns=${namespace}` : ""} status=${status}${revision ? ` rev=${revision}` : ""}${errMsg ? ` err=${errMsg}` : ""}`,
    rawLine: line,
    parserUsed: "flux-cd-syslog",
  };
}

// Argo Rollouts syslog
//   argo-rollouts-controller: namespace=production rollout=frontend phase=Degraded message=bluegreen_promotion_failed canary_weight=50 step_index=2 argo_rollout_alert=1
export function parseArgoRolloutsSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\b(?:argo[.\-]rollouts[.\-]controller|argo[.\-]rollouts[.\-]manager|rollouts[.\-]controller)\b/i.test(line)) return null;
  if (!/\b(?:argo_rollout_alert=|rollout=|phase=Degraded|phase=Healthy|phase=Paused|canary_weight=|bluegreen_promotion|step_index=)\b/i.test(line)) return null;
  const ts = line.match(/\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2}(?!\d))?/)?.[0] ?? new Date().toISOString();
  const rollout = line.match(/rollout=(\S+)/)?.[1] ?? "unknown";
  const namespace = line.match(/namespace=(\S+)/)?.[1];
  const phase = line.match(/phase=(\S+)/)?.[1] ?? "unknown";
  const weight = line.match(/canary_weight=(\d+)/)?.[1];
  const step = line.match(/step_index=(\d+)/)?.[1];
  const level = /degraded|failed/i.test(phase) ? "error" : "info";
  return {
    timestamp: ts,
    source: "argo-rollouts",
    level,
    category: "gitops",
    message: `ArgoRollouts: rollout=${rollout}${namespace ? ` ns=${namespace}` : ""} phase=${phase}${weight ? ` canary=${weight}%` : ""}${step ? ` step=${step}` : ""}`,
    rawLine: line,
    parserUsed: "argo-rollouts-syslog",
  };
}

// OpenShift syslog
//   openshift-apiserver: user=system:serviceaccount:production:deployer namespace=production verb=create resource=deploymentconfigs name=frontend status=403 reason=Forbidden openshift_alert=1
export function parseOpenShiftSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\b(?:openshift[.\-]apiserver|openshift[.\-]controller[.\-]manager|openshift[.\-]oauth|openshift[.\-]ingress)\b/i.test(line)) return null;
  if (!/\b(?:openshift_alert=|openshift_user=|verb=create|verb=delete|verb=patch|status=403|status=401|reason=Forbidden|deploymentconfigs)\b/i.test(line)) return null;
  const ts = line.match(/\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2}(?!\d))?/)?.[0] ?? new Date().toISOString();
  const user = line.match(/user=(\S+)/)?.[1] ?? line.match(/openshift_user=(\S+)/)?.[1];
  const namespace = line.match(/namespace=(\S+)/)?.[1];
  const verb = line.match(/verb=(\S+)/)?.[1];
  const resource = _kvq(line, "resource");
  const status = line.match(/status=(\d+)/)?.[1];
  const reason = line.match(/reason=(\S+)/)?.[1];
  const level = /403|401|Forbidden|Unauthorized/i.test(line) ? "warn" : "info";
  return {
    timestamp: ts,
    source: "openshift",
    level,
    category: "container-platform",
    message: `OpenShift: ${verb ?? "access"}${resource ? ` ${resource}` : ""}${namespace ? ` ns=${namespace}` : ""}${user ? ` by=${user}` : ""} status=${status ?? "?"}${reason ? ` (${reason})` : ""}`,
    user: safeUser(user),
    rawLine: line,
    parserUsed: "openshift-syslog",
  };
}

// Rancher syslog

// Crossplane syslog
//   crossplane-rbac-manager: compositeresource=XDatabase/prod-db provider=provider-aws claim=Database/mydb-claim status=NotReady reason=ReconcileError crossplane_alert=1
export function parseCrossplaneSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\b(?:crossplane[.\-]rbac[.\-]manager|crossplane[.\-]controller|crossplane[.\-]provider|provider[.\-]aws|provider[.\-]gcp|provider[.\-]azure)\b/i.test(line)) return null;
  if (!/\b(?:crossplane_alert=|compositeresource=|claim=|provider=provider-|status=NotReady|status=Synced|reason=ReconcileError|condition=Ready=False)\b/i.test(line)) return null;
  const ts = line.match(/\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2}(?!\d))?/)?.[0] ?? new Date().toISOString();
  const resource = line.match(/compositeresource=(\S+)/)?.[1] ?? line.match(/claim=(\S+)/)?.[1] ?? "unknown";
  const provider = line.match(/provider=(\S+)/)?.[1];
  const status = line.match(/status=(\S+)/)?.[1] ?? "unknown";
  const reason = line.match(/reason=(\S+)/)?.[1];
  const level = /NotReady|ReconcileError|Error/i.test(line) ? "error" : "info";
  return {
    timestamp: ts,
    source: "crossplane",
    level,
    category: "infrastructure-as-code",
    message: `Crossplane: ${resource}${provider ? ` provider=${provider}` : ""} status=${status}${reason ? ` reason=${reason}` : ""}`,
    rawLine: line,
    parserUsed: "crossplane-syslog",
  };
}

// ── Batch 92 — Apache Airflow, Prefect, Dagster, Kubeflow Pipelines, MLflow ─────────────────────

// Apache Airflow syslog
//   airflow-scheduler: dag_id=etl_pipeline task_id=extract_data execution_date=2024-01-15T10:00:00 state=failed try_number=3 operator=PythonOperator airflow_host=airflow01.corp
export function parseAirflowSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\b(?:airflow[.\-]scheduler|airflow[.\-]worker|airflow[.\-]webserver|airflow[.\-]triggerer)\b/i.test(line)) return null;
  if (!/\b(?:dag_id=|task_id=|execution_date=|airflow_alert=|state=failed|state=success|try_number=)\b/i.test(line)) return null;
  const ts = line.match(/\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2}(?!\d))?/)?.[0] ?? new Date().toISOString();
  const dag = line.match(/dag_id=(\S+)/)?.[1] ?? "unknown";
  const task = line.match(/task_id=(\S+)/)?.[1];
  const state = line.match(/state=(\S+)/i)?.[1] ?? "unknown";
  const tryNum = line.match(/try_number=(\d+)/)?.[1];
  const op = line.match(/operator=(\S+)/)?.[1];
  const host = line.match(/airflow_host=(\S+)/)?.[1] ?? line.match(/hostname=(\S+)/)?.[1];
  const level = /state=failed/i.test(line) ? "error" : "info";
  return {
    timestamp: ts,
    source: "airflow",
    level,
    category: "workflow-orchestration",
    message: `Airflow: dag=${dag}${task ? ` task=${task}` : ""} state=${state}${tryNum ? ` try=${tryNum}` : ""}${op ? ` op=${op}` : ""}`,
    hostname: host,
    rawLine: line,
    parserUsed: "airflow-syslog",
  };
}

// Prefect syslog
//   prefect-server: flow_run_id=PRF-abc123 flow_name=data-ingestion state=Failed task_run_id=PRF-task456 prefect_version=2.14 env=production prefect_alert=1
export function parsePrefectSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\b(?:prefect[.\-]server|prefect[.\-]agent|prefect[.\-]worker|prefect[.\-]orion)\b/i.test(line)) return null;
  if (!/\b(?:flow_run_id=PRF-|flow_name=|prefect_alert=|state=Failed|state=Completed|state=Crashed|prefect_version=)\b/i.test(line)) return null;
  const ts = line.match(/\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2}(?!\d))?/)?.[0] ?? new Date().toISOString();
  const runId = line.match(/flow_run_id=(PRF-\S+)/)?.[1] ?? line.match(/flow_run_id=(\S+)/)?.[1];
  const flowName = line.match(/flow_name=(\S+)/)?.[1] ?? "unknown";
  const state = line.match(/state=(\S+)/)?.[1] ?? "unknown";
  const host = line.match(/prefect_host=(\S+)/)?.[1] ?? line.match(/hostname=(\S+)/)?.[1];
  const level = /state=Failed|state=Crashed/i.test(line) ? "error" : "info";
  return {
    timestamp: ts,
    source: "prefect",
    level,
    category: "workflow-orchestration",
    message: `Prefect: flow=${flowName} state=${state}${runId ? ` run=${runId}` : ""}`,
    hostname: host,
    rawLine: line,
    parserUsed: "prefect-syslog",
  };
}

// Dagster syslog
//   dagster-daemon: run_id=DGS-789xyz pipeline=data_lake op=transform_assets status=FAILURE partition=2024-01-15 dagster_alert=1
export function parseDagsterSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\b(?:dagster[.\-]daemon|dagster[.\-]webserver|dagster[.\-]grpc|dagit[.\-]server)\b/i.test(line)) return null;
  if (!/\b(?:run_id=DGS-|pipeline=|dagster_alert=|status=FAILURE|status=SUCCESS|op=|asset_key=|dagster_version=)\b/i.test(line)) return null;
  const ts = line.match(/\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2}(?!\d))?/)?.[0] ?? new Date().toISOString();
  const runId = line.match(/run_id=(DGS-\S+)/)?.[1] ?? line.match(/run_id=(\S+)/)?.[1];
  const pipeline = line.match(/pipeline=(\S+)/)?.[1] ?? "unknown";
  const status = line.match(/status=(\S+)/)?.[1] ?? "unknown";
  const op = line.match(/op=(\S+)/)?.[1];
  const host = line.match(/dagster_host=(\S+)/)?.[1] ?? line.match(/hostname=(\S+)/)?.[1];
  const level = /status=FAILURE/i.test(line) ? "error" : "info";
  return {
    timestamp: ts,
    source: "dagster",
    level,
    category: "workflow-orchestration",
    message: `Dagster: pipeline=${pipeline} status=${status}${op ? ` op=${op}` : ""}${runId ? ` run=${runId}` : ""}`,
    hostname: host,
    rawLine: line,
    parserUsed: "dagster-syslog",
  };
}

// Kubeflow Pipelines syslog
//   kubeflow-pipelines: run_id=KFP-run001 pipeline_name=training-pipeline component=model-train status=Failed experiment_id=exp-abc kubeflow_alert=1
export function parseKubeflowPipelinesSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\b(?:kubeflow[.\-]pipelines|kubeflow[.\-]ml|kfp[.\-]server|kubeflow[.\-]central)\b/i.test(line)) return null;
  if (!/\b(?:run_id=KFP-|pipeline_name=|kubeflow_alert=|status=Failed|status=Succeeded|component=|experiment_id=)\b/i.test(line)) return null;
  const ts = line.match(/\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2}(?!\d))?/)?.[0] ?? new Date().toISOString();
  const runId = line.match(/run_id=(KFP-\S+)/)?.[1] ?? line.match(/run_id=(\S+)/)?.[1];
  const pipelineName = line.match(/pipeline_name=(\S+)/)?.[1] ?? "unknown";
  const status = line.match(/status=(\S+)/)?.[1] ?? "unknown";
  const component = line.match(/component=(\S+)/)?.[1];
  const host = line.match(/kubeflow_host=(\S+)/)?.[1] ?? line.match(/hostname=(\S+)/)?.[1];
  const level = /status=Failed/i.test(line) ? "error" : "info";
  return {
    timestamp: ts,
    source: "kubeflow-pipelines",
    level,
    category: "mlops",
    message: `Kubeflow: pipeline=${pipelineName} status=${status}${component ? ` component=${component}` : ""}${runId ? ` run=${runId}` : ""}`,
    hostname: host,
    rawLine: line,
    parserUsed: "kubeflow-pipelines-syslog",
  };
}

// MLflow syslog
//   mlflow-server: run_id=MLF-run789 experiment_id=exp001 experiment_name=churn-model status=FAILED metric_key=accuracy metric_value=0.72 mlflow_alert=1
export function parseMLflowSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\b(?:mlflow[.\-]server|mlflow[.\-]tracking|mlflow[.\-]models|mlflow[.\-]registry)\b/i.test(line)) return null;
  if (!/\b(?:run_id=MLF-|experiment_name=|mlflow_alert=|status=FAILED|status=FINISHED|metric_key=|model_name=)\b/i.test(line)) return null;
  const ts = line.match(/\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2}(?!\d))?/)?.[0] ?? new Date().toISOString();
  const runId = line.match(/run_id=(MLF-\S+)/)?.[1] ?? line.match(/run_id=(\S+)/)?.[1];
  const expName = line.match(/experiment_name=(\S+)/)?.[1] ?? "unknown";
  const status = line.match(/status=(\S+)/)?.[1] ?? "unknown";
  const metricKey = line.match(/metric_key=(\S+)/)?.[1];
  const metricVal = line.match(/metric_value=(\S+)/)?.[1];
  const host = line.match(/mlflow_host=(\S+)/)?.[1] ?? line.match(/hostname=(\S+)/)?.[1];
  const level = /status=FAILED/i.test(line) ? "error" : "info";
  return {
    timestamp: ts,
    source: "mlflow",
    level,
    category: "mlops",
    message: `MLflow: experiment=${expName} status=${status}${runId ? ` run=${runId}` : ""}${metricKey ? ` ${metricKey}=${metricVal ?? "?"}` : ""}`,
    hostname: host,
    rawLine: line,
    parserUsed: "mlflow-syslog",
  };
}

// ── Batch 91 — Puppet Enterprise, SaltStack, Harness CI/CD, Spinnaker, Tekton Pipelines ──────────

// Puppet Enterprise syslog
//   puppet-enterprise: node=webserver01.corp catalog_type=apply status=failed resource=File[/etc/ssh/sshd_config] error=permission_denied environment=production puppet_version=7.24
export function parsePuppetEnterpriseSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\b(?:puppet[.\-]enterprise|puppet[.\-]server|puppet[.\-]agent|puppetlabs)\b/i.test(line)) return null;
  if (!/\b(?:catalog_type=|puppet_version=|status=failed|status=changed|resource=File|resource=Exec|puppet_alert=)\b/i.test(line)) return null;
  const node = line.match(/\bnode=([^\s,]+)/i)?.[1];
  const status = line.match(/\bstatus=([^\s,]+)/i)?.[1];
  const resource = _kvq(line, "resource");
  const error = line.match(/\berror=([^\s,]+)/i)?.[1];
  const environment = line.match(/\benvironment=([^\s,]+)/i)?.[1];
  const level = /failed|error/i.test(status || error || "") ? "warn" : "info";
  return {
    timestamp: new Date().toISOString(),
    source: "puppet-enterprise",
    level,
    category: "config-management",
    message: `Puppet Enterprise ${status || "event"} on ${node || "unknown"}${resource ? " resource=" + resource : ""}${error ? " error=" + error : ""}${environment ? " env=" + environment : ""}`,
    hostname: node,
    action: status?.toLowerCase(),
    rawLine: line,
    parserUsed: "puppet-enterprise-syslog",
  };
}

// SaltStack / Salt Master syslog
//   saltstack: master=salt-master01 minion=db01.corp function=state.apply jid=20240415120030123456 result=False error=dependency_failed duration_ms=4512 salt_env=prod
export function parseSaltStackSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\b(?:saltstack[.\-]master|salt[.\-]master|salt[.\-]minion|saltstack[.\-]cloud)\b/i.test(line)) return null;
  if (!/\b(?:jid=\d|minion=|function=state|function=cmd|salt_env=|result=False|result=True|saltstack_alert=)\b/i.test(line)) return null;
  const minion = line.match(/\bminion=([^\s,]+)/i)?.[1];
  const func = line.match(/\bfunction=([^\s,]+)/i)?.[1];
  const result = line.match(/\bresult=(True|False)/i)?.[1];
  const error = line.match(/\berror=([^\s,]+)/i)?.[1];
  const jid = line.match(/\bjid=(\d+)/i)?.[1];
  const level = result === "False" || error ? "warn" : "info";
  return {
    timestamp: new Date().toISOString(),
    source: "saltstack",
    level,
    category: "config-management",
    message: `SaltStack ${func || "job"} on ${minion || "unknown"} result=${result || "?"}${error ? " error=" + error : ""}${jid ? " jid=" + jid : ""}`,
    hostname: minion,
    action: result === "False" ? "fail" : "success",
    rawLine: line,
    parserUsed: "saltstack-syslog",
  };
}

// Harness CI/CD syslog
//   harness-cicd: pipeline_id=HRN-5523 stage=Deploy service=payment-api status=FAILED step=k8s_rolling_deploy error=image_pull_failed environment=prod account=mycompany
export function parseHarnessCICDSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\b(?:harness[.\-]cicd|harness[.\-]io|harness[.\-]platform|harness[.\-]cd)\b/i.test(line)) return null;
  if (!/\b(?:pipeline_id=HRN-|harness_action=|status=FAILED|status=SUCCESS|stage=Deploy|harness_alert=|error=image_pull)\b/i.test(line)) return null;
  const pipelineId = line.match(/\bpipeline_id=([^\s,]+)/i)?.[1];
  const service = line.match(/\bservice=([^\s,]+)/i)?.[1];
  const status = line.match(/\bstatus=([^\s,]+)/i)?.[1];
  const stage = line.match(/\bstage=([^\s,]+)/i)?.[1];
  const error = line.match(/\berror=([^\s,]+)/i)?.[1];
  const environment = line.match(/\benvironment=([^\s,]+)/i)?.[1];
  const level = /FAILED|error/i.test(status || error || "") ? "warn" : "info";
  return {
    timestamp: new Date().toISOString(),
    source: "harness-cicd",
    level,
    category: "cicd",
    message: `Harness CI/CD ${stage || "pipeline"} ${status || "event"} for ${service || "service"}${error ? " error=" + error : ""}${environment ? " env=" + environment : ""}${pipelineId ? " id=" + pipelineId : ""}`,
    action: status?.toLowerCase(),
    rawLine: line,
    parserUsed: "harness-cicd-syslog",
  };
}

// Spinnaker CD syslog
//   spinnaker-cd: pipeline=Deploy_to_Prod application=order-service stage=DeployManifest status=TERMINAL cause=Deploy_Timed_Out account=k8s-prod spinnaker_alert=true
export function parseSpinnakerSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\b(?:spinnaker[.\-]cd|spinnaker[.\-]io|spinnaker[.\-]gate|orca[.\-]spinnaker)\b/i.test(line)) return null;
  if (!/\b(?:status=TERMINAL|status=SUCCEEDED|spinnaker_alert=|stage=DeployManifest|spinnaker_action=|cause=Deploy)\b/i.test(line)) return null;
  const pipeline = line.match(/\bpipeline=([^\s,]+)/i)?.[1];
  const application = line.match(/\bapplication=([^\s,]+)/i)?.[1];
  const stage = line.match(/\bstage=([^\s,]+)/i)?.[1];
  const status = line.match(/\bstatus=([^\s,]+)/i)?.[1];
  const cause = line.match(/\bcause=([^\s,]+)/i)?.[1];
  const account = line.match(/\baccount=([^\s,]+)/i)?.[1];
  const level = /TERMINAL|failed/i.test(status || "") ? "warn" : "info";
  return {
    timestamp: new Date().toISOString(),
    source: "spinnaker",
    level,
    category: "cicd",
    message: `Spinnaker ${pipeline || "pipeline"} ${stage || "stage"} ${status || "event"} for ${application || "app"}${cause ? " cause=" + cause : ""}${account ? " account=" + account : ""}`,
    action: status?.toLowerCase(),
    rawLine: line,
    parserUsed: "spinnaker-syslog",
  };
}

// Tekton Pipelines syslog
//   tekton-pipelines: pipeline=build-and-deploy taskrun=build-image step=build-step namespace=ci-cd status=Failed reason=CreateContainerError container=build tekton_alert=true
export function parseTektonSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\b(?:tekton[.\-]pipelines|tekton[.\-]cd|tekton[.\-]triggers)\b/i.test(line)) return null;
  if (!/\b(?:taskrun=|pipelinerun=|tekton_alert=|status=Failed|status=Succeeded|reason=CreateContainerError|tekton_action=)\b/i.test(line)) return null;
  const pipeline = line.match(/\bpipeline=([^\s,]+)/i)?.[1];
  const namespace = line.match(/\bnamespace=([^\s,]+)/i)?.[1];
  const status = line.match(/\bstatus=([^\s,]+)/i)?.[1];
  const reason = line.match(/\breason=([^\s,]+)/i)?.[1];
  const taskrun = line.match(/\btaskrun=([^\s,]+)/i)?.[1];
  const level = /Failed|Error/i.test(status || reason || "") ? "warn" : "info";
  return {
    timestamp: new Date().toISOString(),
    source: "tekton",
    level,
    category: "cicd",
    message: `Tekton ${pipeline || "pipeline"} ${taskrun || "taskrun"} ${status || "event"}${reason ? " reason=" + reason : ""}${namespace ? " ns=" + namespace : ""}`,
    action: status?.toLowerCase(),
    rawLine: line,
    parserUsed: "tekton-syslog",
  };
}

// ── Batch 90 — RSA Archer GRC, MetricStream GRC, Styra DAS OPA, Cloud Custodian, Fugue Cloud ──────

// RSA Archer GRC syslog
//   rsa-archer: record_id=ARC-88123 module=Incidents risk_rating=Critical owner=security_team status=Open finding=Unauthorized_Access archer_alert=true
export function parseRSAArcherSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\b(?:rsa[.\-]archer|archer[.\-]grc|rsa[.\-]grc)\b/i.test(line)) return null;
  if (!/\b(?:record_id=ARC-|module=|archer_alert=|risk_rating=|finding=|archer_action=|archer_policy=)\b/i.test(line)) return null;
  const recordId = line.match(/\brecord_id=([^\s,]+)/i)?.[1];
  const module = line.match(/\bmodule=([^\s,]+)/i)?.[1];
  const riskRating = line.match(/\brisk_rating=([^\s,]+)/i)?.[1];
  const finding = line.match(/\bfinding=([^\s,]+)/i)?.[1];
  const status = line.match(/\bstatus=([^\s,]+)/i)?.[1];
  const owner = line.match(/\bowner=([^\s,]+)/i)?.[1];
  const level = /Critical|High/i.test(riskRating || "") ? "warn" : "info";
  return {
    timestamp: new Date().toISOString(),
    source: "rsa-archer",
    level,
    category: "grc",
    message: `RSA Archer ${module || "GRC"} ${finding || "finding"} ${status || "status"}${riskRating ? " risk=" + riskRating : ""}${owner ? " owner=" + owner : ""}${recordId ? " id=" + recordId : ""}`,
    user: safeUser(owner),
    action: level === "warn" ? "alert" : "monitor",
    rawLine: line,
    parserUsed: "rsa-archer-syslog",
  };
}

// MetricStream GRC syslog

// Styra DAS (Open Policy Agent / OPA) syslog
//   styra-das: decision_id=SDA-7741 policy=rbac/allow system=payment-api input_user=alice result=deny reason=missing_role styra_alert=true
export function parseStyraDASSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\b(?:styra[.\-]das|styra[.\-]opa|open[.\-]policy[.\-]agent)\b/i.test(line)) return null;
  if (!/\b(?:decision_id=SDA-|result=deny|result=allow|styra_alert=|opa_policy=|opa_decision=|reason=missing_role)\b/i.test(line)) return null;
  const decisionId = line.match(/\bdecision_id=([^\s,]+)/i)?.[1];
  const policy = _kvq(line, "policy");
  const system = line.match(/\bsystem=([^\s,]+)/i)?.[1];
  const user = line.match(/\binput_user=([^\s,]+)/i)?.[1];
  const result = line.match(/\bresult=([^\s,]+)/i)?.[1];
  const reason = line.match(/\breason=([^\s,]+)/i)?.[1];
  const level = /deny/i.test(result || "") ? "warn" : "info";
  return {
    timestamp: new Date().toISOString(),
    source: "styra-das",
    level,
    category: "policy-engine",
    message: `Styra DAS/OPA ${result || "decision"} for ${user || "unknown"} on ${system || "?"}${policy ? " policy=" + policy : ""}${reason ? " reason=" + reason : ""}${decisionId ? " id=" + decisionId : ""}`,
    user: safeUser(user),
    action: result?.toLowerCase(),
    rawLine: line,
    parserUsed: "styra-das-syslog",
  };
}

// Cloud Custodian policy violation syslog
//   cloud-custodian: policy=s3-public-access-block resource=arn:aws:s3:::my-bucket violation=public_acl action=notify account=123456789 region=us-east-1
export function parseCloudCustodianSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\b(?:cloud[.\-]custodian|c7n[.\-]policy|custodian[.\-]cloud)\b/i.test(line)) return null;
  if (!/\b(?:violation=|c7n_action=|policy=s3|policy=ec2|policy=iam|policy=vpc|resource=arn:|custodian_alert=)\b/i.test(line)) return null;
  const policy = _kvq(line, "policy");
  const resource = _kvq(line, "resource");
  const violation = line.match(/\bviolation=([^\s,]+)/i)?.[1];
  const action = line.match(/\baction=([^\s,]+)/i)?.[1];
  const account = line.match(/\baccount=([^\s,]+)/i)?.[1];
  const level = violation ? "warn" : "info";
  return {
    timestamp: new Date().toISOString(),
    source: "cloud-custodian",
    level,
    category: "cloud-compliance",
    message: `Cloud Custodian ${action || "event"}: ${violation || "policy check"} for ${resource || "resource"}${policy ? " policy=" + policy : ""}${account ? " account=" + account : ""}`,
    action: action?.toLowerCase(),
    rawLine: line,
    parserUsed: "cloud-custodian-syslog",
  };
}

// Fugue Cloud Security Posture syslog
//   fugue: rule_id=FBP-1234 resource_type=aws_s3_bucket resource_id=my-public-bucket status=FAIL severity=Critical family=FBP environment=prod fugue_alert=true
export function parseFugueCloudSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\b(?:fugue[.\-]io|fugue[.\-]cloud|fugue[.\-]security|fugue[.\-]platform)\b/i.test(line)) return null;
  if (!/\b(?:rule_id=FBP-|status=FAIL|status=PASS|fugue_alert=|family=FBP|fugue_action=|severity=Critical)\b/i.test(line)) return null;
  const ruleId = line.match(/\brule_id=([^\s,]+)/i)?.[1];
  const resourceType = line.match(/\bresource_type=([^\s,]+)/i)?.[1];
  const resourceId = line.match(/\bresource_id=([^\s,]+)/i)?.[1];
  const status = line.match(/\bstatus=([^\s,]+)/i)?.[1];
  const severity = line.match(/\bseverity=([^\s,]+)/i)?.[1];
  const environment = line.match(/\benvironment=([^\s,]+)/i)?.[1];
  const level = /FAIL|Critical|High/i.test(status || severity || "") ? "warn" : "info";
  return {
    timestamp: new Date().toISOString(),
    source: "fugue",
    level,
    category: "cloud-compliance",
    message: `Fugue ${status || "check"} ${resourceType || "resource"} ${resourceId || "?"}${severity ? " sev=" + severity : ""}${environment ? " env=" + environment : ""}${ruleId ? " rule=" + ruleId : ""}`,
    action: status?.toLowerCase(),
    rawLine: line,
    parserUsed: "fugue-cloud-syslog",
  };
}

// ── Batch 89 — D3 Security SOAR, Cyware SOAR, LogPoint SIEM, Randori ASM, RiskRecon ─────────────

// D3 Security SOAR syslog
//   d3-soar: incident_id=D3-7752 playbook=Phishing_Response action=Contain_Endpoint status=COMPLETED severity=High analyst=jsmith resolution=True_Positive
export function parseD3SecuritySyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\b(?:d3[.\-]soar|d3[.\-]security|d3[.\-]smart[.\-]soar)\b/i.test(line)) return null;
  if (!/\b(?:incident_id=D3-|playbook=|d3_action=|resolution=True_Positive|d3_soar=|status=COMPLETED|status=IN_PROGRESS)\b/i.test(line)) return null;
  const incidentId = line.match(/\bincident_id=([^\s,]+)/i)?.[1];
  const playbook = line.match(/\bplaybook=([^\s,]+)/i)?.[1];
  const action = line.match(/\baction=([^\s,]+)/i)?.[1];
  const status = line.match(/\bstatus=([^\s,]+)/i)?.[1];
  const severity = line.match(/\bseverity=([^\s,]+)/i)?.[1];
  const analyst = line.match(/\banalyst=([^\s,]+)/i)?.[1];
  const level = /High|Critical/i.test(severity || "") ? "warn" : "info";
  return {
    timestamp: new Date().toISOString(),
    source: "d3-soar",
    level,
    category: "soar",
    message: `D3 SOAR ${playbook || "playbook"} ${action || "action"} ${status || "status"}${severity ? " sev=" + severity : ""}${analyst ? " analyst=" + analyst : ""}${incidentId ? " id=" + incidentId : ""}`,
    user: safeUser(analyst),
    action: action?.toLowerCase(),
    rawLine: line,
    parserUsed: "d3-soar-syslog",
  };
}

// Cyware SOAR (Cyber Fusion) syslog
//   cyware-soar: case_id=CW-4419 type=Malware_Infection workflow=Malware_Response phase=Containment action=Isolate_Host automation=true cyware_severity=Critical
export function parseCywareSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\b(?:cyware[.\-]soar|cyware[.\-]fusion|cyware[.\-]ctix|cyware[.\-]csap)\b/i.test(line)) return null;
  if (!/\b(?:case_id=CW-|workflow=|cyware_severity=|cyware_action=|automation=true|phase=Containment|phase=Eradication)\b/i.test(line)) return null;
  const caseId = line.match(/\bcase_id=([^\s,]+)/i)?.[1];
  const workflow = line.match(/\bworkflow=([^\s,]+)/i)?.[1];
  const action = line.match(/\baction=([^\s,]+)/i)?.[1];
  const phase = line.match(/\bphase=([^\s,]+)/i)?.[1];
  const severity = line.match(/\bcyware_severity=([^\s,]+)/i)?.[1];
  const automated = /automation=true/i.test(line);
  const level = /Critical|High/i.test(severity || "") ? "warn" : "info";
  return {
    timestamp: new Date().toISOString(),
    source: "cyware-soar",
    level,
    category: "soar",
    message: `Cyware ${workflow || "response"} ${phase || "phase"}: ${action || "action"}${severity ? " sev=" + severity : ""}${automated ? " [automated]" : ""}${caseId ? " id=" + caseId : ""}`,
    action: action?.toLowerCase(),
    rawLine: line,
    parserUsed: "cyware-syslog",
  };
}

// LogPoint SIEM syslog

// Randori Attack Surface Management syslog
//   randori-asm: target_id=RAN-3312 hostname=vpn.corp.com ip=203.0.113.44 exposure=Critical service=SSL_VPN cve=CVE-2021-20016 temptation_score=8.5 randori_alert=true
export function parseRandoriSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\b(?:randori[.\-]asm|randori[.\-]platform|randori[.\-]recon)\b/i.test(line)) return null;
  if (!/\b(?:target_id=RAN-|temptation_score=|randori_alert=|exposure=Critical|exposure=High|randori_action=)\b/i.test(line)) return null;
  const targetId = line.match(/\btarget_id=([^\s,]+)/i)?.[1];
  const hostname = line.match(/\bhostname=([^\s,]+)/i)?.[1];
  const ip = line.match(/\bip=(\d{1,3}(?:\.\d{1,3}){3})/i)?.[1];
  const exposure = line.match(/\bexposure=([^\s,]+)/i)?.[1];
  const service = line.match(/\bservice=([^\s,]+)/i)?.[1];
  const cve = line.match(/\bcve=(CVE-[\d\-]+)/i)?.[1];
  const score = line.match(/\btemptation_score=([^\s,]+)/i)?.[1];
  const level = /Critical|High/i.test(exposure || "") ? "warn" : "info";
  return {
    timestamp: new Date().toISOString(),
    source: "randori",
    level,
    category: "attack-surface",
    message: `Randori ASM ${exposure || "exposure"} ${service || "service"} on ${hostname || ip || "unknown"}${cve ? " " + cve : ""}${score ? " score=" + score : ""}${targetId ? " id=" + targetId : ""}`,
    sourceIp: safeIp(ip),
    hostname,
    action: "alert",
    rawLine: line,
    parserUsed: "randori-syslog",
  };
}

// RiskRecon (Mastercard) Third-Party Risk syslog
//   riskrecon: company=Vendor_Corp domain=vendor.com issue_type=Open_Database_Port severity=Critical asset_ip=198.51.100.77 risk_score=3.1 finding_id=RR-8821
export function parseRiskReconSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\b(?:riskrecon[.\-]com|riskrecon[.\-]platform|mastercard[.\-]riskrecon)\b/i.test(line)) return null;
  if (!/\b(?:finding_id=RR-|issue_type=|risk_score=|riskrecon_alert=|riskrecon_action=|asset_ip=)\b/i.test(line)) return null;
  const findingId = line.match(/\bfinding_id=([^\s,]+)/i)?.[1];
  const company = line.match(/\bcompany=([^\s,]+)/i)?.[1];
  const issueType = line.match(/\bissue_type=([^\s,]+)/i)?.[1];
  const severity = line.match(/\bseverity=([^\s,]+)/i)?.[1];
  const assetIp = line.match(/\basset_ip=(\d{1,3}(?:\.\d{1,3}){3})/i)?.[1];
  const riskScore = line.match(/\brisk_score=([^\s,]+)/i)?.[1];
  const level = /Critical|High/i.test(severity || "") ? "warn" : "info";
  return {
    timestamp: new Date().toISOString(),
    source: "riskrecon",
    level,
    category: "third-party-risk",
    message: `RiskRecon ${severity || "?"} ${issueType || "finding"} for ${company || "vendor"}${assetIp ? " ip=" + assetIp : ""}${riskScore ? " score=" + riskScore : ""}${findingId ? " id=" + findingId : ""}`,
    sourceIp: safeIp(assetIp),
    action: "alert",
    rawLine: line,
    parserUsed: "riskrecon-syslog",
  };
}

// ── Batch 88 — Cymulate BAS, Pentera BAS, XM Cyber, SecurityScorecard, Instana APM ──────────────

// Cymulate Breach and Attack Simulation syslog
//   cymulate-bas: assessment_id=CYM-5521 vector=Email simulation_type=APT campaign=Ransomware_Campaign outcome=BLOCKED mitigation_gap=false score=95
export function parseCymulateSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\b(?:cymulate[.\-]bas|cymulate[.\-]platform|cymulate[.\-]io)\b/i.test(line)) return null;
  if (!/\b(?:assessment_id=CYM-|simulation_type=|cymulate_action=|mitigation_gap=|vector=Email|vector=Web|vector=Lateral)\b/i.test(line)) return null;
  const assessmentId = line.match(/\bassessment_id=([^\s,]+)/i)?.[1];
  const vector = line.match(/\bvector=([^\s,]+)/i)?.[1];
  const outcome = line.match(/\boutcome=([^\s,]+)/i)?.[1];
  const mitigationGap = /mitigation_gap=true/i.test(line);
  const campaign = line.match(/\bcampaign=([^\s,]+)/i)?.[1];
  const score = line.match(/\bscore=(\d+)/i)?.[1];
  const level = mitigationGap ? "warn" : "info";
  return {
    timestamp: new Date().toISOString(),
    source: "cymulate",
    level,
    category: "breach-simulation",
    message: `Cymulate BAS ${vector || "simulation"} ${outcome || "result"}${mitigationGap ? " MITIGATION_GAP" : ""}${campaign ? " campaign=" + campaign : ""}${score ? " score=" + score : ""}${assessmentId ? " id=" + assessmentId : ""}`,
    action: outcome?.toLowerCase(),
    rawLine: line,
    parserUsed: "cymulate-syslog",
  };
}

// Pentera Automated Penetration Testing syslog
//   pentera-bas: operation_id=PNT-8834 technique=T1566.001 tactic=Initial_Access target=mail_gateway result=BYPASSED severity=High pentera_policy=Red_Team
export function parsePenteraSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\b(?:pentera[.\-]bas|pentera[.\-]platform|pcysys[.\-]pentera)\b/i.test(line)) return null;
  if (!/\b(?:operation_id=PNT-|technique=T\d|result=BYPASSED|result=BLOCKED|pentera_policy=|pentera_action=|tactic=)\b/i.test(line)) return null;
  const operationId = line.match(/\boperation_id=([^\s,]+)/i)?.[1];
  const technique = line.match(/\btechnique=([^\s,]+)/i)?.[1];
  const tactic = line.match(/\btactic=([^\s,]+)/i)?.[1];
  const result = line.match(/\bresult=([^\s,]+)/i)?.[1];
  const severity = line.match(/\bseverity=([^\s,]+)/i)?.[1];
  const target = line.match(/\btarget=([^\s,]+)/i)?.[1];
  const level = /BYPASSED|High|Critical/i.test(result || severity || "") ? "warn" : "info";
  return {
    timestamp: new Date().toISOString(),
    source: "pentera",
    level,
    category: "breach-simulation",
    message: `Pentera ${tactic || "attack"} ${technique || "?"} on ${target || "unknown"}: ${result || "?"}${severity ? " sev=" + severity : ""}${operationId ? " id=" + operationId : ""}`,
    action: result?.toLowerCase(),
    rawLine: line,
    parserUsed: "pentera-syslog",
  };
}

// XM Cyber Attack Path Management syslog
//   xm-cyber: scenario_id=XMC-2291 entity=DC01 attack_path_length=4 technique=T1078 risk=Critical choke_point=true remediation=Patch_KB5012345
export function parseXMCyberSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\b(?:xm[.\-]cyber|xmcyber[.\-]platform|xm[.\-]cyber[.\-]io)\b/i.test(line)) return null;
  if (!/\b(?:scenario_id=XMC-|choke_point=|attack_path_length=|xmcyber_action=|technique=T\d|xm_cyber_risk=)\b/i.test(line)) return null;
  const scenarioId = line.match(/\bscenario_id=([^\s,]+)/i)?.[1];
  const entity = line.match(/\bentity=([^\s,]+)/i)?.[1];
  const technique = line.match(/\btechnique=([^\s,]+)/i)?.[1];
  const risk = line.match(/\brisk=([^\s,]+)/i)?.[1];
  const chokePoint = /choke_point=true/i.test(line);
  const pathLength = line.match(/\battack_path_length=(\d+)/i)?.[1];
  const level = /Critical|High/i.test(risk || "") ? "warn" : "info";
  return {
    timestamp: new Date().toISOString(),
    source: "xm-cyber",
    level,
    category: "attack-path",
    message: `XM Cyber ${risk || "?"} risk on ${entity || "unknown"} ${technique ? "via " + technique : ""}${chokePoint ? " CHOKE_POINT" : ""}${pathLength ? " path_len=" + pathLength : ""}${scenarioId ? " id=" + scenarioId : ""}`,
    hostname: entity,
    action: chokePoint ? "alert" : "monitor",
    rawLine: line,
    parserUsed: "xm-cyber-syslog",
  };
}

// SecurityScorecard risk assessment syslog
//   securityscorecard: company=AcmeCorp domain=acmecorp.com score=62 grade=C issue_type=Exposed_Credentials factor=Network_Security score_change=-8 securityscorecard_alert=true
export function parseSecurityScorecardSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\b(?:securityscorecard[.\-]io|securityscorecard[.\-]platform|ssc[.\-]report)\b/i.test(line)) return null;
  if (!/\b(?:score=\d|grade=[ABCDF]|issue_type=|securityscorecard_alert=|ssc_factor=|score_change=)\b/i.test(line)) return null;
  const company = line.match(/\bcompany=([^\s,]+)/i)?.[1];
  const domain = line.match(/\bdomain=([^\s,]+)/i)?.[1];
  const score = line.match(/\bscore=(\d+)/i)?.[1];
  const grade = line.match(/\bgrade=([A-F])/i)?.[1];
  const issueType = line.match(/\bissue_type=([^\s,]+)/i)?.[1];
  const scoreChange = line.match(/\bscore_change=(-?\d+)/i)?.[1];
  const level = parseInt(score || "100") < 70 || /C|D|F/.test(grade || "") ? "warn" : "info";
  return {
    timestamp: new Date().toISOString(),
    source: "securityscorecard",
    level,
    category: "risk-assessment",
    message: `SecurityScorecard ${company || domain || "?"} score=${score || "?"} grade=${grade || "?"}${issueType ? " issue=" + issueType : ""}${scoreChange ? " change=" + scoreChange : ""}`,
    action: "monitor",
    rawLine: line,
    parserUsed: "securityscorecard-syslog",
  };
}

// Instana APM security/anomaly syslog
//   instana-apm: service=payment-api call_type=HTTP error_rate=12.5 latency_p99=4500 anomaly=true issue=Slow_Downstream_Dependency instana_alert=true
export function parseInstanaSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\b(?:instana[.\-]apm|instana[.\-]observability|ibm[.\-]instana)\b/i.test(line)) return null;
  if (!/\b(?:error_rate=|latency_p99=|anomaly=true|instana_alert=|instana_issue=|call_type=)\b/i.test(line)) return null;
  const service = line.match(/\bservice=([^\s,]+)/i)?.[1];
  const errorRate = line.match(/\berror_rate=([^\s,]+)/i)?.[1];
  const latency = line.match(/\blatency_p99=(\d+)/i)?.[1];
  const issue = line.match(/\bissue=([^\s,]+)/i)?.[1];
  const anomaly = /anomaly=true/i.test(line);
  const level = anomaly || parseFloat(errorRate || "0") > 5 ? "warn" : "info";
  return {
    timestamp: new Date().toISOString(),
    source: "instana",
    level,
    category: "apm",
    message: `Instana APM ${service || "service"} ${issue || "anomaly"}${errorRate ? " error_rate=" + errorRate + "%" : ""}${latency ? " p99=" + latency + "ms" : ""}`,
    action: anomaly ? "alert" : "monitor",
    rawLine: line,
    parserUsed: "instana-syslog",
  };
}

// ── Batch 87 — Cisco Secure Email, Broadcom Email Security, Vade Secure, Avanan, Tessian ──────────

// Cisco Secure Email (formerly IronPort) syslog
//   cisco-secure-email: mid=12345 icid=9876 to=<user@corp.com> from=<attacker@evil.com> verdict=MALICIOUS threat=Phishing action=DROP policy=InboundAV
export function parseCiscoSecureEmailSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\b(?:cisco[.\-]secure[.\-]email|cisco[.\-]esa|cisco[.\-]ironport|ironport[.\-]esa)\b/i.test(line)) return null;
  if (!/\b(?:mid=\d|icid=\d|verdict=MALICIOUS|verdict=SPAM|action=DROP|action=QUARANTINE|esa_policy=|cisco_esa=)\b/i.test(line)) return null;
  const mid = line.match(/\bmid=(\d+)/i)?.[1];
  const toAddr = line.match(/\bto=<([^>]+)>/i)?.[1];
  const fromAddr = line.match(/\bfrom=<([^>]+)>/i)?.[1];
  const verdict = line.match(/\bverdict=([^\s,]+)/i)?.[1];
  const threat = line.match(/\bthreat=([^\s,]+)/i)?.[1];
  const action = line.match(/\baction=([^\s,]+)/i)?.[1];
  const level = /MALICIOUS|Phishing|SPAM|DROP|QUARANTINE/i.test(verdict || action || "") ? "warn" : "info";
  return {
    timestamp: new Date().toISOString(),
    source: "cisco-secure-email",
    level,
    category: "email-security",
    message: `Cisco ESA ${action || "event"}: ${verdict || "unknown"} ${threat ? "(" + threat + ")" : ""} from ${fromAddr || "unknown"} to ${toAddr || "unknown"}${mid ? " mid=" + mid : ""}`,
    user: safeUser(toAddr),
    action: action?.toLowerCase(),
    rawLine: line,
    parserUsed: "cisco-secure-email-syslog",
  };
}

// Broadcom (Symantec) Email Security syslog
//   broadcom-email: msg_id=SYM-99821 sender=phish@evil.net recipient=cfo@corp.com verdict=MALWARE threat=Emotet action=DELETE policy=Inbound_Security
export function parseBroadcomEmailSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\b(?:broadcom[.\-]email|symantec[.\-]email|symantec[.\-]messaging)\b/i.test(line)) return null;
  if (!/\b(?:msg_id=SYM-|verdict=MALWARE|verdict=SPAM|action=DELETE|action=QUARANTINE|broadcom_email=|symantec_email=)\b/i.test(line)) return null;
  const msgId = _kvq(line, "msg_id");
  const sender = line.match(/\bsender=([^\s,]+)/i)?.[1];
  const recipient = line.match(/\brecipient=([^\s,]+)/i)?.[1];
  const verdict = line.match(/\bverdict=([^\s,]+)/i)?.[1];
  const threat = line.match(/\bthreat=([^\s,]+)/i)?.[1];
  const action = line.match(/\baction=([^\s,]+)/i)?.[1];
  const level = /MALWARE|MALICIOUS|DELETE|QUARANTINE/i.test(verdict || action || "") ? "warn" : "info";
  return {
    timestamp: new Date().toISOString(),
    source: "broadcom-email",
    level,
    category: "email-security",
    message: `Broadcom Email ${action || "event"}: ${verdict || "unknown"} ${threat ? "(" + threat + ")" : ""} from ${sender || "unknown"} to ${recipient || "unknown"}${msgId ? " id=" + msgId : ""}`,
    user: safeUser(recipient),
    action: action?.toLowerCase(),
    rawLine: line,
    parserUsed: "broadcom-email-syslog",
  };
}

// Vade Secure (Hornetsecurity) email security syslog

// Avanan (Check Point Cloud Email Security) syslog
//   avanan-email: event_id=AV-78812 from=ceo@spoof.biz to=finance@corp.com verdict=malicious type=BEC confidence_score=0.97 action=quarantine avanan_policy=BEC_Protection
export function parseAvananSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\b(?:avanan[.\-]email|avanan[.\-]cloud|checkpoint[.\-]avanan)\b/i.test(line)) return null;
  if (!/\b(?:event_id=AV-|verdict=malicious|type=BEC|type=Phishing|avanan_policy=|avanan_action=|confidence_score=)\b/i.test(line)) return null;
  const eventId = line.match(/\bevent_id=([^\s,]+)/i)?.[1];
  const from = line.match(/\bfrom=([^\s,]+)/i)?.[1];
  const to = line.match(/\bto=([^\s,]+)/i)?.[1];
  const verdict = line.match(/\bverdict=([^\s,]+)/i)?.[1];
  const type = line.match(/\btype=([^\s,]+)/i)?.[1];
  const action = line.match(/\baction=([^\s,]+)/i)?.[1];
  const level = /malicious|BEC|quarantine|block/i.test(verdict || action || "") ? "warn" : "info";
  return {
    timestamp: new Date().toISOString(),
    source: "avanan",
    level,
    category: "email-security",
    message: `Avanan ${action || "event"}: ${verdict || type || "unknown"} from ${from || "unknown"} to ${to || "unknown"}${eventId ? " id=" + eventId : ""}`,
    user: safeUser(to),
    action: action?.toLowerCase(),
    rawLine: line,
    parserUsed: "avanan-syslog",
  };
}

// Tessian Human Layer Security (email DLP/phishing) syslog
//   tessian-hls: event_id=TSS-34219 from=attacker@domain.com to=cfo@corp.com threat_type=Spear_Phishing risk_score=92 action=block tessian_policy=Executive_Protection
export function parseTessianSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\b(?:tessian[.\-]hls|tessian[.\-]email|tessian[.\-]platform)\b/i.test(line)) return null;
  if (!/\b(?:event_id=TSS-|threat_type=|risk_score=\d|tessian_policy=|tessian_action=|tessian_alert=)\b/i.test(line)) return null;
  const eventId = line.match(/\bevent_id=([^\s,]+)/i)?.[1];
  const from = line.match(/\bfrom=([^\s,]+)/i)?.[1];
  const to = line.match(/\bto=([^\s,]+)/i)?.[1];
  const threatType = line.match(/\bthreat_type=([^\s,]+)/i)?.[1];
  const riskScore = line.match(/\brisk_score=(\d+)/i)?.[1];
  const action = line.match(/\baction=([^\s,]+)/i)?.[1];
  const level = parseInt(riskScore || "0") >= 70 ? "warn" : "info";
  return {
    timestamp: new Date().toISOString(),
    source: "tessian",
    level,
    category: "email-security",
    message: `Tessian ${action || "event"}: ${threatType || "threat"} from ${from || "unknown"} to ${to || "unknown"} risk=${riskScore || "?"}${eventId ? " id=" + eventId : ""}`,
    user: safeUser(to),
    action: action?.toLowerCase(),
    rawLine: line,
    parserUsed: "tessian-syslog",
  };
}

// ── Batch 86 — Gurucul UEBA, DTEX Systems, ObserveIT, Lumu Networks, Gigamon ThreatINSIGHT ───────

// Gurucul UEBA / SIEM syslog
//   gurucul-ueba: risk_score=85 user=john.doe entity_type=user threat_model=Insider_Threat anomaly=unusual_login_time case_id=GU-9988
export function parseGuruculsyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\b(?:gurucul[.\-]ueba|gurucul[.\-]siem|gurucul[.\-]platform)\b/i.test(line)) return null;
  if (!/\b(?:risk_score=\d|threat_model=|case_id=GU-|anomaly=|gurucul_alert=|gurucul_action=)\b/i.test(line)) return null;
  const riskScore = line.match(/\brisk_score=(\d+)/i)?.[1];
  const user = line.match(/\buser=([^\s,]+)/i)?.[1];
  const threatModel = line.match(/\bthreat_model=([^\s,]+)/i)?.[1];
  const anomaly = line.match(/\banomaly=([^\s,]+)/i)?.[1];
  const caseId = line.match(/\bcase_id=([^\s,]+)/i)?.[1];
  const level = parseInt(riskScore || "0") >= 70 ? "warn" : "info";
  return {
    timestamp: new Date().toISOString(),
    source: "gurucul",
    level,
    category: "ueba",
    message: `Gurucul UEBA ${threatModel || anomaly || "alert"} for ${user || "unknown"} risk=${riskScore || "?"}${caseId ? " case=" + caseId : ""}`,
    user: safeUser(user),
    action: level === "warn" ? "alert" : "monitor",
    rawLine: line,
    parserUsed: "gurucul-syslog",
  };
}

// DTEX Systems UEBA syslog
//   dtex-systems: event_type=Data_Exfiltration user=jane.smith endpoint=LAPTOP-55 risk_level=HIGH destination=USB bytes_transferred=524288 dtex_alert=true
export function parseDTEXSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\b(?:dtex[.\-]systems|dtex[.\-]ueba|dtex[.\-]inTERCEPT)\b/i.test(line)) return null;
  if (!/\b(?:event_type=|dtex_alert=|risk_level=|dtex_action=|bytes_transferred=|dtex_policy=)\b/i.test(line)) return null;
  const eventType = line.match(/\bevent_type=([^\s,]+)/i)?.[1];
  const user = line.match(/\buser=([^\s,]+)/i)?.[1];
  const endpoint = line.match(/\bendpoint=([^\s,]+)/i)?.[1];
  const riskLevel = line.match(/\brisk_level=([^\s,]+)/i)?.[1];
  const bytes = line.match(/\bbytes_transferred=(\d+)/i)?.[1];
  const level = /HIGH|CRITICAL/i.test(riskLevel || "") ? "warn" : "info";
  return {
    timestamp: new Date().toISOString(),
    source: "dtex-systems",
    level,
    category: "ueba",
    message: `DTEX ${eventType || "event"} by ${user || "unknown"} on ${endpoint || "unknown"}${riskLevel ? " risk=" + riskLevel : ""}${bytes ? " bytes=" + bytes : ""}`,
    user: safeUser(user),
    hostname: endpoint,
    action: level === "warn" ? "alert" : "monitor",
    rawLine: line,
    parserUsed: "dtex-syslog",
  };
}

// ObserveIT (Fortra) UEBA syslog
//   observeit-fortra: session_id=OIT-77213 user=admin action=File_Copy destination=\\share\finance risk_score=90 policy=Sensitive_File_Access blocked=false
export function parseObserveITSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\b(?:observeit[.\-]fortra|observeit[.\-]ueba|fortra[.\-]observeit|observe[.\-]it)\b/i.test(line)) return null;
  if (!/\b(?:session_id=OIT-|observeit_action=|policy=|risk_score=\d|observeit_alert=|action=File_Copy|action=Screen_Capture)\b/i.test(line)) return null;
  const user = line.match(/\buser=([^\s,]+)/i)?.[1];
  const action = line.match(/\baction=([^\s,]+)/i)?.[1];
  const riskScore = line.match(/\brisk_score=(\d+)/i)?.[1];
  const policy = _kvq(line, "policy");
  const sessionId = line.match(/\bsession_id=([^\s,]+)/i)?.[1];
  const level = parseInt(riskScore || "0") >= 70 ? "warn" : "info";
  return {
    timestamp: new Date().toISOString(),
    source: "observeit",
    level,
    category: "ueba",
    message: `ObserveIT ${action || "event"} by ${user || "unknown"} risk=${riskScore || "?"}${policy ? " policy=" + policy : ""}${sessionId ? " session=" + sessionId : ""}`,
    user: safeUser(user),
    action: action?.toLowerCase(),
    rawLine: line,
    parserUsed: "observeit-syslog",
  };
}

// Lumu Networks Compromise Assessment syslog
//   lumu-networks: incident_id=LUMU-4432 collector=main_fw threat=C2_Communication compromise_type=command_and_control src_ip=10.0.5.88 dst_ip=198.51.100.200 confidence=high
export function parseLumuNetworksSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\b(?:lumu[.\-]networks|lumu[.\-]io|lumu[.\-]platform)\b/i.test(line)) return null;
  if (!/\b(?:incident_id=LUMU-|compromise_type=|lumu_alert=|threat=C2|threat=Malware|confidence=high|lumu_action=)\b/i.test(line)) return null;
  const incidentId = line.match(/\bincident_id=([^\s,]+)/i)?.[1];
  const threat = line.match(/\bthreat=([^\s,]+)/i)?.[1];
  const srcIp = line.match(/\bsrc_ip=(\d{1,3}(?:\.\d{1,3}){3})/i)?.[1];
  const dstIp = line.match(/\bdst_ip=(\d{1,3}(?:\.\d{1,3}){3})/i)?.[1];
  const confidence = line.match(/\bconfidence=([^\s,]+)/i)?.[1];
  return {
    timestamp: new Date().toISOString(),
    source: "lumu-networks",
    level: "warn",
    category: "threat-intel",
    message: `Lumu ${threat || "compromise"} detected from ${srcIp || "unknown"} to ${dstIp || "unknown"}${confidence ? " confidence=" + confidence : ""}${incidentId ? " id=" + incidentId : ""}`,
    sourceIp: safeIp(srcIp),
    destinationIp: safeIp(dstIp),
    action: "alert",
    rawLine: line,
    parserUsed: "lumu-networks-syslog",
  };
}

// Gigamon ThreatINSIGHT (Insight IQ) syslog
//   gigamon-ti: detection_id=GIG-8812 src_ip=10.1.2.34 dst_ip=185.220.101.7 threat_category=Botnet confidence=0.95 rule=C2_Beacon sensor=TAP-CORE
export function parseGigamonThreatInsightSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\b(?:gigamon[.\-]ti|gigamon[.\-]insight|gigamon[.\-]threatinsight|insightiq[.\-]gigamon)\b/i.test(line)) return null;
  if (!/\b(?:detection_id=GIG-|threat_category=|sensor=TAP|gigamon_alert=|gigamon_action=|rule=C2|rule=Malware)\b/i.test(line)) return null;
  const detectionId = line.match(/\bdetection_id=([^\s,]+)/i)?.[1];
  const srcIp = line.match(/\bsrc_ip=(\d{1,3}(?:\.\d{1,3}){3})/i)?.[1];
  const dstIp = line.match(/\bdst_ip=(\d{1,3}(?:\.\d{1,3}){3})/i)?.[1];
  const threatCategory = line.match(/\bthreat_category=([^\s,]+)/i)?.[1];
  const confidence = line.match(/\bconfidence=([^\s,]+)/i)?.[1];
  return {
    timestamp: new Date().toISOString(),
    source: "gigamon-threatinsight",
    level: "warn",
    category: "network-detection",
    message: `Gigamon ThreatINSIGHT ${threatCategory || "threat"} from ${srcIp || "unknown"} to ${dstIp || "unknown"}${confidence ? " confidence=" + confidence : ""}${detectionId ? " id=" + detectionId : ""}`,
    sourceIp: safeIp(srcIp),
    destinationIp: safeIp(dstIp),
    action: "alert",
    rawLine: line,
    parserUsed: "gigamon-threatinsight-syslog",
  };
}

// ── Batch 85 — DataSunrise DB Security, Imperva SecureSphere DB, Oracle Audit Vault, McAfee DAM, SolarWinds DAM ──

// DataSunrise Database Security syslog
//   datasunrise: db_type=Oracle db_host=db01.corp session_id=DS-44321 user=app_user query_type=SELECT blocked=true rule=Sensitive_Data_Access
export function parseDataSunriseSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\b(?:datasunrise[.\-]db|datasunrise[.\-]security|datasunrise[.\-]audit)\b/i.test(line)) return null;
  if (!/\b(?:session_id=DS-|query_type=|blocked=true|rule=|datasunrise_action=|db_host=)\b/i.test(line)) return null;
  const dbHost = line.match(/\bdb_host=([^\s,]+)/i)?.[1];
  const user = line.match(/\buser=([^\s,]+)/i)?.[1];
  const queryType = line.match(/\bquery_type=([^\s,]+)/i)?.[1];
  const rule = _kvq(line, "rule");
  const blocked = /blocked=true/i.test(line);
  const dbType = line.match(/\bdb_type=([^\s,]+)/i)?.[1];
  const level = blocked ? "warn" : "info";
  return {
    timestamp: new Date().toISOString(),
    source: "datasunrise",
    level,
    category: "database-activity",
    message: `DataSunrise DB ${blocked ? "BLOCKED" : "ALLOWED"} ${queryType || "query"} by ${user || "unknown"} on ${dbHost || "unknown"}${rule ? " rule=" + rule : ""}${dbType ? " db=" + dbType : ""}`,
    user: safeUser(user),
    hostname: dbHost,
    action: blocked ? "block" : "allow",
    rawLine: line,
    parserUsed: "datasunrise-syslog",
  };
}

// Imperva SecureSphere DB syslog
//   imperva-securesphere: site=Prod service=Oracle_DB client_ip=10.1.0.5 db_user=SYS sql_verb=DROP policy=DDL_Block action=BLOCK severity=High
export function parseImpervaSecureSphereSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\b(?:imperva[.\-]securesphere|securesphere[.\-]db|imperva[.\-]dam)\b/i.test(line)) return null;
  if (!/\b(?:sql_verb=|db_user=|securesphere_action=|policy=|action=BLOCK|action=ALLOW|severity=High|severity=Critical)\b/i.test(line)) return null;
  const clientIp = line.match(/\bclient_ip=(\d{1,3}(?:\.\d{1,3}){3})/i)?.[1];
  const dbUser = line.match(/\bdb_user=([^\s,]+)/i)?.[1];
  const sqlVerb = line.match(/\bsql_verb=([^\s,]+)/i)?.[1];
  const policy = _kvq(line, "policy");
  const action = line.match(/\baction=([^\s,]+)/i)?.[1];
  const severity = line.match(/\bseverity=([^\s,]+)/i)?.[1];
  const level = /BLOCK|High|Critical/i.test(action || severity || "") ? "warn" : "info";
  return {
    timestamp: new Date().toISOString(),
    source: "imperva-securesphere",
    level,
    category: "database-activity",
    message: `SecureSphere DB ${action || "event"}: ${sqlVerb || "query"} by ${dbUser || "unknown"} from ${clientIp || "unknown"}${policy ? " policy=" + policy : ""}${severity ? " sev=" + severity : ""}`,
    sourceIp: safeIp(clientIp),
    user: safeUser(dbUser),
    action: action?.toLowerCase(),
    rawLine: line,
    parserUsed: "imperva-securesphere-syslog",
  };
}

// Oracle Audit Vault and Database Firewall syslog
//   oracle-avdf: db_user=SYSTEM client_ip=192.168.1.100 sql_text="ALTER USER admin IDENTIFIED BY" alert_name=DDL_Priv_Grant policy=Priv_DDL_Block
export function parseOracleAVDFSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\b(?:oracle[.\-]avdf|oracle[.\-]audit[.\-]vault|oracle[.\-]dbfw|oracle[.\-]database[.\-]firewall)\b/i.test(line)) return null;
  if (!/\b(?:alert_name=|db_user=|sql_text=|avdf_action=|avdf_policy=|oracle_avdf=|db_firewall=)\b/i.test(line)) return null;
  const alertName = line.match(/\balert_name=([^\s,]+)/i)?.[1];
  const clientIp = line.match(/\bclient_ip=(\d{1,3}(?:\.\d{1,3}){3})/i)?.[1];
  const dbUser = line.match(/\bdb_user=([^\s,]+)/i)?.[1];
  const policy = _kvq(line, "policy");
  const level = alertName ? "warn" : "info";
  return {
    timestamp: new Date().toISOString(),
    source: "oracle-avdf",
    level,
    category: "database-activity",
    message: `Oracle AVDF ${alertName || "audit"} by ${dbUser || "unknown"} from ${clientIp || "unknown"}${policy ? " policy=" + policy : ""}`,
    sourceIp: safeIp(clientIp),
    user: safeUser(dbUser),
    action: alertName ? "alert" : "allow",
    rawLine: line,
    parserUsed: "oracle-avdf-syslog",
  };
}

// McAfee (Trellix) DAM syslog
//   mcafee-dam: db_type=MSSQL db_host=sqlsrv01 user=sa client_ip=172.16.0.55 sql_verb=EXEC statement_risk=High policy=High_Risk_SQL action=Terminate
export function parseMcAfeeDamSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\b(?:mcafee[.\-]dam|trellix[.\-]dam|mcafee[.\-]database[.\-]security)\b/i.test(line)) return null;
  if (!/\b(?:statement_risk=|db_host=|sql_verb=|mcafee_dam=|action=Terminate|action=Alert|db_policy=)\b/i.test(line)) return null;
  const dbHost = line.match(/\bdb_host=([^\s,]+)/i)?.[1];
  const user = line.match(/\buser=([^\s,]+)/i)?.[1];
  const sqlVerb = line.match(/\bsql_verb=([^\s,]+)/i)?.[1];
  const clientIp = line.match(/\bclient_ip=(\d{1,3}(?:\.\d{1,3}){3})/i)?.[1];
  const risk = line.match(/\bstatement_risk=([^\s,]+)/i)?.[1];
  const action = line.match(/\baction=([^\s,]+)/i)?.[1];
  const level = /High|Critical|Terminate/i.test(risk || action || "") ? "warn" : "info";
  return {
    timestamp: new Date().toISOString(),
    source: "mcafee-dam",
    level,
    category: "database-activity",
    message: `McAfee DAM ${action || "event"}: ${sqlVerb || "query"} by ${user || "unknown"} on ${dbHost || "unknown"}${risk ? " risk=" + risk : ""}`,
    sourceIp: safeIp(clientIp),
    user: safeUser(user),
    hostname: dbHost,
    action: action?.toLowerCase(),
    rawLine: line,
    parserUsed: "mcafee-dam-syslog",
  };
}

// SolarWinds Database Performance Analyzer / Security syslog
//   solarwinds-dam: instance=PROD-SQL01 db_type=MSSQL user=dbo event=Permission_Change severity=Warning policy=Sensitive_Object_Access
export function parseSolarWindsDAMSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\b(?:solarwinds[.\-]dam|solarwinds[.\-]db|solarwinds[.\-]dpa|swdam[.\-]agent)\b/i.test(line)) return null;
  if (!/\b(?:instance=|event=Permission|event=Login_Fail|solarwinds_dam=|swdam_policy=|swdam_action=)\b/i.test(line)) return null;
  const instance = line.match(/\binstance=([^\s,]+)/i)?.[1];
  const user = line.match(/\buser=([^\s,]+)/i)?.[1];
  const event = line.match(/\bevent=([^\s,]+)/i)?.[1];
  const severity = line.match(/\bseverity=([^\s,]+)/i)?.[1];
  const policy = _kvq(line, "policy");
  const level = /Warning|Critical|Error/i.test(severity || "") ? "warn" : "info";
  return {
    timestamp: new Date().toISOString(),
    source: "solarwinds-dam",
    level,
    category: "database-activity",
    message: `SolarWinds DAM ${event || "event"} by ${user || "unknown"} on ${instance || "unknown"}${severity ? " sev=" + severity : ""}${policy ? " policy=" + policy : ""}`,
    user: safeUser(user),
    hostname: instance,
    action: event?.toLowerCase(),
    rawLine: line,
    parserUsed: "solarwinds-dam-syslog",
  };
}

// ── Batch 84 — Apigee API GW, Tyk API GW, MuleSoft API GW, AWS API Gateway, Azure API Management ──

// Apigee API Gateway syslog
//   apigee-edge: org=myorg env=prod apiproxy=CustomerAPI client_ip=198.51.100.5 status=403 fault=RaiseFault policy=Spike-Arrest latency_ms=12
export function parseApigeeGatewaySyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\b(?:apigee[.\-]edge|apigee[.\-]x|apigee[.\-]hybrid|apigee[.\-]api)\b/i.test(line)) return null;
  if (!/\b(?:apiproxy=|fault=|apigee_proxy=|spike_arrest=|oauth_error=|apigee_env=)\b/i.test(line)) return null;
  const apiProxy = line.match(/\bapiproxy=([^\s,]+)/i)?.[1];
  const clientIp = line.match(/\bclient_ip=(\d{1,3}(?:\.\d{1,3}){3})/i)?.[1];
  const status = line.match(/\bstatus=(\d{3})/i)?.[1];
  const fault = line.match(/\bfault=([^\s,]+)/i)?.[1];
  const org = line.match(/\borg=([^\s,]+)/i)?.[1];
  const latency = line.match(/\blatency_ms=(\d+)/i)?.[1];
  const level = parseInt(status || "200") >= 400 ? "warn" : "info";
  return {
    timestamp: new Date().toISOString(),
    source: "apigee",
    level,
    category: "api-gateway",
    message: `Apigee ${apiProxy || "API"} ${status || "request"} from ${clientIp || "unknown"}${fault ? " fault=" + fault : ""}${latency ? " latency=" + latency + "ms" : ""}${org ? " org=" + org : ""}`,
    sourceIp: safeIp(clientIp),
    action: status && parseInt(status) >= 400 ? "deny" : "allow",
    rawLine: line,
    parserUsed: "apigee-syslog",
  };
}

// Tyk API Gateway syslog
//   tyk-gateway: api_id=abc123 api_name=PetStore org_id=default client_ip=203.0.113.7 status=429 error=rate_limit_exceeded key_id=xyz
export function parseTykGatewaySyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\b(?:tyk[.\-]gateway|tyk[.\-]api|tyk[.\-]dashboard)\b/i.test(line)) return null;
  if (!/\b(?:api_id=|org_id=|tyk_error=|error=rate_limit|key_id=|tyk_api=|quota_exceeded=)\b/i.test(line)) return null;
  const apiName = line.match(/\bapi_name=([^\s,]+)/i)?.[1];
  const clientIp = line.match(/\bclient_ip=(\d{1,3}(?:\.\d{1,3}){3})/i)?.[1];
  const status = line.match(/\bstatus=(\d{3})/i)?.[1];
  const error = line.match(/\berror=([^\s,]+)/i)?.[1];
  const keyId = line.match(/\bkey_id=([^\s,]+)/i)?.[1];
  const level = parseInt(status || "200") >= 400 ? "warn" : "info";
  return {
    timestamp: new Date().toISOString(),
    source: "tyk-gateway",
    level,
    category: "api-gateway",
    message: `Tyk ${apiName || "API"} ${status || "request"} from ${clientIp || "unknown"}${error ? " error=" + error : ""}${keyId ? " key=" + keyId : ""}`,
    sourceIp: safeIp(clientIp),
    action: status && parseInt(status) >= 400 ? "deny" : "allow",
    rawLine: line,
    parserUsed: "tyk-gateway-syslog",
  };
}

// MuleSoft API Gateway syslog
//   mulesoft-gw: app=customer-api worker=mule-worker-1 status=401 message="Unauthorized" client_ip=10.1.2.3 api_version=v2 policy=client-id-enforcement
export function parseMuleSoftGatewaySyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\b(?:mulesoft[.\-]gw|mulesoft[.\-]api|anypoint[.\-]gw|mule[.\-]gateway)\b/i.test(line)) return null;
  if (!/\b(?:policy=|mule_worker|api_version=|anypoint_policy=|mulesoft_action=|mule_app=)\b/i.test(line)) return null;
  const app = line.match(/\bapp=([^\s,]+)/i)?.[1];
  const clientIp = line.match(/\bclient_ip=(\d{1,3}(?:\.\d{1,3}){3})/i)?.[1];
  const status = line.match(/\bstatus=(\d{3})/i)?.[1];
  const policy = _kvq(line, "policy");
  const apiVersion = line.match(/\bapi_version=([^\s,]+)/i)?.[1];
  const level = parseInt(status || "200") >= 400 ? "warn" : "info";
  return {
    timestamp: new Date().toISOString(),
    source: "mulesoft-gateway",
    level,
    category: "api-gateway",
    message: `MuleSoft ${app || "API"} ${status || "request"} from ${clientIp || "unknown"}${policy ? " policy=" + policy : ""}${apiVersion ? " ver=" + apiVersion : ""}`,
    sourceIp: safeIp(clientIp),
    action: status && parseInt(status) >= 400 ? "deny" : "allow",
    rawLine: line,
    parserUsed: "mulesoft-gateway-syslog",
  };
}

// AWS API Gateway syslog (CloudWatch exported)
//   aws-apigw: requestId=abc-123 apiId=xyz789 stage=prod resourcePath=/users method=POST status=403 ip=198.51.100.9 latency=45
export function parseAWSAPIGatewaySyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\b(?:aws[.\-]apigw|aws[.\-]api[.\-]gateway|apigateway[.\-]aws|awsapigateway)\b/i.test(line)) return null;
  if (!/\b(?:requestId=|apiId=|resourcePath=|aws_apigw=|apigw_stage=|restApiId=)\b/i.test(line)) return null;
  const apiId = line.match(/\bapiId=([^\s,]+)/i)?.[1];
  const clientIp = line.match(/\bip=(\d{1,3}(?:\.\d{1,3}){3})/i)?.[1];
  const status = line.match(/\bstatus=(\d{3})/i)?.[1];
  const method = line.match(/\bmethod=([^\s,]+)/i)?.[1];
  const path = line.match(/\bresourcePath=([^\s,]+)/i)?.[1];
  const latency = line.match(/\blatency=(\d+)/i)?.[1];
  const level = parseInt(status || "200") >= 400 ? "warn" : "info";
  return {
    timestamp: new Date().toISOString(),
    source: "aws-api-gateway",
    level,
    category: "api-gateway",
    message: `AWS API GW ${method || "?"} ${path || "/"} ${status || "?"} from ${clientIp || "unknown"}${latency ? " latency=" + latency + "ms" : ""}${apiId ? " apiId=" + apiId : ""}`,
    sourceIp: safeIp(clientIp),
    action: status && parseInt(status) >= 400 ? "deny" : "allow",
    rawLine: line,
    parserUsed: "aws-api-gateway-syslog",
  };
}

// Azure API Management syslog
//   azure-apim: service=my-apim-instance api=EcommerceAPI operation=GetProduct client_ip=203.0.113.12 status=401 subscription_key=REDACTED
export function parseAzureAPIManagementSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\b(?:azure[.\-]apim|azure[.\-]api[.\-]management|apim[.\-]azure|microsoft[.\-]apim)\b/i.test(line)) return null;
  if (!/\b(?:subscription_key=|apim_service=|operation=|apim_product=|azure_apim=|apim_api=)\b/i.test(line)) return null;
  const api = line.match(/\bapi=([^\s,]+)/i)?.[1];
  const clientIp = line.match(/\bclient_ip=(\d{1,3}(?:\.\d{1,3}){3})/i)?.[1];
  const status = line.match(/\bstatus=(\d{3})/i)?.[1];
  const operation = line.match(/\boperation=([^\s,]+)/i)?.[1];
  const service = line.match(/\bservice=([^\s,]+)/i)?.[1];
  const level = parseInt(status || "200") >= 400 ? "warn" : "info";
  return {
    timestamp: new Date().toISOString(),
    source: "azure-apim",
    level,
    category: "api-gateway",
    message: `Azure APIM ${api || "API"} ${operation || "request"} ${status || "?"} from ${clientIp || "unknown"}${service ? " service=" + service : ""}`,
    sourceIp: safeIp(clientIp),
    action: status && parseInt(status) >= 400 ? "deny" : "allow",
    rawLine: line,
    parserUsed: "azure-apim-syslog",
  };
}

// ── Batch 83 — Imperva Cloud WAF, Barracuda WAF, DenyAll WAF, Radware AppWall, FortiWeb ───────────

// Imperva Cloud WAF syslog
//   incapsula: site_id=12345 src_ip=198.51.100.7 rule_id=37 action=REQ_BLOCKED attack_type=SQL_Injection url=/login.php
export function parseImpervaCloudWAFSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\b(?:incapsula|imperva[.\-]cloud|imperva[.\-]waf|imperva[.\-]cwaf)\b/i.test(line)) return null;
  if (!/\b(?:rule_id=\d|action=REQ_BLOCKED|action=REQ_ALLOW|attack_type=|imperva_waf=|incapsula_action=)\b/i.test(line)) return null;
  const siteId = line.match(/\bsite_id=(\d+)/i)?.[1];
  const attackType = line.match(/\battack_type=([^\s,]+)/i)?.[1];
  const srcIp = line.match(/\bsrc_ip=(\d{1,3}(?:\.\d{1,3}){3})/i)?.[1];
  const ruleId = line.match(/\brule_id=(\d+)/i)?.[1];
  const action = line.match(/\baction=([^\s,]+)/i)?.[1];
  const url = _kvq(line, "url");
  const level = /REQ_BLOCKED|BLOCK|HIGH/i.test(action || "") ? "warn" : "info";
  return {
    timestamp: new Date().toISOString(),
    source: "imperva-cloud-waf",
    level,
    category: "waf",
    message: `Imperva WAF ${action || "event"}: ${attackType || "unknown"} from ${srcIp || "unknown"} rule=${ruleId || "?"}${url ? " url=" + url : ""}${siteId ? " site=" + siteId : ""}`,
    sourceIp: safeIp(srcIp),
    action: action?.toLowerCase(),
    rawLine: line,
    parserUsed: "imperva-cloud-waf-syslog",
  };
}

// Barracuda WAF syslog
//   barracuda-waf: log_type=WF transaction_id=abc123 src_ip=203.0.113.9 severity=5 attack_detail=SQL_Injection rule_id=R1200 action=DENY
export function parseBarracudaWAFSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\b(?:barracuda[.\-]waf|barracuda[.\-]networks|barracuda[.\-]web[.\-]app)\b/i.test(line)) return null;
  if (!/\b(?:log_type=WF|attack_detail=|rule_id=R\d|barracuda_waf=|action=DENY|action=ALLOW|barracuda_action=)\b/i.test(line)) return null;
  const attackDetail = line.match(/\battack_detail=([^\s,]+)/i)?.[1];
  const srcIp = line.match(/\bsrc_ip=(\d{1,3}(?:\.\d{1,3}){3})/i)?.[1];
  const ruleId = line.match(/\brule_id=([^\s,]+)/i)?.[1];
  const action = line.match(/\baction=([^\s,]+)/i)?.[1];
  const severity = line.match(/\bseverity=(\d+)/i)?.[1];
  const level = parseInt(severity || "0") >= 4 ? "warn" : "info";
  return {
    timestamp: new Date().toISOString(),
    source: "barracuda-waf",
    level,
    category: "waf",
    message: `Barracuda WAF ${action || "event"}: ${attackDetail || "unknown"} from ${srcIp || "unknown"}${ruleId ? " rule=" + ruleId : ""}${severity ? " sev=" + severity : ""}`,
    sourceIp: safeIp(srcIp),
    action: action?.toLowerCase(),
    rawLine: line,
    parserUsed: "barracuda-waf-syslog",
  };
}

// DenyAll WAF syslog
//   denyall-waf: event_id=DA-9876 client_ip=10.0.1.22 method=POST uri=/api/v1/login threat=SQLI score=75 decision=BLOCKED
export function parseDenyAllWAFSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\b(?:denyall[.\-]waf|denyall[.\-]seclabs|denyall[.\-]platform)\b/i.test(line)) return null;
  if (!/\b(?:event_id=DA-|threat=SQLI|threat=XSS|threat=LFI|decision=BLOCKED|denyall_action=|denyall_waf=)\b/i.test(line)) return null;
  const threat = line.match(/\bthreat=([^\s,]+)/i)?.[1];
  const clientIp = line.match(/\bclient_ip=(\d{1,3}(?:\.\d{1,3}){3})/i)?.[1];
  const decision = line.match(/\bdecision=([^\s,]+)/i)?.[1];
  const score = line.match(/\bscore=(\d+)/i)?.[1];
  const uri = _kvq(line, "uri");
  const level = /BLOCKED|HIGH/i.test(decision || "") ? "warn" : "info";
  return {
    timestamp: new Date().toISOString(),
    source: "denyall-waf",
    level,
    category: "waf",
    message: `DenyAll WAF ${decision || "event"}: ${threat || "unknown"} from ${clientIp || "unknown"}${score ? " score=" + score : ""}${uri ? " uri=" + uri : ""}`,
    sourceIp: safeIp(clientIp),
    action: decision?.toLowerCase(),
    rawLine: line,
    parserUsed: "denyall-waf-syslog",
  };
}

// Radware AppWall WAF syslog
//   radware-appwall: policy=Default_Policy src_ip=192.0.2.88 violation_type=SQL_Injection severity=Critical action=Block transaction_id=TXN-5678
export function parseRadwareAppWallSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\b(?:radware[.\-]appwall|radware[.\-]waf|appwall[.\-]radware)\b/i.test(line)) return null;
  if (!/\b(?:violation_type=|radware_waf=|action=Block|action=Allow|appwall_action=|transaction_id=TXN-)\b/i.test(line)) return null;
  const violationType = line.match(/\bviolation_type=([^\s,]+)/i)?.[1];
  const srcIp = line.match(/\bsrc_ip=(\d{1,3}(?:\.\d{1,3}){3})/i)?.[1];
  const action = line.match(/\baction=([^\s,]+)/i)?.[1];
  const severity = line.match(/\bseverity=([^\s,]+)/i)?.[1];
  const policy = _kvq(line, "policy");
  const level = /Block|Critical|High/i.test(action || severity || "") ? "warn" : "info";
  return {
    timestamp: new Date().toISOString(),
    source: "radware-appwall",
    level,
    category: "waf",
    message: `Radware AppWall ${action || "event"}: ${violationType || "unknown"} from ${srcIp || "unknown"}${severity ? " sev=" + severity : ""}${policy ? " policy=" + policy : ""}`,
    sourceIp: safeIp(srcIp),
    action: action?.toLowerCase(),
    rawLine: line,
    parserUsed: "radware-appwall-syslog",
  };
}

// Fortinet FortiWeb WAF syslog
//   fortiweb: type=attack main_type="SQL Injection" sub_type=blind src=198.51.100.44 action=Alert_&_Deny policy=main_policy
export function parseFortiWebSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  // A real FortiWeb attack log names no product at all: it identifies itself by
  // `device_id=FV-…` (FV is FortiWeb's model prefix, against FortiGate's FG and
  // FortiAnalyzer's FAZ) plus FortiWeb's `log_id=`, and it spells the event
  // `type=`/`subtype=` rather than `main_type=`/`sub_type=`. Both guards
  // rejected it, so two labelled corpus records — a WAF signature detection and
  // a cross-site-scripting block — reached the GENERIC key-value parser: no WAF
  // category, no attack subtype, no policy, no destination.
  const fwebDevice = /\bdevice_id\s*=\s*"?FV-/i.test(line) && /\blog_id\s*=/i.test(line);
  if (!fwebDevice && !/\b(?:fortiweb|fortinet[.\-]web|forti[.\-]waf|fortiweb[.\-]cloud)\b/i.test(line)) return null;
  if (!fwebDevice && !/\b(?:main_type=|sub_type=|fortiweb_action=|action=Alert|action=Deny|action=Block|fortiweb_waf=)\b/i.test(line)) return null;
  const kv = (k: string) => line.match(new RegExp(`\\b${k}\\s*=\\s*"([^"]*)"`, "i"))?.[1]
    ?? line.match(new RegExp(`\\b${k}\\s*=\\s*([^\\s,]+)`, "i"))?.[1];
  const mainType = kv("main_type") ?? kv("type");
  const subType = kv("sub_type") ?? kv("subtype");
  const srcIp = line.match(/\bsrc=(\d{1,3}(?:\.\d{1,3}){3})/i)?.[1];
  const dstIp = line.match(/\bdst=(\d{1,3}(?:\.\d{1,3}){3})/i)?.[1];
  const dstPort = kv("dst_port");
  const action = kv("action");
  const policy = kv("policy");
  const httpUrl = kv("http_url");
  const sevLevel = kv("severity_level");
  // `Alert_Deny` and `Deny` are both refusals; `Alert` alone only reported.
  const isBlock = /deny|block|drop/i.test(action || "");
  const level: "error" | "warn" | "info" =
    isBlock || /high|critical/i.test(sevLevel || "") ? "warn" : "info";
  return {
    timestamp: new Date().toISOString(),
    source: "fortiweb",
    level,
    category: "waf",
    // FortiWeb's own `msg=` names the attack — "SQL Injection detected in
    // parameter", "XSS attack blocked" — and the protocol and destination port
    // are what a firewall-style rule pivots on. Routing this record away from
    // the generic key-value parser dropped all three the first time round, which
    // cost four rule matches; a record must not lose detections by reaching the
    // parser written for it.
    message: [`FortiWeb ${action || "event"}:`,
              kv("msg") ? `${kv("msg")}` : "",
              mainType || "unknown",
              subType ? `subtype=${subType}` : "",
              srcIp ? `from ${srcIp}` : "",
              dstIp ? `to ${dstIp}` : "",
              dstPort ? `dport=${dstPort}` : "",
              kv("proto") ? `proto=${kv("proto")}` : "",
              httpUrl ? `url=${httpUrl.slice(0, 200)}` : "",
              policy ? `policy=${policy}` : "",
              sevLevel ? `severity=${sevLevel}` : "",
             ].filter(Boolean).join(" ").slice(0, 500),
    sourceIp: safeIp(srcIp),
    destinationIp: safeIp(dstIp),
    port: safePort(dstPort ? parseInt(dstPort, 10) : undefined),
    action: isBlock ? "block" : action?.toLowerCase(),
    fields: {
      ...(subType ? { findingType: subType.slice(0, 96) } : {}),
      ...(policy ? { policyName: policy.slice(0, 96) } : {}),
      ...(sevLevel ? { vendorSeverity: sevLevel.slice(0, 16) } : {}),
      ...(httpUrl ? { requestUrl: httpUrl.slice(0, 400) } : {}),
      ...(isBlock ? { outcome: "blocked" } : {}),
    },
    rawLine: line,
    parserUsed: "fortiweb-syslog",
  };
}

// ── Batch 82 — Fastly WAF, Akamai Kona, F5 Silverline, Sucuri WAF, Reblaze WAF ──────────────────

// Fastly Next-Gen WAF syslog
//   fastly-ngwaf: host=myapp.com client_ip=203.0.113.5 rule_id=996 type=sqli request_id=abc123 response=406 anomaly_score=40
export function parseFastlyNGWAFSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\b(?:fastly[.\-]ngwaf|fastly[.\-]waf|signal[.\-]sciences)\b/i.test(line)) return null;
  if (!/\b(?:rule_id=\d|anomaly_score=|type=sqli|type=xss|type=rce|fastly_waf=|response=406)\b/i.test(line)) return null;
  const ruleId = line.match(/\brule_id=(\d+)/i)?.[1];
  const attackType = line.match(/\btype=([^\s,]+)/i)?.[1];
  const clientIp = line.match(/\bclient_ip=(\d{1,3}(?:\.\d{1,3}){3})/i)?.[1];
  const host = line.match(/\bhost=([^\s,]+)/i)?.[1];
  const response = line.match(/\bresponse=(\d+)/i)?.[1];
  const score = line.match(/\banomaly_score=(\d+)/i)?.[1];
  const isBlocked = /406|403/.test(response || "");
  return {
    timestamp: new Date(),
    source: "fastly-ngwaf",
    level: isBlocked ? "warn" : "info",
    category: "waf",
    message: `[FastlyWAF] rule=${ruleId || ""} type=${attackType || ""} src=${clientIp || ""} host=${host || ""} score=${score || ""} resp=${response || ""}`,
    sourceIp: safeIp(clientIp),
    hostname: host,
    protocol: "https",
    action: isBlocked ? "deny" : "allow",
    rawLine: line,
    parserUsed: "fastly-ngwaf-syslog",
  };
}

// Akamai Kona Site Defender syslog
//   akamai-kona: clientIp=203.0.113.5 host=myapp.com ruleId=950001 ruleGroup=SQL_Injection action=deny alert=true geo=CN
export function parseAkamaiKonaSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\b(?:akamai[.\-]kona|akamai[.\-]waf|kona[.\-]site[.\-]defender)\b/i.test(line)) return null;
  if (!/\b(?:ruleId=\d|ruleGroup=|action=deny|kona_rule=|akamai_waf=|alert=true)\b/i.test(line)) return null;
  const ruleId = line.match(/\bruleId=(\d+)/i)?.[1];
  const ruleGroup = _kvq(line, "ruleGroup");
  const clientIp = line.match(/\bclientIp=(\d{1,3}(?:\.\d{1,3}){3})/i)?.[1];
  const host = line.match(/\bhost=([^\s,]+)/i)?.[1];
  const action = line.match(/\baction=([^\s,]+)/i)?.[1];
  const geo = line.match(/\bgeo=([A-Z]{2})/i)?.[1];
  const isBlocked = /deny|block/i.test(action || "");
  return {
    timestamp: new Date(),
    source: "akamai-kona",
    level: isBlocked ? "warn" : "info",
    category: "waf",
    message: `[AkamaiKona] rule=${ruleId || ""} group=${ruleGroup || ""} src=${clientIp || ""} geo=${geo || ""} host=${host || ""} action=${action || ""}`,
    sourceIp: safeIp(clientIp),
    hostname: host,
    protocol: "https",
    action: isBlocked ? "deny" : "allow",
    rawLine: line,
    parserUsed: "akamai-kona-syslog",
  };
}

// F5 Silverline WAF syslog
//   f5-silverline: src_ip=203.0.113.5 dst_host=myapp.com violation=SQL_injection severity=high policy=AppProtect action=blocked sig_id=200001
export function parseF5SilverlineSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\b(?:f5[.\-]silverline|silverline[.\-]waf|f5[.\-]distributed[.\-]cloud)\b/i.test(line)) return null;
  if (!/\b(?:violation=|sig_id=\d|silverline_waf=|f5_policy=|action=blocked|action=mitigated)\b/i.test(line)) return null;
  const violation = line.match(/\bviolation=([^\s,]+)/i)?.[1];
  const severity = line.match(/\bseverity=([^\s,]+)/i)?.[1];
  const srcIp = line.match(/\bsrc_ip=(\d{1,3}(?:\.\d{1,3}){3})/i)?.[1];
  const dstHost = line.match(/\bdst_host=([^\s,]+)/i)?.[1];
  const action = line.match(/\baction=([^\s,]+)/i)?.[1];
  const sigId = line.match(/\bsig_id=(\d+)/i)?.[1];
  const lvl: "error" | "warn" | "info" = /high|critical/i.test(severity || "") ? "error" : /medium/i.test(severity || "") ? "warn" : "info";
  return {
    timestamp: new Date(),
    source: "f5-silverline",
    level: lvl,
    category: "waf",
    message: `[F5Silverline] violation=${violation || ""} sig=${sigId || ""} src=${srcIp || ""} dst=${dstHost || ""} action=${action || ""}`,
    sourceIp: safeIp(srcIp),
    hostname: dstHost,
    protocol: "https",
    action: /blocked|mitigated/i.test(action || "") ? "deny" : "allow",
    rawLine: line,
    parserUsed: "f5-silverline-syslog",
  };
}

// Sucuri WAF/CDN syslog
//   sucuri-waf: clientIP=203.0.113.5 domain=myapp.com attack=SQLI block=true rule=1010 country=CN ua=curl/7.64
export function parseSucuriWAFSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\b(?:sucuri[.\-]waf|sucuri[.\-]cdn|sucuri[.\-]cloudproxy)\b/i.test(line)) return null;
  if (!/\b(?:attack=|block=true|sucuri_block=|rule=\d|sucuri_alert=)\b/i.test(line)) return null;
  const clientIp = line.match(/\bclientIP=(\d{1,3}(?:\.\d{1,3}){3})/i)?.[1];
  const domain = line.match(/\bdomain=([^\s,]+)/i)?.[1];
  const attack = line.match(/\battack=([^\s,]+)/i)?.[1];
  const block = line.match(/\bblock=(true|false)/i)?.[1];
  const rule = line.match(/\brule=(\d+)/i)?.[1];
  const country = line.match(/\bcountry=([A-Z]{2})/i)?.[1];
  const isBlocked = /true/i.test(block || "");
  return {
    timestamp: new Date(),
    source: "sucuri-waf",
    level: isBlocked ? "warn" : "info",
    category: "waf",
    message: `[SucuriWAF] attack=${attack || ""} rule=${rule || ""} src=${clientIp || ""} domain=${domain || ""} country=${country || ""} blocked=${block || ""}`,
    sourceIp: safeIp(clientIp),
    hostname: domain,
    protocol: "https",
    action: isBlocked ? "deny" : "allow",
    rawLine: line,
    parserUsed: "sucuri-waf-syslog",
  };
}

// Reblaze WAF syslog
//   reblaze: ip=203.0.113.5 site=myapp.com reason=SQLi action=block status=403 request_id=xyz789 tags=bot,sqli
export function parseReblazeSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\b(?:reblaze[.\-]io|reblaze[.\-]waf|reblaze[.\-]platform)\b/i.test(line)) return null;
  if (!/\b(?:reason=|action=block|reblaze_action=|tags=bot|tags=sqli|status=403|reblaze_alert=)\b/i.test(line)) return null;
  const srcIp = line.match(/\bip=(\d{1,3}(?:\.\d{1,3}){3})/i)?.[1];
  const site = line.match(/\bsite=([^\s,]+)/i)?.[1];
  const reason = line.match(/\breason=([^\s,]+)/i)?.[1];
  const action = line.match(/\baction=([^\s,]+)/i)?.[1];
  const status = line.match(/\bstatus=(\d+)/i)?.[1];
  const tags = line.match(/\btags=([^\s,]+)/i)?.[1];
  const isBlocked = /block|403/.test(action || status || "");
  return {
    timestamp: new Date(),
    source: "reblaze",
    level: isBlocked ? "warn" : "info",
    category: "waf",
    message: `[Reblaze] reason=${reason || ""} src=${srcIp || ""} site=${site || ""} action=${action || ""} tags=${tags || ""}`,
    sourceIp: safeIp(srcIp),
    hostname: site,
    protocol: "https",
    action: isBlocked ? "deny" : "allow",
    rawLine: line,
    parserUsed: "reblaze-syslog",
  };
}

// ── Batch 81 — Symantec DLP, Digital Guardian, Nightfall AI, QNAP NAS, Synology NAS ─────────────

// Symantec DLP (Broadcom) policy violation syslog
//   symantec-dlp: policy_name=Confidential_Data_Block severity=HIGH incident_id=12345 user=jdoe endpoint=LAPTOP01 action=BLOCKED protocol=HTTP
export function parseSymantecDLPSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\b(?:symantec[.\-]dlp|symantec[.\-]data[.\-]loss|broadcom[.\-]dlp)\b/i.test(line)) return null;
  if (!/\b(?:policy_name=|incident_id=\d|dlp_severity=|action=BLOCKED|action=DETECTED|endpoint_dlp=)\b/i.test(line)) return null;
  const policy = _kvq(line, "policy_name");
  const severity = line.match(/\b(?:severity|dlp_severity)=([^\s,]+)/i)?.[1];
  const incId = line.match(/\bincident_id=(\d+)/i)?.[1];
  const user = line.match(/\buser=([^\s,]+)/i)?.[1];
  const endpoint = line.match(/\bendpoint=([^\s,]+)/i)?.[1];
  const action = line.match(/\baction=([^\s,]+)/i)?.[1];
  const protocol = line.match(/\bprotocol=([^\s,]+)/i)?.[1];
  const isBlock = /blocked/i.test(action || "");
  const lvl: "error" | "warn" | "info" = /high|critical/i.test(severity || "") ? "error" : /medium/i.test(severity || "") ? "warn" : "info";
  return {
    timestamp: new Date(),
    source: "symantec-dlp",
    level: lvl,
    category: "dlp",
    message: `[SymantecDLP] policy=${policy || ""} incident=${incId || ""} user=${user || ""} action=${action || ""} proto=${protocol || ""}`,
    user: safeUser(user),
    hostname: endpoint,
    protocol: safeProto(protocol?.toLowerCase()),
    action: isBlock ? "deny" : "allow",
    rawLine: line,
    parserUsed: "symantec-dlp-syslog",
  };
}

// Digital Guardian endpoint DLP syslog
//   digital-guardian: rule_name=Sensitive_File_Copy operation=COPY classification=PII user=jdoe src=LAPTOP01 dst=USB_Drive bytes=204800
export function parseDigitalGuardianSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\b(?:digital[.\-]guardian|dg[.\-]agent|fortra[.\-]dg)\b/i.test(line)) return null;
  if (!/\b(?:rule_name=|operation=COPY|operation=PRINT|operation=EMAIL|classification=|dg_alert=)\b/i.test(line)) return null;
  const rule = _kvq(line, "rule_name");
  const operation = line.match(/\boperation=([^\s,]+)/i)?.[1];
  const classification = line.match(/\bclassification=([^\s,]+)/i)?.[1];
  const user = line.match(/\buser=([^\s,]+)/i)?.[1];
  const src = line.match(/\bsrc=([^\s,]+)/i)?.[1];
  const dst = line.match(/\bdst=([^\s,]+)/i)?.[1];
  const bytes = line.match(/\bbytes=(\d+)/i)?.[1];
  const isRisky = /pii|confidential|secret|restricted/i.test(classification || "");
  return {
    timestamp: new Date(),
    source: "digital-guardian",
    level: isRisky ? "error" : "warn",
    category: "dlp",
    message: `[DigitalGuardian] rule=${rule || ""} op=${operation || ""} class=${classification || ""} user=${user || ""} src=${src || ""} dst=${dst || ""}`,
    user: safeUser(user),
    hostname: src,
    action: /block|prevent/i.test(rule || "") ? "deny" : "allow",
    rawLine: line,
    parserUsed: "digital-guardian-syslog",
  };
}

// Nightfall AI cloud DLP syslog
//   nightfall: finding_id=NF-67890 detector=CREDIT_CARD confidence=VERY_LIKELY service=Slack channel=#finance user=jdoe action=REDACTED
export function parseNightfallSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\b(?:nightfall[.\-]ai|nightfall[.\-]dlp|nightfall[.\-]cloud)\b/i.test(line)) return null;
  if (!/\b(?:finding_id=NF-|detector=|confidence=VERY_LIKELY|confidence=LIKELY|nightfall_alert=)\b/i.test(line)) return null;
  const findingId = line.match(/\bfinding_id=(NF-\S+)/i)?.[1];
  const detector = line.match(/\bdetector=([^\s,]+)/i)?.[1];
  const confidence = line.match(/\bconfidence=([^\s,]+)/i)?.[1];
  const service = line.match(/\bservice=([^\s,]+)/i)?.[1];
  const user = line.match(/\buser=([^\s,]+)/i)?.[1];
  const action = line.match(/\baction=([^\s,]+)/i)?.[1];
  const lvl: "error" | "warn" | "info" = /very_likely/i.test(confidence || "") ? "error" : /likely/i.test(confidence || "") ? "warn" : "info";
  return {
    timestamp: new Date(),
    source: "nightfall",
    level: lvl,
    category: "dlp",
    message: `[Nightfall] detector=${detector || ""} confidence=${confidence || ""} service=${service || ""} user=${user || ""} action=${action || ""}`,
    user: safeUser(user),
    action: /redacted|blocked/i.test(action || "") ? "deny" : "allow",
    rawLine: line,
    parserUsed: "nightfall-syslog",
  };
}

// QNAP NAS security audit syslog
//   qnap: user=admin src_ip=203.0.113.5 action=login result=success device=TS-453E app=FileStation path=/Share/Finance
export function parseQNAPSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\b(?:qnap[.\-]nas|qts[.\-]os|qnap[.\-]qts)\b/i.test(line)) return null;
  if (!/\b(?:app=FileStation|app=QuTS|result=success|result=failure|qnap_event=|action=login|action=logout)\b/i.test(line)) return null;
  const user = line.match(/\buser=([^\s,]+)/i)?.[1];
  const srcIp = line.match(/\bsrc_ip=(\d{1,3}(?:\.\d{1,3}){3})/i)?.[1];
  const action = line.match(/\baction=([^\s,]+)/i)?.[1];
  const result = line.match(/\bresult=([^\s,]+)/i)?.[1];
  const app = line.match(/\bapp=([^\s,]+)/i)?.[1];
  const path = _kvq(line, "path");
  const isFailure = /failure|fail/i.test(result || "");
  return {
    timestamp: new Date(),
    source: "qnap",
    level: isFailure ? "warn" : "info",
    category: "storage",
    message: `[QNAP] action=${action || ""} user=${user || ""} src=${srcIp || ""} app=${app || ""} result=${result || ""} path=${path || ""}`,
    sourceIp: safeIp(srcIp),
    user: safeUser(user),
    action: isFailure ? "deny" : "allow",
    rawLine: line,
    parserUsed: "qnap-syslog",
  };
}

// Synology NAS security audit syslog
//   synology: user=admin src_ip=203.0.113.5 action=login result=success app=DSM path=/volume1/Data
export function parseSynologySyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\b(?:synology[.\-]nas|synology[.\-]dsm|synology[.\-]diskstation)\b/i.test(line)) return null;
  if (!/\b(?:app=DSM|app=FileStation|app=SynologyDrive|result=success|result=failed|synology_event=)\b/i.test(line)) return null;
  const user = line.match(/\buser=([^\s,]+)/i)?.[1];
  const srcIp = line.match(/\bsrc_ip=(\d{1,3}(?:\.\d{1,3}){3})/i)?.[1];
  const action = line.match(/\baction=([^\s,]+)/i)?.[1];
  const result = line.match(/\bresult=([^\s,]+)/i)?.[1];
  const app = line.match(/\bapp=([^\s,]+)/i)?.[1];
  const path = _kvq(line, "path");
  const isFailure = /fail/i.test(result || "");
  return {
    timestamp: new Date(),
    source: "synology",
    level: isFailure ? "warn" : "info",
    category: "storage",
    message: `[Synology] action=${action || ""} user=${user || ""} src=${srcIp || ""} app=${app || ""} result=${result || ""} path=${path || ""}`,
    sourceIp: safeIp(srcIp),
    user: safeUser(user),
    action: isFailure ? "deny" : "allow",
    rawLine: line,
    parserUsed: "synology-syslog",
  };
}

// ── Batch 80 — Zerto DR, Arcserve Backup, Veritas Backup Exec, Druva inSync, Egnyte ──────────────

// Zerto IT Resilience Platform (DR) syslog
//   zerto: vpg_name=Corp_DR zvm=zerto01 event=VPG_ENTER_ERROR rpo_alert=true alert_type=RPO site=DR_SITE
export function parseZertoSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\b(?:zerto[.\-]io|zerto[.\-]dr|zerto[.\-]replication)\b/i.test(line)) return null;
  if (!/\b(?:vpg_name=|zvm=|event=VPG_|rpo_alert=|alert_type=RPO|zerto_alert=)\b/i.test(line)) return null;
  const vpg = line.match(/\bvpg_name=([^\s,]+)/i)?.[1];
  const event = line.match(/\bevent=([^\s,]+)/i)?.[1];
  const alertType = line.match(/\b(?:alert_type|zerto_alert)=([^\s,]+)/i)?.[1];
  const site = line.match(/\bsite=([^\s,]+)/i)?.[1];
  const rpoAlert = line.match(/\brpo_alert=(true|false)/i)?.[1];
  const isAlert = /error|fail|warn|rpo/i.test(event || alertType || "");
  return {
    timestamp: new Date(),
    source: "zerto",
    level: isAlert ? "error" : "info",
    category: "backup-dr",
    message: `[Zerto] event=${event || ""} vpg=${vpg || ""} alert=${alertType || ""} site=${site || ""}`,
    action: isAlert ? "deny" : "allow",
    rawLine: line,
    parserUsed: "zerto-syslog",
  };
}

// Arcserve Backup syslog
//   arcserve: job_id=12345 job_type=Backup status=Failed node=server01 session=Full error_code=E3215 message=MediaError
export function parseArcserveSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\b(?:arcserve[.\-]backup|arcserve[.\-]udp|arcserve[.\-]replication)\b/i.test(line)) return null;
  if (!/\b(?:job_id=\d|job_type=Backup|status=Failed|status=Succeeded|arcserve_job=|error_code=E)\b/i.test(line)) return null;
  const jobId = line.match(/\bjob_id=(\d+)/i)?.[1];
  const jobType = line.match(/\bjob_type=([^\s,]+)/i)?.[1];
  const status = line.match(/\bstatus=([^\s,]+)/i)?.[1];
  const node = line.match(/\bnode=([^\s,]+)/i)?.[1];
  const errorCode = line.match(/\berror_code=([^\s,]+)/i)?.[1];
  const isFailure = /fail|error/i.test(status || "");
  return {
    timestamp: new Date(),
    source: "arcserve",
    level: isFailure ? "error" : "info",
    category: "backup-dr",
    message: `[Arcserve] job=${jobId || ""} type=${jobType || ""} status=${status || ""} node=${node || ""} error=${errorCode || ""}`,
    hostname: node,
    action: isFailure ? "deny" : "allow",
    rawLine: line,
    parserUsed: "arcserve-syslog",
  };
}

// Veritas Backup Exec syslog
//   backup-exec: job_name=DailyBackup_Server01 status=FAILED selection=SERVER01 media=Tape1 error_code=0xe000844c
export function parseBackupExecSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\b(?:backup[.\-]exec|backupexec[.\-]veritas|bex[.\-]job)\b/i.test(line)) return null;
  if (!/\b(?:job_name=|status=FAILED|status=COMPLETED|status=CANCELLED|media=|backup_exec_job=|error_code=0x)\b/i.test(line)) return null;
  const jobName = line.match(/\bjob_name=([^\s,]+)/i)?.[1];
  const status = line.match(/\bstatus=([^\s,]+)/i)?.[1];
  const selection = line.match(/\bselection=([^\s,]+)/i)?.[1];
  const media = line.match(/\bmedia=([^\s,]+)/i)?.[1];
  const errorCode = line.match(/\berror_code=(0x[^\s,]+)/i)?.[1];
  const isFailure = /fail|error|cancel/i.test(status || "");
  return {
    timestamp: new Date(),
    source: "backup-exec",
    level: isFailure ? "error" : "info",
    category: "backup-dr",
    message: `[BackupExec] job=${jobName || ""} status=${status || ""} selection=${selection || ""} media=${media || ""} error=${errorCode || ""}`,
    hostname: selection,
    action: isFailure ? "deny" : "allow",
    rawLine: line,
    parserUsed: "backup-exec-syslog",
  };
}

// Druva inSync endpoint backup syslog
//   druva-insync: user=jdoe@corp.com device_name=LAPTOP01 profile=Corporate event=BACKUP_FAILED data_loss=true quota_exceeded=false
export function parseDruvaInSyncSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\b(?:druva[.\-]insync|druva[.\-]phoenix|druva[.\-]cloud)\b/i.test(line)) return null;
  if (!/\b(?:event=BACKUP_|device_name=|druva_event=|data_loss=|quota_exceeded=|admin_action=)\b/i.test(line)) return null;
  const user = line.match(/\buser=([^\s,]+)/i)?.[1];
  const device = line.match(/\bdevice_name=([^\s,]+)/i)?.[1];
  const event = line.match(/\bevent=([^\s,]+)/i)?.[1];
  const dataLoss = line.match(/\bdata_loss=(true|false)/i)?.[1];
  const isAlert = /fail|error|loss|exceeded/i.test(event || dataLoss || "");
  return {
    timestamp: new Date(),
    source: "druva-insync",
    level: isAlert ? "error" : "info",
    category: "backup-dr",
    message: `[DruvaInSync] event=${event || ""} user=${user || ""} device=${device || ""} data_loss=${dataLoss || "false"}`,
    user: safeUser(user),
    hostname: device,
    action: isAlert ? "deny" : "allow",
    rawLine: line,
    parserUsed: "druva-insync-syslog",
  };
}

// Egnyte content collaboration security syslog
//   egnyte: user=jdoe@corp.com action=PERMISSION_CHANGE path=/Shared/Finance file=Q4_Results.xlsx ip=203.0.113.5 target_user=external@partner.com
export function parseEgnyteSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\b(?:egnyte[.\-]com|egnyte[.\-]security|egnyte[.\-]audit)\b/i.test(line)) return null;
  if (!/\b(?:action=PERMISSION_|action=DOWNLOAD|action=DELETE|action=SHARE_LINK|egnyte_action=|path=\/)\b/i.test(line)) return null;
  const user = line.match(/\buser=([^\s,]+)/i)?.[1];
  const action = line.match(/\baction=([^\s,]+)/i)?.[1];
  const path = _kvq(line, "path");
  const file = _kvq(line, "file");
  const srcIp = line.match(/\bip=(\d{1,3}(?:\.\d{1,3}){3})/i)?.[1];
  const isRisky = /external|permission|delete|share/i.test(action || "");
  return {
    timestamp: new Date(),
    source: "egnyte",
    level: isRisky ? "warn" : "info",
    category: "dlp",
    message: `[Egnyte] action=${action || ""} user=${user || ""} path=${path || ""} file=${file || ""}`,
    sourceIp: safeIp(srcIp),
    user: safeUser(user),
    action: /delete|block/i.test(action || "") ? "deny" : "allow",
    rawLine: line,
    parserUsed: "egnyte-syslog",
  };
}

// ── Batch 79 — Cisco AnyConnect, FortiClient VPN, Check Point VPN, Citrix Gateway, ZeroTier ──────

// Cisco AnyConnect VPN syslog
//   cisco-anyconnect: user=jdoe group=CORP src=203.0.113.5 dst=10.1.1.1 action=VPN_session_started duration=3600 bytes=1048576
export function parseCiscoAnyConnectSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\b(?:cisco[.\-]anyconnect|anyconnect[.\-]vpn|asa.*anyconnect|asdm.*anyconnect)\b/i.test(line)) return null;
  if (!/\b(?:VPN_session_started|VPN_session_ended|anyconnect_login|anyconnect_logout|GROUP=|DAP_select)\b/i.test(line)) return null;
  const user = line.match(/\buser(?:name)?=([^\s,]+)/i)?.[1];
  const group = _kvq(line, "group", "GROUP");
  const srcIp = line.match(/\bsrc=(\d{1,3}(?:\.\d{1,3}){3})/i)?.[1] || line.match(/\bClientAddress=(\d{1,3}(?:\.\d{1,3}){3})/i)?.[1];
  const action = line.match(/\baction=([^\s,]+)/i)?.[1];
  const duration = line.match(/\bduration=(\d+)/i)?.[1];
  // Both arms of the old `isStart ? "allow" : "allow"` said the same thing, so a
  // session ENDING was reported as access granted and the predicate was computed
  // and thrown away. It was also unsound on its own terms: the fallback tested the
  // WHOLE LINE, and "disconnect" contains "connect", so `VPN_session_ended
  // action=disconnect` matched the start branch. Read the session verb instead,
  // anchored, with the ending checked first for exactly that reason.
  const ended = /\bVPN_session_ended\b|\banyconnect_logout\b/i.test(line)
    || /(?:^|[.\-_])(?:end|ended|logout|disconnect|down)\b/i.test(action || "");
  const started = /\bVPN_session_started\b|\banyconnect_login\b/i.test(line)
    || /(?:^|[.\-_])(?:start|started|login|connect|up)\b/i.test(action || "");
  return {
    timestamp: new Date(),
    source: "cisco-anyconnect",
    level: "info",
    category: "vpn",
    message: `[AnyConnect] ${action || "session"} user=${user || ""} group=${group || ""} src=${srcIp || ""} duration=${duration || ""}s`,
    sourceIp: safeIp(srcIp),
    user: safeUser(user),
    protocol: "ssl/tls",
    action: ended ? "teardown" : started ? "allow" : undefined,
    rawLine: line,
    parserUsed: "cisco-anyconnect-syslog",
  };
}

// FortiClient VPN syslog
//   forticlient-vpn: user=jdoe srcip=203.0.113.5 tunnel_type=SSL action=tunnel-up group=CORP_VPN vpntype=ssl
export function parseFortiClientVPNSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\b(?:forticlient[.\-]vpn|fortigate.*vpn|fct[.\-]vpn|ems[.\-]vpn)\b/i.test(line)) return null;
  if (!/\b(?:tunnel_type=|action=tunnel[.\-]up|action=tunnel[.\-]down|vpntype=ssl|vpntype=ipsec|action=ssl-login)\b/i.test(line)) return null;
  const user = line.match(/\buser=([^\s,]+)/i)?.[1];
  const srcIp = line.match(/\bsrcip=(\d{1,3}(?:\.\d{1,3}){3})/i)?.[1];
  const tunnelType = line.match(/\b(?:tunnel_type|vpntype)=([^\s,]+)/i)?.[1];
  const action = line.match(/\baction=([^\s,]+)/i)?.[1];
  const group = _kvq(line, "group");
  // Was `isConnected ? "allow" : "allow"` — the predicate was discarded and a
  // tunnel going DOWN reported as access granted. Tunnel-down is checked first
  // because the vendor spells these `tunnel-up` / `tunnel-down` / `ssl-login`.
  const wentDown = /(?:^|[.\-_])(?:down|logout|disconnect)\b/i.test(action || "");
  const cameUp = /(?:^|[.\-_])(?:up|login|connect|connected)\b/i.test(action || "");
  return {
    timestamp: new Date(),
    source: "forticlient-vpn",
    level: "info",
    category: "vpn",
    message: `[FortiClientVPN] action=${action || ""} user=${user || ""} src=${srcIp || ""} type=${tunnelType || ""} group=${group || ""}`,
    sourceIp: safeIp(srcIp),
    user: safeUser(user),
    protocol: safeProto(tunnelType?.toLowerCase()),
    action: wentDown ? "teardown" : cameUp ? "allow" : undefined,
    rawLine: line,
    parserUsed: "forticlient-vpn-syslog",
  };
}

// Check Point VPN Gateway syslog
//   checkpoint-vpn: user=jdoe client_ip=203.0.113.5 product=VPN-1 message=IKE_success method=IKEv2 encryption=AES-256
export function parseCheckPointVPNSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\b(?:checkpoint[.\-]vpn|check[.\-]point.*vpn|cp[.\-]vpn|smartdashboard.*vpn)\b/i.test(line)) return null;
  if (!/\b(?:product=VPN-1|IKE_success|IKE_fail|message=IKE|encryption=AES|method=IKEv|SmartDefense)\b/i.test(line)) return null;
  const user = line.match(/\buser=([^\s,]+)/i)?.[1];
  const clientIp = line.match(/\b(?:client_ip|src)=(\d{1,3}(?:\.\d{1,3}){3})/i)?.[1];
  const method = line.match(/\bmethod=([^\s,]+)/i)?.[1];
  const message = _kvq(line, "message");
  const encryption = line.match(/\bencryption=([^\s,]+)/i)?.[1];
  const isFailure = /fail|error|denied/i.test(message || "");
  return {
    timestamp: new Date(),
    source: "checkpoint-vpn",
    level: isFailure ? "warn" : "info",
    category: "vpn",
    message: `[CheckPointVPN] ${message || "event"} user=${user || ""} src=${clientIp || ""} method=${method || ""} enc=${encryption || ""}`,
    sourceIp: safeIp(clientIp),
    user: safeUser(user),
    protocol: safeProto(method?.toLowerCase()),
    action: isFailure ? "deny" : "allow",
    rawLine: line,
    parserUsed: "checkpoint-vpn-syslog",
  };
}

// Citrix Gateway (NetScaler Gateway) syslog
//   citrix-gateway: user=jdoe clientip=203.0.113.5 vserver=GW_vserver policy=Default_VPN action=LOGIN_PASS sessionid=abc123
export function parseCitrixGatewaySyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\b(?:citrix[.\-]gateway|netscaler[.\-]gateway|cag[.\-]vpn|ns[.\-]vpn)\b/i.test(line)) return null;
  if (!/\b(?:action=LOGIN_PASS|action=LOGIN_FAIL|action=LOGOUT|vserver=|sessionid=|Gateway.*user=)\b/i.test(line)) return null;
  const user = line.match(/\buser=([^\s,]+)/i)?.[1];
  const clientIp = line.match(/\bclientip=(\d{1,3}(?:\.\d{1,3}){3})/i)?.[1];
  const vserver = line.match(/\bvserver=([^\s,]+)/i)?.[1];
  const action = line.match(/\baction=([^\s,]+)/i)?.[1];
  const sessionId = line.match(/\bsessionid=([^\s,]+)/i)?.[1];
  const isFailure = /fail|error/i.test(action || "");
  return {
    timestamp: new Date(),
    source: "citrix-gateway",
    level: isFailure ? "warn" : "info",
    category: "vpn",
    message: `[CitrixGateway] action=${action || ""} user=${user || ""} src=${clientIp || ""} vserver=${vserver || ""}`,
    sourceIp: safeIp(clientIp),
    user: safeUser(user),
    protocol: "ssl/tls",
    action: isFailure ? "deny" : "allow",
    rawLine: line,
    parserUsed: "citrix-gateway-syslog",
  };
}

// ZeroTier SDN network syslog
//   zerotier: network_id=abc1234567890123 member_id=def456789012 action=ACCEPT src=203.0.113.5 dst=10.144.1.5 rule=allow_corp
export function parseZeroTierSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\b(?:zerotier[.\-]one|zerotier[.\-]net|zt[.\-]network)\b/i.test(line)) return null;
  if (!/\b(?:network_id=|member_id=|zerotier_network=|zt_action=|flow_action=)\b/i.test(line)) return null;
  const networkId = line.match(/\bnetwork_id=([a-f0-9]+)/i)?.[1];
  const memberId = line.match(/\bmember_id=([a-f0-9]+)/i)?.[1];
  const action = line.match(/\b(?:action|zt_action|flow_action)=([^\s,]+)/i)?.[1];
  const srcIp = line.match(/\bsrc=(\d{1,3}(?:\.\d{1,3}){3})/i)?.[1];
  const dstIp = line.match(/\bdst=(\d{1,3}(?:\.\d{1,3}){3})/i)?.[1];
  const isBlock = /drop|deny|block/i.test(action || "");
  return {
    timestamp: new Date(),
    source: "zerotier",
    level: isBlock ? "warn" : "info",
    category: "vpn",
    message: `[ZeroTier] network=${networkId?.substring(0, 8) || ""} member=${memberId?.substring(0, 8) || ""} action=${action || ""} src=${srcIp || ""} dst=${dstIp || ""}`,
    sourceIp: safeIp(srcIp),
    destinationIp: safeIp(dstIp),
    action: isBlock ? "deny" : "allow",
    rawLine: line,
    parserUsed: "zerotier-syslog",
  };
}

// ── Batch 78 — Kyverno, KubeHunter, Linkerd, SPIRE, KubeScore ────────────────────────────────────

// Kyverno Kubernetes policy engine syslog
//   kyverno: kind=ClusterPolicy policy=restrict-privileged-containers rule=restrict-privileged action=Blocked resource=pod/web-deploy ns=production
export function parseKyvernoSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\b(?:kyverno[.\-]io|kyverno[.\-]policy|kyverno[.\-]engine)\b/i.test(line)) return null;
  if (!/\b(?:kind=ClusterPolicy|kind=Policy|action=Blocked|action=Allowed|resource=pod|policy=)\b/i.test(line)) return null;
  const policy = _kvq(line, "policy");
  const rule = _kvq(line, "rule");
  const action = line.match(/\baction=([^\s,]+)/i)?.[1];
  const resource = _kvq(line, "resource");
  const ns = line.match(/\b(?:ns|namespace)=([^\s,]+)/i)?.[1];
  const isBlocked = /blocked|deny|fail/i.test(action || "");
  return {
    timestamp: new Date(),
    source: "kyverno",
    level: isBlocked ? "warn" : "info",
    category: "k8s-policy",
    message: `[Kyverno] policy=${policy || ""} rule=${rule || ""} action=${action || ""} resource=${resource || ""} ns=${ns || ""}`,
    action: isBlocked ? "deny" : "allow",
    rawLine: line,
    parserUsed: "kyverno-syslog",
  };
}

// KubeHunter Kubernetes penetration testing syslog
//   kube-hunter: vulnerability=PodPrivilegeEscalation severity=high category=PrivilegeEscalation location=10.1.1.5:10250 evidence=CAP_NET_ADMIN
export function parseKubeHunterSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\b(?:kube[.\-]hunter|kubehunter[.\-]io|aquasec[.\-]kubehunter)\b/i.test(line)) return null;
  if (!/\b(?:vulnerability=|kube_hunter_vuln=|severity=high|severity=medium|category=)\b/i.test(line)) return null;
  const vuln = line.match(/\bvulnerability=([^\s,]+)/i)?.[1];
  const severity = line.match(/\bseverity=([^\s,]+)/i)?.[1];
  const category = line.match(/\bcategory=([^\s,]+)/i)?.[1];
  const location = line.match(/\blocation=([^\s,]+)/i)?.[1];
  const evidence = line.match(/\bevidence=([^\s,]+)/i)?.[1];
  const lvl: "error" | "warn" | "info" = /high|critical/i.test(severity || "") ? "error" : /medium/i.test(severity || "") ? "warn" : "info";
  return {
    timestamp: new Date(),
    source: "kube-hunter",
    level: lvl,
    category: "k8s-pentest",
    message: `[KubeHunter] ${vuln || "vulnerability"} severity=${severity || ""} category=${category || ""} location=${location || ""}`,
    action: "alert",
    rawLine: line,
    parserUsed: "kube-hunter-syslog",
  };
}

// Linkerd service mesh security syslog
//   linkerd: src=10.1.1.5:56789 dst=10.2.2.6:8080 tls=true identity=web.default.serviceaccount.identity.linkerd.cluster.local status=200
export function parseLinkerdSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\b(?:linkerd[.\-]io|linkerd[.\-]proxy|linkerd[.\-]control)\b/i.test(line)) return null;
  if (!/\b(?:identity=.*linkerd|tls=true|tls=false|linkerd_proxy=|l5d-proxy=)\b/i.test(line)) return null;
  const src = line.match(/\bsrc=(\d{1,3}(?:\.\d{1,3}){3})(?::(\d+))?/i);
  const dst = line.match(/\bdst=(\d{1,3}(?:\.\d{1,3}){3})(?::(\d+))?/i);
  const tls = line.match(/\btls=(true|false)/i)?.[1];
  const identity = line.match(/\bidentity=([^\s,]+)/i)?.[1];
  const status = line.match(/\bstatus=(\d+)/i)?.[1];
  const isTLSFail = /false/i.test(tls || "true") && /4[0-9][0-9]|5[0-9][0-9]/i.test(status || "200");
  return {
    timestamp: new Date(),
    source: "linkerd",
    level: isTLSFail ? "warn" : "info",
    category: "service-mesh",
    message: `[Linkerd] src=${src?.[1] || ""} dst=${dst?.[1] || ""} tls=${tls || ""} identity=${identity?.split(".")[0] || ""} status=${status || ""}`,
    sourceIp: safeIp(src?.[1]),
    destinationIp: safeIp(dst?.[1]),
    port: safePort(dst?.[2] ? parseInt(dst[2]) : undefined),
    protocol: "https",
    action: /5[0-9][0-9]/.test(status || "") ? "deny" : "allow",
    rawLine: line,
    parserUsed: "linkerd-syslog",
  };
}

// SPIRE (SPIFFE Runtime Environment) certificate management syslog
//   spire: bundle_id=spiffe://example.org/ns/default/sa/web action=AttestSuccess trust_domain=example.org spiffe_id=spiffe://...
export function parseSpireSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\b(?:spire[.\-]server|spire[.\-]agent|spiffe[.\-]org)\b/i.test(line)) return null;
  if (!/\b(?:trust_domain=|spiffe_id=spiffe:|action=Attest|attestation_data=|svid=spiffe:)\b/i.test(line)) return null;
  const action = line.match(/\baction=([^\s,]+)/i)?.[1];
  const trustDomain = line.match(/\btrust_domain=([^\s,]+)/i)?.[1];
  const spiffeId = line.match(/\bspiffe_id=(spiffe:\/\/[^\s,]+)/i)?.[1];
  const isFailure = /fail|error|denied/i.test(action || "");
  return {
    timestamp: new Date(),
    source: "spire",
    level: isFailure ? "error" : "info",
    category: "pki",
    message: `[SPIRE] action=${action || ""} trust_domain=${trustDomain || ""} spiffe_id=${spiffeId?.split("/").slice(0, 4).join("/") || ""}`,
    action: isFailure ? "deny" : "allow",
    rawLine: line,
    parserUsed: "spire-syslog",
  };
}

// KubeScore Kubernetes security scoring syslog
//   kube-score: check=container-security-context score=0 file=deployment.yaml kind=Deployment name=web-app result=CRITICAL comment=privileged
export function parseKubeScoreSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\b(?:kube[.\-]score|kubescore[.\-]io|zegl[.\-]kube[.\-]score)\b/i.test(line)) return null;
  if (!/\b(?:check=|score=\d|result=CRITICAL|result=WARNING|result=OK|kube_score=)\b/i.test(line)) return null;
  const check = line.match(/\bcheck=([^\s,]+)/i)?.[1];
  const score = line.match(/\bscore=(\d+)/i)?.[1];
  const result = line.match(/\bresult=([^\s,]+)/i)?.[1];
  const kind = line.match(/\bkind=([^\s,]+)/i)?.[1];
  const name = line.match(/\bname=([^\s,]+)/i)?.[1];
  const comment = line.match(/\bcomment=([^\s,]+)/i)?.[1];
  const lvl: "error" | "warn" | "info" = /critical/i.test(result || "") ? "error" : /warning/i.test(result || "") ? "warn" : "info";
  return {
    timestamp: new Date(),
    source: "kube-score",
    level: lvl,
    category: "k8s-policy",
    message: `[KubeScore] check=${check || ""} result=${result || ""} kind=${kind || ""} name=${name || ""} score=${score || ""}`,
    action: /critical|warning/i.test(result || "") ? "deny" : "allow",
    rawLine: line,
    parserUsed: "kube-score-syslog",
  };
}

// ── Batch 77 — Fluentd, Fluent Bit, Logstash, Telegraf, Apache NiFi ──────────────────────────────

// Fluentd log collector syslog (td-agent)
//   fluentd: worker_id=0 plugin_id=out_elasticsearch type=elasticsearch level=warn message="Connection refused" host=es01:9200
export function parseFluentdSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\b(?:fluentd|td[.\-]agent|fluent[.\-]package)\b/i.test(line)) return null;
  if (!/\b(?:plugin_id=|worker_id=|fluentd_worker=|type=elasticsearch|type=kafka|type=s3|level=)\b/i.test(line)) return null;
  const pluginId = line.match(/\bplugin_id=([^\s,]+)/i)?.[1];
  const pluginType = line.match(/\btype=([^\s,]+)/i)?.[1];
  const level = line.match(/\blevel=([^\s,]+)/i)?.[1];
  const message = line.match(/\bmessage="([^"]+)"/i)?.[1] || _kvq(line, "message");
  const host = line.match(/\bhost=([^\s,]+)/i)?.[1];
  const workerId = line.match(/\bworker_id=(\d+)/i)?.[1];
  const lvl: "error" | "warn" | "info" = /error|fatal/i.test(level || "") ? "error" : /warn/i.test(level || "") ? "warn" : "info";
  return {
    timestamp: new Date(),
    source: "fluentd",
    level: lvl,
    category: "pipeline",
    message: `[Fluentd] worker=${workerId || "0"} plugin=${pluginId || ""} type=${pluginType || ""} ${message || ""}`,
    hostname: host,
    rawLine: line,
    parserUsed: "fluentd-syslog",
  };
}

// Fluent Bit lightweight log processor syslog
//   fluent-bit: level=error name=output_elasticsearch message="Failed to write records" attempts=3 workers=1
export function parseFluentBitSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\b(?:fluent[.\-]bit|fluentbit[.\-]io)\b/i.test(line)) return null;
  if (!/\b(?:name=output_|name=input_|name=filter_|fluent_bit_version=|attempts=\d)\b/i.test(line)) return null;
  const name = line.match(/\bname=([^\s,]+)/i)?.[1];
  const level = line.match(/\blevel=([^\s,]+)/i)?.[1];
  const message = line.match(/\bmessage="([^"]+)"/i)?.[1] || _kvq(line, "message");
  const attempts = line.match(/\battempts=(\d+)/i)?.[1];
  const lvl: "error" | "warn" | "info" = /error|fatal/i.test(level || "") ? "error" : /warn/i.test(level || "") ? "warn" : "info";
  return {
    timestamp: new Date(),
    source: "fluent-bit",
    level: lvl,
    category: "pipeline",
    message: `[FluentBit] ${name || "component"} attempts=${attempts || "1"} ${message || ""}`,
    rawLine: line,
    parserUsed: "fluent-bit-syslog",
  };
}

// Logstash ELK pipeline syslog
//   logstash: pipeline.id=main plugin.id=elasticsearch plugin.type=output message="Connection error" retrying_in=3
export function parseLogstashSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\b(?:logstash[.\-]pipeline|logstash[.\-]agent|logstash\.io)\b/i.test(line)) return null;
  if (!/\b(?:pipeline\.id=|plugin\.id=|plugin\.type=|logstash_version=|retrying_in=)\b/i.test(line)) return null;
  const pipelineId = line.match(/\bpipeline\.id=([^\s,]+)/i)?.[1];
  const pluginId = line.match(/\bplugin\.id=([^\s,]+)/i)?.[1];
  const pluginType = line.match(/\bplugin\.type=([^\s,]+)/i)?.[1];
  const level = line.match(/\blevel=([^\s,]+)/i)?.[1];
  const message = line.match(/\bmessage="([^"]+)"/i)?.[1] || _kvq(line, "message");
  const lvl: "error" | "warn" | "info" = /error|fatal/i.test(level || "") ? "error" : /warn/i.test(level || "") ? "warn" : "info";
  return {
    timestamp: new Date(),
    source: "logstash",
    level: lvl,
    category: "pipeline",
    message: `[Logstash] pipeline=${pipelineId || ""} plugin=${pluginId || ""} type=${pluginType || ""} ${message || ""}`,
    rawLine: line,
    parserUsed: "logstash-syslog",
  };
}

// Telegraf metrics agent syslog (with security plugin output)
//   telegraf: input=nmap host=10.1.1.0/24 measurement=open_ports value=443 tags="host=server01"
export function parseTelegrafSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\b(?:telegraf[.\-]agent|telegraf[.\-]io|influxdata[.\-]telegraf)\b/i.test(line)) return null;
  if (!/\b(?:input=|measurement=|telegraf_version=|plugin_name=|metric_name=)\b/i.test(line)) return null;
  const input = line.match(/\binput=([^\s,]+)/i)?.[1];
  const measurement = line.match(/\bmeasurement=([^\s,]+)/i)?.[1];
  const level = line.match(/\blevel=([^\s,]+)/i)?.[1];
  const message = line.match(/\bmessage="([^"]+)"/i)?.[1] || _kvq(line, "message");
  const host = line.match(/\bhost=([^\s,]+)/i)?.[1];
  const lvl: "error" | "warn" | "info" = /error|fatal/i.test(level || "") ? "error" : /warn/i.test(level || "") ? "warn" : "info";
  return {
    timestamp: new Date(),
    source: "telegraf",
    level: lvl,
    category: "pipeline",
    message: `[Telegraf] input=${input || ""} measurement=${measurement || ""} ${message || ""}`,
    hostname: host,
    rawLine: line,
    parserUsed: "telegraf-syslog",
  };
}

// Apache NiFi data pipeline syslog
//   nifi: component.id=proc-12345 component.type=PutElasticsearchRecord level=ERROR message="FlowFile processing failed" bulletinLevel=ERROR
export function parseApacheNiFiSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\b(?:apache[.\-]nifi|nifi[.\-]registry|nifi[.\-]stateless)\b/i.test(line)) return null;
  if (!/\b(?:component\.id=|component\.type=|bulletinLevel=|nifi_version=|processor\.class=)\b/i.test(line)) return null;
  const compId = line.match(/\bcomponent\.id=([^\s,]+)/i)?.[1];
  const compType = line.match(/\bcomponent\.type=([^\s,]+)/i)?.[1];
  const level = line.match(/\b(?:level|bulletinLevel)=([^\s,]+)/i)?.[1];
  const message = line.match(/\bmessage="([^"]+)"/i)?.[1] || _kvq(line, "message");
  const lvl: "error" | "warn" | "info" = /error|fatal/i.test(level || "") ? "error" : /warn/i.test(level || "") ? "warn" : "info";
  return {
    timestamp: new Date(),
    source: "nifi",
    level: lvl,
    category: "pipeline",
    message: `[NiFi] ${compType || "component"} id=${compId || ""} ${message || ""}`,
    rawLine: line,
    parserUsed: "nifi-syslog",
  };
}

// ── Batch 76 — Cuckoo Sandbox, TheHive SOAR, ANY.RUN, Hybrid Analysis, Cortex XSOAR ─────────────

// Cuckoo Sandbox malware analysis syslog
//   cuckoo: task_id=1234 status=reported verdict=malicious family=Emotet score=8.5 sha256=abc123... target=invoice.exe
export function parseCuckooSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\b(?:cuckoo[.\-]sandbox|cuckoo[.\-]analysis|cuckoo[.\-]mist)\b/i.test(line)) return null;
  if (!/\b(?:task_id=\d|verdict=|cuckoo_score=|cuckoo_report=|family=)\b/i.test(line)) return null;
  const taskId = line.match(/\btask_id=(\d+)/i)?.[1];
  const verdict = line.match(/\bverdict=([^\s,]+)/i)?.[1];
  const family = line.match(/\bfamily=([^\s,]+)/i)?.[1];
  const score = line.match(/\b(?:score|cuckoo_score)=([^\s,]+)/i)?.[1];
  const target = line.match(/\btarget=([^\s,]+)/i)?.[1];
  const sha256 = line.match(/\bsha256=([a-fA-F0-9]{8,})/i)?.[1];
  const isMalicious = /malicious|trojan|ransomware/i.test(verdict || "");
  return {
    timestamp: new Date(),
    source: "cuckoo",
    level: isMalicious ? "error" : /suspicious/i.test(verdict || "") ? "warn" : "info",
    category: "sandbox",
    message: `[Cuckoo] task=${taskId || ""} verdict=${verdict || ""} family=${family || ""} score=${score || ""} target=${target || ""}`,
    // NO action. This is a sandbox detonation — it analyses a sample, it blocks nothing in the estate; it permits and refuses nothing, so a verdict
    // here asserted a fact the record never made. `allow` is the dangerous
    // direction — a rule reading "not blocked" treated it as a permitted event.
    rawLine: line,
    parserUsed: "cuckoo-syslog",
  };
}

// TheHive SOAR incident response syslog
//   thehive: case_id=THV-5678 title=Phishing_Campaign severity=3 status=InProgress assignee=analyst1 tlp=2
export function parseTheHiveSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\b(?:thehive[.\-]io|the[.\-]hive[.\-]soar|thehive[.\-]case)\b/i.test(line)) return null;
  if (!/\b(?:case_id=THV-|thehive_case=|hive_alert=|severity=\d|tlp=\d)\b/i.test(line)) return null;
  const caseId = line.match(/\bcase_id=(THV-\S+)/i)?.[1];
  const title = line.match(/\btitle=([^\s,]+)/i)?.[1];
  const severity = line.match(/\bseverity=(\d+)/i)?.[1];
  const status = line.match(/\bstatus=([^\s,]+)/i)?.[1];
  const assignee = line.match(/\bassignee=([^\s,]+)/i)?.[1];
  const sev = parseInt(severity || "1");
  return {
    timestamp: new Date(),
    source: "thehive",
    level: sev >= 3 ? "error" : sev >= 2 ? "warn" : "info",
    category: "soar",
    message: `[TheHive] ${title || "case"} id=${caseId || ""} severity=${severity || ""} status=${status || ""} assignee=${assignee || ""}`,
    user: safeUser(assignee),
    action: /closed|resolved/i.test(status || "") ? "allow" : "alert",
    rawLine: line,
    parserUsed: "thehive-syslog",
  };
}

// ANY.RUN interactive malware sandbox syslog
//   anyrun: task_id=AR-9012 verdict=Malicious threat_name=AgentTesla score=100 network_activity=true sha256=abc...
export function parseAnyRunSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\b(?:any[.\-]run|anyrun[.\-]io|any[.\-]run[.\-]sandbox)\b/i.test(line)) return null;
  if (!/\b(?:task_id=AR-|anyrun_verdict=|anyrun_score=|threat_name=)\b/i.test(line)) return null;
  const taskId = line.match(/\btask_id=(AR-\S+)/i)?.[1];
  const verdict = line.match(/\b(?:verdict|anyrun_verdict)=([^\s,]+)/i)?.[1];
  const threat = line.match(/\bthreat_name=([^\s,]+)/i)?.[1];
  const score = line.match(/\b(?:score|anyrun_score)=(\d+)/i)?.[1];
  const isMalicious = /malicious/i.test(verdict || "");
  return {
    timestamp: new Date(),
    source: "anyrun",
    level: isMalicious ? "error" : /suspicious/i.test(verdict || "") ? "warn" : "info",
    category: "sandbox",
    message: `[ANY.RUN] task=${taskId || ""} verdict=${verdict || ""} threat=${threat || ""} score=${score || ""}`,
    // NO action. This is a sandbox detonation; it permits and refuses nothing, so a verdict
    // here asserted a fact the record never made. `allow` is the dangerous
    // direction — a rule reading "not blocked" treated it as a permitted event.
    rawLine: line,
    parserUsed: "anyrun-syslog",
  };
}

// Hybrid Analysis malware sandbox syslog
//   hybrid-analysis: sha256=abc123 threat_score=100 verdict=malicious environment=Windows10 family=Ryuk
export function parseHybridAnalysisSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\b(?:hybrid[.\-]analysis|hybridanalysis[.\-]com|ha[.\-]sandbox)\b/i.test(line)) return null;
  if (!/\b(?:threat_score=\d|ha_verdict=|hybrid_verdict=|environment=Windows|environment=Linux)\b/i.test(line)) return null;
  const threatScore = line.match(/\bthreat_score=(\d+)/i)?.[1];
  const verdict = line.match(/\b(?:verdict|ha_verdict|hybrid_verdict)=([^\s,]+)/i)?.[1];
  const family = line.match(/\bfamily=([^\s,]+)/i)?.[1];
  const sha256 = line.match(/\bsha256=([a-fA-F0-9]{16,})/i)?.[1];
  const env = line.match(/\benvironment=([^\s,]+)/i)?.[1];
  const score = parseInt(threatScore || "0");
  return {
    timestamp: new Date(),
    source: "hybrid-analysis",
    level: score >= 80 ? "error" : score >= 40 ? "warn" : "info",
    category: "sandbox",
    message: `[HybridAnalysis] verdict=${verdict || ""} family=${family || ""} score=${threatScore || ""} env=${env || ""}`,
    action: score >= 70 ? "deny" : "allow",
    rawLine: line,
    parserUsed: "hybrid-analysis-syslog",
  };
}

// Palo Alto Cortex XSOAR automation platform syslog
//   cortex-xsoar: incident_id=XSOAR-3456 type=Phishing severity=high status=Active playbook=Auto_Remediate owner=soc_team
export function parseCortexXSOARSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\b(?:cortex[.\-]xsoar|xsoar[.\-]demisto|cortex[.\-]soar)\b/i.test(line)) return null;
  if (!/\b(?:incident_id=XSOAR-|xsoar_alert=|playbook=|demisto_incident=)\b/i.test(line)) return null;
  const incId = line.match(/\bincident_id=(XSOAR-\S+)/i)?.[1];
  const incType = line.match(/\btype=([^\s,]+)/i)?.[1];
  const severity = line.match(/\bseverity=([^\s,]+)/i)?.[1];
  const status = line.match(/\bstatus=([^\s,]+)/i)?.[1];
  const playbook = line.match(/\bplaybook=([^\s,]+)/i)?.[1];
  const owner = line.match(/\bowner=([^\s,]+)/i)?.[1];
  const lvl: "error" | "warn" | "info" = /critical|high/i.test(severity || "") ? "error" : /medium/i.test(severity || "") ? "warn" : "info";
  return {
    timestamp: new Date(),
    source: "cortex-xsoar",
    level: lvl,
    category: "soar",
    message: `[CortexXSOAR] ${incType || "incident"} id=${incId || ""} severity=${severity || ""} playbook=${playbook || ""} status=${status || ""}`,
    user: safeUser(owner),
    action: /closed|resolved/i.test(status || "") ? "allow" : "alert",
    rawLine: line,
    parserUsed: "cortex-xsoar-syslog",
  };
}

// ── Batch 75 — Cowrie Honeypot, OpenCanary, Glastopf, T-Pot, Vector Pipeline ─────────────────────

// Cowrie SSH/Telnet honeypot syslog
//   cowrie: src_ip=192.168.1.5 username=root password=admin123 eventid=cowrie.login.failed sensor=honeypot01
export function parseCowrieSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\b(?:cowrie|cowrie\.login|cowrie\.session|cowrie\.command)\b/i.test(line)) return null;
  if (!/\b(?:eventid=cowrie\.|sensor=|cowrie_session=|ssh[.\-]honeypot)\b/i.test(line)) return null;
  const eventId = line.match(/\beventid=(cowrie\.\S+)/i)?.[1];
  const srcIp = line.match(/\bsrc_ip=(\d{1,3}(?:\.\d{1,3}){3})/i)?.[1];
  const username = line.match(/\b(?:username|user)=([^\s,]+)/i)?.[1];
  const password = line.match(/\bpassword=([^\s,]+)/i)?.[1];
  const cmd = line.match(/\b(?:input|command)=([^\s,]+)/i)?.[1];
  const sensor = line.match(/\bsensor=([^\s,]+)/i)?.[1];
  const isLogin = /login/i.test(eventId || "");
  return {
    timestamp: new Date(),
    source: "cowrie",
    level: "warn",
    category: "honeypot",
    message: `[Cowrie] ${eventId || "event"} src=${srcIp || ""} user=${username || ""} ${cmd ? `cmd=${cmd}` : `pass=${password || ""}`}`,
    sourceIp: safeIp(srcIp),
    user: safeUser(username),
    hostname: sensor,
    // NO action. This is a honeypot — and inverted: a login to the honeypot read `deny`; it permits and refuses nothing, so a verdict
    // here asserted a fact the record never made. `allow` is the dangerous
    // direction — a rule reading "not blocked" treated it as a permitted event.
    rawLine: line,
    parserUsed: "cowrie-syslog",
  };
}

// Thinkst OpenCanary honeypot syslog
//   opencanary: src_ip=10.1.1.5 dst_port=445 logtype=5000 node_id=oc01 logdata={"USERNAME":"admin"}
export function parseOpenCanarySyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\b(?:opencanary|open[.\-]canary|thinkst[.\-]canary)\b/i.test(line)) return null;
  if (!/\b(?:logtype=|node_id=|oc[._]sensor=|canary_token=)\b/i.test(line)) return null;
  const logtype = line.match(/\blogtype=(\d+)/i)?.[1];
  const srcIp = line.match(/\bsrc_ip=(\d{1,3}(?:\.\d{1,3}){3})/i)?.[1];
  const dstPort = line.match(/\bdst_port=(\d+)/i)?.[1];
  const nodeId = line.match(/\bnode_id=([^\s,]+)/i)?.[1];
  // logtype mapping: 5000=SMB, 5001=FTP, 5002=HTTP, 5003=SSH, 5004=Telnet, 6001=PortScan
  const serviceMap: Record<string, string> = { "5000": "SMB", "5001": "FTP", "5002": "HTTP", "5003": "SSH", "5004": "Telnet", "6001": "PortScan" };
  const service = serviceMap[logtype || ""] || `logtype${logtype}`;
  // `logdata={"USERNAME":"administrator",...}` is in the documented sample line
  // and was never read, so the syslog form dropped the one field that makes a
  // canary record actionable — WHICH account an attacker tried against the
  // decoy — while the JSON sibling had it all along. A credential attempt
  // against a fake asset with no name attached cannot be matched to the real
  // account, or to the same attacker's attempts elsewhere.
  const logdataRaw = line.match(/\blogdata=(\{.*?\})(?:\s|$)/i)?.[1];
  let user: string | undefined, domain: string | undefined, hadPassword = false;
  if (logdataRaw) {
    try {
      const ld = JSON.parse(logdataRaw);
      user = ld?.USERNAME ?? ld?.username;
      domain = ld?.DOMAIN ?? ld?.domain;
      hadPassword = typeof (ld?.PASSWORD ?? ld?.password) === "string"
        && String(ld.PASSWORD ?? ld.password).length > 0;
    } catch { /* a truncated or escaped logdata blob — the rest of the line still parses */ }
  }
  // Fall back to the flat spellings some forwarders emit instead of a blob.
  user ??= line.match(/\b(?:logdata\.)?USERNAME=([^\s,}"]+)/i)?.[1];
  return {
    timestamp: new Date(),
    source: "opencanary",
    level: "error",
    category: "honeypot",
    message: `[OpenCanary] ${service} access src=${srcIp || ""} port=${dstPort || ""} node=${nodeId || ""}`
      + (user ? ` user=${user}` : "") + (domain ? ` domain=${domain}` : "")
      + (hadPassword ? " credential=supplied" : ""),
    sourceIp: safeIp(srcIp),
    port: safePort(dstPort ? parseInt(dstPort) : undefined),
    hostname: nodeId,
    user: safeUser(user),
    // A canary is a DECOY: it accepts the connection and records what the
    // attacker does with it. `deny` said the perimeter stopped this, when the
    // record means an attacker reached a fake asset and interacted with it.
    // A decoy is not an enforcement point and renders no verdict.
    // The supplied password is deliberately NOT stored — it is very often a
    // real credential sprayed from elsewhere, and the finding is that one was
    // offered, not what it was.
    fields: {
      service,
      ...(nodeId ? { sensor: nodeId.slice(0, 64) } : {}),
      ...(domain ? { targetDomain: domain.slice(0, 64) } : {}),
      ...(hadPassword ? { credentialSupplied: "true" } : {}),
    },
    rawLine: line,
    parserUsed: "opencanary-syslog",
  };
}

// Glastopf web application honeypot syslog
//   glastopf: attack_type=rfi src=192.168.1.5:54321 request="GET /shell.php?cmd=id HTTP/1.1" sensor=glast01
export function parseGlastopfSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\b(?:glastopf|glast[.\-]honey|web[.\-]honeypot)\b/i.test(line)) return null;
  if (!/\b(?:attack_type=|glastopf_event=|honey_req=|emulator=glastopf)\b/i.test(line)) return null;
  const attackType = line.match(/\battack_type=([^\s,]+)/i)?.[1];
  const src = line.match(/\bsrc=(\d{1,3}(?:\.\d{1,3}){3})(?::(\d+))?/i);
  const srcIp = src?.[1];
  const srcPort = src?.[2];
  const request = line.match(/\brequest="([^"]+)"/i)?.[1];
  const sensor = line.match(/\bsensor=([^\s,]+)/i)?.[1];
  // The status the decoy returned — the syslog form never read it at all.
  const response = line.match(/\bresponse=(\d{3})\b/i)?.[1];
  return {
    timestamp: new Date(),
    source: "glastopf",
    level: "error",
    category: "honeypot",
    message: `[Glastopf] ${attackType || "web-attack"} src=${srcIp || ""} req=${request?.substring(0, 60) || ""}`
      + (response ? ` status=${response}` : ""),
    sourceIp: safeIp(srcIp),
    port: safePort(srcPort ? parseInt(srcPort) : undefined),
    hostname: sensor,
    protocol: "http",
    // A web honeypot SERVES the attack and records the status it returned.
    // `deny` claimed the request was refused. It enforces nothing.
    fields: {
      ...(attackType ? { attackType: attackType.slice(0, 64) } : {}),
      ...(response ? { httpStatus: response.slice(0, 8) } : {}),
      ...(sensor ? { sensor: sensor.slice(0, 64) } : {}),
    },
    rawLine: line,
    parserUsed: "glastopf-syslog",
  };
}

// T-Pot honeypot platform syslog (aggregated honeypots via ELK)
//   tpot: type=honeytrap src_ip=10.5.5.5 dst_port=23 proto=tcp country_code=CN sensor=tpot01 attacks=3
export function parseTPotSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\b(?:tpot|t[.\-]pot[.\-]honey|honeynet[.\-]tpot)\b/i.test(line)) return null;
  if (!/\b(?:type=honeytrap|type=dionaea|type=heralding|type=suricata|attacks=\d|honeypot_type=)\b/i.test(line)) return null;
  const hType = line.match(/\btype=([^\s,]+)/i)?.[1];
  const srcIp = line.match(/\bsrc_ip=(\d{1,3}(?:\.\d{1,3}){3})/i)?.[1];
  const dstPort = line.match(/\bdst_port=(\d+)/i)?.[1];
  const proto = line.match(/\bproto=([^\s,]+)/i)?.[1];
  const country = line.match(/\bcountry_code=([^\s,]+)/i)?.[1];
  const sensor = line.match(/\bsensor=([^\s,]+)/i)?.[1];
  const attacks = line.match(/\battacks=(\d+)/i)?.[1];
  return {
    timestamp: new Date(),
    source: "tpot",
    level: parseInt(attacks || "1") > 5 ? "error" : "warn",
    category: "honeypot",
    message: `[T-Pot] ${hType || "honeypot"} src=${srcIp || ""} country=${country || ""} port=${dstPort || ""} attacks=${attacks || "1"}`,
    sourceIp: safeIp(srcIp),
    port: safePort(dstPort ? parseInt(dstPort) : undefined),
    protocol: safeProto(proto?.toLowerCase()),
    hostname: sensor,
    // A honeypot platform accepts and records; it enforces nothing.
    fields: {
      attackCount: parseInt(attacks || "1"),
      ...(hType ? { honeypotType: hType.slice(0, 64) } : {}),
      ...(country ? { sourceCountry: country.slice(0, 8) } : {}),
      ...(sensor ? { sensor: sensor.slice(0, 64) } : {}),
    },
    rawLine: line,
    parserUsed: "tpot-syslog",
  };
}

// Vector observability pipeline syslog output
//   vector: component_id=parse_syslog level=warn message="Failed to parse log" host=collector01 source_type=syslog
export function parseVectorPipelineSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\b(?:vector[.\-]dev|vector[.\-]io|vector[.\-]pipeline)\b/i.test(line)) return null;
  if (!/\b(?:component_id=|component_type=|source_type=|vector_version=|pipeline_id=)\b/i.test(line)) return null;
  const componentId = line.match(/\bcomponent_id=([^\s,]+)/i)?.[1];
  const compType = line.match(/\bcomponent_type=([^\s,]+)/i)?.[1];
  const level = line.match(/\blevel=([^\s,]+)/i)?.[1];
  const message = line.match(/\bmessage="([^"]+)"/i)?.[1] || _kvq(line, "message");
  const host = line.match(/\bhost=([^\s,]+)/i)?.[1];
  const lvl: "error" | "warn" | "info" = /error|fatal/i.test(level || "") ? "error" : /warn/i.test(level || "") ? "warn" : "info";
  return {
    timestamp: new Date(),
    source: "vector",
    level: lvl,
    category: "pipeline",
    message: `[Vector] ${compType || "component"} id=${componentId || ""} ${message || ""}`,
    hostname: host,
    rawLine: line,
    parserUsed: "vector-pipeline-syslog",
  };
}

// ── Batch 74 — Red Canary, Expel, Deepwatch, ConnectWise SIEM, BlueVoyant ────────────────────────

// Red Canary MDR threat detection syslog
//   red-canary: detection_id=RC-11223 headline=Suspicious_PowerShell_Execution severity=high endpoint=workstation01 user=jdoe
export function parseRedCanarySyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\b(?:red[.\-]canary|redcanary|rc[.\-]mdr)\b/i.test(line)) return null;
  if (!/\b(?:detection_id=RC-|headline=|rc_detection=|canary_alert=)\b/i.test(line)) return null;
  const detId = line.match(/\bdetection_id=(RC-\S+)/i)?.[1];
  const headline = line.match(/\bheadline=([^\s,]+)/i)?.[1];
  const severity = line.match(/\bseverity=([^\s,]+)/i)?.[1];
  const endpoint = line.match(/\b(?:endpoint|host|hostname)=([^\s,]+)/i)?.[1];
  const user = line.match(/\buser=([^\s,]+)/i)?.[1];
  const lvl: "error" | "warn" | "info" = /critical|high/i.test(severity || "") ? "error" : /medium/i.test(severity || "") ? "warn" : "info";
  return {
    timestamp: new Date(),
    source: "red-canary",
    level: lvl,
    category: "mdr",
    message: `[RedCanary] ${headline || "detection"} id=${detId || ""} severity=${severity || ""} host=${endpoint || ""}`,
    hostname: endpoint,
    user: safeUser(user),
    action: "alert",
    rawLine: line,
    parserUsed: "red-canary-syslog",
  };
}

// Expel Managed Security investigation syslog
//   expel: investigation_id=EXP-33445 type=Incident status=Remediated risk=high org=MyOrg endpoint=dc01.corp.com
export function parseExpelSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\b(?:expel[.\-]io|expel[.\-]security|expel[.\-]mdr)\b/i.test(line)) return null;
  if (!/\b(?:investigation_id=EXP-|expel_alert=|remediation_status=|expel_risk=)\b/i.test(line)) return null;
  const invId = line.match(/\binvestigation_id=(EXP-\S+)/i)?.[1];
  const invType = line.match(/\btype=([^\s,]+)/i)?.[1];
  const status = line.match(/\bstatus=([^\s,]+)/i)?.[1];
  const risk = line.match(/\b(?:risk|expel_risk)=([^\s,]+)/i)?.[1];
  const endpoint = line.match(/\b(?:endpoint|host)=([^\s,]+)/i)?.[1];
  const lvl: "error" | "warn" | "info" = /high|critical/i.test(risk || "") ? "error" : /medium/i.test(risk || "") ? "warn" : "info";
  return {
    timestamp: new Date(),
    source: "expel",
    level: lvl,
    category: "mdr",
    message: `[Expel] ${invType || "investigation"} id=${invId || ""} status=${status || ""} risk=${risk || ""}`,
    hostname: endpoint,
    action: /remediated|resolved/i.test(status || "") ? "allow" : "alert",
    rawLine: line,
    parserUsed: "expel-syslog",
  };
}

// Deepwatch MDR platform syslog
//   deepwatch: event_id=DW-55667 threat_name=Ransomware_Precursor severity=critical src_ip=192.168.1.5 asset=server02 tactic=Execution
export function parseDeepwatchSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\b(?:deepwatch[.\-]io|deepwatch[.\-]mdr|dw[.\-]platform)\b/i.test(line)) return null;
  if (!/\b(?:event_id=DW-|dw_threat=|deepwatch_alert=|managed_soc=)\b/i.test(line)) return null;
  const eventId = line.match(/\bevent_id=(DW-\S+)/i)?.[1];
  const threat = line.match(/\b(?:threat_name|dw_threat)=([^\s,]+)/i)?.[1];
  const severity = line.match(/\bseverity=([^\s,]+)/i)?.[1];
  const srcIp = line.match(/\bsrc_ip=(\d{1,3}(?:\.\d{1,3}){3})/i)?.[1];
  const asset = line.match(/\basset=([^\s,]+)/i)?.[1];
  const tactic = line.match(/\btactic=([^\s,]+)/i)?.[1];
  const lvl: "error" | "warn" | "info" = /critical/i.test(severity || "") ? "error" : /high/i.test(severity || "") ? "warn" : "info";
  return {
    timestamp: new Date(),
    source: "deepwatch",
    level: lvl,
    category: "mdr",
    message: `[Deepwatch] ${threat || "event"} id=${eventId || ""} severity=${severity || ""} tactic=${tactic || ""} asset=${asset || ""}`,
    sourceIp: safeIp(srcIp),
    hostname: asset,
    action: "alert",
    rawLine: line,
    parserUsed: "deepwatch-syslog",
  };
}

// ConnectWise SIEM (Perch Security) syslog
//   connectwise-siem: alert_id=CW-77889 indicator_type=Malware severity=high src_ip=10.0.0.5 dst_port=4444 signature=Emotet
export function parseConnectWiseSIEMSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\b(?:connectwise[.\-]siem|perch[.\-]security|cw[.\-]siem|connectwise\.mdr)\b/i.test(line)) return null;
  if (!/\b(?:alert_id=CW-|cw_alert=|perch_alert=|indicator_type=|signature=)\b/i.test(line)) return null;
  const alertId = line.match(/\balert_id=(CW-\S+)/i)?.[1];
  const indType = line.match(/\bindicator_type=([^\s,]+)/i)?.[1];
  const severity = line.match(/\bseverity=([^\s,]+)/i)?.[1];
  const srcIp = line.match(/\bsrc_ip=(\d{1,3}(?:\.\d{1,3}){3})/i)?.[1];
  const dstPort = line.match(/\bdst_port=(\d+)/i)?.[1];
  const sig = line.match(/\bsignature=([^\s,]+)/i)?.[1];
  const lvl: "error" | "warn" | "info" = /high|critical/i.test(severity || "") ? "error" : /medium/i.test(severity || "") ? "warn" : "info";
  return {
    timestamp: new Date(),
    source: "connectwise-siem",
    level: lvl,
    category: "siem",
    message: `[ConnectWiseSIEM] ${indType || "alert"} id=${alertId || ""} severity=${severity || ""} sig=${sig || ""}`,
    sourceIp: safeIp(srcIp),
    port: safePort(dstPort ? parseInt(dstPort) : undefined),
    action: "alert",
    rawLine: line,
    parserUsed: "connectwise-siem-syslog",
  };
}

// BlueVoyant Cyber MDR syslog
//   bluevoyant: incident_id=BV-99001 type=ExternalAttack severity=critical src_ip=1.2.3.4 victim=myorg.com campaign=APT41
export function parseBlueVoyantSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\b(?:bluevoyant[.\-]io|blue[.\-]voyant|bv[.\-]mdr)\b/i.test(line)) return null;
  if (!/\b(?:incident_id=BV-|bv_incident=|cyber_intel=|victim=|campaign=)\b/i.test(line)) return null;
  const incId = line.match(/\bincident_id=(BV-\S+)/i)?.[1];
  const incType = line.match(/\btype=([^\s,]+)/i)?.[1];
  const severity = line.match(/\bseverity=([^\s,]+)/i)?.[1];
  const srcIp = line.match(/\bsrc_ip=(\d{1,3}(?:\.\d{1,3}){3})/i)?.[1];
  const campaign = line.match(/\bcampaign=([^\s,]+)/i)?.[1];
  const lvl: "error" | "warn" | "info" = /critical/i.test(severity || "") ? "error" : /high/i.test(severity || "") ? "warn" : "info";
  return {
    timestamp: new Date(),
    source: "bluevoyant",
    level: lvl,
    category: "mdr",
    message: `[BlueVoyant] ${incType || "incident"} id=${incId || ""} severity=${severity || ""} campaign=${campaign || ""}`,
    sourceIp: safeIp(srcIp),
    action: "alert",
    rawLine: line,
    parserUsed: "bluevoyant-syslog",
  };
}
