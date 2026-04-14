CREATE TABLE "agent_activity" (
	"id" varchar PRIMARY KEY DEFAULT gen_random_uuid() NOT NULL,
	"agent_id" varchar NOT NULL,
	"activity_type" text NOT NULL,
	"timestamp" timestamp DEFAULT now(),
	"ip_address" text,
	"user_agent" text,
	"logs_processed" integer DEFAULT 0,
	"bytes_transferred" integer DEFAULT 0,
	"processing_time_ms" integer DEFAULT 0,
	"status" text DEFAULT 'success' NOT NULL,
	"error_message" text,
	"metadata" jsonb DEFAULT '{}'::jsonb
);
--> statement-breakpoint
CREATE TABLE "agents" (
	"id" varchar PRIMARY KEY DEFAULT gen_random_uuid() NOT NULL,
	"name" text NOT NULL,
	"type" text NOT NULL,
	"api_key" text NOT NULL,
	"api_key_hash" text NOT NULL,
	"tenant_id" varchar NOT NULL,
	"description" text,
	"hostname" text,
	"ip_address" text,
	"operating_system" text,
	"agent_version" text,
	"log_sources" jsonb DEFAULT '[]'::jsonb,
	"tags" jsonb DEFAULT '[]'::jsonb,
	"status" text DEFAULT 'active' NOT NULL,
	"last_seen" timestamp,
	"last_ip_address" text,
	"certificate_fingerprint" text,
	"created_by" varchar,
	"created_at" timestamp DEFAULT now(),
	"updated_at" timestamp DEFAULT now(),
	"revoked_at" timestamp,
	"revoked_by" varchar,
	CONSTRAINT "agents_api_key_unique" UNIQUE("api_key")
);
--> statement-breakpoint
CREATE TABLE "ai_dashboard_requests" (
	"id" varchar PRIMARY KEY DEFAULT gen_random_uuid() NOT NULL,
	"tenant_id" varchar NOT NULL,
	"user_id" varchar NOT NULL,
	"prompt" text NOT NULL,
	"intent" jsonb,
	"draft" jsonb,
	"status" text DEFAULT 'generating' NOT NULL,
	"model_used" text,
	"tokens" integer,
	"error_message" text,
	"dashboard_id" varchar,
	"created_at" timestamp DEFAULT now() NOT NULL,
	"updated_at" timestamp DEFAULT now() NOT NULL
);
--> statement-breakpoint
CREATE TABLE "ai_insights" (
	"id" varchar PRIMARY KEY DEFAULT gen_random_uuid() NOT NULL,
	"title" text NOT NULL,
	"description" text NOT NULL,
	"category" text NOT NULL,
	"severity" text NOT NULL,
	"confidence" numeric(5, 2) NOT NULL,
	"ai_model" text NOT NULL,
	"threat_score" numeric(5, 2),
	"ioc_count" integer DEFAULT 0,
	"misp_tags" text[],
	"created_at" timestamp DEFAULT now(),
	"file_id" varchar,
	"tenant_id" varchar,
	"email_sent" boolean DEFAULT false
);
--> statement-breakpoint
CREATE TABLE "ai_log_triage_configs" (
	"id" varchar PRIMARY KEY DEFAULT gen_random_uuid() NOT NULL,
	"tenant_id" varchar NOT NULL,
	"triage_model_id" varchar,
	"security_relevance_threshold" real DEFAULT 0.5,
	"hot_tier_threshold" real DEFAULT 0.7,
	"priority_boost_categories" text[],
	"batch_size" integer DEFAULT 100,
	"processing_interval_seconds" integer DEFAULT 30,
	"max_latency_ms" integer DEFAULT 5000,
	"system_prompt" text,
	"max_tokens_per_log" integer DEFAULT 500,
	"is_enabled" boolean DEFAULT true,
	"created_at" timestamp DEFAULT now() NOT NULL,
	"updated_at" timestamp DEFAULT now() NOT NULL
);
--> statement-breakpoint
CREATE TABLE "ai_model_status" (
	"id" varchar PRIMARY KEY DEFAULT gen_random_uuid() NOT NULL,
	"model_id" varchar NOT NULL,
	"status" text DEFAULT 'inactive' NOT NULL,
	"last_health_check" timestamp DEFAULT now(),
	"response_time" integer,
	"error_count" integer DEFAULT 0,
	"success_count" integer DEFAULT 0,
	"last_error" text,
	"uptime" real DEFAULT 0,
	"processing_rate" numeric(5, 2) DEFAULT '0',
	"created_at" timestamp DEFAULT now() NOT NULL,
	"updated_at" timestamp DEFAULT now() NOT NULL
);
--> statement-breakpoint
CREATE TABLE "ai_models" (
	"id" varchar PRIMARY KEY DEFAULT gen_random_uuid() NOT NULL,
	"name" text NOT NULL,
	"display_name" text NOT NULL,
	"model_type" text NOT NULL,
	"endpoint" text,
	"api_key" text,
	"headers" jsonb,
	"max_tokens" integer DEFAULT 4096,
	"temperature" real DEFAULT 0.7,
	"is_enabled" boolean DEFAULT true NOT NULL,
	"priority" integer DEFAULT 1 NOT NULL,
	"tenant_id" varchar,
	"capabilities" jsonb,
	"cost_per_token" real DEFAULT 0,
	"description" text,
	"model_path" text,
	"model_size" text,
	"quantization" text,
	"gpu_layers" integer,
	"context_length" integer DEFAULT 4096,
	"batch_size" integer DEFAULT 1,
	"deployment_type" text DEFAULT 'cloud_api',
	"ori_instance_type" text,
	"ori_gpu_count" integer DEFAULT 1,
	"ori_region" text,
	"ori_project_id" text,
	"ori_instance_id" text,
	"ori_instance_status" text,
	"ori_estimated_cost" text,
	"health_check_url" text,
	"artifact_storage_path" text,
	"created_at" timestamp DEFAULT now() NOT NULL,
	"updated_at" timestamp DEFAULT now() NOT NULL,
	CONSTRAINT "ai_models_name_unique" UNIQUE("name")
);
--> statement-breakpoint
CREATE TABLE "ai_query_cache" (
	"id" varchar PRIMARY KEY DEFAULT gen_random_uuid() NOT NULL,
	"query_hash" text NOT NULL,
	"original_query" text NOT NULL,
	"context_type" text NOT NULL,
	"context_id" text,
	"ai_model" text NOT NULL,
	"response" jsonb NOT NULL,
	"response_time" integer,
	"token_count" integer,
	"estimated_cost" numeric(10, 6),
	"hit_count" integer DEFAULT 1,
	"tenant_id" varchar,
	"user_id" varchar,
	"created_at" timestamp DEFAULT now(),
	"last_accessed_at" timestamp DEFAULT now(),
	"expires_at" timestamp,
	CONSTRAINT "ai_query_cache_query_hash_unique" UNIQUE("query_hash")
);
--> statement-breakpoint
CREATE TABLE "alert_rule_channels" (
	"id" varchar PRIMARY KEY DEFAULT gen_random_uuid() NOT NULL,
	"rule_id" varchar,
	"channel_id" varchar,
	"priority" integer DEFAULT 0,
	"delay_minutes" integer DEFAULT 0
);
--> statement-breakpoint
CREATE TABLE "alert_rules" (
	"id" varchar PRIMARY KEY DEFAULT gen_random_uuid() NOT NULL,
	"name" text NOT NULL,
	"description" text,
	"conditions" jsonb NOT NULL,
	"is_enabled" boolean DEFAULT true,
	"cooldown_minutes" integer DEFAULT 5,
	"tenant_id" varchar,
	"created_by" varchar,
	"created_at" timestamp DEFAULT now(),
	"updated_at" timestamp DEFAULT now()
);
--> statement-breakpoint
CREATE TABLE "asset_segment_mapping" (
	"id" varchar PRIMARY KEY DEFAULT gen_random_uuid() NOT NULL,
	"asset_id" varchar,
	"segment_id" varchar,
	"assigned_at" timestamp DEFAULT now()
);
--> statement-breakpoint
CREATE TABLE "automation_playbooks" (
	"id" varchar PRIMARY KEY DEFAULT gen_random_uuid() NOT NULL,
	"tenant_id" varchar NOT NULL,
	"name" text NOT NULL,
	"description" text,
	"trigger" jsonb NOT NULL,
	"trigger_type" text NOT NULL,
	"actions" jsonb NOT NULL,
	"conditions" jsonb,
	"variables" jsonb,
	"error_handling" jsonb,
	"is_enabled" boolean DEFAULT true,
	"run_mode" text DEFAULT 'sequential',
	"timeout" integer DEFAULT 300,
	"retry_config" jsonb,
	"created_by" varchar,
	"last_executed" timestamp,
	"execution_count" integer DEFAULT 0,
	"success_count" integer DEFAULT 0,
	"failure_count" integer DEFAULT 0,
	"created_at" timestamp DEFAULT now(),
	"updated_at" timestamp DEFAULT now()
);
--> statement-breakpoint
CREATE TABLE "branding_configurations" (
	"id" varchar PRIMARY KEY DEFAULT gen_random_uuid() NOT NULL,
	"tenant_id" varchar NOT NULL,
	"platform_name" text DEFAULT 'ExSIEM' NOT NULL,
	"logo_url" text,
	"logo_light_url" text,
	"logo_dark_url" text,
	"favicon_url" text,
	"primary_color" text DEFAULT '#3b82f6',
	"secondary_color" text DEFAULT '#8b5cf6',
	"accent_color" text DEFAULT '#10b981',
	"custom_css" text,
	"email_from_name" text,
	"email_from_address" text,
	"support_email" text,
	"support_url" text,
	"documentation_url" text,
	"custom_domain" text,
	"footer_text" text,
	"login_page_message" text,
	"is_active" boolean DEFAULT true,
	"created_at" timestamp DEFAULT now(),
	"updated_at" timestamp DEFAULT now(),
	CONSTRAINT "branding_configurations_tenant_id_unique" UNIQUE("tenant_id")
);
--> statement-breakpoint
CREATE TABLE "case_processing_metrics" (
	"id" varchar PRIMARY KEY DEFAULT gen_random_uuid() NOT NULL,
	"date" timestamp DEFAULT now() NOT NULL,
	"total_cases" integer DEFAULT 0,
	"automated_cases" integer DEFAULT 0,
	"manual_cases" integer DEFAULT 0,
	"resolved_cases" integer DEFAULT 0,
	"open_cases" integer DEFAULT 0,
	"escalated_cases" integer DEFAULT 0,
	"average_resolution_time" integer,
	"false_positive_rate" real,
	"tenant_id" varchar,
	"created_at" timestamp DEFAULT now()
);
--> statement-breakpoint
CREATE TABLE "custom_dashboards" (
	"id" varchar PRIMARY KEY DEFAULT gen_random_uuid() NOT NULL,
	"name" text NOT NULL,
	"description" text,
	"is_shared" boolean DEFAULT false,
	"created_by" varchar NOT NULL,
	"tenant_id" varchar NOT NULL,
	"tags" text[],
	"layout_config" jsonb NOT NULL,
	"created_at" timestamp DEFAULT now(),
	"updated_at" timestamp DEFAULT now()
);
--> statement-breakpoint
CREATE TABLE "custom_themes" (
	"id" varchar PRIMARY KEY DEFAULT gen_random_uuid() NOT NULL,
	"tenant_id" varchar NOT NULL,
	"name" text NOT NULL,
	"description" text,
	"theme_mode" text DEFAULT 'auto',
	"color_scheme" jsonb NOT NULL,
	"typography" jsonb,
	"spacing" jsonb,
	"border_radius" jsonb,
	"shadows" jsonb,
	"is_default" boolean DEFAULT false,
	"created_by" varchar,
	"created_at" timestamp DEFAULT now(),
	"updated_at" timestamp DEFAULT now()
);
--> statement-breakpoint
CREATE TABLE "dashboard_shared_access" (
	"id" varchar PRIMARY KEY DEFAULT gen_random_uuid() NOT NULL,
	"dashboard_id" varchar NOT NULL,
	"user_id" varchar NOT NULL,
	"access_level" text DEFAULT 'view' NOT NULL,
	"granted_by" varchar NOT NULL,
	"granted_at" timestamp DEFAULT now()
);
--> statement-breakpoint
CREATE TABLE "dashboard_widgets" (
	"id" varchar PRIMARY KEY DEFAULT gen_random_uuid() NOT NULL,
	"dashboard_id" varchar NOT NULL,
	"widget_type" text NOT NULL,
	"title" text NOT NULL,
	"data_source" text NOT NULL,
	"position" jsonb NOT NULL,
	"configuration" jsonb NOT NULL,
	"filters" jsonb,
	"refresh_interval" integer DEFAULT 300,
	"is_visible" boolean DEFAULT true,
	"created_at" timestamp DEFAULT now(),
	"updated_at" timestamp DEFAULT now()
);
--> statement-breakpoint
CREATE TABLE "data_source_connections" (
	"id" varchar PRIMARY KEY DEFAULT gen_random_uuid() NOT NULL,
	"source_id" varchar,
	"target_id" varchar,
	"connection_type" text NOT NULL,
	"data_flow" integer DEFAULT 0,
	"latency" integer,
	"is_active" boolean DEFAULT true,
	"tenant_id" varchar,
	"created_at" timestamp DEFAULT now()
);
--> statement-breakpoint
CREATE TABLE "data_sources" (
	"id" varchar PRIMARY KEY DEFAULT gen_random_uuid() NOT NULL,
	"name" text NOT NULL,
	"type" text NOT NULL,
	"status" text DEFAULT 'active' NOT NULL,
	"connection_status" text DEFAULT 'connected' NOT NULL,
	"vendor" text,
	"version" text,
	"last_seen" timestamp DEFAULT now(),
	"events_per_day" integer DEFAULT 0,
	"position" jsonb,
	"tenant_id" varchar,
	"created_at" timestamp DEFAULT now(),
	"updated_at" timestamp DEFAULT now()
);
--> statement-breakpoint
CREATE TABLE "detection_rules" (
	"id" varchar PRIMARY KEY DEFAULT gen_random_uuid() NOT NULL,
	"tenant_id" varchar NOT NULL,
	"name" text NOT NULL,
	"description" text,
	"category" text NOT NULL,
	"severity" text NOT NULL,
	"rule_logic" jsonb NOT NULL,
	"rule_type" text NOT NULL,
	"data_source" text[],
	"match_pattern" text,
	"threshold" jsonb,
	"time_window" integer,
	"mitre_attack_ids" text[],
	"is_enabled" boolean DEFAULT true,
	"false_positive_rate" numeric(5, 2),
	"confidence" numeric(5, 2),
	"auto_create_offense" boolean DEFAULT false,
	"created_by" varchar,
	"last_triggered" timestamp,
	"trigger_count" integer DEFAULT 0,
	"created_at" timestamp DEFAULT now(),
	"updated_at" timestamp DEFAULT now()
);
--> statement-breakpoint
CREATE TABLE "inference_jobs" (
	"id" varchar PRIMARY KEY DEFAULT gen_random_uuid() NOT NULL,
	"model_id" varchar NOT NULL,
	"job_type" text NOT NULL,
	"input_data" jsonb NOT NULL,
	"output_data" jsonb,
	"status" text DEFAULT 'pending',
	"priority" integer DEFAULT 5,
	"estimated_tokens" integer,
	"actual_tokens" integer,
	"processing_time_ms" integer,
	"error_message" text,
	"result_storage_path" text,
	"tenant_id" varchar,
	"created_by" varchar,
	"started_at" timestamp,
	"completed_at" timestamp,
	"created_at" timestamp DEFAULT now() NOT NULL,
	"updated_at" timestamp DEFAULT now() NOT NULL
);
--> statement-breakpoint
CREATE TABLE "integration_webhooks" (
	"id" varchar PRIMARY KEY DEFAULT gen_random_uuid() NOT NULL,
	"tenant_id" varchar NOT NULL,
	"name" text NOT NULL,
	"description" text,
	"url" text NOT NULL,
	"method" text DEFAULT 'POST',
	"headers" jsonb,
	"authentication" jsonb,
	"events" text[],
	"payload_template" jsonb,
	"retry_policy" jsonb,
	"is_enabled" boolean DEFAULT true,
	"secret" text,
	"created_by" varchar,
	"last_triggered" timestamp,
	"trigger_count" integer DEFAULT 0,
	"success_count" integer DEFAULT 0,
	"failure_count" integer DEFAULT 0,
	"created_at" timestamp DEFAULT now(),
	"updated_at" timestamp DEFAULT now()
);
--> statement-breakpoint
CREATE TABLE "ioc_entries" (
	"id" varchar PRIMARY KEY DEFAULT gen_random_uuid() NOT NULL,
	"type" text NOT NULL,
	"value" text NOT NULL,
	"confidence" integer DEFAULT 50,
	"source" text NOT NULL,
	"tags" text[] DEFAULT '{}',
	"description" text,
	"first_seen" timestamp DEFAULT now(),
	"last_seen" timestamp DEFAULT now(),
	"threat_level" text DEFAULT 'medium',
	"is_active" boolean DEFAULT true,
	"misp_event_id" varchar,
	"misp_uuid" varchar,
	"tlp" text DEFAULT 'white',
	"detection_count" integer DEFAULT 0,
	"false_positive_count" integer DEFAULT 0,
	"tenant_id" varchar,
	"created_by" varchar,
	"created_at" timestamp DEFAULT now(),
	"updated_at" timestamp DEFAULT now()
);
--> statement-breakpoint
CREATE TABLE "ioc_referenceset_mapping" (
	"id" varchar PRIMARY KEY DEFAULT gen_random_uuid() NOT NULL,
	"ioc_id" varchar,
	"reference_set_id" varchar,
	"created_at" timestamp DEFAULT now()
);
--> statement-breakpoint
CREATE TABLE "log_agent_configs" (
	"id" varchar PRIMARY KEY DEFAULT gen_random_uuid() NOT NULL,
	"tenant_id" varchar NOT NULL,
	"name" text NOT NULL,
	"agent_type" text NOT NULL,
	"ingest_endpoint" text,
	"auth_method" text DEFAULT 'api_key',
	"auth_credential_id" text,
	"auth_token_hash" text,
	"token_prefix" text,
	"tls_enabled" boolean DEFAULT true,
	"tls_certificate_id" text,
	"token_issued_at" timestamp,
	"token_expires_at" timestamp,
	"token_last_used_at" timestamp,
	"token_revoked_at" timestamp,
	"token_rotated_from_id" text,
	"config" jsonb NOT NULL,
	"parser_configs" jsonb,
	"filter_rules" jsonb,
	"is_enabled" boolean DEFAULT true,
	"is_active" boolean DEFAULT true,
	"last_heartbeat_at" timestamp,
	"last_error_message" text,
	"status" text DEFAULT 'pending',
	"logs_received_total" integer DEFAULT 0,
	"logs_dropped_total" integer DEFAULT 0,
	"bytes_received_total" integer DEFAULT 0,
	"created_at" timestamp DEFAULT now() NOT NULL,
	"updated_at" timestamp DEFAULT now() NOT NULL
);
--> statement-breakpoint
CREATE TABLE "log_encryption_keys" (
	"id" varchar PRIMARY KEY DEFAULT gen_random_uuid() NOT NULL,
	"tenant_id" varchar NOT NULL,
	"key_id" text NOT NULL,
	"encrypted_key" text NOT NULL,
	"key_algorithm" text DEFAULT 'aes-256-gcm',
	"status" text DEFAULT 'active',
	"version" integer DEFAULT 1,
	"created_at" timestamp DEFAULT now() NOT NULL,
	"expires_at" timestamp,
	"rotated_at" timestamp,
	"rotated_from_key_id" text,
	CONSTRAINT "log_encryption_keys_key_id_unique" UNIQUE("key_id")
);
--> statement-breakpoint
CREATE TABLE "log_object_references" (
	"id" varchar PRIMARY KEY DEFAULT gen_random_uuid() NOT NULL,
	"tenant_id" varchar NOT NULL,
	"object_key" text NOT NULL,
	"storage_backend" text NOT NULL,
	"bucket_name" text,
	"file_format" text NOT NULL,
	"file_size_bytes" integer NOT NULL,
	"compression_format" text DEFAULT 'zstd',
	"row_count" integer NOT NULL,
	"is_encrypted" boolean DEFAULT true,
	"encryption_key_id" text,
	"partition_date" timestamp NOT NULL,
	"partition_severity" text,
	"min_timestamp" timestamp NOT NULL,
	"max_timestamp" timestamp NOT NULL,
	"storage_tier" text DEFAULT 'cold',
	"indexed_at" timestamp,
	"search_index_path" text,
	"created_at" timestamp DEFAULT now() NOT NULL
);
--> statement-breakpoint
CREATE TABLE "log_offense_mapping" (
	"id" varchar PRIMARY KEY DEFAULT gen_random_uuid() NOT NULL,
	"log_id" varchar,
	"offense_id" varchar,
	"relevance" text DEFAULT 'related',
	"confidence" integer DEFAULT 50,
	"created_at" timestamp DEFAULT now()
);
--> statement-breakpoint
CREATE TABLE "log_storage_configs" (
	"id" varchar PRIMARY KEY DEFAULT gen_random_uuid() NOT NULL,
	"tenant_id" varchar NOT NULL,
	"storage_backend" text DEFAULT 'local',
	"bucket_name" text,
	"bucket_region" text,
	"base_path" text DEFAULT '/logs',
	"encryption_enabled" boolean DEFAULT true,
	"encryption_algorithm" text DEFAULT 'aes-256-gcm',
	"key_rotation_days" integer DEFAULT 90,
	"client_side_encryption" boolean DEFAULT true,
	"compression_enabled" boolean DEFAULT true,
	"compression_level" integer DEFAULT 3,
	"hot_retention_days" integer DEFAULT 7,
	"cold_retention_days" integer DEFAULT 90,
	"archive_retention_days" integer DEFAULT 365,
	"auto_tier_enabled" boolean DEFAULT true,
	"storage_format" text DEFAULT 'parquet',
	"partition_by" text[] DEFAULT ARRAY['date', 'severity'],
	"max_file_size" integer DEFAULT 134217728,
	"estimated_storage_cost" real DEFAULT 0,
	"last_cost_calculated_at" timestamp,
	"created_at" timestamp DEFAULT now() NOT NULL,
	"updated_at" timestamp DEFAULT now() NOT NULL
);
--> statement-breakpoint
CREATE TABLE "misp_configurations" (
	"id" varchar PRIMARY KEY DEFAULT gen_random_uuid() NOT NULL,
	"name" text NOT NULL,
	"url" text NOT NULL,
	"api_key" text NOT NULL,
	"is_enabled" boolean DEFAULT true,
	"sync_direction" text DEFAULT 'pull',
	"last_sync" timestamp,
	"sync_interval" integer DEFAULT 3600,
	"tenant_id" varchar,
	"created_by" varchar,
	"created_at" timestamp DEFAULT now(),
	"updated_at" timestamp DEFAULT now()
);
--> statement-breakpoint
CREATE TABLE "mobile_devices" (
	"id" varchar PRIMARY KEY DEFAULT gen_random_uuid() NOT NULL,
	"user_id" varchar,
	"device_token" text NOT NULL,
	"platform" text NOT NULL,
	"device_info" jsonb,
	"is_active" boolean DEFAULT true,
	"last_used" timestamp DEFAULT now(),
	"created_at" timestamp DEFAULT now()
);
--> statement-breakpoint
CREATE TABLE "model_artifacts" (
	"id" varchar PRIMARY KEY DEFAULT gen_random_uuid() NOT NULL,
	"model_id" varchar NOT NULL,
	"artifact_type" text NOT NULL,
	"storage_path" text NOT NULL,
	"file_name" text NOT NULL,
	"file_size" integer,
	"file_hash" text,
	"content_type" text,
	"is_public" boolean DEFAULT false,
	"version" text,
	"metadata" jsonb,
	"tenant_id" varchar,
	"uploaded_by" varchar,
	"created_at" timestamp DEFAULT now() NOT NULL,
	"updated_at" timestamp DEFAULT now() NOT NULL
);
--> statement-breakpoint
CREATE TABLE "model_configurations" (
	"id" varchar PRIMARY KEY DEFAULT gen_random_uuid() NOT NULL,
	"model_id" varchar NOT NULL,
	"tenant_id" varchar,
	"system_prompt" text,
	"max_retries" integer DEFAULT 3,
	"timeout_ms" integer DEFAULT 30000,
	"custom_parameters" jsonb,
	"is_active" boolean DEFAULT true NOT NULL,
	"created_at" timestamp DEFAULT now() NOT NULL,
	"updated_at" timestamp DEFAULT now() NOT NULL
);
--> statement-breakpoint
CREATE TABLE "network_assets" (
	"id" varchar PRIMARY KEY DEFAULT gen_random_uuid() NOT NULL,
	"name" text NOT NULL,
	"asset_type" text NOT NULL,
	"ip_address" text,
	"mac_address" text,
	"hostname" text,
	"operating_system" text,
	"version" text,
	"location" text,
	"department" text,
	"owner" text,
	"criticality" text DEFAULT 'medium',
	"status" text DEFAULT 'active',
	"last_seen" timestamp DEFAULT now(),
	"discovered_at" timestamp DEFAULT now(),
	"tenant_id" varchar,
	"parent_asset_id" varchar,
	"metadata" jsonb,
	"created_at" timestamp DEFAULT now(),
	"updated_at" timestamp DEFAULT now()
);
--> statement-breakpoint
CREATE TABLE "network_segments" (
	"id" varchar PRIMARY KEY DEFAULT gen_random_uuid() NOT NULL,
	"name" text NOT NULL,
	"description" text,
	"network_range" text NOT NULL,
	"vlan_id" integer,
	"segment_type" text NOT NULL,
	"security_zone" text DEFAULT 'trusted',
	"parent_segment_id" varchar,
	"tenant_id" varchar,
	"created_at" timestamp DEFAULT now(),
	"updated_at" timestamp DEFAULT now()
);
--> statement-breakpoint
CREATE TABLE "notification_channels" (
	"id" varchar PRIMARY KEY DEFAULT gen_random_uuid() NOT NULL,
	"name" text NOT NULL,
	"type" text NOT NULL,
	"config" jsonb NOT NULL,
	"is_enabled" boolean DEFAULT true,
	"tenant_id" varchar,
	"created_by" varchar,
	"created_at" timestamp DEFAULT now(),
	"updated_at" timestamp DEFAULT now()
);
--> statement-breakpoint
CREATE TABLE "offense_activities" (
	"id" varchar PRIMARY KEY DEFAULT gen_random_uuid() NOT NULL,
	"offense_id" varchar,
	"activity_type" text NOT NULL,
	"description" text NOT NULL,
	"user_id" varchar,
	"metadata" jsonb,
	"created_at" timestamp DEFAULT now()
);
--> statement-breakpoint
CREATE TABLE "offense_artifacts" (
	"id" varchar PRIMARY KEY DEFAULT gen_random_uuid() NOT NULL,
	"offense_id" varchar,
	"artifact_type" text NOT NULL,
	"value" text NOT NULL,
	"description" text,
	"source" text NOT NULL,
	"confidence" integer DEFAULT 50,
	"is_malicious" boolean DEFAULT false,
	"threat_intel_match" boolean DEFAULT false,
	"metadata" jsonb,
	"first_seen" timestamp DEFAULT now(),
	"last_seen" timestamp DEFAULT now(),
	"created_at" timestamp DEFAULT now()
);
--> statement-breakpoint
CREATE TABLE "offense_notes" (
	"id" varchar PRIMARY KEY DEFAULT gen_random_uuid() NOT NULL,
	"offense_id" varchar NOT NULL,
	"title" text NOT NULL,
	"content" text NOT NULL,
	"note_type" text DEFAULT 'general',
	"priority" text DEFAULT 'medium',
	"tags" text[],
	"is_private" boolean DEFAULT false,
	"author_id" varchar NOT NULL,
	"edited_by" varchar,
	"tenant_id" varchar,
	"ai_accessible" boolean DEFAULT true,
	"created_at" timestamp DEFAULT now(),
	"updated_at" timestamp DEFAULT now()
);
--> statement-breakpoint
CREATE TABLE "offenses" (
	"id" varchar PRIMARY KEY DEFAULT gen_random_uuid() NOT NULL,
	"title" text NOT NULL,
	"description" text NOT NULL,
	"severity" text NOT NULL,
	"status" text DEFAULT 'open',
	"category" text NOT NULL,
	"source" text NOT NULL,
	"assigned_to" varchar,
	"risk_score" integer DEFAULT 0,
	"impact_assessment" text,
	"response_actions" jsonb,
	"ioc_count" integer DEFAULT 0,
	"log_count" integer DEFAULT 0,
	"artifact_count" integer DEFAULT 0,
	"related_offenses" text[],
	"misp_tags" text[],
	"tenant_id" varchar,
	"created_by" varchar,
	"first_seen" timestamp DEFAULT now(),
	"last_updated" timestamp DEFAULT now(),
	"resolved_at" timestamp,
	"created_at" timestamp DEFAULT now()
);
--> statement-breakpoint
CREATE TABLE "onboarding_progress" (
	"id" varchar PRIMARY KEY DEFAULT gen_random_uuid() NOT NULL,
	"user_id" varchar NOT NULL,
	"tenant_id" varchar,
	"current_step" integer DEFAULT 1 NOT NULL,
	"total_steps" integer DEFAULT 8 NOT NULL,
	"completed_steps" jsonb DEFAULT '[]'::jsonb NOT NULL,
	"step_data" jsonb DEFAULT '{}'::jsonb NOT NULL,
	"is_completed" boolean DEFAULT false,
	"started_at" timestamp DEFAULT now(),
	"completed_at" timestamp,
	"last_activity_at" timestamp DEFAULT now(),
	"created_at" timestamp DEFAULT now(),
	"updated_at" timestamp DEFAULT now()
);
--> statement-breakpoint
CREATE TABLE "ori_configurations" (
	"id" varchar PRIMARY KEY DEFAULT gen_random_uuid() NOT NULL,
	"tenant_id" varchar NOT NULL,
	"api_token" text NOT NULL,
	"default_project_id" text,
	"default_region" text DEFAULT 'us-east-1',
	"monthly_cost_limit" real DEFAULT 100,
	"current_monthly_spend" real DEFAULT 0,
	"auto_shutdown_enabled" boolean DEFAULT true,
	"max_idle_minutes" integer DEFAULT 30,
	"created_at" timestamp DEFAULT now() NOT NULL,
	"updated_at" timestamp DEFAULT now() NOT NULL
);
--> statement-breakpoint
CREATE TABLE "ori_instances" (
	"id" varchar PRIMARY KEY DEFAULT gen_random_uuid() NOT NULL,
	"tenant_id" varchar NOT NULL,
	"model_id" varchar,
	"ori_instance_id" text NOT NULL,
	"instance_type" text NOT NULL,
	"gpu_count" integer DEFAULT 1,
	"region" text NOT NULL,
	"status" text NOT NULL,
	"endpoint" text,
	"hourly_rate" real NOT NULL,
	"total_cost" real DEFAULT 0,
	"started_at" timestamp DEFAULT now(),
	"last_active_at" timestamp DEFAULT now(),
	"error_message" text,
	"deployment_logs" jsonb,
	"created_at" timestamp DEFAULT now() NOT NULL,
	"updated_at" timestamp DEFAULT now() NOT NULL
);
--> statement-breakpoint
CREATE TABLE "playbook_executions" (
	"id" varchar PRIMARY KEY DEFAULT gen_random_uuid() NOT NULL,
	"playbook_id" varchar NOT NULL,
	"tenant_id" varchar NOT NULL,
	"triggered_by" varchar,
	"trigger_event" jsonb,
	"status" text NOT NULL,
	"start_time" timestamp DEFAULT now(),
	"end_time" timestamp,
	"duration" integer,
	"execution_log" jsonb,
	"actions_completed" integer DEFAULT 0,
	"actions_failed" integer DEFAULT 0,
	"error_message" text,
	"result" jsonb,
	"created_at" timestamp DEFAULT now()
);
--> statement-breakpoint
CREATE TABLE "referencesets" (
	"id" varchar PRIMARY KEY DEFAULT gen_random_uuid() NOT NULL,
	"name" text NOT NULL,
	"description" text,
	"category" text NOT NULL,
	"is_public" boolean DEFAULT false,
	"owner" text NOT NULL,
	"tags" text[] DEFAULT '{}',
	"tenant_id" varchar,
	"created_by" varchar,
	"created_at" timestamp DEFAULT now(),
	"updated_at" timestamp DEFAULT now()
);
--> statement-breakpoint
CREATE TABLE "report_templates" (
	"id" varchar PRIMARY KEY DEFAULT gen_random_uuid() NOT NULL,
	"tenant_id" varchar NOT NULL,
	"name" text NOT NULL,
	"description" text,
	"template_type" text NOT NULL,
	"sections" jsonb NOT NULL,
	"branding_config" jsonb,
	"cover_page" jsonb,
	"header_footer" jsonb,
	"data_queries" jsonb NOT NULL,
	"chart_configurations" jsonb,
	"schedule" jsonb,
	"recipients" text[],
	"format" text DEFAULT 'pdf',
	"is_shared" boolean DEFAULT false,
	"created_by" varchar,
	"last_generated" timestamp,
	"generation_count" integer DEFAULT 0,
	"created_at" timestamp DEFAULT now(),
	"updated_at" timestamp DEFAULT now()
);
--> statement-breakpoint
CREATE TABLE "reports" (
	"id" varchar PRIMARY KEY DEFAULT gen_random_uuid() NOT NULL,
	"title" text NOT NULL,
	"type" text NOT NULL,
	"date_range" text NOT NULL,
	"format" text NOT NULL,
	"generated_at" timestamp DEFAULT now(),
	"download_url" text,
	"user_id" varchar,
	"tenant_id" varchar
);
--> statement-breakpoint
CREATE TABLE "roles" (
	"id" varchar PRIMARY KEY DEFAULT gen_random_uuid() NOT NULL,
	"name" text NOT NULL,
	"display_name" text NOT NULL,
	"description" text,
	"permissions" jsonb NOT NULL,
	"is_system_role" boolean DEFAULT false,
	"tenant_id" varchar,
	"created_at" timestamp DEFAULT now(),
	"updated_at" timestamp DEFAULT now(),
	CONSTRAINT "roles_name_unique" UNIQUE("name")
);
--> statement-breakpoint
CREATE TABLE "security_logs" (
	"id" varchar PRIMARY KEY DEFAULT gen_random_uuid() NOT NULL,
	"timestamp" timestamp DEFAULT now() NOT NULL,
	"source" text NOT NULL,
	"level" text NOT NULL,
	"message" text NOT NULL,
	"source_ip" text,
	"destination_ip" text,
	"port" integer,
	"protocol" text,
	"action" text,
	"user" text,
	"category" text NOT NULL,
	"threat_score" integer,
	"iocs" text[],
	"tenant_id" varchar,
	"storage_tier" text DEFAULT 'hot',
	"object_key" text,
	"encryption_key_id" text,
	"compression_format" text DEFAULT 'zstd',
	"ai_priority_score" real,
	"is_security_relevant" boolean DEFAULT true,
	"ai_triage_model" text,
	"ai_triaged_at" timestamp,
	"source_agent_type" text,
	"source_agent_id" text,
	"ingest_batch_id" text,
	"raw_payload" jsonb,
	"normalized_payload" jsonb,
	"created_at" timestamp DEFAULT now() NOT NULL
);
--> statement-breakpoint
CREATE TABLE "sessions" (
	"sid" varchar PRIMARY KEY NOT NULL,
	"sess" jsonb NOT NULL,
	"expire" timestamp NOT NULL
);
--> statement-breakpoint
CREATE TABLE "system_metrics" (
	"id" varchar PRIMARY KEY DEFAULT gen_random_uuid() NOT NULL,
	"threats_detected" integer NOT NULL,
	"logs_processed" integer NOT NULL,
	"security_insights" integer NOT NULL,
	"critical_alerts" integer NOT NULL,
	"average_threat_score" numeric(5, 2) NOT NULL,
	"recorded_at" timestamp DEFAULT now(),
	"tenant_id" varchar
);
--> statement-breakpoint
CREATE TABLE "system_security" (
	"id" varchar PRIMARY KEY DEFAULT gen_random_uuid() NOT NULL,
	"is_locked" boolean DEFAULT false NOT NULL,
	"lockdown_enabled_at" timestamp,
	"lockdown_enabled_by" varchar,
	"allow_self_deletion" boolean DEFAULT false NOT NULL,
	"maintenance_mode" boolean DEFAULT false NOT NULL,
	"maintenance_message" text,
	"allowed_operations" jsonb DEFAULT '["health_check", "login"]',
	"emergency_unlock_code" text,
	"max_failed_unlock_attempts" integer DEFAULT 5,
	"failed_unlock_attempts" integer DEFAULT 0,
	"lockdown_until" timestamp,
	"security_audit_required" boolean DEFAULT false,
	"last_security_audit" timestamp,
	"tenant_id" varchar,
	"created_at" timestamp DEFAULT now(),
	"updated_at" timestamp DEFAULT now()
);
--> statement-breakpoint
CREATE TABLE "tenants" (
	"id" varchar PRIMARY KEY DEFAULT gen_random_uuid() NOT NULL,
	"name" text NOT NULL,
	"bindplane_agent_id" text,
	"fluentbit_agent_id" text,
	"contact_email" text NOT NULL,
	"alert_threshold" text DEFAULT 'high' NOT NULL,
	"email_enabled" boolean DEFAULT true,
	"auto_offense_threshold" real DEFAULT 8 NOT NULL,
	"created_at" timestamp DEFAULT now(),
	CONSTRAINT "tenants_bindplane_agent_id_unique" UNIQUE("bindplane_agent_id"),
	CONSTRAINT "tenants_fluentbit_agent_id_unique" UNIQUE("fluentbit_agent_id")
);
--> statement-breakpoint
CREATE TABLE "uploaded_files" (
	"id" varchar PRIMARY KEY DEFAULT gen_random_uuid() NOT NULL,
	"filename" text NOT NULL,
	"file_type" text NOT NULL,
	"file_size" integer NOT NULL,
	"uploaded_at" timestamp DEFAULT now(),
	"status" text DEFAULT 'pending' NOT NULL,
	"user_id" varchar,
	"tenant_id" varchar,
	"bindplane_agent_id" text,
	"fluentbit_agent_id" text
);
--> statement-breakpoint
CREATE TABLE "users" (
	"id" varchar PRIMARY KEY DEFAULT gen_random_uuid() NOT NULL,
	"email" varchar,
	"first_name" varchar,
	"last_name" varchar,
	"profile_image_url" varchar,
	"tenant_id" varchar,
	"role_id" varchar,
	"mfa_enabled" boolean DEFAULT false,
	"mfa_secret" text,
	"backup_codes" text[],
	"last_login_at" timestamp,
	"login_attempts" integer DEFAULT 0,
	"locked_until" timestamp,
	"created_at" timestamp DEFAULT now(),
	"updated_at" timestamp DEFAULT now(),
	CONSTRAINT "users_email_unique" UNIQUE("email")
);
--> statement-breakpoint
CREATE TABLE "webhook_logs" (
	"id" varchar PRIMARY KEY DEFAULT gen_random_uuid() NOT NULL,
	"webhook_id" varchar NOT NULL,
	"tenant_id" varchar NOT NULL,
	"event" text NOT NULL,
	"payload" jsonb,
	"request" jsonb,
	"response" jsonb,
	"status_code" integer,
	"success" boolean NOT NULL,
	"error_message" text,
	"duration" integer,
	"retry_count" integer DEFAULT 0,
	"created_at" timestamp DEFAULT now()
);
--> statement-breakpoint
ALTER TABLE "agent_activity" ADD CONSTRAINT "agent_activity_agent_id_agents_id_fk" FOREIGN KEY ("agent_id") REFERENCES "public"."agents"("id") ON DELETE no action ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "agents" ADD CONSTRAINT "agents_tenant_id_tenants_id_fk" FOREIGN KEY ("tenant_id") REFERENCES "public"."tenants"("id") ON DELETE no action ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "agents" ADD CONSTRAINT "agents_created_by_users_id_fk" FOREIGN KEY ("created_by") REFERENCES "public"."users"("id") ON DELETE no action ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "agents" ADD CONSTRAINT "agents_revoked_by_users_id_fk" FOREIGN KEY ("revoked_by") REFERENCES "public"."users"("id") ON DELETE no action ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "ai_dashboard_requests" ADD CONSTRAINT "ai_dashboard_requests_tenant_id_tenants_id_fk" FOREIGN KEY ("tenant_id") REFERENCES "public"."tenants"("id") ON DELETE cascade ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "ai_dashboard_requests" ADD CONSTRAINT "ai_dashboard_requests_user_id_users_id_fk" FOREIGN KEY ("user_id") REFERENCES "public"."users"("id") ON DELETE cascade ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "ai_dashboard_requests" ADD CONSTRAINT "ai_dashboard_requests_dashboard_id_custom_dashboards_id_fk" FOREIGN KEY ("dashboard_id") REFERENCES "public"."custom_dashboards"("id") ON DELETE set null ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "ai_insights" ADD CONSTRAINT "ai_insights_file_id_uploaded_files_id_fk" FOREIGN KEY ("file_id") REFERENCES "public"."uploaded_files"("id") ON DELETE no action ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "ai_insights" ADD CONSTRAINT "ai_insights_tenant_id_tenants_id_fk" FOREIGN KEY ("tenant_id") REFERENCES "public"."tenants"("id") ON DELETE no action ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "ai_log_triage_configs" ADD CONSTRAINT "ai_log_triage_configs_tenant_id_tenants_id_fk" FOREIGN KEY ("tenant_id") REFERENCES "public"."tenants"("id") ON DELETE cascade ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "ai_log_triage_configs" ADD CONSTRAINT "ai_log_triage_configs_triage_model_id_ai_models_id_fk" FOREIGN KEY ("triage_model_id") REFERENCES "public"."ai_models"("id") ON DELETE no action ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "ai_model_status" ADD CONSTRAINT "ai_model_status_model_id_ai_models_id_fk" FOREIGN KEY ("model_id") REFERENCES "public"."ai_models"("id") ON DELETE cascade ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "ai_models" ADD CONSTRAINT "ai_models_tenant_id_tenants_id_fk" FOREIGN KEY ("tenant_id") REFERENCES "public"."tenants"("id") ON DELETE cascade ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "ai_query_cache" ADD CONSTRAINT "ai_query_cache_tenant_id_tenants_id_fk" FOREIGN KEY ("tenant_id") REFERENCES "public"."tenants"("id") ON DELETE no action ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "ai_query_cache" ADD CONSTRAINT "ai_query_cache_user_id_users_id_fk" FOREIGN KEY ("user_id") REFERENCES "public"."users"("id") ON DELETE no action ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "alert_rule_channels" ADD CONSTRAINT "alert_rule_channels_rule_id_alert_rules_id_fk" FOREIGN KEY ("rule_id") REFERENCES "public"."alert_rules"("id") ON DELETE cascade ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "alert_rule_channels" ADD CONSTRAINT "alert_rule_channels_channel_id_notification_channels_id_fk" FOREIGN KEY ("channel_id") REFERENCES "public"."notification_channels"("id") ON DELETE cascade ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "alert_rules" ADD CONSTRAINT "alert_rules_tenant_id_tenants_id_fk" FOREIGN KEY ("tenant_id") REFERENCES "public"."tenants"("id") ON DELETE cascade ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "alert_rules" ADD CONSTRAINT "alert_rules_created_by_users_id_fk" FOREIGN KEY ("created_by") REFERENCES "public"."users"("id") ON DELETE no action ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "asset_segment_mapping" ADD CONSTRAINT "asset_segment_mapping_asset_id_network_assets_id_fk" FOREIGN KEY ("asset_id") REFERENCES "public"."network_assets"("id") ON DELETE cascade ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "asset_segment_mapping" ADD CONSTRAINT "asset_segment_mapping_segment_id_network_segments_id_fk" FOREIGN KEY ("segment_id") REFERENCES "public"."network_segments"("id") ON DELETE cascade ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "automation_playbooks" ADD CONSTRAINT "automation_playbooks_tenant_id_tenants_id_fk" FOREIGN KEY ("tenant_id") REFERENCES "public"."tenants"("id") ON DELETE cascade ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "automation_playbooks" ADD CONSTRAINT "automation_playbooks_created_by_users_id_fk" FOREIGN KEY ("created_by") REFERENCES "public"."users"("id") ON DELETE no action ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "branding_configurations" ADD CONSTRAINT "branding_configurations_tenant_id_tenants_id_fk" FOREIGN KEY ("tenant_id") REFERENCES "public"."tenants"("id") ON DELETE cascade ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "case_processing_metrics" ADD CONSTRAINT "case_processing_metrics_tenant_id_tenants_id_fk" FOREIGN KEY ("tenant_id") REFERENCES "public"."tenants"("id") ON DELETE no action ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "custom_dashboards" ADD CONSTRAINT "custom_dashboards_created_by_users_id_fk" FOREIGN KEY ("created_by") REFERENCES "public"."users"("id") ON DELETE no action ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "custom_dashboards" ADD CONSTRAINT "custom_dashboards_tenant_id_tenants_id_fk" FOREIGN KEY ("tenant_id") REFERENCES "public"."tenants"("id") ON DELETE no action ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "custom_themes" ADD CONSTRAINT "custom_themes_tenant_id_tenants_id_fk" FOREIGN KEY ("tenant_id") REFERENCES "public"."tenants"("id") ON DELETE cascade ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "custom_themes" ADD CONSTRAINT "custom_themes_created_by_users_id_fk" FOREIGN KEY ("created_by") REFERENCES "public"."users"("id") ON DELETE no action ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "dashboard_shared_access" ADD CONSTRAINT "dashboard_shared_access_dashboard_id_custom_dashboards_id_fk" FOREIGN KEY ("dashboard_id") REFERENCES "public"."custom_dashboards"("id") ON DELETE cascade ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "dashboard_shared_access" ADD CONSTRAINT "dashboard_shared_access_user_id_users_id_fk" FOREIGN KEY ("user_id") REFERENCES "public"."users"("id") ON DELETE cascade ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "dashboard_shared_access" ADD CONSTRAINT "dashboard_shared_access_granted_by_users_id_fk" FOREIGN KEY ("granted_by") REFERENCES "public"."users"("id") ON DELETE no action ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "dashboard_widgets" ADD CONSTRAINT "dashboard_widgets_dashboard_id_custom_dashboards_id_fk" FOREIGN KEY ("dashboard_id") REFERENCES "public"."custom_dashboards"("id") ON DELETE cascade ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "data_source_connections" ADD CONSTRAINT "data_source_connections_source_id_data_sources_id_fk" FOREIGN KEY ("source_id") REFERENCES "public"."data_sources"("id") ON DELETE no action ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "data_source_connections" ADD CONSTRAINT "data_source_connections_target_id_data_sources_id_fk" FOREIGN KEY ("target_id") REFERENCES "public"."data_sources"("id") ON DELETE no action ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "data_source_connections" ADD CONSTRAINT "data_source_connections_tenant_id_tenants_id_fk" FOREIGN KEY ("tenant_id") REFERENCES "public"."tenants"("id") ON DELETE no action ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "data_sources" ADD CONSTRAINT "data_sources_tenant_id_tenants_id_fk" FOREIGN KEY ("tenant_id") REFERENCES "public"."tenants"("id") ON DELETE no action ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "detection_rules" ADD CONSTRAINT "detection_rules_tenant_id_tenants_id_fk" FOREIGN KEY ("tenant_id") REFERENCES "public"."tenants"("id") ON DELETE cascade ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "detection_rules" ADD CONSTRAINT "detection_rules_created_by_users_id_fk" FOREIGN KEY ("created_by") REFERENCES "public"."users"("id") ON DELETE no action ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "inference_jobs" ADD CONSTRAINT "inference_jobs_model_id_ai_models_id_fk" FOREIGN KEY ("model_id") REFERENCES "public"."ai_models"("id") ON DELETE cascade ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "inference_jobs" ADD CONSTRAINT "inference_jobs_tenant_id_tenants_id_fk" FOREIGN KEY ("tenant_id") REFERENCES "public"."tenants"("id") ON DELETE cascade ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "inference_jobs" ADD CONSTRAINT "inference_jobs_created_by_users_id_fk" FOREIGN KEY ("created_by") REFERENCES "public"."users"("id") ON DELETE no action ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "integration_webhooks" ADD CONSTRAINT "integration_webhooks_tenant_id_tenants_id_fk" FOREIGN KEY ("tenant_id") REFERENCES "public"."tenants"("id") ON DELETE cascade ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "integration_webhooks" ADD CONSTRAINT "integration_webhooks_created_by_users_id_fk" FOREIGN KEY ("created_by") REFERENCES "public"."users"("id") ON DELETE no action ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "ioc_entries" ADD CONSTRAINT "ioc_entries_tenant_id_tenants_id_fk" FOREIGN KEY ("tenant_id") REFERENCES "public"."tenants"("id") ON DELETE cascade ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "ioc_entries" ADD CONSTRAINT "ioc_entries_created_by_users_id_fk" FOREIGN KEY ("created_by") REFERENCES "public"."users"("id") ON DELETE no action ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "ioc_referenceset_mapping" ADD CONSTRAINT "ioc_referenceset_mapping_ioc_id_ioc_entries_id_fk" FOREIGN KEY ("ioc_id") REFERENCES "public"."ioc_entries"("id") ON DELETE cascade ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "ioc_referenceset_mapping" ADD CONSTRAINT "ioc_referenceset_mapping_reference_set_id_referencesets_id_fk" FOREIGN KEY ("reference_set_id") REFERENCES "public"."referencesets"("id") ON DELETE cascade ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "log_agent_configs" ADD CONSTRAINT "log_agent_configs_tenant_id_tenants_id_fk" FOREIGN KEY ("tenant_id") REFERENCES "public"."tenants"("id") ON DELETE cascade ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "log_encryption_keys" ADD CONSTRAINT "log_encryption_keys_tenant_id_tenants_id_fk" FOREIGN KEY ("tenant_id") REFERENCES "public"."tenants"("id") ON DELETE cascade ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "log_object_references" ADD CONSTRAINT "log_object_references_tenant_id_tenants_id_fk" FOREIGN KEY ("tenant_id") REFERENCES "public"."tenants"("id") ON DELETE cascade ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "log_offense_mapping" ADD CONSTRAINT "log_offense_mapping_log_id_security_logs_id_fk" FOREIGN KEY ("log_id") REFERENCES "public"."security_logs"("id") ON DELETE cascade ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "log_offense_mapping" ADD CONSTRAINT "log_offense_mapping_offense_id_offenses_id_fk" FOREIGN KEY ("offense_id") REFERENCES "public"."offenses"("id") ON DELETE cascade ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "log_storage_configs" ADD CONSTRAINT "log_storage_configs_tenant_id_tenants_id_fk" FOREIGN KEY ("tenant_id") REFERENCES "public"."tenants"("id") ON DELETE cascade ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "misp_configurations" ADD CONSTRAINT "misp_configurations_tenant_id_tenants_id_fk" FOREIGN KEY ("tenant_id") REFERENCES "public"."tenants"("id") ON DELETE cascade ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "misp_configurations" ADD CONSTRAINT "misp_configurations_created_by_users_id_fk" FOREIGN KEY ("created_by") REFERENCES "public"."users"("id") ON DELETE no action ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "mobile_devices" ADD CONSTRAINT "mobile_devices_user_id_users_id_fk" FOREIGN KEY ("user_id") REFERENCES "public"."users"("id") ON DELETE cascade ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "model_artifacts" ADD CONSTRAINT "model_artifacts_model_id_ai_models_id_fk" FOREIGN KEY ("model_id") REFERENCES "public"."ai_models"("id") ON DELETE cascade ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "model_artifacts" ADD CONSTRAINT "model_artifacts_tenant_id_tenants_id_fk" FOREIGN KEY ("tenant_id") REFERENCES "public"."tenants"("id") ON DELETE cascade ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "model_artifacts" ADD CONSTRAINT "model_artifacts_uploaded_by_users_id_fk" FOREIGN KEY ("uploaded_by") REFERENCES "public"."users"("id") ON DELETE no action ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "model_configurations" ADD CONSTRAINT "model_configurations_model_id_ai_models_id_fk" FOREIGN KEY ("model_id") REFERENCES "public"."ai_models"("id") ON DELETE cascade ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "model_configurations" ADD CONSTRAINT "model_configurations_tenant_id_tenants_id_fk" FOREIGN KEY ("tenant_id") REFERENCES "public"."tenants"("id") ON DELETE cascade ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "network_assets" ADD CONSTRAINT "network_assets_tenant_id_tenants_id_fk" FOREIGN KEY ("tenant_id") REFERENCES "public"."tenants"("id") ON DELETE cascade ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "network_assets" ADD CONSTRAINT "network_assets_parent_asset_id_network_assets_id_fk" FOREIGN KEY ("parent_asset_id") REFERENCES "public"."network_assets"("id") ON DELETE no action ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "network_segments" ADD CONSTRAINT "network_segments_parent_segment_id_network_segments_id_fk" FOREIGN KEY ("parent_segment_id") REFERENCES "public"."network_segments"("id") ON DELETE no action ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "network_segments" ADD CONSTRAINT "network_segments_tenant_id_tenants_id_fk" FOREIGN KEY ("tenant_id") REFERENCES "public"."tenants"("id") ON DELETE cascade ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "notification_channels" ADD CONSTRAINT "notification_channels_tenant_id_tenants_id_fk" FOREIGN KEY ("tenant_id") REFERENCES "public"."tenants"("id") ON DELETE cascade ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "notification_channels" ADD CONSTRAINT "notification_channels_created_by_users_id_fk" FOREIGN KEY ("created_by") REFERENCES "public"."users"("id") ON DELETE no action ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "offense_activities" ADD CONSTRAINT "offense_activities_offense_id_offenses_id_fk" FOREIGN KEY ("offense_id") REFERENCES "public"."offenses"("id") ON DELETE cascade ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "offense_activities" ADD CONSTRAINT "offense_activities_user_id_users_id_fk" FOREIGN KEY ("user_id") REFERENCES "public"."users"("id") ON DELETE no action ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "offense_artifacts" ADD CONSTRAINT "offense_artifacts_offense_id_offenses_id_fk" FOREIGN KEY ("offense_id") REFERENCES "public"."offenses"("id") ON DELETE cascade ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "offense_notes" ADD CONSTRAINT "offense_notes_offense_id_offenses_id_fk" FOREIGN KEY ("offense_id") REFERENCES "public"."offenses"("id") ON DELETE cascade ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "offense_notes" ADD CONSTRAINT "offense_notes_author_id_users_id_fk" FOREIGN KEY ("author_id") REFERENCES "public"."users"("id") ON DELETE no action ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "offense_notes" ADD CONSTRAINT "offense_notes_edited_by_users_id_fk" FOREIGN KEY ("edited_by") REFERENCES "public"."users"("id") ON DELETE no action ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "offense_notes" ADD CONSTRAINT "offense_notes_tenant_id_tenants_id_fk" FOREIGN KEY ("tenant_id") REFERENCES "public"."tenants"("id") ON DELETE cascade ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "offenses" ADD CONSTRAINT "offenses_assigned_to_users_id_fk" FOREIGN KEY ("assigned_to") REFERENCES "public"."users"("id") ON DELETE no action ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "offenses" ADD CONSTRAINT "offenses_tenant_id_tenants_id_fk" FOREIGN KEY ("tenant_id") REFERENCES "public"."tenants"("id") ON DELETE cascade ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "offenses" ADD CONSTRAINT "offenses_created_by_users_id_fk" FOREIGN KEY ("created_by") REFERENCES "public"."users"("id") ON DELETE no action ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "onboarding_progress" ADD CONSTRAINT "onboarding_progress_user_id_users_id_fk" FOREIGN KEY ("user_id") REFERENCES "public"."users"("id") ON DELETE cascade ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "onboarding_progress" ADD CONSTRAINT "onboarding_progress_tenant_id_tenants_id_fk" FOREIGN KEY ("tenant_id") REFERENCES "public"."tenants"("id") ON DELETE cascade ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "ori_configurations" ADD CONSTRAINT "ori_configurations_tenant_id_tenants_id_fk" FOREIGN KEY ("tenant_id") REFERENCES "public"."tenants"("id") ON DELETE cascade ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "ori_instances" ADD CONSTRAINT "ori_instances_tenant_id_tenants_id_fk" FOREIGN KEY ("tenant_id") REFERENCES "public"."tenants"("id") ON DELETE cascade ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "ori_instances" ADD CONSTRAINT "ori_instances_model_id_ai_models_id_fk" FOREIGN KEY ("model_id") REFERENCES "public"."ai_models"("id") ON DELETE cascade ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "playbook_executions" ADD CONSTRAINT "playbook_executions_playbook_id_automation_playbooks_id_fk" FOREIGN KEY ("playbook_id") REFERENCES "public"."automation_playbooks"("id") ON DELETE cascade ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "playbook_executions" ADD CONSTRAINT "playbook_executions_tenant_id_tenants_id_fk" FOREIGN KEY ("tenant_id") REFERENCES "public"."tenants"("id") ON DELETE cascade ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "playbook_executions" ADD CONSTRAINT "playbook_executions_triggered_by_users_id_fk" FOREIGN KEY ("triggered_by") REFERENCES "public"."users"("id") ON DELETE no action ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "referencesets" ADD CONSTRAINT "referencesets_tenant_id_tenants_id_fk" FOREIGN KEY ("tenant_id") REFERENCES "public"."tenants"("id") ON DELETE cascade ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "referencesets" ADD CONSTRAINT "referencesets_created_by_users_id_fk" FOREIGN KEY ("created_by") REFERENCES "public"."users"("id") ON DELETE no action ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "report_templates" ADD CONSTRAINT "report_templates_tenant_id_tenants_id_fk" FOREIGN KEY ("tenant_id") REFERENCES "public"."tenants"("id") ON DELETE cascade ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "report_templates" ADD CONSTRAINT "report_templates_created_by_users_id_fk" FOREIGN KEY ("created_by") REFERENCES "public"."users"("id") ON DELETE no action ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "reports" ADD CONSTRAINT "reports_user_id_users_id_fk" FOREIGN KEY ("user_id") REFERENCES "public"."users"("id") ON DELETE no action ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "reports" ADD CONSTRAINT "reports_tenant_id_tenants_id_fk" FOREIGN KEY ("tenant_id") REFERENCES "public"."tenants"("id") ON DELETE no action ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "roles" ADD CONSTRAINT "roles_tenant_id_tenants_id_fk" FOREIGN KEY ("tenant_id") REFERENCES "public"."tenants"("id") ON DELETE no action ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "security_logs" ADD CONSTRAINT "security_logs_tenant_id_tenants_id_fk" FOREIGN KEY ("tenant_id") REFERENCES "public"."tenants"("id") ON DELETE cascade ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "system_metrics" ADD CONSTRAINT "system_metrics_tenant_id_tenants_id_fk" FOREIGN KEY ("tenant_id") REFERENCES "public"."tenants"("id") ON DELETE no action ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "system_security" ADD CONSTRAINT "system_security_lockdown_enabled_by_users_id_fk" FOREIGN KEY ("lockdown_enabled_by") REFERENCES "public"."users"("id") ON DELETE no action ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "system_security" ADD CONSTRAINT "system_security_tenant_id_tenants_id_fk" FOREIGN KEY ("tenant_id") REFERENCES "public"."tenants"("id") ON DELETE no action ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "uploaded_files" ADD CONSTRAINT "uploaded_files_user_id_users_id_fk" FOREIGN KEY ("user_id") REFERENCES "public"."users"("id") ON DELETE no action ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "uploaded_files" ADD CONSTRAINT "uploaded_files_tenant_id_tenants_id_fk" FOREIGN KEY ("tenant_id") REFERENCES "public"."tenants"("id") ON DELETE no action ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "users" ADD CONSTRAINT "users_tenant_id_tenants_id_fk" FOREIGN KEY ("tenant_id") REFERENCES "public"."tenants"("id") ON DELETE no action ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "users" ADD CONSTRAINT "users_role_id_roles_id_fk" FOREIGN KEY ("role_id") REFERENCES "public"."roles"("id") ON DELETE no action ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "webhook_logs" ADD CONSTRAINT "webhook_logs_webhook_id_integration_webhooks_id_fk" FOREIGN KEY ("webhook_id") REFERENCES "public"."integration_webhooks"("id") ON DELETE cascade ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "webhook_logs" ADD CONSTRAINT "webhook_logs_tenant_id_tenants_id_fk" FOREIGN KEY ("tenant_id") REFERENCES "public"."tenants"("id") ON DELETE cascade ON UPDATE no action;--> statement-breakpoint
CREATE INDEX "idx_log_objects_tenant_date" ON "log_object_references" USING btree ("tenant_id","partition_date");--> statement-breakpoint
CREATE INDEX "idx_log_objects_tier" ON "log_object_references" USING btree ("storage_tier");--> statement-breakpoint
CREATE INDEX "idx_security_logs_tenant_timestamp" ON "security_logs" USING btree ("tenant_id","timestamp");--> statement-breakpoint
CREATE INDEX "idx_security_logs_storage_tier" ON "security_logs" USING btree ("storage_tier");--> statement-breakpoint
CREATE INDEX "idx_security_logs_priority" ON "security_logs" USING btree ("ai_priority_score");--> statement-breakpoint
CREATE INDEX "IDX_session_expire" ON "sessions" USING btree ("expire");