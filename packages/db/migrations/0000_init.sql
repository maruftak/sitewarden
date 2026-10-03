CREATE TABLE `audit_log` (
	`id` text PRIMARY KEY NOT NULL,
	`org_id` text NOT NULL,
	`actor_id` text NOT NULL,
	`action` text NOT NULL,
	`target` text,
	`ip` text,
	`ts` integer NOT NULL
);
--> statement-breakpoint
CREATE INDEX `audit_log_org_ts` ON `audit_log` (`org_id`,`ts`);--> statement-breakpoint
CREATE TABLE `incidents` (
	`id` text PRIMARY KEY NOT NULL,
	`org_id` text NOT NULL,
	`site_id` text NOT NULL,
	`status` text DEFAULT 'open' NOT NULL,
	`severity` text NOT NULL,
	`risk_score` integer NOT NULL,
	`title` text NOT NULL,
	`attacker_key` text NOT NULL,
	`first_seen` integer NOT NULL,
	`last_seen` integer NOT NULL,
	`event_count` integer DEFAULT 0 NOT NULL,
	`techniques` text DEFAULT '[]' NOT NULL,
	`summary_simple` text NOT NULL,
	`summary_expert` text NOT NULL,
	`ai_summary` text,
	`actions` text DEFAULT '[]' NOT NULL
);
--> statement-breakpoint
CREATE INDEX `incidents_scope_last_seen` ON `incidents` (`org_id`,`site_id`,`last_seen`);--> statement-breakpoint
CREATE TABLE `ip_reputation` (
	`ip_or_cidr` text PRIMARY KEY NOT NULL,
	`score` integer NOT NULL,
	`categories` text DEFAULT '[]' NOT NULL,
	`last_seen` integer NOT NULL,
	`seen_on_sites_count` integer DEFAULT 0 NOT NULL
);
--> statement-breakpoint
CREATE TABLE `lists` (
	`id` text PRIMARY KEY NOT NULL,
	`org_id` text NOT NULL,
	`site_id` text NOT NULL,
	`kind` text NOT NULL,
	`match` text NOT NULL,
	`value` text NOT NULL,
	`reason` text,
	`expires_at` integer,
	`created_at` integer DEFAULT (unixepoch('subsec') * 1000) NOT NULL
);
--> statement-breakpoint
CREATE INDEX `lists_scope` ON `lists` (`org_id`,`site_id`,`kind`);--> statement-breakpoint
CREATE TABLE `memberships` (
	`org_id` text NOT NULL,
	`user_id` text NOT NULL,
	`role` text NOT NULL,
	`created_at` integer DEFAULT (unixepoch('subsec') * 1000) NOT NULL,
	PRIMARY KEY(`org_id`, `user_id`)
);
--> statement-breakpoint
CREATE INDEX `memberships_user` ON `memberships` (`user_id`);--> statement-breakpoint
CREATE TABLE `notification_channels` (
	`id` text PRIMARY KEY NOT NULL,
	`org_id` text NOT NULL,
	`type` text NOT NULL,
	`config_encrypted` text NOT NULL,
	`verified_at` integer,
	`created_at` integer DEFAULT (unixepoch('subsec') * 1000) NOT NULL
);
--> statement-breakpoint
CREATE INDEX `notification_channels_org` ON `notification_channels` (`org_id`);--> statement-breakpoint
CREATE TABLE `notifications` (
	`id` text PRIMARY KEY NOT NULL,
	`org_id` text NOT NULL,
	`incident_id` text NOT NULL,
	`channel_id` text NOT NULL,
	`sent_at` integer NOT NULL,
	`status` text NOT NULL
);
--> statement-breakpoint
CREATE INDEX `notifications_org_incident` ON `notifications` (`org_id`,`incident_id`);--> statement-breakpoint
CREATE TABLE `organizations` (
	`id` text PRIMARY KEY NOT NULL,
	`name` text NOT NULL,
	`plan` text DEFAULT 'free' NOT NULL,
	`created_at` integer DEFAULT (unixepoch('subsec') * 1000) NOT NULL
);
--> statement-breakpoint
CREATE TABLE `rollups_hourly` (
	`org_id` text NOT NULL,
	`site_id` text NOT NULL,
	`hour` integer NOT NULL,
	`pageviews` integer DEFAULT 0 NOT NULL,
	`visitors` integer DEFAULT 0 NOT NULL,
	`bot_requests` integer DEFAULT 0 NOT NULL,
	`attack_events` integer DEFAULT 0 NOT NULL,
	`top_countries` text DEFAULT '[]' NOT NULL,
	`top_paths` text DEFAULT '[]' NOT NULL,
	PRIMARY KEY(`org_id`, `site_id`, `hour`)
);
--> statement-breakpoint
CREATE TABLE `rule_overrides` (
	`org_id` text NOT NULL,
	`site_id` text NOT NULL,
	`rule_id` text NOT NULL,
	`enabled` integer DEFAULT true NOT NULL,
	`params` text DEFAULT '{}' NOT NULL,
	PRIMARY KEY(`org_id`, `site_id`, `rule_id`)
);
--> statement-breakpoint
CREATE TABLE `scan_results` (
	`id` text PRIMARY KEY NOT NULL,
	`org_id` text NOT NULL,
	`site_id` text NOT NULL,
	`ts` integer NOT NULL,
	`kind` text NOT NULL,
	`score` integer NOT NULL,
	`findings` text DEFAULT '[]' NOT NULL
);
--> statement-breakpoint
CREATE INDEX `scan_results_scope_ts` ON `scan_results` (`org_id`,`site_id`,`ts`);--> statement-breakpoint
CREATE TABLE `security_events` (
	`id` text PRIMARY KEY NOT NULL,
	`org_id` text NOT NULL,
	`site_id` text NOT NULL,
	`ts` integer NOT NULL,
	`source` text NOT NULL,
	`type` text NOT NULL,
	`severity` text NOT NULL,
	`ip` text,
	`country` text,
	`asn` integer,
	`asn_org` text,
	`user_agent` text,
	`method` text,
	`path` text,
	`query_redacted` text,
	`status` integer,
	`identifier_hash` text,
	`identifier_hint` text,
	`rule_ids` text DEFAULT '[]' NOT NULL,
	`incident_id` text,
	`raw` text
);
--> statement-breakpoint
CREATE INDEX `security_events_scope_ts` ON `security_events` (`org_id`,`site_id`,`ts`);--> statement-breakpoint
CREATE TABLE `sites` (
	`id` text PRIMARY KEY NOT NULL,
	`org_id` text NOT NULL,
	`domain_ascii` text NOT NULL,
	`domain_display` text NOT NULL,
	`public_key` text NOT NULL,
	`secret_key_hash` text NOT NULL,
	`verify_token` text NOT NULL,
	`verified_at` integer,
	`methods` text DEFAULT '[]' NOT NULL,
	`timezone` text DEFAULT 'UTC' NOT NULL,
	`settings` text DEFAULT '{}' NOT NULL,
	`created_at` integer DEFAULT (unixepoch('subsec') * 1000) NOT NULL
);
--> statement-breakpoint
CREATE UNIQUE INDEX `sites_org_domain` ON `sites` (`org_id`,`domain_ascii`);--> statement-breakpoint
CREATE UNIQUE INDEX `sites_public_key` ON `sites` (`public_key`);--> statement-breakpoint
CREATE TABLE `uptime_state` (
	`org_id` text NOT NULL,
	`site_id` text NOT NULL,
	`status` text NOT NULL,
	`since` integer NOT NULL,
	`last_latency_ms` integer,
	`tls_expires_at` integer,
	PRIMARY KEY(`org_id`, `site_id`)
);
