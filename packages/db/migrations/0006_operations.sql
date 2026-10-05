CREATE TABLE `uptime_changes` (
	`id` text PRIMARY KEY NOT NULL,
	`org_id` text NOT NULL,
	`site_id` text NOT NULL,
	`ts` integer NOT NULL,
	`status` text NOT NULL,
	`latency_ms` integer,
	`reason` text
);
--> statement-breakpoint
CREATE INDEX `uptime_changes_scope_ts` ON `uptime_changes` (`org_id`,`site_id`,`ts`);--> statement-breakpoint
ALTER TABLE `organizations` ADD `weekly_report` integer DEFAULT true NOT NULL;--> statement-breakpoint
ALTER TABLE `organizations` ADD `deleted_at` integer;--> statement-breakpoint
ALTER TABLE `sites` ADD `scan_requested_at` integer;