CREATE TABLE `invitations` (
	`id` text PRIMARY KEY NOT NULL,
	`org_id` text NOT NULL,
	`email` text NOT NULL,
	`role` text NOT NULL,
	`token_hash` text NOT NULL,
	`invited_by` text NOT NULL,
	`expires_at` integer NOT NULL,
	`accepted_at` integer,
	`created_at` integer DEFAULT (unixepoch('subsec') * 1000) NOT NULL
);
--> statement-breakpoint
CREATE INDEX `invitations_org` ON `invitations` (`org_id`);--> statement-breakpoint
CREATE UNIQUE INDEX `invitations_token` ON `invitations` (`token_hash`);--> statement-breakpoint
ALTER TABLE `notification_channels` ADD `name` text DEFAULT '' NOT NULL;--> statement-breakpoint
ALTER TABLE `notification_channels` ADD `min_severity` text DEFAULT 'high' NOT NULL;--> statement-breakpoint
ALTER TABLE `notification_channels` ADD `digest` integer DEFAULT true NOT NULL;--> statement-breakpoint
ALTER TABLE `notification_channels` ADD `quiet_start` integer;--> statement-breakpoint
ALTER TABLE `notification_channels` ADD `quiet_end` integer;--> statement-breakpoint
ALTER TABLE `notification_channels` ADD `timezone` text DEFAULT 'UTC' NOT NULL;--> statement-breakpoint
ALTER TABLE `notification_channels` ADD `enabled` integer DEFAULT true NOT NULL;--> statement-breakpoint
ALTER TABLE `notification_channels` ADD `verify_code_hash` text;--> statement-breakpoint
ALTER TABLE `notification_channels` ADD `verify_expires_at` integer;