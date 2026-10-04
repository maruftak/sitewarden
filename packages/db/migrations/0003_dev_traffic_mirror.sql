CREATE TABLE `dev_traffic` (
	`id` integer PRIMARY KEY AUTOINCREMENT NOT NULL,
	`site_id` text NOT NULL,
	`ts` integer NOT NULL,
	`source` text DEFAULT '' NOT NULL,
	`kind` text DEFAULT '' NOT NULL,
	`path` text DEFAULT '' NOT NULL,
	`country` text DEFAULT '' NOT NULL,
	`asn` text DEFAULT '' NOT NULL,
	`bot` text DEFAULT '' NOT NULL,
	`device` text DEFAULT '' NOT NULL,
	`status_class` text DEFAULT '' NOT NULL,
	`visitor` text DEFAULT '' NOT NULL,
	`referrer` text DEFAULT '' NOT NULL,
	`method` text DEFAULT '' NOT NULL,
	`bot_name` text DEFAULT '' NOT NULL,
	`rules` text DEFAULT '' NOT NULL,
	`count` real DEFAULT 1 NOT NULL,
	`duration_ms` real DEFAULT 0 NOT NULL,
	`bytes` real DEFAULT 0 NOT NULL,
	`status` integer DEFAULT 0 NOT NULL
);
--> statement-breakpoint
CREATE INDEX `dev_traffic_site_ts` ON `dev_traffic` (`site_id`,`ts`);