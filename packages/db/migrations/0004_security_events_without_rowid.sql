PRAGMA foreign_keys=OFF;--> statement-breakpoint
CREATE TABLE `__new_security_events` (
	`id` text NOT NULL,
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
	`raw` text,
	PRIMARY KEY(`org_id`, `site_id`, `ts`, `id`)
) WITHOUT ROWID;
--> statement-breakpoint
INSERT INTO `__new_security_events`("id", "org_id", "site_id", "ts", "source", "type", "severity", "ip", "country", "asn", "asn_org", "user_agent", "method", "path", "query_redacted", "status", "identifier_hash", "identifier_hint", "rule_ids", "incident_id", "raw") SELECT "id", "org_id", "site_id", "ts", "source", "type", "severity", "ip", "country", "asn", "asn_org", "user_agent", "method", "path", "query_redacted", "status", "identifier_hash", "identifier_hint", "rule_ids", "incident_id", "raw" FROM `security_events`;--> statement-breakpoint
DROP TABLE `security_events`;--> statement-breakpoint
ALTER TABLE `__new_security_events` RENAME TO `security_events`;--> statement-breakpoint
PRAGMA foreign_keys=ON;--> statement-breakpoint
ALTER TABLE `incidents` ADD `snapshot` text DEFAULT '{}' NOT NULL;