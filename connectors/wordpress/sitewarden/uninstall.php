<?php
/**
 * Leaves nothing behind when the plugin is deleted.
 *
 * @package SiteWarden
 */

defined( 'WP_UNINSTALL_PLUGIN' ) || exit;

define( 'SITEWARDEN_LOADED', true );
require_once __DIR__ . '/includes/class-sitewarden-queue.php';

/**
 * Removes this site's options and table.
 */
function sitewarden_uninstall() {
	foreach ( array( 'code', 'status', 'lists', 'admins', 'block', 'db' ) as $sitewarden_name ) {
		delete_option( 'sitewarden_' . $sitewarden_name );
	}
	SiteWarden_Queue::uninstall();
}

if ( is_multisite() ) {
	foreach ( get_sites(
		array(
			'fields' => 'ids',
			'number' => 0,
		)
	) as $sitewarden_site ) {
		switch_to_blog( $sitewarden_site );
		sitewarden_uninstall();
		restore_current_blog();
	}
} else {
	sitewarden_uninstall();
}
