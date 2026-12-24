<?php
/**
 * Must-use plugin for the integration test only: lets the test skip waiting
 * and look inside. It answers nobody but this computer, and is never shipped.
 *
 * @package SiteWarden
 */

add_action(
	'init',
	static function () {
		$do = isset( $_GET['sitewarden_test'] ) ? $_GET['sitewarden_test'] : '';
		if ( '' === $do || ! defined( 'SITEWARDEN_TEST' ) || ! in_array( $_SERVER['REMOTE_ADDR'], array( '127.0.0.1', '::1' ), true ) ) {
			return;
		}
		global $wpdb;
		$out = array();
		switch ( $do ) {
			case 'release':
				// WordPress starts its scheduler once a minute at most.
				delete_transient( 'doing_cron' );
				SiteWarden_Queue::release();
				break;
			case 'tick':
				delete_transient( 'doing_cron' );
				$known = get_option( 'sitewarden_admins', array() );
				if ( isset( $known['at'] ) ) {
					$known['at'] = 0;
					update_option( 'sitewarden_admins', $known, false );
				}
				SiteWarden_Queue::release();
				do_action( 'sitewarden_tick' );
				break;
			case 'hidden-admin':
				$wpdb->insert( $wpdb->users, array( 'user_login' => 'ghost', 'user_pass' => 'x', 'user_email' => 'ghost@example.com' ) );
				$wpdb->insert( $wpdb->usermeta, array( 'user_id' => $wpdb->insert_id, 'meta_key' => $wpdb->prefix . 'capabilities', 'meta_value' => 'a:1:{s:13:"administrator";b:1;}' ) );
				break;
			case 'state':
				$out = array(
					'status'  => get_option( 'sitewarden_status' ),
					'waiting' => class_exists( 'SiteWarden_Queue' ) ? SiteWarden_Queue::waiting() : null,
					'options' => $wpdb->get_col( "SELECT option_name FROM {$wpdb->options} WHERE option_name LIKE 'sitewarden%'" ),
					'table'   => (bool) $wpdb->get_var( "SHOW TABLES LIKE '{$wpdb->prefix}sitewarden_queue'" ),
					'cron'    => (bool) wp_next_scheduled( 'sitewarden_tick' ),
				);
				break;
		}
		remove_all_actions( 'shutdown' );
		wp_send_json( $out );
	}
);
