<?php
/**
 * Events waiting to be sent, in a small table of our own.
 *
 * Options and transients can lose events when two requests write at once, and
 * files need a writable folder. The table never holds more than a few minutes
 * of events: they are deleted as soon as they've been delivered.
 *
 * @package SiteWarden
 */

defined( 'SITEWARDEN_LOADED' ) || exit;

// phpcs:disable WordPress.DB.DirectDatabaseQuery -- Our own table. Caching a queue would lose events.
// phpcs:disable WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- The only thing interpolated is our own table name.

/**
 * The queue.
 */
final class SiteWarden_Queue {

	/** Newest events kept while the service can't be reached. */
	const KEEP = 5000;

	/** Row 1 isn't an event: its "due" column says when the next delivery may start. */
	const CLOCK = 1;

	/**
	 * Table name on this site.
	 *
	 * @return string
	 */
	private static function table() {
		global $wpdb;
		return $wpdb->prefix . 'sitewarden_queue';
	}

	/**
	 * Creates the table. Safe to call again.
	 */
	public static function install() {
		global $wpdb;
		require_once ABSPATH . 'wp-admin/includes/upgrade.php';
		$table = self::table();
		dbDelta(
			"CREATE TABLE $table (
			id bigint(20) unsigned NOT NULL AUTO_INCREMENT,
			due bigint(20) NOT NULL DEFAULT 0,
			event longtext NOT NULL,
			PRIMARY KEY  (id)
			) {$wpdb->get_charset_collate()};"
		);
		$wpdb->query( $wpdb->prepare( "INSERT IGNORE INTO $table (id, due, event) VALUES (%d, 0, '')", self::CLOCK ) );
		update_option( 'sitewarden_db', 1, false );
	}

	/**
	 * Adds events. Makes the table first if this site doesn't have one yet,
	 * which happens when the connection code is set in wp-config.php.
	 *
	 * @param array[] $events Events.
	 */
	public static function add( array $events ) {
		if ( ! $events ) {
			return;
		}
		$quiet = self::quiet();
		if ( ! self::insert( $events ) && ! get_option( 'sitewarden_db' ) ) {
			self::install();
			self::insert( $events );
		}
		self::restore( $quiet );
	}

	/**
	 * One INSERT for all events.
	 *
	 * @param array[] $events Events.
	 * @return bool
	 */
	private static function insert( array $events ) {
		global $wpdb;
		$table  = self::table();
		$values = array_map( array( 'SiteWarden_Core', 'json' ), $events );
		$rows   = implode( ', ', array_fill( 0, count( $values ), '(0, %s)' ) );
		// phpcs:ignore WordPress.DB.PreparedSQL.NotPrepared, WordPress.DB.PreparedSQLPlaceholders -- $rows is only placeholders.
		return false !== $wpdb->query( $wpdb->prepare( "INSERT INTO $table (due, event) VALUES $rows", $values ) );
	}

	/**
	 * Asks for the next delivery. Of all the requests asking at once, one gets it.
	 *
	 * @param bool $urgent Something worth reporting is waiting.
	 * @return bool
	 */
	public static function claim( $urgent ) {
		global $wpdb;
		$table = self::table();
		$now   = time();
		$ahead = $urgent ? SiteWarden_Service::EVERY - SiteWarden_Service::EVERY_URGENT : 0;
		$quiet = self::quiet();
		$won   = $wpdb->query(
			$wpdb->prepare(
				"UPDATE $table SET due = %d WHERE id = %d AND due <= %d",
				$now + SiteWarden_Service::EVERY,
				self::CLOCK,
				$now + $ahead
			)
		);
		self::restore( $quiet );
		return 1 === $won;
	}

	/**
	 * Holds back every delivery, urgent ones too.
	 *
	 * @param int $seconds From now.
	 */
	public static function hold( $seconds ) {
		self::set_due( time() + $seconds + SiteWarden_Service::EVERY - SiteWarden_Service::EVERY_URGENT );
	}

	/**
	 * Lets the very next request deliver.
	 */
	public static function release() {
		self::set_due( 0 );
	}

	/**
	 * Sets when the next delivery may start.
	 *
	 * @param int $due Seconds since 1970.
	 */
	private static function set_due( $due ) {
		global $wpdb;
		$quiet = self::quiet();
		$wpdb->update( self::table(), array( 'due' => $due ), array( 'id' => self::CLOCK ), '%d', '%d' );
		self::restore( $quiet );
	}

	/**
	 * The oldest events, by row id.
	 *
	 * @param int $limit At most this many.
	 * @return array<int, array>
	 */
	public static function oldest( $limit ) {
		global $wpdb;
		$table  = self::table();
		$quiet  = self::quiet();
		$rows   = $wpdb->get_results( $wpdb->prepare( "SELECT id, event FROM $table WHERE id > %d ORDER BY id LIMIT %d", self::CLOCK, $limit ) );
		$events = array();
		foreach ( (array) $rows as $row ) {
			$event                    = json_decode( $row->event, true );
			$events[ (int) $row->id ] = is_array( $event ) ? $event : array();
		}
		self::restore( $quiet );
		return $events;
	}

	/**
	 * Deletes events by row id.
	 *
	 * @param int[] $ids Row ids.
	 */
	public static function remove( array $ids ) {
		global $wpdb;
		$table = self::table();
		$quiet = self::quiet();
		foreach ( array_chunk( array_map( 'intval', $ids ), 500 ) as $some ) {
			// phpcs:ignore WordPress.DB.PreparedSQL.NotPrepared -- Integers.
			$wpdb->query( "DELETE FROM $table WHERE id IN (" . implode( ',', $some ) . ')' );
		}
		self::restore( $quiet );
	}

	/**
	 * Drops the oldest events once too many are waiting.
	 */
	public static function trim() {
		global $wpdb;
		$table = self::table();
		$quiet = self::quiet();
		$last  = (int) $wpdb->get_var( "SELECT MAX(id) FROM $table" );
		if ( $last > self::KEEP ) {
			$wpdb->query( $wpdb->prepare( "DELETE FROM $table WHERE id > %d AND id <= %d", self::CLOCK, $last - self::KEEP ) );
		}
		self::restore( $quiet );
	}

	/**
	 * How many events are waiting.
	 *
	 * @return int
	 */
	public static function waiting() {
		global $wpdb;
		$table = self::table();
		$quiet = self::quiet();
		$count = (int) $wpdb->get_var( $wpdb->prepare( "SELECT COUNT(*) FROM $table WHERE id > %d", self::CLOCK ) );
		self::restore( $quiet );
		return $count;
	}

	/**
	 * Forgets every waiting event.
	 */
	public static function clear() {
		global $wpdb;
		$table = self::table();
		$quiet = self::quiet();
		$wpdb->query( $wpdb->prepare( "DELETE FROM $table WHERE id > %d", self::CLOCK ) );
		self::restore( $quiet );
	}

	/**
	 * Removes the table.
	 */
	public static function uninstall() {
		global $wpdb;
		$table = self::table();
		$wpdb->query( "DROP TABLE IF EXISTS $table" ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery.SchemaChange -- Uninstalling.
	}

	/**
	 * A problem with our table must never print an error on someone's website.
	 *
	 * @return bool The setting to give back to restore().
	 */
	private static function quiet() {
		global $wpdb;
		return $wpdb->suppress_errors( true );
	}

	/**
	 * Undoes quiet().
	 *
	 * @param bool $before From quiet().
	 */
	private static function restore( $before ) {
		global $wpdb;
		$wpdb->suppress_errors( $before );
	}
}
