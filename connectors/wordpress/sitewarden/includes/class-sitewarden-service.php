<?php
/**
 * Talks to the SiteWarden service: delivers events and fetches the block list.
 *
 * @package SiteWarden
 */

defined( 'SITEWARDEN_LOADED' ) || exit;

/**
 * The service this site is connected to.
 */
final class SiteWarden_Service {

	/** Seconds between deliveries of ordinary visits. */
	const EVERY = 60;

	/** Seconds between deliveries when something looks wrong. */
	const EVERY_URGENT = 15;

	/** Rows taken from the queue at once. */
	const TAKE = 1000;

	/** Seconds one delivery may take in all. */
	const PATIENCE = 8;

	/** Longest wait after the service couldn't be reached, in seconds. */
	const LONGEST_WAIT = 900;

	/** Seconds a fetched block list is used for. */
	const LISTS_FOR = 120;

	/**
	 * This site's connection, from wp-config.php or the settings page.
	 *
	 * @return array{endpoint: string, site_key: string, secret_key: string, verify_token: string}|null
	 */
	public static function connection() {
		static $cache = array();
		$code         = self::code();
		if ( ! array_key_exists( $code, $cache ) ) {
			$cache = array( $code => SiteWarden_Core::read_code( $code ) );
		}
		return $cache[ $code ];
	}

	/**
	 * The connection code in use.
	 *
	 * @return string
	 */
	private static function code() {
		return self::code_is_constant() ? (string) SITEWARDEN_CODE : (string) get_option( 'sitewarden_code', '' );
	}

	/**
	 * Whether wp-config.php sets the code.
	 *
	 * @return bool
	 */
	public static function code_is_constant() {
		return defined( 'SITEWARDEN_CODE' );
	}

	/**
	 * Saves a connection code.
	 *
	 * @param string $code Pasted code.
	 * @return bool False if it isn't one.
	 */
	public static function connect( $code ) {
		$code = (string) preg_replace( '/\s+/', '', $code );
		if ( null === SiteWarden_Core::read_code( $code ) ) {
			return false;
		}
		update_option( 'sitewarden_code', $code );
		update_option( 'sitewarden_status', array( 'since' => time() ), false );
		delete_option( 'sitewarden_lists' );
		SiteWarden_Queue::install();
		SiteWarden_Queue::clear();
		SiteWarden_Queue::release();
		SiteWarden_Monitor::schedule();
		return true;
	}

	/**
	 * Forgets the code and everything waiting to be sent.
	 */
	public static function disconnect() {
		foreach ( array( 'code', 'status', 'lists', 'admins' ) as $name ) {
			delete_option( 'sitewarden_' . $name );
		}
		SiteWarden_Queue::clear();
	}

	/**
	 * How deliveries have been going.
	 *
	 * @return array{at?: int, error?: string, failures?: int, sent?: int, since?: int, skew?: int}
	 */
	public static function status() {
		$status = get_option( 'sitewarden_status', array() );
		return is_array( $status ) ? $status : array();
	}

	/**
	 * Changes parts of the status.
	 *
	 * @param array $changes New values.
	 */
	private static function note( array $changes ) {
		update_option( 'sitewarden_status', $changes + self::status(), false );
	}

	/**
	 * Delivers waiting events. Called by whoever won SiteWarden_Queue::claim().
	 *
	 * @param int $rounds How many times to go back for more.
	 */
	public static function deliver( $rounds = 1 ) {
		$connection = self::connection();
		if ( ! $connection ) {
			return;
		}
		$until = microtime( true ) + self::PATIENCE;
		$sent  = 0;
		$error = '';
		for ( $round = 0; $round < $rounds && '' === $error; $round++ ) {
			$rows = SiteWarden_Queue::oldest( self::TAKE );
			if ( ! $rows ) {
				break;
			}
			$batches = SiteWarden_Core::batches( SiteWarden_Core::fold( array_filter( array_values( $rows ) ) ) );
			$unsent  = array();
			foreach ( $batches as $batch ) {
				if ( '' !== $error || microtime( true ) >= $until ) {
					$unsent[] = $batch;
					continue;
				}
				$error = self::post( $connection, $batch );
				if ( '' === $error ) {
					$sent += count( $batch );
				} elseif ( 'invalid' === $error ) {
					// The service can't read this one. Sending it again won't help.
					$error = '';
				} else {
					$unsent[] = $batch;
				}
			}
			SiteWarden_Queue::remove( array_keys( $rows ) );
			foreach ( $unsent as $batch ) {
				SiteWarden_Queue::add( $batch );
			}
			if ( count( $rows ) < self::TAKE || microtime( true ) >= $until ) {
				break;
			}
		}
		$before = self::status();
		if ( '' !== $error ) {
			$failures = isset( $before['failures'] ) ? $before['failures'] + 1 : 1;
			self::note(
				array(
					'error'    => $error,
					'failures' => $failures,
				)
			);
			SiteWarden_Queue::hold( min( self::LONGEST_WAIT, 30 * 2 ** min( 10, $failures - 1 ) ) );
			SiteWarden_Queue::trim();
			return;
		}
		if ( $sent ) {
			self::note(
				array(
					'at'       => time(),
					'error'    => '',
					'failures' => 0,
					'sent'     => ( isset( $before['sent'] ) ? $before['sent'] : 0 ) + $sent,
				)
			);
		}
		self::refresh_lists( $connection );
	}

	/**
	 * Sends one batch.
	 *
	 * @param array   $connection From connection().
	 * @param array[] $events     At most SiteWarden_Core::BATCH_MAX.
	 * @return string Empty if it arrived, "invalid" if it never will, or what went wrong.
	 */
	private static function post( array $connection, array $events ) {
		$skew = self::skew();
		if ( $skew ) {
			foreach ( $events as $i => $event ) {
				$events[ $i ]['ts'] = (int) ( $event['ts'] + $skew * 1000 );
			}
		}
		list( $code, $error ) = self::call( $connection, 'POST', '/v1/events', SiteWarden_Core::encode( $events ) );
		if ( 202 === $code || 200 === $code ) {
			return '';
		}
		return 400 === $code || 413 === $code ? 'invalid' : $error;
	}

	/**
	 * Fetches the block and allow lists if this site uses them and they're old.
	 *
	 * @param array $connection From connection().
	 */
	private static function refresh_lists( array $connection ) {
		if ( ! self::blocking() ) {
			return;
		}
		$lists = get_option( 'sitewarden_lists', array() );
		if ( isset( $lists['at'] ) && $lists['at'] > time() - self::LISTS_FOR && $lists['at'] <= time() ) {
			return;
		}
		list( $code, , $body ) = self::call( $connection, 'GET', '/v1/blocklist', '' );
		if ( 200 !== $code || ! isset( $body['entries'] ) || ! is_array( $body['entries'] ) ) {
			return;
		}
		$lists = array(
			'at'    => time(),
			'allow' => array(),
			'block' => array(),
		);
		foreach ( $body['entries'] as $entry ) {
			$kind = isset( $entry['kind'] ) && 'allow' === $entry['kind'] ? 'allow' : 'block';
			// Only what listed() understands. The rest (networks by number) needs the Cloudflare connector.
			if ( isset( $entry['match'], $entry['value'] ) && in_array( $entry['match'], array( 'ip', 'cidr', 'country', 'user_agent' ), true ) ) {
				$lists[ $kind ][] = array(
					'match'     => $entry['match'],
					'value'     => (string) $entry['value'],
					'expiresAt' => isset( $entry['expiresAt'] ) ? $entry['expiresAt'] : null,
				);
			}
		}
		update_option( 'sitewarden_lists', $lists );
	}

	/**
	 * Whether this site refuses visitors on its block list.
	 *
	 * @return bool
	 */
	public static function blocking() {
		return ! defined( 'SITEWARDEN_NO_BLOCK' ) && '1' === get_option( 'sitewarden_block', '' );
	}

	/**
	 * One call that changes nothing: do the address and keys work?
	 *
	 * @return string "ok" or what's wrong.
	 */
	public static function check() {
		$connection = self::connection();
		if ( ! $connection ) {
			return 'not_connected';
		}
		list( $code, $error ) = self::call( $connection, 'GET', '/v1/blocklist', '' );
		$result               = 200 === $code ? '' : $error;
		self::note(
			array(
				'error'    => $result,
				'failures' => 0,
			) + ( '' === $result ? array( 'at' => time() ) : array() )
		);
		if ( '' === $result ) {
			SiteWarden_Queue::release();
			delete_option( 'sitewarden_lists' );
			self::refresh_lists( $connection );
			return 'ok';
		}
		SiteWarden_Queue::hold( 30 );
		return $result;
	}

	/**
	 * Ownership was just checked, so the service may accept events any second.
	 */
	public static function expect_verification() {
		$status = self::status();
		if ( ! empty( $status['failures'] ) ) {
			self::note( array( 'failures' => 0 ) );
			SiteWarden_Queue::hold( self::EVERY_URGENT );
		}
	}

	/**
	 * Seconds this server's clock is behind the service's, if it was ever far off.
	 *
	 * @return int
	 */
	private static function skew() {
		$status = self::status();
		return isset( $status['skew'] ) ? (int) $status['skew'] : 0;
	}

	/**
	 * A signed call. If the service says our clock is wrong, learns the
	 * difference and tries once more.
	 *
	 * @param array  $connection From connection().
	 * @param string $method     GET or POST.
	 * @param string $path       Path at the service.
	 * @param string $body       Exact body.
	 * @param bool   $again      Whether this is the second try.
	 * @return array{0: int, 1: string, 2: array} Status (0 if unreachable), what went wrong, decoded answer.
	 */
	private static function call( array $connection, $method, $path, $body, $again = false ) {
		$now      = microtime( true ) * 1000 + self::skew() * 1000;
		$response = wp_remote_request(
			$connection['endpoint'] . $path,
			array(
				'method'              => $method,
				'timeout'             => 5,
				'redirection'         => 0,
				'limit_response_size' => 262144,
				'user-agent'          => 'SiteWarden-WordPress/' . SITEWARDEN_VERSION,
				'headers'             => SiteWarden_Core::signed_headers( $connection, 'wordpress', $body, $now ) + ( '' === $body ? array() : array( 'Content-Type' => 'application/json' ) ),
				'body'                => '' === $body ? null : $body,
			)
		);
		if ( is_wp_error( $response ) ) {
			return array( 0, 'unreachable: ' . substr( $response->get_error_message(), 0, 200 ), array() );
		}
		$code   = (int) wp_remote_retrieve_response_code( $response );
		$answer = json_decode( wp_remote_retrieve_body( $response ), true );
		$answer = is_array( $answer ) ? $answer : array();
		$error  = isset( $answer['error'] ) && is_string( $answer['error'] ) ? substr( $answer['error'], 0, 40 ) : 'status_' . $code;
		if ( 401 === $code && 'stale' === $error && ! $again ) {
			$theirs = strtotime( (string) wp_remote_retrieve_header( $response, 'date' ) );
			if ( $theirs ) {
				self::note( array( 'skew' => $theirs - time() ) );
				return self::call( $connection, $method, $path, $body, true );
			}
		}
		return array( $code, $error, $answer );
	}
}
