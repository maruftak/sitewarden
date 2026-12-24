<?php
/**
 * Notices what happens on the site: visits, sign-ins, and changes that
 * attackers make once they're in.
 *
 * Nothing here may slow a visitor down or break a page. The request is noted
 * after WordPress has finished, and delivered after the visitor has their page.
 *
 * @package SiteWarden
 */

defined( 'SITEWARDEN_LOADED' ) || exit;

/**
 * The monitor.
 */
final class SiteWarden_Monitor {

	/** Where the ownership file lives. */
	const VERIFY_NAME = 'sitewarden-verify';

	/** Our recurring event. */
	const TICK = 'sitewarden_tick';

	/** Seconds between looks at the list of administrators. */
	const ADMINS_EVERY = 3600;

	/**
	 * The request as the server received it, before WordPress or another plugin changes it.
	 *
	 * @var array<string, string>
	 */
	private static $server = array();

	/**
	 * Events from this request.
	 *
	 * @var array[]
	 */
	private static $events = array();

	/**
	 * Users this request signed in, by id, until we know it lasted.
	 *
	 * @var array<int, WP_User>
	 */
	private static $signed_in = array();

	/**
	 * Whether to deliver in this request, even if a visitor has to wait.
	 *
	 * @var bool
	 */
	private static $now = false;

	/**
	 * Starts watching. Runs while plugins load, so keep it short.
	 */
	public static function start() {
		add_filter( 'cron_schedules', array( __CLASS__, 'schedules' ) ); // phpcs:ignore WordPress.WP.CronInterval -- Five minutes. It only tidies up what page views haven't sent yet.
		add_action( self::TICK, array( __CLASS__, 'tick' ) );
		register_activation_hook( SITEWARDEN_FILE, array( __CLASS__, 'activate' ) );
		register_deactivation_hook( SITEWARDEN_FILE, array( __CLASS__, 'stop' ) );

		$connection = SiteWarden_Service::connection();
		if ( ! $connection || wp_installing() ) {
			return;
		}
		// phpcs:ignore WordPress.Security.ValidatedSanitizedInput -- Kept as sent: this is the evidence. It's only ever sent as JSON, never printed.
		foreach ( array( 'REQUEST_METHOD', 'REQUEST_URI', 'REMOTE_ADDR', 'HTTP_USER_AGENT', 'HTTP_CF_IPCOUNTRY' ) as $name ) {
			self::$server[ $name ] = isset( $_SERVER[ $name ] ) && is_string( $_SERVER[ $name ] ) ? $_SERVER[ $name ] : ''; // phpcs:ignore WordPress.Security.ValidatedSanitizedInput -- As above.
		}
		if ( '' !== $connection['verify_token'] ) {
			self::prove_ownership( $connection['verify_token'] );
		}
		self::refuse_blocked();

		add_action( 'shutdown', array( __CLASS__, 'finish' ), PHP_INT_MAX );
		self::watch_sign_ins();
		self::watch_changes();
	}

	/**
	 * The visitor's address and, if Cloudflare says so, country.
	 *
	 * @return array{ip: string, country: string}
	 */
	public static function visitor() {
		static $visitor = null;
		if ( null === $visitor ) {
			$found   = SiteWarden_Core::visitor( isset( $_SERVER['REMOTE_ADDR'] ) ? $_SERVER['REMOTE_ADDR'] : '', array( __CLASS__, 'header' ) ); // phpcs:ignore WordPress.Security.ValidatedSanitizedInput -- Parsed strictly as an address.
			$country = $found['cloudflare'] ? strtoupper( (string) self::header( 'cf-ipcountry' ) ) : '';
			/**
			 * Filters the visitor's address, for hosts behind a proxy we don't know.
			 *
			 * @param string $ip The address.
			 */
			$ip      = (string) apply_filters( 'sitewarden_visitor_ip', $found['ip'] );
			$visitor = array(
				'ip'      => '' === $ip ? 'unknown' : substr( $ip, 0, 64 ),
				'country' => preg_match( '/^[A-Z]{2}$/D', $country ) && 'XX' !== $country ? $country : '',
			);
		}
		return $visitor;
	}

	/**
	 * A request header.
	 *
	 * @param string $name Lower-case name.
	 * @return string|null
	 */
	public static function header( $name ) {
		$key = 'HTTP_' . strtoupper( str_replace( '-', '_', $name ) );
		return isset( $_SERVER[ $key ] ) && is_string( $_SERVER[ $key ] ) ? $_SERVER[ $key ] : null; // phpcs:ignore WordPress.Security.ValidatedSanitizedInput -- Parsed strictly by the caller.
	}

	/**
	 * Path and query as sent.
	 *
	 * @return array{0: string, 1: string}
	 */
	private static function address() {
		// Attack tools also send whole addresses: "GET http://example.com/x".
		$uri   = (string) preg_replace( '~^https?://[^/?#]*~i', '', self::$server['REQUEST_URI'] );
		$parts = explode( '?', $uri, 2 );
		return array( '' === $parts[0] ? '/' : $parts[0], isset( $parts[1] ) ? $parts[1] : '' );
	}

	/**
	 * Answers SiteWarden's ownership check, so nobody has to edit DNS or upload
	 * a file: at a fixed address, and in the home page's head for hosts that
	 * keep that address to themselves.
	 *
	 * @param string $token Token from the connection code.
	 */
	private static function prove_ownership( $token ) {
		list( $path ) = self::address();
		if ( '/.well-known/' . self::VERIFY_NAME . '.txt' === $path ) {
			SiteWarden_Service::expect_verification();
			header( 'Content-Type: text/plain; charset=utf-8' );
			header( 'Cache-Control: no-store' );
			echo $token; // phpcs:ignore WordPress.Security.EscapeOutput -- Only letters, digits, - and _ (SiteWarden_Core::read_code).
			exit;
		}
		add_action(
			'wp_head',
			static function () use ( $token ) {
				if ( is_front_page() ) {
					printf( '<meta name="%s" content="%s">' . "\n", esc_attr( self::VERIFY_NAME ), esc_attr( $token ) );
				}
			},
			1
		);
	}

	/**
	 * Refuses visitors on the block list, before WordPress does any work.
	 */
	private static function refuse_blocked() {
		if ( ! SiteWarden_Service::blocking() || 'cli' === PHP_SAPI || self::is_own_cron() ) {
			return;
		}
		$lists   = get_option( 'sitewarden_lists', array() );
		$visitor = self::visitor();
		if ( empty( $lists['block'] ) || SiteWarden_Core::is_proxy( $visitor['ip'] ) ) {
			return;
		}
		$subject = $visitor + array( 'ua' => self::$server['HTTP_USER_AGENT'] );
		$now     = (int) ( microtime( true ) * 1000 );
		$allowed = ! empty( $lists['allow'] ) && SiteWarden_Core::listed( $lists['allow'], $subject, $now );
		if ( $allowed || ! SiteWarden_Core::listed( $lists['block'], $subject, $now ) ) {
			return;
		}
		add_action( 'shutdown', array( __CLASS__, 'finish' ), PHP_INT_MAX );
		// A cache that kept this answer would show it to everyone.
		defined( 'DONOTCACHEPAGE' ) || define( 'DONOTCACHEPAGE', true ); // phpcs:ignore WordPress.NamingConventions.PrefixAllGlobals -- The name page caches look for.
		status_header( 403 );
		header( 'Cache-Control: no-store, private, max-age=0' );
		header( 'Content-Type: text/plain; charset=utf-8' );
		echo 'Access refused.';
		exit;
	}

	/**
	 * Whether this is WordPress calling its own scheduler.
	 *
	 * @return bool
	 */
	private static function is_own_cron() {
		list( $path ) = self::address();
		return '/wp-cron.php' === substr( $path, -12 ) && 0 === strpos( self::$server['HTTP_USER_AGENT'], 'WordPress/' );
	}

	/**
	 * Listens to a hook. Whatever goes wrong in here stays in here.
	 *
	 * @param string   $hook     Hook.
	 * @param int      $args     How many values to ask for.
	 * @param callable $listener Listener.
	 * @param int      $priority Priority.
	 */
	private static function on( $hook, $args, $listener, $priority = 10 ) {
		add_action(
			$hook,
			static function ( ...$values ) use ( $listener ) {
				try {
					$listener( ...$values );
				} catch ( Throwable $e ) {
					unset( $e );
				}
			},
			$priority,
			$args
		);
	}

	/**
	 * Hooks for sign-ins.
	 */
	private static function watch_sign_ins() {
		self::on(
			'wp_login',
			2,
			static function ( $login, $user = null ) {
				$user = $user instanceof WP_User ? $user : get_user_by( 'login', $login );
				if ( $user ) {
					self::$signed_in[ $user->ID ] = $user;
				}
			}
		);
		self::on(
			'set_logged_in_cookie',
			4,
			static function ( $cookie, $expire, $expiration, $user_id ) {
				// Renewed while already signed in, for example after a password change.
				$had  = isset( $_COOKIE[ LOGGED_IN_COOKIE ] ) ? wp_validate_auth_cookie( $_COOKIE[ LOGGED_IN_COOKIE ], 'logged_in' ) : 0; // phpcs:ignore WordPress.Security.ValidatedSanitizedInput -- Validated by WordPress.
				$user = get_userdata( $user_id );
				if ( $user && (int) $had !== (int) $user_id ) {
					self::$signed_in[ $user->ID ] = $user;
				}
			}
		);
		self::on(
			'wp_login_failed',
			2,
			static function ( $login, $error = null ) {
				$code = $error instanceof WP_Error ? (string) $error->get_error_code() : '';
				// The Two-Factor plugin reports a wrong second step this way too.
				$type = 0 === strpos( $code, 'two_factor' ) ? 'auth.mfa.failure' : 'auth.login.failure';
				self::account( $type, $login, $code );
			}
		);
		self::on(
			'application_password_failed_authentication',
			1,
			static function ( $error ) {
				$login = isset( $_SERVER['PHP_AUTH_USER'] ) && is_string( $_SERVER['PHP_AUTH_USER'] ) ? $_SERVER['PHP_AUTH_USER'] : ''; // phpcs:ignore WordPress.Security.ValidatedSanitizedInput -- Hashed, never stored or printed.
				self::account( 'auth.login.failure', $login, $error instanceof WP_Error ? 'app password: ' . $error->get_error_code() : 'app password' );
			}
		);
		self::on(
			'wp_logout',
			1,
			static function ( $user_id = 0 ) {
				self::account( 'auth.logout', get_userdata( $user_id ) );
			}
		);
		self::on(
			'retrieve_password',
			1,
			static function ( $login ) {
				self::account( 'auth.password_reset', $login, 'asked for a new password' );
			}
		);
		self::on(
			'after_password_reset',
			1,
			static function ( $user ) {
				self::account( 'auth.password_reset', $user, 'password changed' );
			}
		);
	}

	/**
	 * Hooks for the changes people make to keep hold of a site they broke into.
	 */
	private static function watch_changes() {
		$role = static function ( $user_id, $role, $before = array( 'something' ) ) {
			$user = get_userdata( $user_id );
			// A new customer or subscriber is reported once, as a new account.
			if ( ! $user || ! $role || ( ! $before && 'administrator' !== $role ) ) {
				return;
			}
			self::account( 'account.role_changed', $user, $role );
			if ( 'administrator' === $role ) {
				self::expect_admin( $user_id );
			}
		};
		self::on( 'set_user_role', 3, $role );
		self::on( 'add_user_role', 2, $role );
		self::on(
			'granted_super_admin',
			1,
			static function ( $user_id ) {
				self::account( 'account.role_changed', get_userdata( $user_id ), 'super admin' );
			}
		);
		self::on(
			'user_register',
			1,
			static function ( $user_id ) {
				self::account( 'account.created', get_userdata( $user_id ) );
			}
		);
		self::on(
			'activated_plugin',
			1,
			static function ( $file ) {
				self::change( 'plugin activated: ' . self::name( $file ) );
			}
		);
		self::on(
			'deactivated_plugin',
			1,
			static function ( $file ) {
				if ( plugin_basename( SITEWARDEN_FILE ) === $file ) {
					// The last thing we'll see, so it can't wait for the next visit.
					self::$now = true;
					self::change( 'plugin deactivated: SiteWarden, so monitoring stopped' );
					return;
				}
				self::change( ( self::is_guard( $file ) ? 'security plugin deactivated: ' : 'switched off: ' ) . self::name( $file ) );
			}
		);
		self::on(
			'switch_theme',
			1,
			static function ( $name ) {
				self::change( 'theme activated: ' . $name );
			}
		);
		self::on( 'upgrader_process_complete', 2, array( __CLASS__, 'upgraded' ) );
		self::on(
			'wp_ajax_edit-theme-plugin-file',
			0,
			static function () {
				if ( current_user_can( 'edit_plugins' ) || current_user_can( 'edit_themes' ) ) {
					$file = isset( $_POST['file'] ) && is_string( $_POST['file'] ) ? wp_unslash( $_POST['file'] ) : ''; // phpcs:ignore WordPress.Security.NonceVerification, WordPress.Security.ValidatedSanitizedInput -- Only noted, as text. WordPress checks the nonce itself.
					self::change( 'plugin or theme file edited: ' . basename( $file ) );
				}
			},
			0
		);
		self::on(
			'update_option_default_role',
			2,
			static function ( $old, $role ) {
				if ( 'administrator' === $role ) {
					// Anyone who registers would become an administrator.
					self::change( 'new users become administrator', 'account.role_changed' );
				} else {
					self::change( 'role for new users: ' . $role );
				}
			}
		);
		self::on(
			'update_option_users_can_register',
			2,
			static function ( $old, $open ) {
				self::change( $open ? 'anyone can register now' : 'registration closed' );
			}
		);
		foreach ( array( 'siteurl', 'home' ) as $option ) {
			self::on(
				'update_option_' . $option,
				2,
				static function ( $old, $address ) {
					self::change( 'site address changed to ' . $address );
				}
			);
		}
	}

	/**
	 * Something was installed or updated.
	 *
	 * @param object $upgrader Upgrader.
	 * @param array  $what     What it did.
	 */
	public static function upgraded( $upgrader, $what ) {
		$type   = isset( $what['type'] ) ? $what['type'] : '';
		$action = isset( $what['action'] ) ? $what['action'] : '';
		if ( ! in_array( $type, array( 'plugin', 'theme', 'core' ), true ) ) {
			return;
		}
		if ( 'install' === $action ) {
			$slug = is_object( $upgrader ) && isset( $upgrader->result['destination_name'] ) ? $upgrader->result['destination_name'] : '';
			self::change( $type . ' installed: ' . $slug );
			return;
		}
		// Updates are good news. Worded so that they never raise an alert.
		$names = array();
		foreach ( array( 'plugins', 'themes' ) as $list ) {
			$names = array_merge( $names, isset( $what[ $list ] ) ? array_map( array( __CLASS__, 'name' ), (array) $what[ $list ] ) : array() );
		}
		$by = wp_doing_cron() ? 'updated by itself: ' : 'updated: ';
		self::change( $by . ( $names ? (string) preg_replace( '/\b(plugin|theme)s?\b/i', '', implode( ', ', $names ) ) : 'WordPress' ) );
	}

	/**
	 * "akismet/akismet.php" and "hello.php" as people know them.
	 *
	 * @param string $file Plugin file or theme folder.
	 * @return string
	 */
	private static function name( $file ) {
		$folder = strtok( (string) $file, '/' );
		return basename( (string) $folder, '.php' );
	}

	/**
	 * Whether a plugin protects the site, so that switching it off is worth an alert.
	 *
	 * @param string $file Plugin file.
	 * @return bool
	 */
	private static function is_guard( $file ) {
		return 1 === preg_match( '/wordfence|sucuri|security|firewall|defender|limit-login|login-lockdown|two-factor|2fa|malcare|ninjafirewall|cerber|shield/i', self::name( $file ) );
	}

	/**
	 * Notes a change to the site.
	 *
	 * @param string $what In a few words.
	 * @param string $type Event type.
	 */
	private static function change( $what, $type = 'admin.action' ) {
		// Options can change before WordPress knows who is signed in.
		$user = function_exists( 'wp_get_current_user' ) ? wp_get_current_user() : null;
		self::account( $type, $user && $user->exists() ? $user : '', $what );
	}

	/**
	 * Notes something about an account. The service gets a keyed hash and a
	 * hint like "j***", never the username or email itself.
	 *
	 * @param string               $type   Event type.
	 * @param WP_User|string|false $who    User, or what was typed at sign-in.
	 * @param string               $reason In a few words.
	 */
	private static function account( $type, $who, $reason = '' ) {
		$login = $who instanceof WP_User ? $who->user_login : (string) $who;
		// Signing in by email or by username is the same account.
		if ( ! $who instanceof WP_User && strpos( $login, '@' ) ) {
			$user  = get_user_by( 'email', $login );
			$login = $user ? $user->user_login : $login;
		}
		$event = array( 'type' => $type ) + self::who();
		if ( '' !== trim( $login ) ) {
			$connection              = SiteWarden_Service::connection();
			$event['identifierHash'] = SiteWarden_Core::hash_identifier( SiteWarden_Core::signing_key( $connection['secret_key'] ), $login );
			$event['identifierHint'] = SiteWarden_Core::mask_identifier( $login );
		}
		if ( '' !== $reason ) {
			$event['reason'] = SiteWarden_Core::truncate( (string) $reason, 64 );
		}
		self::$events[] = $event;
	}

	/**
	 * Fields every event has.
	 *
	 * @return array
	 */
	private static function who() {
		$visitor = self::visitor();
		$event   = array(
			'ts' => (int) ( microtime( true ) * 1000 ),
			'ip' => $visitor['ip'],
			'ua' => SiteWarden_Core::truncate( self::$server['HTTP_USER_AGENT'], 512 ),
		);
		return '' === $visitor['country'] ? $event : $event + array( 'country' => $visitor['country'] );
	}

	/**
	 * This request, now that it's answered.
	 *
	 * @return array|null Null if it isn't worth noting.
	 */
	private static function request() {
		if ( 'cli' === PHP_SAPI || '' === self::$server['REQUEST_METHOD'] || self::is_own_cron() ) {
			return null;
		}
		// An open editor calls home every 15 to 60 seconds.
		if ( wp_doing_ajax() && isset( $_POST['action'] ) && 'heartbeat' === $_POST['action'] && did_action( 'init' ) && is_user_logged_in() ) { // phpcs:ignore WordPress.Security.NonceVerification -- Nothing is done with it.
			return null;
		}
		list( $path, $query ) = self::address();
		$start                = isset( $_SERVER['REQUEST_TIME_FLOAT'] ) ? (float) $_SERVER['REQUEST_TIME_FLOAT'] : microtime( true );
		$status               = (int) http_response_code();
		$event                = array(
			'type'       => 'request',
			'method'     => substr( self::$server['REQUEST_METHOD'], 0, 16 ),
			'path'       => SiteWarden_Core::truncate( $path, 2048 ),
			'status'     => $status >= 100 && $status <= 599 ? $status : 200,
			'durationMs' => max( 0, min( 600000, (int) round( ( microtime( true ) - $start ) * 1000 ) ) ),
		) + self::who();
		$event['ts']          = (int) ( $start * 1000 );
		if ( '' !== $query ) {
			$event['query'] = SiteWarden_Core::redact_query( $query );
		}
		foreach ( headers_list() as $header ) {
			if ( 0 === stripos( $header, 'content-type:' ) ) {
				$event['contentType'] = substr( strtolower( trim( strtok( substr( $header, 13 ), ';' ) ) ), 0, 64 );
			}
		}
		if ( did_action( 'login_form_login' ) ) {
			$event['loginPage'] = true;
		}
		return $event;
	}

	/**
	 * Whether the sign-in this request started was taken back. Plugins that ask
	 * for a second step do that: the password was right, but nobody is in yet.
	 *
	 * @return bool
	 */
	private static function sign_in_undone() {
		$undone = false;
		foreach ( headers_list() as $header ) {
			if ( defined( 'LOGGED_IN_COOKIE' ) && preg_match( '/^set-cookie:\s*' . preg_quote( LOGGED_IN_COOKIE, '/' ) . '=([^;]*)/i', $header, $m ) ) {
				$undone = in_array( strtolower( trim( rawurldecode( $m[1] ) ) ), array( '', 'deleted' ), true );
			}
		}
		return $undone;
	}

	/**
	 * Runs after everything else: notes the request and, when it's time, delivers.
	 */
	public static function finish() {
		try {
			if ( self::$signed_in && ! self::sign_in_undone() ) {
				foreach ( self::$signed_in as $user ) {
					self::account( 'auth.login.success', $user );
					if ( in_array( 'administrator', (array) $user->roles, true ) ) {
						self::check_admins();
					}
				}
			}
			self::$signed_in = array();
			$request         = self::request();
			$events          = self::$events;
			self::$events    = array();
			if ( $request ) {
				$events[] = $request;
			}
			SiteWarden_Queue::add( $events );
			$urgent = (bool) array_filter( $events, array( 'SiteWarden_Core', 'is_urgent' ) );
			if ( ! SiteWarden_Queue::claim( $urgent ) && ! self::$now ) {
				return;
			}
			if ( self::release_visitor() || self::$now ) {
				SiteWarden_Service::deliver();
			} else {
				// Sending now would keep the visitor waiting: hand it to WordPress's scheduler.
				if ( ! wp_next_scheduled( self::TICK, array( 'now' ) ) ) {
					wp_schedule_single_event( time(), self::TICK, array( 'now' ) );
				}
				spawn_cron();
			}
		} catch ( Throwable $e ) {
			// Monitoring must never break the site.
			unset( $e );
		}
	}

	/**
	 * Lets the visitor go, if this server can keep working afterwards.
	 *
	 * @return bool
	 */
	private static function release_visitor() {
		if ( 'cli' === PHP_SAPI || wp_doing_cron() ) {
			return true;
		}
		$finish = function_exists( 'fastcgi_finish_request' ) ? 'fastcgi_finish_request' : ( function_exists( 'litespeed_finish_request' ) ? 'litespeed_finish_request' : '' );
		if ( '' === $finish ) {
			return false;
		}
		// An open session would make the visitor's next click wait for us.
		if ( PHP_SESSION_ACTIVE === session_status() ) {
			session_write_close();
		}
		ignore_user_abort( true );
		return (bool) $finish();
	}

	/**
	 * Runs every five minutes, and right after a page view that couldn't
	 * deliver by itself.
	 *
	 * @param string $why "now" if a page view already claimed this delivery.
	 */
	public static function tick( $why = '' ) {
		if ( ! SiteWarden_Service::connection() ) {
			return;
		}
		try {
			self::check_admins( true );
			if ( 'now' === $why || SiteWarden_Queue::claim( true ) ) {
				SiteWarden_Service::deliver( 5 );
			}
		} catch ( Throwable $e ) {
			unset( $e );
		}
	}

	/**
	 * Looks for administrators nobody made through WordPress. Break-ins often
	 * write one straight into the database, and hide it from the Users page.
	 * So this asks the database itself.
	 *
	 * @param bool $if_due Only if the last look was a while ago.
	 */
	private static function check_admins( $if_due = false ) {
		global $wpdb;
		$known = get_option( 'sitewarden_admins', array() );
		if ( $if_due && isset( $known['at'] ) && $known['at'] > time() - self::ADMINS_EVERY && $known['at'] <= time() ) {
			return;
		}
		$ids = array_map(
			'intval',
			$wpdb->get_col( // phpcs:ignore WordPress.DB.DirectDatabaseQuery -- See above: get_users() can be filtered by malware.
				$wpdb->prepare(
					"SELECT m.user_id FROM {$wpdb->usermeta} m JOIN {$wpdb->users} u ON u.ID = m.user_id WHERE m.meta_key = %s AND m.meta_value LIKE %s LIMIT 1000",
					$wpdb->get_blog_prefix() . 'capabilities',
					'%' . $wpdb->esc_like( '"administrator"' ) . '%'
				)
			)
		);
		sort( $ids );
		if ( isset( $known['ids'] ) ) {
			foreach ( array_diff( $ids, $known['ids'] ) as $id ) {
				$user = $wpdb->get_var( $wpdb->prepare( "SELECT user_login FROM {$wpdb->users} WHERE ID = %d", $id ) ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery -- As above.
				self::account( 'account.role_changed', (string) $user, 'administrator added outside WordPress' );
			}
		}
		if ( ! isset( $known['ids'] ) || $ids !== $known['ids'] || $if_due ) {
			update_option(
				'sitewarden_admins',
				array(
					'at'  => time(),
					'ids' => $ids,
				),
				false
			);
		}
		if ( $if_due && self::$events ) {
			SiteWarden_Queue::add( self::$events );
			self::$events = array();
		}
	}

	/**
	 * Remembers an administrator made the normal way, which was reported already.
	 *
	 * @param int $user_id User.
	 */
	private static function expect_admin( $user_id ) {
		$known = get_option( 'sitewarden_admins', array() );
		if ( isset( $known['ids'] ) && ! in_array( (int) $user_id, $known['ids'], true ) ) {
			$known['ids'][] = (int) $user_id;
			sort( $known['ids'] );
			update_option( 'sitewarden_admins', $known, false );
		}
	}

	/**
	 * Adds our interval.
	 *
	 * @param array $schedules Intervals.
	 * @return array
	 */
	public static function schedules( $schedules ) {
		$schedules['sitewarden'] = array(
			'interval' => 300,
			'display'  => 'SiteWarden',
		);
		return $schedules;
	}

	/**
	 * The plugin was switched on.
	 */
	public static function activate() {
		// Read on every request: one that doesn't exist costs a query each time.
		add_option( 'sitewarden_code', '' );
		add_option( 'sitewarden_block', '' );
		self::schedule();
	}

	/**
	 * Makes sure our recurring event is planned.
	 */
	public static function schedule() {
		if ( ! wp_next_scheduled( self::TICK ) ) {
			wp_schedule_event( time() + 60, 'sitewarden', self::TICK );
		}
	}

	/**
	 * The plugin was switched off.
	 */
	public static function stop() {
		wp_clear_scheduled_hook( self::TICK );
		wp_clear_scheduled_hook( self::TICK, array( 'now' ) );
	}
}
