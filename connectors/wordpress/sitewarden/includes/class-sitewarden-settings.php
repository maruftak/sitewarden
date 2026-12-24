<?php
/**
 * Settings → SiteWarden: paste the connection code, see that it works.
 *
 * @package SiteWarden
 */

defined( 'SITEWARDEN_LOADED' ) || exit;

/**
 * The settings page.
 */
final class SiteWarden_Settings {

	const PAGE = 'sitewarden';

	/** What our admin-post action and nonce are called. */
	const ACTION = 'sitewarden_save';

	/**
	 * Hooks.
	 */
	public static function start() {
		add_action( 'admin_menu', array( __CLASS__, 'menu' ) );
		add_action( 'admin_init', array( __CLASS__, 'init' ) );
		add_action( 'admin_notices', array( __CLASS__, 'notice' ) );
		add_action( 'admin_post_' . self::ACTION, array( __CLASS__, 'save' ) );
		add_filter( 'plugin_action_links_' . plugin_basename( SITEWARDEN_FILE ), array( __CLASS__, 'links' ) );
	}

	/**
	 * Menu entry.
	 */
	public static function menu() {
		add_options_page( 'SiteWarden', 'SiteWarden', 'manage_options', self::PAGE, array( __CLASS__, 'page' ) );
	}

	/**
	 * A "Settings" link on the Plugins page.
	 *
	 * @param string[] $links Links.
	 * @return string[]
	 */
	public static function links( $links ) {
		array_unshift( $links, sprintf( '<a href="%s">%s</a>', esc_url( self::url() ), esc_html__( 'Settings', 'sitewarden' ) ) );
		return $links;
	}

	/**
	 * Address of the settings page.
	 *
	 * @param string $done What just happened, to say so.
	 * @return string
	 */
	private static function url( $done = '' ) {
		return add_query_arg( array( 'page' => self::PAGE ) + ( $done ? array( 'done' => $done ) : array() ), admin_url( 'options-general.php' ) );
	}

	/**
	 * Text for the site's privacy policy, and our schedule in case it got lost.
	 */
	public static function init() {
		if ( SiteWarden_Service::connection() ) {
			SiteWarden_Monitor::schedule();
		}
		if ( function_exists( 'wp_add_privacy_policy_content' ) ) {
			wp_add_privacy_policy_content(
				'SiteWarden',
				wp_kses_post( wpautop( __( 'We use SiteWarden to protect this website from attacks. For each visit it receives the IP address, the page address, the browser name and whether the page loaded. When someone signs in it receives a scrambled code for the account, never the username, email address or password. This is used only to spot and stop attacks, and is deleted after a limited time.', 'sitewarden' ) ) )
			);
		}
	}

	/**
	 * Handles every button on the page.
	 */
	public static function save() {
		if ( ! current_user_can( 'manage_options' ) ) {
			wp_die( esc_html__( 'Only an administrator can change this.', 'sitewarden' ), 403 );
		}
		check_admin_referer( self::ACTION );
		$do   = isset( $_POST['do'] ) ? sanitize_key( $_POST['do'] ) : '';
		$done = '';
		if ( 'connect' === $do && ! SiteWarden_Service::code_is_constant() ) {
			$code = isset( $_POST['code'] ) ? sanitize_text_field( wp_unslash( $_POST['code'] ) ) : '';
			$done = SiteWarden_Service::connect( $code ) ? 'connected' : 'bad_code';
			if ( 'connected' === $done ) {
				SiteWarden_Service::check();
			}
		} elseif ( 'check' === $do ) {
			SiteWarden_Service::check();
			$done = 'checked';
		} elseif ( 'disconnect' === $do && ! SiteWarden_Service::code_is_constant() ) {
			SiteWarden_Service::disconnect();
			$done = 'disconnected';
		} elseif ( 'options' === $do ) {
			update_option( 'sitewarden_block', isset( $_POST['block'] ) ? '1' : '' );
			SiteWarden_Service::check();
			$done = 'saved';
		}
		wp_safe_redirect( self::url( $done ) );
		exit;
	}

	/**
	 * Asks for the code after installing, and speaks up when reports stop arriving.
	 */
	public static function notice() {
		$screen = get_current_screen();
		if ( ! current_user_can( 'manage_options' ) || ( $screen && 'settings_page_' . self::PAGE === $screen->id ) ) {
			return;
		}
		if ( ! SiteWarden_Service::connection() ) {
			if ( ! $screen || ! in_array( $screen->id, array( 'plugins', 'dashboard' ), true ) ) {
				return;
			}
			$text = __( 'SiteWarden is almost ready: paste your connection code to start watching this website.', 'sitewarden' );
			$link = __( 'Connect this website', 'sitewarden' );
		} else {
			$status = SiteWarden_Service::status();
			if ( empty( $status['error'] ) || empty( $status['failures'] ) || $status['failures'] < 5 ) {
				return;
			}
			$text = __( "SiteWarden isn't receiving reports from this website, so attacks won't be noticed.", 'sitewarden' );
			$link = __( "See what's wrong", 'sitewarden' );
		}
		printf(
			'<div class="notice notice-warning"><p>%s <a href="%s">%s</a></p></div>',
			esc_html( $text ),
			esc_url( self::url() ),
			esc_html( $link )
		);
	}

	/**
	 * What a problem means and what to do about it.
	 *
	 * @param string $error From SiteWarden_Service.
	 * @return string
	 */
	private static function explain( $error ) {
		switch ( strtok( $error, ':' ) ) {
			case 'unknown_key':
				return __( 'One step left: SiteWarden needs to confirm this website is yours. Go back to SiteWarden and press "Check now". If you already did, this website may have been removed from your account.', 'sitewarden' );
			case 'bad_signature':
				return __( "SiteWarden didn't accept the secret in this connection code. It was probably replaced. Copy a new code from this website's Connect page.", 'sitewarden' );
			case 'stale':
				return __( "This server's clock is wrong, so its reports are refused. Ask your host to correct it.", 'sitewarden' );
			case 'rate_limited':
				return __( 'Too many reports at once. They will be sent again in a moment.', 'sitewarden' );
			case 'unreachable':
				/* translators: %s: technical details. */
				return sprintf( __( "This website couldn't reach SiteWarden. If it stays like this, ask your host to allow outgoing connections. Details: %s", 'sitewarden' ), trim( (string) substr( $error, 12 ) ) );
			default:
				/* translators: %s: short technical code. */
				return sprintf( __( "SiteWarden couldn't take this website's reports right now (%s). They will be sent again.", 'sitewarden' ), $error );
		}
	}

	/**
	 * One line about what the last button did.
	 *
	 * @param string $done From the address.
	 */
	private static function outcome( $done ) {
		$messages = array(
			'bad_code'     => array( 'error', __( "That isn't a complete connection code. Copy all of it again: it starts with sw1.", 'sitewarden' ) ),
			'disconnected' => array( 'success', __( 'Disconnected. Nothing is sent to SiteWarden any more.', 'sitewarden' ) ),
			'saved'        => array( 'success', __( 'Saved.', 'sitewarden' ) ),
		);
		if ( isset( $messages[ $done ] ) ) {
			printf( '<div class="notice notice-%s"><p>%s</p></div>', esc_attr( $messages[ $done ][0] ), esc_html( $messages[ $done ][1] ) );
		}
	}

	/**
	 * Opens a form that posts to save().
	 *
	 * @param string $what Which button.
	 */
	private static function form( $what ) {
		printf( '<form method="post" action="%s">', esc_url( admin_url( 'admin-post.php' ) ) );
		printf( '<input type="hidden" name="action" value="%s"><input type="hidden" name="do" value="%s">', esc_attr( self::ACTION ), esc_attr( $what ) );
		wp_nonce_field( self::ACTION );
	}

	/**
	 * The page.
	 */
	public static function page() {
		if ( ! current_user_can( 'manage_options' ) ) {
			return;
		}
		$connection = SiteWarden_Service::connection();
		echo '<div class="wrap"><h1>SiteWarden</h1>';
		self::outcome( isset( $_GET['done'] ) ? sanitize_key( $_GET['done'] ) : '' ); // phpcs:ignore WordPress.Security.NonceVerification -- Only picks a message.
		if ( $connection ) {
			self::connected( $connection );
		} else {
			self::not_connected();
		}
		echo '</div>';
	}

	/**
	 * Before connecting.
	 */
	private static function not_connected() {
		if ( SiteWarden_Service::code_is_constant() ) {
			printf( '<div class="notice notice-error"><p>%s</p></div>', esc_html__( "SITEWARDEN_CODE in wp-config.php isn't a complete connection code. Copy all of it again: it starts with sw1.", 'sitewarden' ) );
			return;
		}
		printf( '<p>%s</p>', esc_html__( "Paste the connection code from this website's Connect page in SiteWarden.", 'sitewarden' ) );
		self::form( 'connect' );
		printf(
			'<table class="form-table" role="presentation"><tr><th scope="row"><label for="sitewarden-code">%s</label></th><td><input type="password" id="sitewarden-code" name="code" class="large-text code" autocomplete="off" spellcheck="false" required><p class="description">%s</p></td></tr></table>',
			esc_html__( 'Connection code', 'sitewarden' ),
			esc_html__( 'Keep it private: it contains the secret key for this website.', 'sitewarden' )
		);
		submit_button( __( 'Connect', 'sitewarden' ) );
		echo '</form>';
	}

	/**
	 * Once connected.
	 *
	 * @param array $connection The connection.
	 */
	private static function connected( array $connection ) {
		$status = SiteWarden_Service::status();
		$error  = isset( $status['error'] ) ? $status['error'] : '';
		if ( '' !== $error ) {
			printf( '<div class="notice notice-warning"><p>%s</p></div>', esc_html( self::explain( $error ) ) );
		}
		$last = empty( $status['at'] )
			? __( 'Nothing yet', 'sitewarden' )
			/* translators: %s: time, such as "2 minutes". */
			: sprintf( __( '%s ago', 'sitewarden' ), human_time_diff( $status['at'] ) );
		$visitor = SiteWarden_Monitor::visitor();
		$rows    = array(
			__( 'Status', 'sitewarden' )        => '' === $error ? __( 'Connected', 'sitewarden' ) : __( 'Not reporting', 'sitewarden' ),
			__( 'Last report', 'sitewarden' )   => $last,
			__( 'Waiting to go', 'sitewarden' ) => number_format_i18n( SiteWarden_Queue::waiting() ),
			__( 'Site key', 'sitewarden' )      => $connection['site_key'],
			__( 'Your address', 'sitewarden' )  => $visitor['ip'],
		);
		echo '<table class="form-table" role="presentation">';
		foreach ( $rows as $label => $value ) {
			printf( '<tr><th scope="row">%s</th><td>%s</td></tr>', esc_html( $label ), esc_html( $value ) );
		}
		echo '</table>';
		printf(
			'<p class="description">%s</p>',
			esc_html__( "If the address above isn't yours, every visitor looks the same to SiteWarden, because this site is behind a proxy it doesn't know. The plugin's readme says how to fix that. Don't switch on blocking until it's right.", 'sitewarden' )
		);

		self::form( 'options' );
		printf(
			'<h2>%s</h2><p><label><input type="checkbox" name="block" value="1"%s> %s</label></p><p class="description">%s</p>',
			esc_html__( 'Blocking', 'sitewarden' ),
			checked( SiteWarden_Service::blocking(), true, false ),
			esc_html__( "Refuse visitors on this website's block list", 'sitewarden' ),
			esc_html__( 'You manage the list in SiteWarden. Changes arrive within a few minutes. Locked yourself out? Remove your address there, or add define( \'SITEWARDEN_NO_BLOCK\', true ); to wp-config.php.', 'sitewarden' )
		);
		submit_button( __( 'Save', 'sitewarden' ), 'primary', 'submit', true );
		echo '</form>';

		self::form( 'check' );
		submit_button( __( 'Check the connection', 'sitewarden' ), 'secondary', 'submit', false );
		echo '</form>';
		if ( SiteWarden_Service::code_is_constant() ) {
			printf( '<p class="description">%s</p>', esc_html__( 'The connection code is set in wp-config.php.', 'sitewarden' ) );
			return;
		}
		echo '<br>';
		self::form( 'disconnect' );
		submit_button( __( 'Disconnect', 'sitewarden' ), 'link-delete', 'submit', false );
		echo '</form>';
	}
}
