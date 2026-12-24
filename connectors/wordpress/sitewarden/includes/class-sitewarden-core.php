<?php
/**
 * What every SiteWarden connector does the same way: reading a connection
 * code, working out whose request it is, redacting, signing and folding.
 *
 * Nothing here calls WordPress, so the same file serves plain PHP sites
 * (connectors/php) and is tested on its own. The TypeScript and Python
 * connectors implement the same rules; shared test vectors keep them in step.
 *
 * @package SiteWarden
 */

defined( 'SITEWARDEN_LOADED' ) || exit;

/**
 * Connector basics.
 */
final class SiteWarden_Core {

	const REDACTED = '[REDACTED]';

	/** Longest stored query string, in bytes. */
	const QUERY_MAX = 1024;

	/** Most events the service takes at once. */
	const BATCH_MAX = 100;

	/** Most bytes in one call. The service refuses more than 256 KB. */
	const BATCH_BYTES = 200000;

	/** Cloudflare's published addresses (cloudflare.com/ips). */
	const CLOUDFLARE = array(
		'173.245.48.0/20',
		'103.21.244.0/22',
		'103.22.200.0/22',
		'103.31.4.0/22',
		'141.101.64.0/18',
		'108.162.192.0/18',
		'190.93.240.0/20',
		'188.114.96.0/20',
		'197.234.240.0/22',
		'198.41.128.0/17',
		'162.158.0.0/15',
		'104.16.0.0/13',
		'104.24.0.0/14',
		'172.64.0.0/13',
		'131.0.72.0/22',
		'2400:cb00::/32',
		'2606:4700::/32',
		'2803:f800::/32',
		'2405:b500::/32',
		'2405:8100::/32',
		'2a06:98c0::/29',
		'2c0f:f248::/32',
	);

	/** Loopback, private, link-local and carrier-grade NAT: a proxy on our own side. */
	const LOCAL = array(
		'127.0.0.0/8',
		'10.0.0.0/8',
		'172.16.0.0/12',
		'192.168.0.0/16',
		'169.254.0.0/16',
		'100.64.0.0/10',
		'::1/128',
		'fc00::/7',
		'fe80::/10',
	);

	/** Sensitive wherever they appear in a parameter's name. */
	const ANYWHERE = '/passw|passphrase|passcode|secret|token|apikey|accesskey|privatekey|sessid|sessionid|credential|creditcard|cardnumber|signature|bearer|email|passport/';

	/** Sensitive as a whole word of the name. */
	const WORDS = array( 'pass', 'pwd', 'auth', 'authorization', 'session', 'sess', 'sid', 'jwt', 'card', 'cvv', 'cvc', 'csc', 'pan', 'iban', 'otp', 'totp', 'pin', 'sig', 'mail', 'phone', 'mobile', 'tel', 'telephone', 'ssn', 'dob', 'birthday', 'birthdate' );

	/** Secrets on their own (?key=, ?code=) or next to a qualifier. */
	const VAGUE = array( 'key', 'code' );

	const QUALIFIERS = array( 'api', 'access', 'private', 'secret', 'license', 'licence', 'reset', 'activation', 'activate', 'auth', 'verification', 'verify', 'confirm', 'confirmation', 'login', 'sms', 'security', 'backup', 'recovery', 'invite', 'invitation', 'oauth' );

	/**
	 * Reads a connection code from the site's Connect page.
	 *
	 * @param string $code What was pasted.
	 * @return array{endpoint: string, site_key: string, secret_key: string, verify_token: string}|null
	 */
	public static function read_code( $code ) {
		$code = preg_replace( '/\s+/', '', (string) $code );
		if ( ! preg_match( '/^sw1\.([A-Za-z0-9_-]{1,2000})\.([0-9a-f]{8})$/', (string) $code, $m ) ) {
			return null;
		}
		if ( sprintf( '%08x', crc32( $m[1] ) ) !== $m[2] ) {
			return null;
		}
		$json = base64_decode( strtr( $m[1], '-_', '+/' ), false ); // phpcs:ignore WordPress.PHP.DiscouragedPHPFunctions.obfuscation_base64_decode -- The code is base64url so it can be pasted in one piece.
		$data = json_decode( (string) $json, true );
		if ( ! is_array( $data ) || ! isset( $data['e'], $data['k'], $data['s'] ) ) {
			return null;
		}
		$endpoint = is_string( $data['e'] ) ? self::endpoint( $data['e'] ) : null;
		if (
			null === $endpoint ||
			! is_string( $data['k'] ) || ! preg_match( '/^pk_live_[0-9a-f]{24}$/D', $data['k'] ) ||
			! is_string( $data['s'] ) || ! preg_match( '/^sk_live_[A-Za-z0-9_-]{20,128}$/D', $data['s'] )
		) {
			return null;
		}
		// Printed on the website for the ownership check, so only a plain one will do.
		$token = isset( $data['v'] ) && is_string( $data['v'] ) && preg_match( '/^[A-Za-z0-9_-]{8,128}$/D', $data['v'] ) ? $data['v'] : '';
		return array(
			'endpoint'     => $endpoint,
			'site_key'     => $data['k'],
			'secret_key'   => $data['s'],
			'verify_token' => $token,
		);
	}

	/**
	 * The service's address: https anywhere, or plain http to this computer.
	 *
	 * @param string $address Address from a connection code.
	 * @return string|null Scheme, host and port only.
	 */
	private static function endpoint( $address ) {
		$url = parse_url( $address ); // phpcs:ignore WordPress.WP.AlternativeFunctions.parse_url_parse_url -- Works without WordPress.
		if ( ! is_array( $url ) || empty( $url['scheme'] ) || empty( $url['host'] ) || isset( $url['user'] ) ) {
			return null;
		}
		$scheme = strtolower( $url['scheme'] );
		$host   = strtolower( $url['host'] );
		$local  = in_array( $host, array( 'localhost', '127.0.0.1', '[::1]' ), true );
		if ( 'https' !== $scheme && ! ( 'http' === $scheme && $local ) ) {
			return null;
		}
		return $scheme . '://' . $host . ( isset( $url['port'] ) ? ':' . (int) $url['port'] : '' );
	}

	/**
	 * The key that signs events and hashes usernames. The service stores only
	 * this hash of the secret, never the secret.
	 *
	 * @param string $secret_key Secret key.
	 * @return string
	 */
	public static function signing_key( $secret_key ) {
		return hash( 'sha256', $secret_key );
	}

	/**
	 * Headers that prove a call comes from this site.
	 *
	 * @param array  $connection From read_code().
	 * @param string $source     Connector name.
	 * @param string $body       Exact bytes being sent.
	 * @param int    $now_ms     Milliseconds since 1970.
	 * @return array<string, string>
	 */
	public static function signed_headers( array $connection, $source, $body, $now_ms ) {
		$timestamp = sprintf( '%.0f', $now_ms );
		return array(
			'X-Source'    => $source,
			'X-Site-Key'  => $connection['site_key'],
			'X-Timestamp' => $timestamp,
			'X-Signature' => hash_hmac( 'sha256', $timestamp . '.' . $body, self::signing_key( $connection['secret_key'] ) ),
		);
	}

	/**
	 * Usernames and emails never leave the site: the service gets a keyed hash
	 * it can compare but not read.
	 *
	 * @param string $signing_key From signing_key().
	 * @param string $identifier  Username or email.
	 * @return string
	 */
	public static function hash_identifier( $signing_key, $identifier ) {
		return hash_hmac( 'sha256', 'id:v1:' . self::lower( trim( $identifier ) ), $signing_key );
	}

	/**
	 * "jane@gmail.com" becomes "j***@g***.com"; "admin" becomes "a***".
	 *
	 * @param string $identifier Username or email.
	 * @return string
	 */
	public static function mask_identifier( $identifier ) {
		$id = trim( $identifier );
		if ( '' === $id ) {
			return '';
		}
		$first = self::first_char( $id );
		$at    = strrpos( $id, '@' );
		if ( $at ) {
			$domain = substr( $id, $at + 1 );
			$dot    = strrpos( $domain, '.' );
			$tld    = $dot ? substr( $domain, $dot ) : '';
			return self::truncate( $first . '***@' . self::first_char( $domain ) . '***' . $tld, 64 );
		}
		return $first . '***';
	}

	/**
	 * Whose request is this? A forwarding header counts only when the machine
	 * that handed us the request is one that sets it: anyone else can send it
	 * with any address inside, to dodge a block or get someone else blamed.
	 *
	 * @param string   $remote Address the connection came from (REMOTE_ADDR).
	 * @param callable $header Gives a request header by lower-case name, or null.
	 * @return array{ip: string, cloudflare: bool}
	 */
	public static function visitor( $remote, $header ) {
		$peer = self::pack_ip( (string) $remote );
		if ( null === $peer ) {
			return array(
				'ip'         => 'unknown',
				'cloudflare' => false,
			);
		}
		if ( self::in_any( $peer, self::CLOUDFLARE ) ) {
			return self::from_cloudflare( $header, self::tidy_ip( $remote, $peer ) );
		}
		if ( self::in_any( $peer, self::LOCAL ) ) {
			// Read from the right, the end our own proxy wrote.
			$hops = array_reverse( array_slice( explode( ',', (string) $header( 'x-forwarded-for' ) ), -20 ) );
			foreach ( $hops as $hop ) {
				$packed = self::pack_ip( $hop );
				if ( null === $packed ) {
					break; // Everything left of something unreadable is unvouched for.
				}
				if ( self::in_any( $packed, self::LOCAL ) ) {
					continue;
				}
				$ip = self::tidy_ip( $hop, $packed );
				if ( self::in_any( $packed, self::CLOUDFLARE ) ) {
					return self::from_cloudflare( $header, $ip );
				}
				return array(
					'ip'         => $ip,
					'cloudflare' => false,
				);
			}
			$real   = (string) $header( 'x-real-ip' );
			$packed = self::pack_ip( $real );
			if ( null !== $packed && ! self::in_any( $packed, self::LOCAL ) ) {
				return array(
					'ip'         => self::tidy_ip( $real, $packed ),
					'cloudflare' => false,
				);
			}
		}
		return array(
			'ip'         => self::tidy_ip( $remote, $peer ),
			'cloudflare' => false,
		);
	}

	/**
	 * Whether an address belongs to a proxy in front of the site. Refusing one
	 * would refuse every visitor behind it.
	 *
	 * @param string $ip Address.
	 * @return bool
	 */
	public static function is_proxy( $ip ) {
		$packed = self::pack_ip( $ip );
		return null !== $packed && ( self::in_any( $packed, self::CLOUDFLARE ) || self::in_any( $packed, self::LOCAL ) );
	}

	/**
	 * The visitor Cloudflare names.
	 *
	 * @param callable $header Header reader.
	 * @param string   $proxy  Cloudflare's own address, if it names nobody.
	 * @return array{ip: string, cloudflare: bool}
	 */
	private static function from_cloudflare( $header, $proxy ) {
		$sent   = (string) $header( 'cf-connecting-ip' );
		$packed = self::pack_ip( $sent );
		return array(
			'ip'         => null === $packed ? $proxy : self::tidy_ip( $sent, $packed ),
			'cloudflare' => true,
		);
	}

	/**
	 * An address as 16 bytes, IPv4 as its IPv6-mapped form.
	 *
	 * @param string $ip Address.
	 * @return string|null Null if it isn't one.
	 */
	private static function pack_ip( $ip ) {
		$ip = trim( $ip );
		$ip = (string) preg_replace( '/%.*$/', '', $ip );
		if ( false === filter_var( $ip, FILTER_VALIDATE_IP ) ) {
			return null;
		}
		$packed = inet_pton( $ip );
		if ( false === $packed ) {
			return null;
		}
		return 4 === strlen( $packed ) ? str_repeat( "\0", 10 ) . "\xff\xff" . $packed : $packed;
	}

	/**
	 * Whether 16 packed bytes are an IPv4 address.
	 *
	 * @param string $packed From pack_ip().
	 * @return bool
	 */
	private static function is_v4( $packed ) {
		return 0 === strncmp( $packed, str_repeat( "\0", 10 ) . "\xff\xff", 12 );
	}

	/**
	 * One spelling per address: IPv4 dotted, IPv6 in lower case.
	 *
	 * @param string $ip     As received.
	 * @param string $packed From pack_ip().
	 * @return string
	 */
	private static function tidy_ip( $ip, $packed ) {
		if ( self::is_v4( $packed ) ) {
			return (string) inet_ntop( substr( $packed, 12 ) );
		}
		return strtolower( (string) preg_replace( '/%.*$/', '', trim( $ip ) ) );
	}

	/**
	 * Whether a packed address is in a range such as "203.0.113.0/24".
	 *
	 * @param string $packed From pack_ip().
	 * @param string $cidr   Range.
	 * @return bool
	 */
	private static function in_range( $packed, $cidr ) {
		$parts = explode( '/', $cidr );
		$net   = self::pack_ip( $parts[0] );
		if ( null === $net || ! isset( $parts[1] ) || ! ctype_digit( $parts[1] ) || self::is_v4( $net ) !== self::is_v4( $packed ) ) {
			return false;
		}
		$bits = (int) $parts[1] + ( self::is_v4( $net ) ? 96 : 0 );
		if ( $bits > 128 ) {
			return false;
		}
		$bytes = intdiv( $bits, 8 );
		if ( $bytes && 0 !== strncmp( $packed, $net, $bytes ) ) {
			return false;
		}
		$rest = $bits % 8;
		if ( 0 === $rest ) {
			return true;
		}
		$mask = ( 0xff << ( 8 - $rest ) ) & 0xff;
		return ( ord( $packed[ $bytes ] ) & $mask ) === ( ord( $net[ $bytes ] ) & $mask );
	}

	/**
	 * Whether a packed address is in any of the ranges.
	 *
	 * @param string   $packed From pack_ip().
	 * @param string[] $ranges Ranges.
	 * @return bool
	 */
	private static function in_any( $packed, array $ranges ) {
		foreach ( $ranges as $range ) {
			if ( self::in_range( $packed, $range ) ) {
				return true;
			}
		}
		return false;
	}

	/**
	 * Whether a parameter's name says its value is private. Matched word by
	 * word: "api_key" and "apiKey" are, "keyword" and "postcode" aren't.
	 * Hiding a search box's value would hide every attack sent through it.
	 *
	 * @param string $raw_key Name as sent.
	 * @return bool
	 */
	public static function is_sensitive_key( $raw_key ) {
		$key   = substr( rawurldecode( str_replace( '+', ' ', $raw_key ) ), 0, 128 );
		$key   = strtolower( (string) preg_replace( '/([a-z0-9])([A-Z])/', '$1 $2', $key ) );
		$words = preg_split( '/[^a-z0-9]+/', $key, -1, PREG_SPLIT_NO_EMPTY );
		$words = is_array( $words ) ? $words : array();
		if ( preg_match( self::ANYWHERE, implode( '', $words ) ) ) {
			return true;
		}
		if ( array_intersect( $words, self::WORDS ) ) {
			return true;
		}
		return array_intersect( $words, self::VAGUE ) && ( 1 === count( $words ) || array_intersect( $words, self::QUALIFIERS ) );
	}

	/**
	 * A query string with private values replaced. Attack payloads in other
	 * parameters are kept, so you can see what was tried.
	 *
	 * @param string $query With or without the "?".
	 * @return string At most 1 KB.
	 */
	public static function redact_query( $query ) {
		$query = (string) $query;
		if ( '' !== $query && '?' === $query[0] ) {
			$query = substr( $query, 1 );
		}
		if ( '' === $query ) {
			return '';
		}
		$pairs = explode( '&', self::truncate( $query, self::QUERY_MAX * 4 ) );
		foreach ( $pairs as $i => $pair ) {
			$eq = strpos( $pair, '=' );
			if ( false === $eq ) {
				$pairs[ $i ] = self::redact_value( $pair );
				continue;
			}
			$key         = substr( $pair, 0, $eq );
			$pairs[ $i ] = $key . '=' . ( self::is_sensitive_key( $key ) ? self::REDACTED : self::redact_value( substr( $pair, $eq + 1 ) ) );
		}
		return self::truncate( implode( '&', $pairs ), self::QUERY_MAX );
	}

	/**
	 * Personal data and credentials recognisable whatever the parameter is called.
	 *
	 * @param string $value Parameter value.
	 * @return string
	 */
	private static function redact_value( $value ) {
		$value = preg_replace( '/\beyJ[\w-]{5,}\.[\w-]{5,}\.[\w-]*/', self::REDACTED, $value );
		$value = preg_replace( '/[a-z0-9._+-]{1,64}(?:@|%40)[a-z0-9-]{1,63}(?:\.[a-z0-9-]{1,63}){1,4}/i', self::REDACTED, (string) $value );
		$value = preg_replace_callback(
			'/\b\d(?:(?:[ +-]|%20)?\d){12,18}\b/',
			static function ( $m ) {
				$digits = preg_replace( '/%20|\D/', '', $m[0] );
				return self::luhn( (string) $digits ) ? self::REDACTED : $m[0];
			},
			(string) $value
		);
		return (string) $value;
	}

	/**
	 * The check every payment card number passes.
	 *
	 * @param string $digits Digits only.
	 * @return bool
	 */
	private static function luhn( $digits ) {
		$sum = 0;
		$len = strlen( $digits );
		for ( $i = 0; $i < $len; $i++ ) {
			$d = (int) $digits[ $len - 1 - $i ];
			if ( 1 === $i % 2 ) {
				$d = $d > 4 ? $d * 2 - 9 : $d * 2;
			}
			$sum += $d;
		}
		return 0 === $sum % 10;
	}

	/**
	 * Whether an address or query looks like someone testing for weaknesses.
	 *
	 * @param string|null $text Path or query.
	 * @return bool
	 */
	public static function looks_odd( $text ) {
		if ( null === $text || '' === $text ) {
			return false;
		}
		$spaced = str_replace( '+', ' ', $text );
		$plain  = $text . ' ' . rawurldecode( $spaced );
		return 1 === preg_match( '/[\'"<>;(){}`$\\\\]|\.\.|%2e%2e|%27|%22|%3c|%3e|%00|union\s|select\s|<script|jndi:/i', $plain )
			|| 1 === preg_match( '/\b(or|and)\s+(not\s+)?\d+\s*(=|like\b)|\border\s+by\s+\d/i', $plain );
	}

	/**
	 * Whether an event is worth sending whole: everything but ordinary,
	 * successful page views, which are folded into counts.
	 *
	 * @param array $event Event.
	 * @return bool
	 */
	public static function needs_detail( array $event ) {
		if ( 'request' !== $event['type'] || ( isset( $event['status'] ) && $event['status'] >= 400 ) ) {
			return true;
		}
		if ( ! in_array( isset( $event['method'] ) ? $event['method'] : 'GET', array( 'GET', 'HEAD', 'OPTIONS' ), true ) ) {
			return true;
		}
		return self::looks_odd( isset( $event['query'] ) ? $event['query'] : null ) || self::looks_odd( isset( $event['path'] ) ? $event['path'] : null );
	}

	/**
	 * Whether an event should be reported within seconds: sign-ins, account and
	 * settings changes, refusals and anything that looks like an attack.
	 *
	 * @param array $event Event.
	 * @return bool
	 */
	public static function is_urgent( array $event ) {
		return 'request' !== $event['type']
			|| ( isset( $event['status'] ) && in_array( $event['status'], array( 401, 403 ), true ) )
			|| self::looks_odd( isset( $event['query'] ) ? $event['query'] : null )
			|| self::looks_odd( isset( $event['path'] ) ? $event['path'] : null );
	}

	/**
	 * Splits events into calls the service accepts: at most BATCH_MAX events
	 * and well under its size limit, however long the addresses in them are.
	 *
	 * @param array[] $events Events.
	 * @return array[] Lists of events.
	 */
	public static function batches( array $events ) {
		$batches = array();
		$batch   = array();
		$size    = 0;
		foreach ( $events as $event ) {
			$bytes = strlen( self::encode( array( $event ) ) );
			if ( $batch && ( count( $batch ) >= self::BATCH_MAX || $size + $bytes > self::BATCH_BYTES ) ) {
				$batches[] = $batch;
				$batch     = array();
				$size      = 0;
			}
			$batch[] = $event;
			$size   += $bytes;
		}
		if ( $batch ) {
			$batches[] = $batch;
		}
		return $batches;
	}

	/**
	 * Repeats of a routine request become one event with a count. It keeps the
	 * time of the first and how long the rest took, so a slow trickle isn't
	 * mistaken for a burst.
	 *
	 * @param array[] $events Events, oldest first.
	 * @return array[]
	 */
	public static function fold( array $events ) {
		$out     = array();
		$buckets = array();
		foreach ( $events as $event ) {
			if ( self::needs_detail( $event ) ) {
				$out[] = $event;
				continue;
			}
			$key = '';
			foreach ( array( 'ip', 'method', 'path', 'status', 'ua', 'country' ) as $field ) {
				$key .= ( isset( $event[ $field ] ) ? $event[ $field ] : '' ) . '|';
			}
			$count = isset( $event['count'] ) ? $event['count'] : 1;
			$span  = isset( $event['spanMs'] ) ? $event['spanMs'] : 0;
			if ( ! isset( $buckets[ $key ] ) ) {
				unset( $event['query'] );
				$event['count']  = $count;
				$out[]           = $event;
				$buckets[ $key ] = count( $out ) - 1;
				continue;
			}
			$first           = &$out[ $buckets[ $key ] ];
			$first['count'] += $count;
			$first['spanMs'] = min( 3600000, max( isset( $first['spanMs'] ) ? $first['spanMs'] : 0, $event['ts'] + $span - $first['ts'] ) );
			unset( $first );
		}
		return $out;
	}

	/**
	 * Whether any entry of a list applies to a visitor.
	 *
	 * @param array[] $entries Entries with match, value and expiresAt.
	 * @param array   $subject With ip, country and ua.
	 * @param int     $now_ms  Milliseconds since 1970.
	 * @return bool
	 */
	public static function listed( array $entries, array $subject, $now_ms ) {
		$packed = isset( $subject['ip'] ) ? self::pack_ip( $subject['ip'] ) : null;
		foreach ( $entries as $entry ) {
			if ( ! empty( $entry['expiresAt'] ) && $entry['expiresAt'] <= $now_ms ) {
				continue;
			}
			$value = isset( $entry['value'] ) ? (string) $entry['value'] : '';
			switch ( isset( $entry['match'] ) ? $entry['match'] : '' ) {
				case 'ip':
					if ( null !== $packed && self::pack_ip( $value ) === $packed ) {
						return true;
					}
					break;
				case 'cidr':
					if ( null !== $packed && self::in_range( $packed, $value ) ) {
						return true;
					}
					break;
				case 'country':
					if ( ! empty( $subject['country'] ) && strtoupper( $value ) === $subject['country'] ) {
						return true;
					}
					break;
				case 'user_agent':
					if ( strlen( $value ) >= 3 && ! empty( $subject['ua'] ) && false !== stripos( $subject['ua'], $value ) ) {
						return true;
					}
					break;
			}
		}
		return false;
	}

	/**
	 * JSON for the queue and the service. Attackers send broken text on
	 * purpose; it is replaced, never a reason to lose the event.
	 *
	 * @param mixed $data Data.
	 * @return string ASCII only, so it fits any database's character set.
	 */
	public static function json( $data ) {
		return (string) json_encode( $data, JSON_UNESCAPED_SLASHES | JSON_INVALID_UTF8_SUBSTITUTE ); // phpcs:ignore WordPress.WP.AlternativeFunctions.json_encode_json_encode -- Works without WordPress, and wp_json_encode() would drop broken text.
	}

	/**
	 * The body of one call to the service.
	 *
	 * @param array[] $events At most BATCH_MAX.
	 * @return string
	 */
	public static function encode( array $events ) {
		return self::json( array( 'events' => array_values( $events ) ) );
	}

	/**
	 * Cuts text to a number of bytes without splitting a character.
	 *
	 * @param string $text Text.
	 * @param int    $max  Bytes.
	 * @return string
	 */
	public static function truncate( $text, $max ) {
		if ( strlen( $text ) <= $max ) {
			return $text;
		}
		// Step back while the cut would land inside a character.
		while ( $max > 0 && 0x80 === ( ord( $text[ $max ] ) & 0xC0 ) ) {
			--$max;
		}
		return substr( $text, 0, $max );
	}

	/**
	 * Lower case, for more than English where the server can.
	 *
	 * @param string $text Text.
	 * @return string
	 */
	private static function lower( $text ) {
		return function_exists( 'mb_strtolower' ) ? mb_strtolower( $text, 'UTF-8' ) : strtolower( $text );
	}

	/**
	 * First character, not first byte.
	 *
	 * @param string $text Text.
	 * @return string
	 */
	private static function first_char( $text ) {
		return preg_match( '/^./us', $text, $m ) ? $m[0] : '';
	}
}
