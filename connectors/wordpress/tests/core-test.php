<?php
/**
 * Tests for the PHP core: php connectors/wordpress/tests/core-test.php
 *
 * No framework, so it runs anywhere PHP does. The vectors are the ones the
 * TypeScript and Python connectors are tested with.
 *
 * @package SiteWarden
 */

define( 'SITEWARDEN_LOADED', true );
require __DIR__ . '/../sitewarden/includes/class-sitewarden-core.php';

error_reporting( E_ALL );
set_error_handler(
	static function ( $no, $message, $file, $line ) {
		throw new ErrorException( $message, 0, $no, $file, $line );
	}
);

$passed = 0;
$failed = 0;
/**
 * Compares and counts.
 *
 * @param mixed  $actual   What came out.
 * @param mixed  $expected What should have.
 * @param string $label    What was tested.
 */
function same( $actual, $expected, $label ) {
	global $passed, $failed;
	if ( $actual === $expected ) {
		++$passed;
		return;
	}
	++$failed;
	fwrite( STDERR, "FAIL $label\n  expected " . var_export( $expected, true ) . "\n  actual   " . var_export( $actual, true ) . "\n" );
}
/**
 * Loads a vector file.
 *
 * @param string $name File name without extension.
 * @return array
 */
function vectors( $name ) {
	return json_decode( file_get_contents( __DIR__ . "/../../../packages/shared/test/vectors/$name.json" ), true );
}

foreach ( vectors( 'redact' )['cases'] as $case ) {
	same( SiteWarden_Core::redact_query( $case[0] ), $case[1], "redact $case[0]" );
	same( SiteWarden_Core::redact_query( $case[1] ), $case[1], "redacting twice $case[0]" );
}

foreach ( vectors( 'client-ip' )['cases'] as $case ) {
	$headers = $case['headers'];
	$header  = static function ( $name ) use ( $headers ) {
		return isset( $headers[ $name ] ) ? $headers[ $name ] : null;
	};
	same(
		SiteWarden_Core::visitor( $case['remote'], $header ),
		array(
			'ip'         => $case['ip'],
			'cloudflare' => $case['cloudflare'],
		),
		'visitor: ' . $case['why']
	);
}

$codes = vectors( 'connection-code' );
foreach ( array_merge( $codes['valid'], array( $codes['tokenIgnored'] ) ) as $case ) {
	same(
		SiteWarden_Core::read_code( ' ' . substr( $case['code'], 0, 30 ) . "\n" . substr( $case['code'], 30 ) ),
		array(
			'endpoint'     => $case['connection']['endpoint'],
			'site_key'     => $case['connection']['siteKey'],
			'secret_key'   => $case['connection']['secretKey'],
			'verify_token' => isset( $case['connection']['verifyToken'] ) ? $case['connection']['verifyToken'] : '',
		),
		'code for ' . $case['connection']['endpoint']
	);
}
foreach ( $codes['invalid'] as $case ) {
	same( SiteWarden_Core::read_code( $case['code'] ), null, 'code: ' . $case['why'] );
}

foreach ( vectors( 'signing' )['cases'] as $case ) {
	$headers = SiteWarden_Core::signed_headers(
		array(
			'site_key'   => $case['siteKey'],
			'secret_key' => $case['secretKey'],
		),
		'wordpress',
		$case['body'],
		$case['timestamp']
	);
	same( $headers['X-Signature'], $case['signature'], 'signature' );
	same( $headers['X-Timestamp'], (string) $case['timestamp'], 'timestamp' );
	$key = SiteWarden_Core::signing_key( $case['secretKey'] );
	foreach ( $case['identifiers'] as $id ) {
		same( SiteWarden_Core::hash_identifier( $key, $id['identifier'] ), $id['hash'], 'hash of ' . $id['identifier'] );
		same( SiteWarden_Core::mask_identifier( $id['identifier'] ), $id['hint'], 'hint for ' . $id['identifier'] );
	}
}

foreach ( vectors( 'folding' )['cases'] as $case ) {
	same( SiteWarden_Core::needs_detail( $case['event'] ), $case['detail'], 'detail: ' . $case['why'] );
}
$page = array(
	'type'   => 'request',
	'ts'     => 1000,
	'ip'     => '203.0.113.7',
	'method' => 'GET',
	'path'   => '/',
	'query'  => 'a=1',
	'status' => 200,
);
$sqli = array( 'query' => "id=1' OR '1'='1" ) + $page;
$out  = SiteWarden_Core::fold( array( $page, $sqli, array( 'ts' => 31000 ) + $page, array( 'ts' => 61000 ) + $page ) );
same( count( $out ), 2, 'folded into two' );
same( array( $out[0]['count'], $out[0]['ts'], $out[0]['spanMs'], isset( $out[0]['query'] ) ), array( 3, 1000, 60000, false ), 'the folded page' );
same( $out[1], $sqli, 'the attack is kept whole' );

$json = SiteWarden_Core::encode( array( array( 'path' => "/\xff\xfe<script>" ) ) );
same( json_decode( $json, true )['events'][0]['path'], "/\u{FFFD}\u{FFFD}<script>", 'broken text never loses an event' );
same( SiteWarden_Core::truncate( 'ééé', 3 ), 'é', 'no split characters' );
same( SiteWarden_Core::truncate( 'abc', 10 ), 'abc', 'short text' );
same( SiteWarden_Core::truncate( '日本', 5 ), '日', 'three-byte characters' );

$now   = 1800000000000;
$lists = array(
	array( 'match' => 'ip', 'value' => '203.0.113.9' ),
	array( 'match' => 'ip', 'value' => '2001:DB8::0:1' ),
	array( 'match' => 'cidr', 'value' => '198.51.100.0/25' ),
	array( 'match' => 'country', 'value' => 'xx' ),
	array( 'match' => 'user_agent', 'value' => 'EvilBot' ),
	array( 'match' => 'user_agent', 'value' => 'a' ),
	array( 'match' => 'ip', 'value' => '192.0.2.1', 'expiresAt' => $now - 1 ),
	array( 'match' => 'regex', 'value' => '.*' ),
	array( 'match' => 'cidr', 'value' => '0.0.0.0/99' ),
	array(),
);
foreach (
	array(
		array( array( 'ip' => '203.0.113.9' ), true ),
		array( array( 'ip' => '2001:db8::1' ), true ),
		array( array( 'ip' => '198.51.100.127' ), true ),
		array( array( 'ip' => '198.51.100.128' ), false ),
		array( array( 'ip' => '192.0.2.1' ), false ),
		array( array( 'ip' => '192.0.2.2', 'country' => 'XX' ), true ),
		array( array( 'ip' => '192.0.2.2', 'ua' => 'Mozilla evilbot/2' ), true ),
		array( array( 'ip' => 'unknown', 'ua' => 'a normal browser' ), false ),
	) as $case
) {
	same( SiteWarden_Core::listed( $lists, $case[0], $now ), $case[1], 'listed ' . json_encode( $case[0] ) );
}

$start = microtime( true );
foreach ( array( 'a@', '4 ', 'eyJaaaaa.', '&', '%40a.' ) as $junk ) {
	SiteWarden_Core::redact_query( str_repeat( $junk, 200000 ) );
}
same( microtime( true ) - $start < 0.5, true, 'a hostile query is no slower than a long one' );

echo "$passed passed, $failed failed\n";
exit( $failed ? 1 : 0 );
