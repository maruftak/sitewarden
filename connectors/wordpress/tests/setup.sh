#!/usr/bin/env bash
# Puts a throwaway WordPress with the plugin in <folder> and serves it, for
# connectors/test/wordpress.test.ts. Needs git, curl and PHP with SQLite.
#
#   setup.sh <folder> [version] [port]
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
dir=${1:?folder}; version=${2:-7.2}; port=${3:-8089}
mkdir -p "$dir"; cd "$dir"
fetch() { [ -d "$3" ] || git -c advice.detachedHead=false clone -q --depth 1 ${2:+-b "$2"} "https://github.com/WordPress/$1.git" "$3"; }
fetch WordPress "$version" site
fetch sqlite-database-integration v3.2.1 sqlite
[ -f wp-cli.phar ] || curl -sSfL -o wp-cli.phar https://raw.githubusercontent.com/wp-cli/builds/gh-pages/phar/wp-cli.phar
wp() { php -d error_reporting=0 "$dir/wp-cli.phar" --allow-root --path="$dir/site" "$@"; }

if [ ! -f site/wp-config.php ]; then
  mkdir -p site/wp-content/mu-plugins
  # -L: the driver is a link to another folder of that repository.
  cp -rL sqlite/packages/plugin-sqlite-database-integration site/wp-content/mu-plugins/sqlite-database-integration
  sed -e "s#{SQLITE_IMPLEMENTATION_FOLDER_PATH}#$dir/site/wp-content/mu-plugins/sqlite-database-integration#" \
    -e "s#{SQLITE_PLUGIN}#sqlite-database-integration/load.php#" sqlite/packages/plugin-sqlite-database-integration/db.copy > site/wp-content/db.php
  wp config create --dbname=x --dbuser=x --dbpass=x --skip-check --extra-php <<'P'
define( 'SITEWARDEN_TEST', true );
define( 'WP_ENVIRONMENT_TYPE', 'local' );
define( 'WP_HTTP_BLOCK_EXTERNAL', true );
define( 'WP_ACCESSIBLE_HOSTS', '127.0.0.1' );
define( 'WP_DEBUG', true );
define( 'WP_DEBUG_LOG', true );
define( 'WP_DEBUG_DISPLAY', false );
define( 'AUTOMATIC_UPDATER_DISABLED', true );
P
  wp core install --url="http://127.0.0.1:$port" --title=Test --admin_user=boss \
    --admin_password=correct-horse --admin_email=boss@example.com --skip-email
  # wp-cli guesses the address from the folder it runs in.
  wp option update siteurl "http://127.0.0.1:$port" > /dev/null
  wp rewrite structure '/%postname%/' > /dev/null
fi
rm -rf site/wp-content/plugins/sitewarden
cp -r "$here/../sitewarden" site/wp-content/plugins/sitewarden
cp "$here/helper.php" site/wp-content/mu-plugins/sitewarden-test.php
wp plugin activate sitewarden

# PHP's own server, several workers so that WordPress can call its scheduler.
cat > router.php <<'P'
<?php
$path = parse_url( $_SERVER['REQUEST_URI'], PHP_URL_PATH );
$file = realpath( __DIR__ . '/site' . $path );
if ( $file && 0 === strpos( $file, __DIR__ . '/site/' ) && is_file( $file ) ) {
	return false;
}
if ( $file && is_file( $file . '/index.php' ) ) {
	$_SERVER['SCRIPT_NAME'] = rtrim( $path, '/' ) . '/index.php';
	require $file . '/index.php';
	return;
}
$_SERVER['SCRIPT_NAME'] = '/index.php';
require __DIR__ . '/site/index.php';
P
if [ -f server.pid ] && kill -0 "$(cat server.pid)" 2> /dev/null; then kill "$(cat server.pid)"; sleep 1; fi
PHP_CLI_SERVER_WORKERS=6 nohup php -d display_errors=0 -d log_errors=1 -d error_log="$dir/php.log" \
  -S "127.0.0.1:$port" -t site router.php > server.log 2>&1 &
echo $! > server.pid
for _ in $(seq 50); do curl -sf -o /dev/null "http://127.0.0.1:$port/" && break; sleep 0.2; done
echo "WORDPRESS_URL=http://127.0.0.1:$port"
