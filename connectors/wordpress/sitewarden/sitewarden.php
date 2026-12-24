<?php
/**
 * Plugin Name:       SiteWarden
 * Plugin URI:        https://github.com/maruftak/sitewarden
 * Description:       Notices attacks, password guessing and suspicious changes on your website, and tells you what to do about them in plain English. Needs a free SiteWarden account.
 * Version:           1.0.0
 * Requires at least: 5.8
 * Requires PHP:      7.4
 * Author:            SiteWarden
 * License:           GPL-2.0-or-later
 * License URI:       https://www.gnu.org/licenses/gpl-2.0.html
 * Text Domain:       sitewarden
 *
 * @package SiteWarden
 */

defined( 'ABSPATH' ) || exit;

define( 'SITEWARDEN_VERSION', '1.0.0' );
define( 'SITEWARDEN_FILE', __FILE__ );
define( 'SITEWARDEN_LOADED', true );

require_once __DIR__ . '/includes/class-sitewarden-core.php';
require_once __DIR__ . '/includes/class-sitewarden-queue.php';
require_once __DIR__ . '/includes/class-sitewarden-service.php';
require_once __DIR__ . '/includes/class-sitewarden-monitor.php';
require_once __DIR__ . '/includes/class-sitewarden-settings.php';

SiteWarden_Monitor::start();
if ( is_admin() ) {
	SiteWarden_Settings::start();
}
