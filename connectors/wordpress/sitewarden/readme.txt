=== SiteWarden ===
Contributors: maruftak
Tags: security, monitoring, firewall, brute force, login
Requires at least: 5.8
Tested up to: 7.2
Requires PHP: 7.4
Stable tag: 1.0.0
License: GPLv2 or later
License URI: https://www.gnu.org/licenses/gpl-2.0.html

Notices attacks, password guessing and suspicious changes on your website, and tells you what to do about them in plain English.

== Description ==

SiteWarden watches your website and tells you when something is wrong, in words you don't need to be an expert for.

This plugin reports what happens on your site to your SiteWarden account:

* **Attacks.** Attempts to get at your database, files or accounts, and whether they look like they worked.
* **Password guessing.** Failed sign-ins on the login page, XML-RPC and application passwords.
* **Signs of a break-in.** A new administrator (including one written straight into the database, which other tools can miss), plugins or themes installed or edited, registration opened up, security plugins switched off.
* **Visitors and bots.** Who visits, which are bots, and which bots only pretend to be Google.

You can also have the plugin refuse visitors on your block list.

It works after your visitor already has their page, so it doesn't slow your site down. If SiteWarden can't be reached, your site carries on as normal and the reports are sent later.

= What is sent =

This plugin sends data to the SiteWarden service at the address in your connection code. It needs that to work, and sends nothing until you connect it.

* For each request that WordPress handles: time, IP address, page address, method, response code, how long it took, and the browser's name.
* For each sign-in, new account or change to the site: what happened, plus a scrambled code for the account that only your site can produce and a hint such as "j***". Never the username, email address or password.
* Passwords, tokens, email addresses and card numbers in page addresses are removed before anything leaves your site. Form contents and cookies are never sent.

= What it can't see =

* Pages that a cache serves before WordPress starts. Attacks are rarely served from a cache, but visitor numbers will be lower.
* Files your web server handles by itself, such as images, or a script that was uploaded to your site. SiteWarden's server agent or Cloudflare connector sees those too.

== Installation ==

1. In SiteWarden, add your website and choose WordPress on its Connect page.
2. In WordPress, go to Plugins → Add New → Upload Plugin, choose the file and activate it.
3. Go to Settings → SiteWarden, paste the connection code and press Connect.
4. Back in SiteWarden, press "Check now". The plugin answers the ownership check for you.

To keep the code out of your database, put it in wp-config.php instead:

`define( 'SITEWARDEN_CODE', 'sw1.…' );`

== Frequently Asked Questions ==

= It says my address is different from my real one =

Your site is behind a proxy that SiteWarden doesn't know, so every visitor seems to come from the same place. Cloudflare and proxies on your host's own network work by themselves. For anything else, ask your host which header holds the visitor's address and add this to a file in wp-content/mu-plugins:

`add_filter( 'sitewarden_visitor_ip', function ( $ip ) {
	return $_SERVER['HTTP_X_SUCURI_CLIENTIP'] ?? $ip; // Sucuri, for example.
} );`

Only do this if every request passes through that proxy. Otherwise anyone can pretend to be someone else.

= I blocked myself =

Remove your address from the block list in SiteWarden: it takes effect within a few minutes. Or add this line to wp-config.php:

`define( 'SITEWARDEN_NO_BLOCK', true );`

= Does it replace a firewall? =

No. It tells you what's happening and can refuse addresses you choose. Keep WordPress and your plugins up to date: that stops most break-ins.

= What happens when I delete it? =

Its settings and its table are removed.

== Changelog ==

= 1.0.0 =
* First version.
