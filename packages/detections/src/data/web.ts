/** Path lists for web rules (SPEC §9.3). Data, refreshed by hand and with rule fixtures. */

/** Admin and login pages scanners look for (WEB-008). */
export const ADMIN_PATHS = [
  "/wp-admin",
  "/wp-login.php",
  "/administrator",
  "/admin",
  "/admin.php",
  "/admin/login",
  "/phpmyadmin",
  "/pma",
  "/myadmin",
  "/adminer.php",
  "/manager/html",
  "/cpanel",
  "/webmail",
  "/user/login",
  "/login.php",
  "/panel",
  "/backend",
  "/cms",
  "/typo3",
  "/umbraco",
  "/bitrix/admin",
  "/craft/admin",
  "/ghost",
  "/django-admin",
  "/admin/config",
] as const;

/** Known exploit paths for published vulnerabilities (WEB-011). Matched on the decoded, lower-cased path + query. */
export const EXPLOIT_PATTERNS: readonly RegExp[] = [
  /\/vendor\/phpunit\/phpunit\/src\/util\/php\/eval-stdin\.php/, // CVE-2017-9841
  /\/cgi-bin\/(\.{1,2}\/)+/, // CVE-2021-41773/42013 after decoding
  /\/wp-content\/plugins\/wp-file-manager\/lib\/php\/connector\.minimal\.php/, // CVE-2020-25213
  /\/wp-admin\/admin-ajax\.php\?.*action=revslider_show_image.*img=/, // RevSlider LFI
  /\/hnap1\b/, // D-Link HNAP
  /\/boaform\/admin\/formlogin/,
  /\/gponform\/diag_form/,
  /\/actuator\/(gateway\/routes|env|heapdump|jolokia)/, // Spring Boot actuators / CVE-2022-22947
  /\/_ignition\/execute-solution/, // CVE-2021-3129
  /\/solr\/admin\/cores\?.*action=/,
  /\/autodiscover\/autodiscover\.json\?.*@/, // ProxyShell
  /\/mifs\/\.;\/services\//, // MobileIron
  /\/remote\/fgt_lang\?lang=\/\.\./, // FortiOS
  /\/dana-na\/.*\.\.\//, // Pulse Secure
  /\/index\.php\?s=\/?index\/\\?think\\app\/invokefunction/, // ThinkPHP RCE
  /\/setup\.cgi\?next_file=netgear\.cfg/,
  /\/shell\?cd ?\/tmp/,
  /\/console\/css\/%252e%252e/, // WebLogic
  /\/jenkins\/script\b/,
];

/** Hidden files and backups nobody should serve (WEB-007). */
export const SENSITIVE_FILE =
  /(^|\/)(\.env(\.[a-z0-9_-]+)?|\.git\/|\.git$|\.svn\/|\.hg\/|\.aws\/|\.ssh\/|\.ds_store$|\.htpasswd$|\.htaccess$|\.npmrc$|\.dockercfg$|\.bash_history$|wp-config\.php[.~_-]?(bak|old|save|swp|txt|orig|backup)?$|config\.(php|json|ya?ml|inc)\.(bak|old|orig)$|(backup|db|database|dump|site|www|wordpress)\.(sql|zip|tar|tar\.gz|tgz|7z|rar|bak)$|phpinfo\.php$|info\.php$|server-status$|\.vscode\/|id_rsa$|web\.config\.(bak|old)$|credentials(\.json)?$)/;

/** Script files in folders meant for uploads and images (WEB-014). */
export const UPLOAD_SCRIPT =
  /\/(wp-content\/uploads|uploads?|images?|img|files|media|tmp|cache|assets)\/[^?#]*\.(php\d?|phtml|phar|jsp|jspx|aspx?|cgi|pl)$/;

/** Well-known web shell file names (WEB-014). */
export const SHELL_NAMES =
  /(^|\/)(c99|r57|wso|b374k|alfa|alfa-rex|mini|indoxploit|leafmailer|fox|shell|cmd|webshell|priv8|madspot)\.(php\d?|phtml|jsp|aspx?)$/;

export const UNUSUAL_METHODS: ReadonlySet<string> = new Set([
  "TRACE",
  "TRACK",
  "DEBUG",
  "CONNECT",
  "PROPFIND",
  "PROPPATCH",
  "MKCOL",
  "COPY",
  "MOVE",
  "LOCK",
  "UNLOCK",
  "SEARCH",
]);
