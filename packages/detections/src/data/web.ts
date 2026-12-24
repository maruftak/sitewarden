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
  /\/wp-admin\/admin-ajax\.php\?.{0,200}action=revslider_show_image/, // RevSlider LFI
  /\/hnap1\b/, // D-Link HNAP
  /\/boaform\/admin\/formlogin/,
  /\/gponform\/diag_form/,
  /\/actuator\/(gateway\/routes|env|heapdump|jolokia)/, // Spring Boot actuators / CVE-2022-22947
  /\/_ignition\/execute-solution/, // CVE-2021-3129
  /\/solr\/admin\/cores\?.{0,200}action=/,
  /\/autodiscover\/autodiscover\.json\?.{0,200}@/, // ProxyShell
  /\/mifs\/\.;\/services\//, // MobileIron
  /\/remote\/fgt_lang\?lang=\/\.\./, // FortiOS
  /\/dana-na\/.{0,200}\.\.\//, // Pulse Secure
  /\/index\.php\?s=\/?index\/\\?think\\app\/invokefunction/, // ThinkPHP RCE
  /\/setup\.cgi\?next_file=netgear\.cfg/,
  /\/shell\?cd ?\/tmp/,
  /\/console\/css\/%252e%252e/, // WebLogic
  /\/jenkins\/script\b/,
];

/** Pages people sign in on, wherever the site keeps them (AUTH-010). Matched on the last part of the path. */
export const LOGIN_PAGE =
  /(^|\/)(wp-login\.php|(log|sign)[-_]?in(\.(php|aspx?|jsp|html?))?|authenticate|administrator(\/index\.php)?|auth\/callback\/credentials|j_(spring_)?security_check)\/?$/;

/** Sensitive paths (WEB-007) that answer with a web page when they're real. */
export const HTML_BY_NATURE = /(^|\/)(phpinfo|info)\.php$|(^|\/)server-status$/;

/** Hidden files and backups nobody should serve (WEB-007). */
export const SENSITIVE_FILE =
  /(^|\/)(\.env(\.[a-z0-9_-]+)?|\.git\/|\.git$|\.svn\/|\.hg\/|\.aws\/|\.ssh\/|\.ds_store$|\.htpasswd$|\.htaccess$|\.npmrc$|\.dockercfg$|\.bash_history$|wp-config\.php[.~_-]?(bak|old|save|swp|txt|orig|backup)?$|config\.(php|json|ya?ml|inc)\.(bak|old|orig)$|(backup|db|database|dump|site|www|wordpress)\.(sql|zip|tar|tar\.gz|tgz|7z|rar|bak)$|phpinfo\.php$|info\.php$|server-status$|\.vscode\/|id_rsa$|web\.config\.(bak|old)$|credentials(\.json)?$)/;

/** Files a server runs rather than serves. */
export const SCRIPT_FILE = /\.(php\d?|phtml|phar|jspx?|aspx?|cgi|pl)$/;

/** Folders that hold what visitors uploaded: a script answering here is alarming (WEB-014). */
export const UPLOAD_FOLDER = /\/(wp-content\/uploads|uploads?|files|media|tmp)\//;

/**
 * Folders of the site's own static files. Real sites do keep scripts here
 * (image resizers, minifiers), so a visit alone proves nothing: it takes a
 * POST or a command parameter to look like a web shell.
 */
export const STATIC_FOLDER = /\/(images?|img|cache|assets|css|js|fonts?)\//;
export const COMMAND_PARAM = /(^|&)(cmd|exec|execute|command|shell|eval)=/;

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
