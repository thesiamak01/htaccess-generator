<?php
require_once 'config.php';

class HtaccessGenerator {
    private $rules = [];
    private $options = [];

    public function __construct($options = []) {
        global $defaultOptions;
        $this->options = $this->mergeOptions($defaultOptions, $options);
    }

    private function mergeOptions($default, $custom) {
        $result = $default;

        foreach ($custom as $category => $settings) {
            if (isset($result[$category]) && is_array($result[$category]) && is_array($settings)) {
                foreach ($settings as $key => $value) {
                    $result[$category][$key] = $value;
                }
            } else {
                $result[$category] = $settings;
            }
        }

        return $result;
    }

    public function generate() {
        $this->rules = [];

        $this->addSecurityRules();
        $this->addPerformanceRules();
        $this->addRewriteRules();
        $this->addAccessControlRules();
        $this->addHeaderRules();
        $this->addCachingRules();
        $this->addMimeTypes();
        $this->addCustomRules();
        $this->addErrorPages();

        return implode("\n", $this->rules);
    }

    private function addSecurityRules() {
        $sec = $this->options['security'];

        if ($sec['hide_server_info'] ?? true) {
            $this->rules[] = 'ServerTokens Prod';
            $this->rules[] = 'ServerSignature Off';
        }

        if ($sec['prevent_indexing'] ?? true) {
            $this->rules[] = 'Options -Indexes';
        }

        if ($sec['limit_request_body'] ?? true) {
            $size = ($sec['request_body_size'] ?? 10) * 1024 * 1024; // تبدیل به بایت
            $this->rules[] = "LimitRequestBody {$size}";
        }

        if ($sec['block_sensitive_files'] ?? true) {
            global $sensitiveFiles;
            $this->rules[] = '<FilesMatch "\.(' . implode('|', $sensitiveFiles) . ')$">';
            $this->rules[] = '    Require all denied';
            $this->rules[] = '</FilesMatch>';
        }

        if (($sec['sql_injection_protection'] ?? true) || ($sec['xss_protection'] ?? true)) {
            $this->rules[] = '<IfModule mod_rewrite.c>';
            $this->rules[] = '    RewriteEngine On';

            $conditions = [];
            if ($sec['sql_injection_protection'] ?? true) {
                $conditions = array_merge($conditions, [
                    '(union\s+select)',
                    '(insert\s+into)',
                    '(update\s+set)',
                    '(delete\s+from)',
                    '(drop\s+table)',
                    '(exec\s+\(\))'
                ]);
            }

            if ($sec['xss_protection'] ?? true) {
                $conditions = array_merge($conditions, [
                    '(<script>)',
                    '(javascript:)',
                    '(onload=)',
                    '(onerror=)',
                    '(onclick=)'
                ]);
            }

            foreach ($conditions as $condition) {
                $this->rules[] = "    RewriteCond %{QUERY_STRING} {$condition} [NC]";
            }

            if (!empty($conditions)) {
                $this->rules[] = '    RewriteRule .* - [F]';
            }
            $this->rules[] = '</IfModule>';
        }

        $this->rules[] = '';
    }

    private function addPerformanceRules() {
        $perf = $this->options['performance'];

        if ($perf['keep_alive'] ?? true) {
            $this->rules[] = 'KeepAlive On';
            $this->rules[] = "KeepAliveTimeout " . ($perf['keep_alive_timeout'] ?? 15);
        }

        if ($perf['content_encoding'] ?? true) {
            $this->rules[] = '<IfModule mod_deflate.c>';
            $this->rules[] = '    AddOutputFilterByType DEFLATE text/plain';
            $this->rules[] = '    AddOutputFilterByType DEFLATE text/html';
            $this->rules[] = '    AddOutputFilterByType DEFLATE text/xml';
            $this->rules[] = '    AddOutputFilterByType DEFLATE text/css';
            $this->rules[] = '    AddOutputFilterByType DEFLATE text/javascript';
            $this->rules[] = '    AddOutputFilterByType DEFLATE application/xml';
            $this->rules[] = '    AddOutputFilterByType DEFLATE application/xhtml+xml';
            $this->rules[] = '    AddOutputFilterByType DEFLATE application/rss+xml';
            $this->rules[] = '    AddOutputFilterByType DEFLATE application/javascript';
            $this->rules[] = '    AddOutputFilterByType DEFLATE application/x-javascript';
            $this->rules[] = '    AddOutputFilterByType DEFLATE application/json';
            $this->rules[] = '    AddOutputFilterByType DEFLATE application/font-woff';
            $this->rules[] = '    AddOutputFilterByType DEFLATE application/font-woff2';
            $this->rules[] = '    AddOutputFilterByType DEFLATE image/svg+xml';
            $this->rules[] = '</IfModule>';
        }

        if ($perf['server_signature'] ?? false) {
            $this->rules[] = 'ServerSignature On';
        } else {
            $this->rules[] = 'ServerSignature Off';
        }

        $this->rules[] = '';
    }

    private function addRewriteRules() {
        $rewrite = $this->options['rewrite'];

        if (!($rewrite['enable_rewrite'] ?? true)) return;

        $this->rules[] = '<IfModule mod_rewrite.c>';
        $this->rules[] = '    RewriteEngine On';

        if (!empty($rewrite['base_path'])) {
            $this->rules[] = "    RewriteBase {$rewrite['base_path']}";
        }

        // HTTPS Redirect
        if ($rewrite['force_https'] ?? false) {
            $this->rules[] = '    RewriteCond %{HTTPS} off';
            $this->rules[] = '    RewriteRule ^(.*)$ https://%{HTTP_HOST}%{REQUEST_URI} [L,R=301]';
        }

        // WWW Redirect
        if (($rewrite['www_redirect'] ?? 'none') === 'to_www') {
            $this->rules[] = '    RewriteCond %{HTTP_HOST} !^www\. [NC]';
            $this->rules[] = '    RewriteRule ^(.*)$ https://www.%{HTTP_HOST}%{REQUEST_URI} [L,R=301]';
        } elseif (($rewrite['www_redirect'] ?? 'none') === 'from_www') {
            $this->rules[] = '    RewriteCond %{HTTP_HOST} ^www\.(.*)$ [NC]';
            $this->rules[] = '    RewriteRule ^(.*)$ https://%1%{REQUEST_URI} [L,R=301]';
        }

        // Trailing Slash
        if (($rewrite['trailing_slash'] ?? 'remove') === 'remove') {
            $this->rules[] = '    RewriteCond %{REQUEST_FILENAME} !-d';
            $this->rules[] = '    RewriteCond %{REQUEST_URI} (.+)/$';
            $this->rules[] = '    RewriteRule ^ %1 [R=301,L]';
        } elseif (($rewrite['trailing_slash'] ?? 'remove') === 'add') {
            $this->rules[] = '    RewriteCond %{REQUEST_FILENAME} !-f';
            $this->rules[] = '    RewriteCond %{REQUEST_URI} !(\.\w+$)';
            $this->rules[] = '    RewriteCond %{REQUEST_URI} !(/)$';
            $this->rules[] = '    RewriteRule ^(.*)$ $1/ [R=301,L]';
        }

        // Pretty URLs
        if ($rewrite['pretty_urls'] ?? true) {
            $this->rules[] = '    RewriteCond %{REQUEST_FILENAME} !-f';
            $this->rules[] = '    RewriteCond %{REQUEST_FILENAME} !-d';
            $this->rules[] = "    RewriteRule ^(.*)$ " . ($rewrite['index_file'] ?? 'index.php') . "?url=$1 [QSA,L]";
        }

        $this->rules[] = '</IfModule>';
        $this->rules[] = '';
    }

    private function addAccessControlRules() {
        $access = $this->options['access_control'];

        // Hotlink Protection
        if ($access['hotlink_protection'] ?? false) {
            $this->rules[] = '<IfModule mod_rewrite.c>';
            $this->rules[] = '    RewriteEngine On';
            $this->rules[] = '    RewriteCond %{HTTP_REFERER} !^$';
            $this->rules[] = '    RewriteCond %{HTTP_REFERER} !^https?://(www\.)?' . ($_SERVER['HTTP_HOST'] ?? 'localhost') . ' [NC]';
            $this->rules[] = '    RewriteRule \.(jpg|jpeg|png|gif|webp|css|js)$ - [NC,F,L]';
            $this->rules[] = '</IfModule>';
        }

        // CORS
        if ($access['cors'] ?? false) {
            $this->rules[] = '<IfModule mod_headers.c>';
            $this->rules[] = "    Header always set Access-Control-Allow-Origin \"" . ($access['cors_origin'] ?? '*') . "\"";
            $this->rules[] = '    Header always set Access-Control-Allow-Methods "GET, POST, PUT, DELETE, OPTIONS"';
            $this->rules[] = '    Header always set Access-Control-Allow-Headers "Content-Type, Authorization, X-Requested-With"';
            $this->rules[] = '    Header always set Access-Control-Allow-Credentials "true"';
            $this->rules[] = '</IfModule>';

            $this->rules[] = '<IfModule mod_rewrite.c>';
            $this->rules[] = '    RewriteEngine On';
            $this->rules[] = '    RewriteCond %{REQUEST_METHOD} OPTIONS';
            $this->rules[] = '    RewriteRule ^(.*)$ $1 [R=200,L]';
            $this->rules[] = '</IfModule>';
        }

        // IP Restrictions
        if ($access['ip_restriction'] ?? false) {
            if (!empty($access['allowed_ips'])) {
                $this->rules[] = 'Require ip ' . implode(' ', $access['allowed_ips']);
            }
            if (!empty($access['denied_ips'])) {
                $this->rules[] = 'Require not ip ' . implode(' ', $access['denied_ips']);
            }
        }

        // User Agent Blocking
        if (($access['user_agent_restriction'] ?? false) && !empty($access['blocked_user_agents'])) {
            $this->rules[] = '<IfModule mod_rewrite.c>';
            $this->rules[] = '    RewriteEngine On';
            $this->rules[] = '    RewriteCond %{HTTP_USER_AGENT} (' . implode('|', $access['blocked_user_agents']) . ') [NC]';
            $this->rules[] = '    RewriteRule .* - [F]';
            $this->rules[] = '</IfModule>';
        }

        $this->rules[] = '';
    }

    private function addHeaderRules() {
        $headers = $this->options['headers'];

        if (!($headers['security_headers'] ?? true)) return;

        $this->rules[] = '<IfModule mod_headers.c>';

        // HSTS
        if ($headers['hsts'] ?? true) {
            $this->rules[] = "    Header always set Strict-Transport-Security \"max-age=" . ($headers['hsts_max_age'] ?? 31536000) . "; includeSubDomains\"";
        }

        // CSP
        if ($headers['csp'] ?? false) {
            $this->rules[] = "    Header always set Content-Security-Policy \"" . ($headers['csp_policy'] ?? "default-src 'self'") . "\"";
        }

        $this->rules[] = '    Header always set X-XSS-Protection "1; mode=block"';
        $this->rules[] = '    Header always set X-Content-Type-Options "nosniff"';
        $this->rules[] = '    Header always set X-Frame-Options "SAMEORIGIN"';
        $this->rules[] = "    Header always set Referrer-Policy \"" . ($headers['referrer_policy'] ?? 'strict-origin-when-cross-origin') . "\"";

        if ($headers['permissions_policy'] ?? true) {
            $this->rules[] = '    Header always set Permissions-Policy "geolocation=(), microphone=(), camera=()"';
        }

        $this->rules[] = '</IfModule>';
        $this->rules[] = '';
    }

    private function addCachingRules() {
        $caching = $this->options['caching'];

        if (!($caching['browser_caching'] ?? true)) return;

        $cacheDays = $caching['cache_days'] ?? DEFAULT_CACHE_DAYS;
        $expirySeconds = $cacheDays * 24 * 60 * 60;

        $this->rules[] = '<IfModule mod_expires.c>';
        $this->rules[] = '    ExpiresActive On';
        $this->rules[] = "    ExpiresDefault \"access plus {$cacheDays} days\"";

        $fileTypes = [
            'text/html' => 'access plus 2 hours',
            'text/css' => "access plus {$cacheDays} days",
            'application/javascript' => "access plus {$cacheDays} days",
            'application/json' => "access plus {$cacheDays} days",
            'image/jpeg' => "access plus {$cacheDays} days",
            'image/png' => "access plus {$cacheDays} days",
            'image/gif' => "access plus {$cacheDays} days",
            'image/svg+xml' => "access plus {$cacheDays} days",
            'image/webp' => "access plus {$cacheDays} days",
            'font/woff' => 'access plus 1 year',
            'font/woff2' => 'access plus 1 year',
            'font/ttf' => 'access plus 1 year',
            'application/pdf' => "access plus {$cacheDays} days",
        ];

        foreach ($fileTypes as $mime => $expires) {
            $this->rules[] = "    ExpiresByType {$mime} \"{$expires}\"";
        }

        $this->rules[] = '</IfModule>';

        $this->rules[] = '<IfModule mod_headers.c>';
        foreach ($fileTypes as $mime => $expires) {
            if (strpos($expires, 'year') !== false) {
                $this->rules[] = "    Header always set Cache-Control \"public, immutable, max-age=31536000\" \"expr=%{CONTENT_TYPE} =~ m#{$mime}#\"";
            } else {
                $this->rules[] = "    Header always set Cache-Control \"public, max-age={$expirySeconds}\" \"expr=%{CONTENT_TYPE} =~ m#{$mime}#\"";
            }
        }
        $this->rules[] = '</IfModule>';

        if ($caching['gzip_compression'] ?? true) {
            $this->rules[] = '<IfModule mod_deflate.c>';
            $this->rules[] = '    SetOutputFilter DEFLATE';
            $this->rules[] = '    SetEnvIfNoCase Request_URI \.(?:gif|jpe?g|png)$ no-gzip dont-vary';
            $this->rules[] = '    SetEnvIfNoCase Request_URI \.(?:exe|t?gz|zip|bz2|sit|rar)$ no-gzip dont-vary';
            $this->rules[] = '</IfModule>';
        }

        $this->rules[] = '';
    }

    private function addMimeTypes() {
        if (!($this->options['custom']['mime_types'] ?? true)) return;

        global $mimeTypes;

        foreach ($mimeTypes as $mimeType => $extensions) {
            $this->rules[] = "AddType {$mimeType} ." . implode(' .', $extensions);
        }

        // Character Encoding
        $this->rules[] = 'AddDefaultCharset UTF-8';
        $this->rules[] = '';
    }

    private function addCustomRules() {
        $customRules = $this->options['custom']['custom_rules'] ?? '';
        if (!empty($customRules)) {
            $this->rules[] = '# قوانین سفارشی';
            $this->rules[] = $customRules;
            $this->rules[] = '';
        }
    }

    private function addErrorPages() {
        if (!($this->options['custom']['error_pages'] ?? false)) return;

        $errorPages = [
            '400' => '/errors/400.html',
            '401' => '/errors/401.html',
            '403' => '/errors/403.html',
            '404' => '/errors/404.html',
            '500' => '/errors/500.html',
            '503' => '/errors/503.html'
        ];

        foreach ($errorPages as $code => $page) {
            $this->rules[] = "ErrorDocument {$code} {$page}";
        }
        $this->rules[] = '';
    }

    public function download() {
        $content = $this->generate();

        header('Content-Type: text/plain');
        header('Content-Disposition: attachment; filename=".htaccess"');
        header('Content-Length: ' . strlen($content));
        header('Cache-Control: no-cache, must-revalidate');
        header('Expires: 0');
        header('Pragma: public');

        echo $content;
        exit;
    }

    public function preview() {
        return $this->generate();
    }

    public function getRulesCount() {
        $content = $this->generate();
        return count(explode("\n", $content));
    }
}
?>