<?php
define('APP_NAME', 'تولید کننده حرفه ای .htaccess');
define('APP_VERSION', '1.0');
define('DEFAULT_CACHE_DAYS', 30);
define('MAX_CACHE_DAYS', 365);

$defaultOptions = [
    'security' => [
        'basic_security' => true,
        'file_protection' => true,
        'hide_server_info' => true,
        'prevent_indexing' => true,
        'sql_injection_protection' => true,
        'xss_protection' => true,
        'block_sensitive_files' => true,
        'limit_request_body' => true,
        'request_body_size' => 10,
    ],
    'rewrite' => [
        'enable_rewrite' => true,
        'pretty_urls' => true,
        'force_https' => false,
        'www_redirect' => 'none',
        'base_path' => '/',
        'index_file' => 'index.php',
        'trailing_slash' => 'remove',
    ],
    'caching' => [
        'browser_caching' => true,
        'cache_days' => DEFAULT_CACHE_DAYS,
        'gzip_compression' => true,
        'etag' => true,
        'last_modified' => true,
    ],
    'access_control' => [
        'hotlink_protection' => false,
        'cors' => false,
        'cors_origin' => '*',
        'ip_restriction' => false,
        'allowed_ips' => [],
        'denied_ips' => [],
        'user_agent_restriction' => false,
        'blocked_user_agents' => [],
    ],
    'headers' => [
        'security_headers' => true,
        'hsts' => true,
        'hsts_max_age' => 31536000,
        'csp' => false,
        'csp_policy' => "default-src 'self'",
        'referrer_policy' => 'strict-origin-when-cross-origin',
        'permissions_policy' => true,
    ],
    'performance' => [
        'keep_alive' => true,
        'keep_alive_timeout' => 15,
        'content_encoding' => true,
        'server_signature' => false,
    ],
    'custom' => [
        'custom_rules' => '',
        'error_pages' => false,
        'mime_types' => true,
        'redirects' => [],
    ]
];

$mimeTypes = [
    'text/html' => ['html', 'htm'],
    'text/css' => ['css'],
    'text/javascript' => ['js'],
    'application/javascript' => ['js'],
    'application/json' => ['json'],
    'application/xml' => ['xml'],
    'image/jpeg' => ['jpg', 'jpeg'],
    'image/png' => ['png'],
    'image/gif' => ['gif'],
    'image/svg+xml' => ['svg'],
    'image/webp' => ['webp'],
    'font/woff' => ['woff'],
    'font/woff2' => ['woff2'],
    'font/ttf' => ['ttf'],
    'font/eot' => ['eot'],
    'font/otf' => ['otf'],
    'video/mp4' => ['mp4'],
    'video/webm' => ['webm'],
    'audio/mpeg' => ['mp3'],
    'audio/wav' => ['wav'],
];

$sensitiveFiles = [
    'env', 'ini', 'conf', 'sql', 'log', 'htaccess', 'htpasswd', 
    'bak', 'backup', 'gitignore', 'gitattributes', 'yml', 'yaml'
];

$maliciousUserAgents = [
    'badbot', 'scraper', 'spammer', 'httrack', 'webcopier',
    'webbandit', 'sitegrabber', 'emailcollector', 'harvest'
];

function array_merge_deep($default, $custom) {
    $result = $default;
    
    foreach ($custom as $key => $value) {
        if (is_array($value) && isset($result[$key]) && is_array($result[$key])) {
            $result[$key] = array_merge_deep($result[$key], $value);
        } else {
            $result[$key] = $value;
        }
    }
    
    return $result;
}
?>