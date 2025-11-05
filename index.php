<?php
require_once 'config.php';
require_once 'HtaccessGenerator.php';

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $options = processFormData($_POST);
    $generator = new HtaccessGenerator($options);

    if (isset($_POST['download'])) {
        $generator->download();
    }
}

function processFormData($post) {
    return [
        'security' => [
            'basic_security' => isset($post['basic_security']),
            'file_protection' => isset($post['file_protection']),
            'hide_server_info' => isset($post['hide_server_info']),
            'prevent_indexing' => isset($post['prevent_indexing']),
            'sql_injection_protection' => isset($post['sql_injection_protection']),
            'xss_protection' => isset($post['xss_protection']),
            'block_sensitive_files' => isset($post['block_sensitive_files']),
            'limit_request_body' => isset($post['limit_request_body']),
            'request_body_size' => intval($post['request_body_size'] ?? 10),
        ],
        'rewrite' => [
            'enable_rewrite' => isset($post['enable_rewrite']),
            'pretty_urls' => isset($post['pretty_urls']),
            'force_https' => isset($post['force_https']),
            'www_redirect' => $post['www_redirect'] ?? 'none',
            'base_path' => $post['base_path'] ?? '/',
            'index_file' => $post['index_file'] ?? 'index.php',
            'trailing_slash' => $post['trailing_slash'] ?? 'remove',
        ],
        'caching' => [
            'browser_caching' => isset($post['browser_caching']),
            'cache_days' => intval($post['cache_days'] ?? DEFAULT_CACHE_DAYS),
            'gzip_compression' => isset($post['gzip_compression']),
            'etag' => isset($post['etag']),
            'last_modified' => isset($post['last_modified']),
        ],
        'access_control' => [
            'hotlink_protection' => isset($post['hotlink_protection']),
            'cors' => isset($post['cors']),
            'cors_origin' => $post['cors_origin'] ?? '*',
            'ip_restriction' => isset($post['ip_restriction']),
            'allowed_ips' => array_filter(array_map('trim', explode(',', $post['allowed_ips'] ?? ''))),
            'denied_ips' => array_filter(array_map('trim', explode(',', $post['denied_ips'] ?? ''))),
            'user_agent_restriction' => isset($post['user_agent_restriction']),
            'blocked_user_agents' => array_filter(array_map('trim', explode(',', $post['blocked_user_agents'] ?? ''))),
        ],
        'headers' => [
            'security_headers' => isset($post['security_headers']),
            'hsts' => isset($post['hsts']),
            'hsts_max_age' => intval($post['hsts_max_age'] ?? 31536000),
            'csp' => isset($post['csp']),
            'csp_policy' => $post['csp_policy'] ?? "default-src 'self'",
            'referrer_policy' => $post['referrer_policy'] ?? 'strict-origin-when-cross-origin',
            'permissions_policy' => isset($post['permissions_policy']),
        ],
        'performance' => [
            'keep_alive' => isset($post['keep_alive']),
            'keep_alive_timeout' => intval($post['keep_alive_timeout'] ?? 15),
            'content_encoding' => isset($post['content_encoding']),
            'server_signature' => isset($post['server_signature']),
        ],
        'custom' => [
            'custom_rules' => $post['custom_rules'] ?? '',
            'error_pages' => isset($post['error_pages']),
            'mime_types' => isset($post['mime_types']),
        ]
    ];
}

$previewContent = '';
$rulesCount = 0;
if ($_SERVER['REQUEST_METHOD'] === 'POST' && !isset($_POST['download'])) {
    $options = processFormData($_POST);
    $generator = new HtaccessGenerator($options);
    $previewContent = $generator->preview();
    $rulesCount = $generator->getRulesCount();
}
?>
<!DOCTYPE html>
<html lang="fa" dir="rtl">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title><?= APP_NAME ?> - نسخه <?= APP_VERSION ?></title>

    <!-- Bootstrap 5 RTL -->
    <link href="https://cdn.jsdelivr.net/npm/bootstrap@5.3.0/dist/css/bootstrap.min.css" rel="stylesheet">
    <link href="https://cdn.jsdelivr.net/npm/bootstrap-rtl@5.3.0/dist/css/bootstrap-rtl.min.css" rel="stylesheet">

    <!-- Font Iran Sans -->
    <link href="https://cdn.jsdelivr.net/gh/rastikerdar/vazir-font@v30.1.0/dist/font-face.css" rel="stylesheet">

    <!-- Icons -->
    <link href="https://cdn.jsdelivr.net/npm/bootstrap-icons@1.10.0/font/bootstrap-icons.css" rel="stylesheet">

    <style>
        :root {
            --primary-color: #667eea;
            --secondary-color: #764ba2;
            --success-color: #28a745;
            --info-color: #17a2b8;
            --warning-color: #ffc107;
            --danger-color: #dc3545;
        }

        body {
            font-family: Vazir, Tahoma, Arial, sans-serif;
            background: linear-gradient(135deg, #f5f7fa 0%, #c3cfe2 100%);
            line-height: 1.6;
        }

        .main-header {
            background: linear-gradient(135deg, var(--primary-color) 0%, var(--secondary-color) 100%);
            color: white;
        }

        .feature-card {
            transition: all 0.3s ease;
            border: none;
            box-shadow: 0 2px 15px rgba(0,0,0,0.1);
        }

        .feature-card:hover {
            transform: translateY(-5px);
            box-shadow: 0 5px 25px rgba(0,0,0,0.15);
        }

        .nav-tabs .nav-link {
            border: none;
            color: #6c757d;
            font-weight: 500;
        }

        .nav-tabs .nav-link.active {
            color: var(--primary-color);
            border-bottom: 3px solid var(--primary-color);
            background: transparent;
        }

        .option-section {
            background: white;
            border-radius: 10px;
            padding: 1.5rem;
            margin-bottom: 1.5rem;
            box-shadow: 0 2px 10px rgba(0,0,0,0.05);
            border: 1px solid #e9ecef;
        }

        .help-text {
            font-size: 0.85rem;
            color: #6c757d;
            margin-top: 0.25rem;
        }

        .code-preview {
            background: #1e1e1e;
            color: #d4d4d4;
            border-radius: 5px;
            max-height: 500px;
            overflow-y: auto;
        }

        .badge-custom {
            background: linear-gradient(135deg, var(--primary-color), var(--secondary-color));
        }

        .form-check-input:checked {
            background-color: var(--primary-color);
            border-color: var(--primary-color);
        }

        .btn-primary {
            background: linear-gradient(135deg, var(--primary-color), var(--secondary-color));
            border: none;
        }

        .btn-success {
            background: linear-gradient(135deg, var(--success-color), #20c997);
            border: none;
        }
    </style>
</head>
<body>
    <header class="main-header">
        <div class="container py-5">
            <div class="row align-items-center g-2">
                <div class="col-md-8">
                    <h1 class="display-4 fw-bold mb-3">
                        <i class="bi bi-gear-fill me-3"></i>
                        <?= APP_NAME ?>
                    </h1>
                    <p class="lead mb-4">ابزار حرفه ای تولید فایل .htaccess با قابلیت‌های پیشرفته و استانداردهای جدید</p>
                    <div class="d-flex flex-wrap gap-2">
                        <span class="badge bg-light text-dark fs-6">
                            <i class="bi bi-shield-check me-1"></i>
                            امنیت پیشرفته
                        </span>
                        <span class="badge bg-light text-dark fs-6">
                            <i class="bi bi-lightning-charge me-1"></i>
                            بهینه‌سازی
                        </span>
                        <span class="badge bg-light text-dark fs-6">
                            <i class="bi bi-sliders me-1"></i>
                            تنظیمات حرفه‌ای
                        </span>
                    </div>
                </div>
                <div class="col-md-4 text-center">
                    <div class="feature-card bg-white text-dark rounded-3 p-4">
                        <i class="bi bi-file-earmark-code display-1 text-primary mb-3"></i>
                        <h5>نسخه <?= APP_VERSION ?></h5>
                        <p class="text-muted">پشتیبانی از استانداردهای Apache 2.4</p>
                    </div>
                </div>
            </div>
        </div>
    </header>

    <div class="container my-5">
        <form method="POST" id="htaccessForm" class="bg-white rounded-3 shadow-lg p-4">

            <ul class="nav nav-tabs mb-4" id="settingsTabs" role="tablist">
                <li class="nav-item" role="presentation">
                    <button class="nav-link active" id="security-tab" data-bs-toggle="tab" data-bs-target="#security" type="button" role="tab">
                        <i class="bi bi-shield-check me-2"></i>
                        امنیت
                    </button>
                </li>
                <li class="nav-item" role="presentation">
                    <button class="nav-link" id="rewrite-tab" data-bs-toggle="tab" data-bs-target="#rewrite" type="button" role="tab">
                        <i class="bi bi-link-45deg me-2"></i>
                        مدیریت URL
                    </button>
                </li>
                <li class="nav-item" role="presentation">
                    <button class="nav-link" id="performance-tab" data-bs-toggle="tab" data-bs-target="#performance" type="button" role="tab">
                        <i class="bi bi-speedometer2 me-2"></i>
                        عملکرد
                    </button>
                </li>
                <li class="nav-item" role="presentation">
                    <button class="nav-link" id="access-tab" data-bs-toggle="tab" data-bs-target="#access" type="button" role="tab">
                        <i class="bi bi-lock me-2"></i>
                        کنترل دسترسی
                    </button>
                </li>
                <li class="nav-item" role="presentation">
                    <button class="nav-link" id="headers-tab" data-bs-toggle="tab" data-bs-target="#headers" type="button" role="tab">
                        <i class="bi bi-code-slash me-2"></i>
                        هدرها
                    </button>
                </li>
                <li class="nav-item" role="presentation">
                    <button class="nav-link" id="custom-tab" data-bs-toggle="tab" data-bs-target="#custom" type="button" role="tab">
                        <i class="bi bi-tools me-2"></i>
                        سفارشی
                    </button>
                </li>
            </ul>

            <div class="tab-content" id="settingsTabsContent">

                <div class="tab-pane fade show active" id="security" role="tabpanel">
                    <div class="option-section">
                        <h4 class="mb-4 text-primary">
                            <i class="bi bi-shield-check me-2"></i>
                            تنظیمات امنیتی
                        </h4>

                        <div class="row">
                            <div class="col-md-6">
                                <div class="form-check form-switch mb-3">
                                    <input class="form-check-input" type="checkbox" name="basic_security" id="basic_security" checked>
                                    <label class="form-check-label fw-bold" for="basic_security">
                                        امنیت پایه
                                    </label>
                                    <div class="help-text">فعال‌سازی قوانین امنیتی پایه برای محافظت از سرور</div>
                                </div>

                                <div class="form-check form-switch mb-3">
                                    <input class="form-check-input" type="checkbox" name="file_protection" id="file_protection" checked>
                                    <label class="form-check-label fw-bold" for="file_protection">
                                        محافظت از فایل‌ها
                                    </label>
                                    <div class="help-text">مسدود کردن دسترسی به فایل‌های حساس مانند .env, .log, .sql</div>
                                </div>

                                <div class="form-check form-switch mb-3">
                                    <input class="form-check-input" type="checkbox" name="hide_server_info" id="hide_server_info" checked>
                                    <label class="form-check-label fw-bold" for="hide_server_info">
                                        مخفی‌سازی اطلاعات سرور
                                    </label>
                                    <div class="help-text">پنهان کردن نسخه Apache و اطلاعات سرور از هدرها</div>
                                </div>
                            </div>

                            <div class="col-md-6">
                                <div class="form-check form-switch mb-3">
                                    <input class="form-check-input" type="checkbox" name="sql_injection_protection" id="sql_injection_protection" checked>
                                    <label class="form-check-label fw-bold" for="sql_injection_protection">
                                        محافظت در برابر SQL Injection
                                    </label>
                                    <div class="help-text">مسدود کردن کوئری‌های مخرب SQL در پارامترهای URL</div>
                                </div>

                                <div class="form-check form-switch mb-3">
                                    <input class="form-check-input" type="checkbox" name="xss_protection" id="xss_protection" checked>
                                    <label class="form-check-label fw-bold" for="xss_protection">
                                        محافظت در برابر XSS
                                    </label>
                                    <div class="help-text">جلوگیری از حملات Cross-Site Scripting</div>
                                </div>

                                <div class="form-check form-switch mb-3">
                                    <input class="form-check-input" type="checkbox" name="limit_request_body" id="limit_request_body">
                                    <label class="form-check-label fw-bold" for="limit_request_body">
                                        محدودیت حجم آپلود
                                    </label>
                                    <div class="help-text">محدود کردن حجم فایل‌های آپلودی</div>
                                </div>

                                <div class="mb-3">
                                    <label for="request_body_size" class="form-label fw-bold">حداکثر حجم آپلود (MB)</label>
                                    <input type="number" class="form-control" id="request_body_size" name="request_body_size" value="10" min="1" max="100">
                                    <div class="help-text">تعیین حداکثر حجم مجاز برای فایل‌های آپلودی</div>
                                </div>
                            </div>
                        </div>
                    </div>
                </div>

                <div class="tab-pane fade" id="rewrite" role="tabpanel">
                    <div class="option-section">
                        <h4 class="mb-4 text-primary">
                            <i class="bi bi-link-45deg me-2"></i>
                            مدیریت URL و Rewrite Rules
                        </h4>

                        <div class="form-check form-switch mb-4">
                            <input class="form-check-input" type="checkbox" name="enable_rewrite" id="enable_rewrite" checked>
                            <label class="form-check-label fw-bold" for="enable_rewrite">
                                فعال‌سازی Rewrite Engine
                            </label>
                            <div class="help-text">فعال‌سازی موتور بازنویسی URL برای مدیریت آدرس‌ها</div>
                        </div>

                        <div class="row">
                            <div class="col-md-6">
                                <div class="form-check form-switch mb-3">
                                    <input class="form-check-input" type="checkbox" name="pretty_urls" id="pretty_urls" checked>
                                    <label class="form-check-label fw-bold" for="pretty_urls">
                                        Pretty URLs
                                    </label>
                                    <div class="help-text">تبدیل آدرس‌ها به فرمت زیبا و خوانا</div>
                                </div>

                                <div class="form-check form-switch mb-3">
                                    <input class="form-check-input" type="checkbox" name="force_https" id="force_https">
                                    <label class="form-check-label fw-bold" for="force_https">
                                        اجبار استفاده از HTTPS
                                    </label>
                                    <div class="help-text">تغییر مسیر خودکار از HTTP به HTTPS</div>
                                </div>

                                <div class="mb-3">
                                    <label for="base_path" class="form-label fw-bold">مسیر پایه (RewriteBase)</label>
                                    <input type="text" class="form-control" id="base_path" name="base_path" value="/" placeholder="/">
                                    <div class="help-text">مسیر پایه برای بازنویسی URL ها - معمولاً /</div>
                                </div>
                            </div>

                            <div class="col-md-6">
                                <div class="mb-3">
                                    <label for="www_redirect" class="form-label fw-bold">مدیریت WWW</label>
                                    <select class="form-select" id="www_redirect" name="www_redirect">
                                        <option value="none">بدون تغییر</option>
                                        <option value="to_www">اضافه کردن www</option>
                                        <option value="from_www">حذف www</option>
                                    </select>
                                    <div class="help-text">مدیریت خودکار subdomain www</div>
                                </div>

                                <div class="mb-3">
                                    <label for="trailing_slash" class="form-label fw-bold">مدیریت Slash انتهایی</label>
                                    <select class="form-select" id="trailing_slash" name="trailing_slash">
                                        <option value="remove">حذف Slash انتهایی</option>
                                        <option value="add">اضافه کردن Slash انتهایی</option>
                                        <option value="none">بدون تغییر</option>
                                    </select>
                                    <div class="help-text">مدیریت خودکار اسلش در انتهای آدرس‌ها</div>
                                </div>

                                <div class="mb-3">
                                    <label for="index_file" class="form-label fw-bold">فایل ایندکس اصلی</label>
                                    <input type="text" class="form-control" id="index_file" name="index_file" value="index.php" placeholder="index.php">
                                    <div class="help-text">فایل ایندکس اصلی برنامه شما</div>
                                </div>
                            </div>
                        </div>
                    </div>
                </div>

                <div class="tab-pane fade" id="performance" role="tabpanel">
                    <div class="option-section">
                        <h4 class="mb-4 text-primary">
                            <i class="bi bi-speedometer2 me-2"></i>
                            بهینه‌سازی عملکرد
                        </h4>

                        <div class="row">
                            <div class="col-md-6">
                                <div class="form-check form-switch mb-3">
                                    <input class="form-check-input" type="checkbox" name="browser_caching" id="browser_caching" checked>
                                    <label class="form-check-label fw-bold" for="browser_caching">
                                        کش مرورگر
                                    </label>
                                    <div class="help-text">فعال‌سازی کش برای فایل‌های استاتیک در مرورگر کاربران</div>
                                </div>

                                <div class="mb-3">
                                    <label for="cache_days" class="form-label fw-bold">مدت زمان کش (روز)</label>
                                    <input type="number" class="form-control" id="cache_days" name="cache_days" value="<?= DEFAULT_CACHE_DAYS ?>" min="1" max="<?= MAX_CACHE_DAYS ?>">
                                    <div class="help-text">مدت زمان نگهداری فایل‌ها در کش مرورگر</div>
                                </div>

                                <div class="form-check form-switch mb-3">
                                    <input class="form-check-input" type="checkbox" name="gzip_compression" id="gzip_compression" checked>
                                    <label class="form-check-label fw-bold" for="gzip_compression">
                                        فشرده‌سازی Gzip
                                    </label>
                                    <div class="help-text">فشرده‌سازی محتوا برای کاهش حجم انتقال داده</div>
                                </div>
                            </div>

                            <div class="col-md-6">
                                <div class="form-check form-switch mb-3">
                                    <input class="form-check-input" type="checkbox" name="keep_alive" id="keep_alive" checked>
                                    <label class="form-check-label fw-bold" for="keep_alive">
                                        Keep-Alive
                                    </label>
                                    <div class="help-text">فعال‌سازی اتصال پایدار برای بهبود عملکرد</div>
                                </div>

                                <div class="mb-3">
                                    <label for="keep_alive_timeout" class="form-label fw-bold">زمان‌انتظار Keep-Alive (ثانیه)</label>
                                    <input type="number" class="form-control" id="keep_alive_timeout" name="keep_alive_timeout" value="15" min="1" max="60">
                                    <div class="help-text">مدت زمان نگهداری اتصال باز</div>
                                </div>

                                <div class="form-check form-switch mb-3">
                                    <input class="form-check-input" type="checkbox" name="content_encoding" id="content_encoding" checked>
                                    <label class="form-check-label fw-bold" for="content_encoding">
                                        فشرده‌سازی محتوا
                                    </label>
                                    <div class="help-text">فعال‌سازی فشرده‌سازی برای انواع محتوا</div>
                                </div>
                            </div>
                        </div>
                    </div>
                </div>

                <div class="tab-pane fade" id="access" role="tabpanel">
                    <div class="option-section">
                        <h4 class="mb-4 text-primary">
                            <i class="bi bi-lock me-2"></i>
                            کنترل دسترسی و محدودیت‌ها
                        </h4>

                        <div class="row">
                            <div class="col-md-6">
                                <div class="form-check form-switch mb-3">
                                    <input class="form-check-input" type="checkbox" name="hotlink_protection" id="hotlink_protection">
                                    <label class="form-check-label fw-bold" for="hotlink_protection">
                                        جلوگیری از هات‌لینک
                                    </label>
                                    <div class="help-text">مسدود کردن استفاده از تصاویر و فایل‌ها در سایت‌های دیگر</div>
                                </div>

                                <div class="form-check form-switch mb-3">
                                    <input class="form-check-input" type="checkbox" name="cors" id="cors">
                                    <label class="form-check-label fw-bold" for="cors">
                                        فعال‌سازی CORS
                                    </label>
                                    <div class="help-text">فعال‌سازی Cross-Origin Resource Sharing برای API ها</div>
                                </div>

                                <div class="mb-3">
                                    <label for="cors_origin" class="form-label fw-bold">دامنه‌های مجاز CORS</label>
                                    <input type="text" class="form-control" id="cors_origin" name="cors_origin" value="*" placeholder="https://example.com">
                                    <div class="help-text">تعیین دامنه‌های مجاز برای دسترسی - برای همه از * استفاده کنید</div>
                                </div>
                            </div>

                            <div class="col-md-6">
                                <div class="form-check form-switch mb-3">
                                    <input class="form-check-input" type="checkbox" name="ip_restriction" id="ip_restriction">
                                    <label class="form-check-label fw-bold" for="ip_restriction">
                                        محدودیت دسترسی IP
                                    </label>
                                    <div class="help-text">محدود کردن دسترسی بر اساس آدرس IP</div>
                                </div>

                                <div class="mb-3">
                                    <label for="allowed_ips" class="form-label fw-bold">IP های مجاز</label>
                                    <input type="text" class="form-control" id="allowed_ips" name="allowed_ips" placeholder="192.168.1.1, 10.0.0.1">
                                    <div class="help-text">آدرس IP های مجاز برای دسترسی (با کاما جدا کنید)</div>
                                </div>

                                <div class="mb-3">
                                    <label for="denied_ips" class="form-label fw-bold">IP های مسدود شده</label>
                                    <input type="text" class="form-control" id="denied_ips" name="denied_ips" placeholder="123.456.789.0">
                                    <div class="help-text">آدرس IP های مسدود شده (با کاما جدا کنید)</div>
                                </div>
                            </div>
                        </div>
                    </div>
                </div>

                <div class="tab-pane fade" id="headers" role="tabpanel">
                    <div class="option-section">
                        <h4 class="mb-4 text-primary">
                            <i class="bi bi-code-slash me-2"></i>
                            هدرهای امنیتی و HTTP
                        </h4>

                        <div class="row">
                            <div class="col-md-6">
                                <div class="form-check form-switch mb-3">
                                    <input class="form-check-input" type="checkbox" name="security_headers" id="security_headers" checked>
                                    <label class="form-check-label fw-bold" for="security_headers">
                                        هدرهای امنیتی
                                    </label>
                                    <div class="help-text">فعال‌سازی هدرهای امنیتی پیشرفته</div>
                                </div>

                                <div class="form-check form-switch mb-3">
                                    <input class="form-check-input" type="checkbox" name="hsts" id="hsts" checked>
                                    <label class="form-check-label fw-bold" for="hsts">
                                        HSTS (HTTP Strict Transport Security)
                                    </label>
                                    <div class="help-text">اجبار استفاده از HTTPS برای مدت زمان مشخص</div>
                                </div>

                                <div class="mb-3">
                                    <label for="hsts_max_age" class="form-label fw-bold">مدت زمان HSTS (ثانیه)</label>
                                    <input type="number" class="form-control" id="hsts_max_age" name="hsts_max_age" value="31536000" min="0">
                                    <div class="help-text">مدت زمان اعتبار HSTS - 31536000 معادل 1 سال است</div>
                                </div>
                            </div>

                            <div class="col-md-6">
                                <div class="form-check form-switch mb-3">
                                    <input class="form-check-input" type="checkbox" name="csp" id="csp">
                                    <label class="form-check-label fw-bold" for="csp">
                                        CSP (Content Security Policy)
                                    </label>
                                    <div class="help-text">فعال‌سازی سیاست امنیت محتوا</div>
                                </div>

                                <div class="mb-3">
                                    <label for="csp_policy" class="form-label fw-bold">سیاست CSP</label>
                                    <textarea class="form-control" id="csp_policy" name="csp_policy" rows="3" placeholder="default-src 'self'">default-src 'self'</textarea>
                                    <div class="help-text">تعیین سیاست امنیت محتوا - برای اطلاعات بیشتر به مستندات مراجعه کنید</div>
                                </div>

                                <div class="mb-3">
                                    <label for="referrer_policy" class="form-label fw-bold">سیاست Referrer</label>
                                    <select class="form-select" id="referrer_policy" name="referrer_policy">
                                        <option value="no-referrer">no-referrer</option>
                                        <option value="no-referrer-when-downgrade">no-referrer-when-downgrade</option>
                                        <option value="origin">origin</option>
                                        <option value="origin-when-cross-origin">origin-when-cross-origin</option>
                                        <option value="same-origin">same-origin</option>
                                        <option value="strict-origin">strict-origin</option>
                                        <option value="strict-origin-when-cross-origin" selected>strict-origin-when-cross-origin</option>
                                        <option value="unsafe-url">unsafe-url</option>
                                    </select>
                                    <div class="help-text">تعیین سیاست ارجاع برای حفظ حریم خصوصی</div>
                                </div>
                            </div>
                        </div>
                    </div>
                </div>

                <div class="tab-pane fade" id="custom" role="tabpanel">
                    <div class="option-section">
                        <h4 class="mb-4 text-primary">
                            <i class="bi bi-tools me-2"></i>
                            تنظیمات سفارشی
                        </h4>

                        <div class="row">
                            <div class="col-md-6">
                                <div class="form-check form-switch mb-3">
                                    <input class="form-check-input" type="checkbox" name="error_pages" id="error_pages">
                                    <label class="form-check-label fw-bold" for="error_pages">
                                        صفحات خطای سفارشی
                                    </label>
                                    <div class="help-text">تعیین صفحات سفارشی برای خطاهای مختلف</div>
                                </div>

                                <div class="form-check form-switch mb-3">
                                    <input class="form-check-input" type="checkbox" name="mime_types" id="mime_types" checked>
                                    <label class="form-check-label fw-bold" for="mime_types">
                                        تنظیمات MIME Types
                                    </label>
                                    <div class="help-text">تعریف انواع MIME برای پسوندهای فایل</div>
                                </div>

                                <div class="form-check form-switch mb-3">
                                    <input class="form-check-input" type="checkbox" name="server_signature" id="server_signature">
                                    <label class="form-check-label fw-bold" for="server_signature">
                                        نمایش اطلاعات سرور
                                    </label>
                                    <div class="help-text">نمایش اطلاعات سرور در صفحات خطا (غیرامن)</div>
                                </div>
                            </div>

                            <div class="col-md-6">
                                <div class="mb-3">
                                    <label for="custom_rules" class="form-label fw-bold">قوانین سفارشی</label>
                                    <textarea class="form-control" id="custom_rules" name="custom_rules" rows="6" placeholder="# قوانین سفارشی خود را اینجا وارد کنید..."></textarea>
                                    <div class="help-text">قوانین سفارشی .htaccess - این قوانین در انتهای فایل اضافه می‌شوند</div>
                                </div>
                            </div>
                        </div>
                    </div>
                </div>
            </div>

            <div class="row mt-4 g-2">
                <div class="col-md-6">
                    <button type="submit" name="preview" class="btn btn-primary btn-lg w-100">
                        <i class="bi bi-eye me-2"></i>
                        پیش ‌نمایش فایل
                    </button>
                </div>
                <div class="col-md-6">
                    <button type="submit" name="download" class="btn btn-success btn-lg w-100">
                        <i class="bi bi-download me-2"></i>
                        دانلود فایل .htaccess
                    </button>
                </div>
            </div>
        </form>

        <?php if ($_SERVER['REQUEST_METHOD'] === 'POST' && !isset($_POST['download'])): ?>
            <div class="mt-5">
                <div class="option-section">
                    <h4 class="form-section-title">
                        <i class="bi bi-file-earmark-code me-2"></i>
                        پیش‌ نمایش فایل .htaccess
                    </h4>
                    <div class="code-preview p-3">
                        <pre class="m-0"><?= htmlspecialchars($previewContent) ?></pre>
                    </div>
                    <div class="mt-3 text-center">
                        <small class="text-muted">
                            <i class="bi bi-info-circle me-1"></i>
                            فایل تولید شده مطابق با استانداردهای Apache 2.4 و شامل <?= $rulesCount ?> خط می‌باشد
                        </small>
                    </div>
                </div>
            </div>
        <?php endif; ?>
    </div>

    <footer class="bg-dark text-light py-4 mt-5">
        <div class="container">
            <div class="row">
                <div class="col-md-6">
                    <h5><?= APP_NAME ?></h5>
                    <p class="text-secondary">ابزار حرفه ای تولید فایل .htaccess با قابلیت‌های پیشرفته</p>
                </div>
                <div class="col-md-6 text-md-end">
                    <p class="text-secondary mb-0">نسخه <?= APP_VERSION ?> - ساخته شده با ❤️</p>
                </div>
            </div>
        </div>
    </footer>

    <script src="https://cdn.jsdelivr.net/npm/bootstrap@5.3.0/dist/js/bootstrap.bundle.min.js"></script>
    <script>
        const tooltipTriggerList = [].slice.call(document.querySelectorAll('[data-bs-toggle="tooltip"]'));
        const tooltipList = tooltipTriggerList.map(function (tooltipTriggerEl) {
            return new bootstrap.Tooltip(tooltipTriggerEl);
        });

        document.getElementById('htaccessForm').addEventListener('submit', function(e) {
            const basePath = document.getElementById('base_path').value;
            if (basePath && !basePath.startsWith('/')) {
                e.preventDefault();
                alert('مسیر پایه باید با / شروع شود');
                return;
            }

            const cacheDays = document.getElementById('cache_days');
            if (cacheDays && (cacheDays.value < 1 || cacheDays.value > <?= MAX_CACHE_DAYS ?>)) {
                e.preventDefault();
                alert(`مدت زمان کش باید بین 1 تا <?= MAX_CACHE_DAYS ?> روز باشد`);
                return;
            }
        });

        document.getElementById('limit_request_body').addEventListener('change', function() {
            document.getElementById('request_body_size').disabled = !this.checked;
        });

        document.addEventListener('DOMContentLoaded', function() {
            document.getElementById('request_body_size').disabled = !document.getElementById('limit_request_body').checked;
        });
    </script>
</body>
</html>