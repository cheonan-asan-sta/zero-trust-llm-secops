<?php
declare(strict_types=1);
define('WP_INSTALLING', true);
require getenv('SERIM_WP_ROOT') . '/wp-load.php';
require_once ABSPATH . 'wp-admin/includes/upgrade.php';
if (!is_blog_installed()) {
    wp_install('세림로지스 업무 포털', 'fixture_admin', 'root@serim.example', false, '', getenv('WP_REF_SECRET'));
    update_option('timezone_string', 'UTC');
}
require __DIR__ . '/portal.php';
serim_install();
