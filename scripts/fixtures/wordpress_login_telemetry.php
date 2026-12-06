<?php
// Loaded only by the disposable loopback WordPress fixture.
if (PHP_SAPI !== 'cli-server' && PHP_SAPI !== 'cli') {
    return;
}

add_action('wp_install', function () {
    $user = wp_insert_user(array(
        'user_login' => 'fixture_restricted',
        'user_pass' => getenv('ZT_LOGIN_RESTRICTED'),
        'user_email' => 'restricted@example.invalid',
        'role' => 'subscriber',
    ));
    if (is_wp_error($user) || !$user) {
        exit(4);
    }
});

function zt_login_request() {
    $bridge = getenv('ZT_LOGIN_BRIDGE');
    $id = $_SERVER['HTTP_X_REQUEST_ID'] ?? '';
    if (!$bridge || !hash_equals($bridge, $_SERVER['HTTP_X_FIXTURE_BRIDGE'] ?? '') ||
        ($_SERVER['REQUEST_METHOD'] ?? '') !== 'POST' ||
        ($_SERVER['REQUEST_URI'] ?? '') !== '/wp-login.php' ||
        !preg_match('/^[a-f0-9]{32}$/D', $id)) {
        return null;
    }
    return $id;
}

function zt_login_time() {
    return (int) floor(microtime(true) * 1000);
}

function zt_login_fault($id, $reason) {
    ini_set('log_errors', '1');
    ini_set('display_errors', '0');
    ini_set('error_log', dirname(__DIR__).'/zt-login-php-error.log');
    trigger_error('ZT_LOGIN_FAULT '.wp_json_encode(array(
        'request_id' => $id,
        'at_ms' => zt_login_time(),
        'reason' => $reason,
    )), E_USER_WARNING);
    wp_die('Fixture service unavailable', '', array('response' => 503));
}

function zt_login_auth($id, $outcome) {
    $event = wp_json_encode(array(
        'request_id' => $id,
        'at_ms' => zt_login_time(),
        'outcome' => $outcome,
    ));
    if (file_put_contents(dirname(__DIR__).'/zt-login-auth.jsonl', $event.PHP_EOL, FILE_APPEND | LOCK_EX) === false) {
        wp_die('Fixture audit unavailable', '', array('response' => 503));
    }
    if (($_SERVER['HTTP_X_FIXTURE_FAULT'] ?? '') === 'after') {
        zt_login_fault($id, 'post_auth_service_failure');
    }
}

add_action('login_init', function () {
    $id = zt_login_request();
    if ($id && ($_SERVER['HTTP_X_FIXTURE_FAULT'] ?? '') === 'before') {
        zt_login_fault($id, 'pre_auth_service_failure');
    }
});

add_filter('authenticate', function ($user) {
    if (zt_login_request() && $user instanceof WP_User && $user->user_login === 'fixture_restricted') {
        return new WP_Error('zt_fixture_policy_denied', 'Fixture account policy denied login.');
    }
    return $user;
}, 35);

add_action('wp_login', function () {
    if ($id = zt_login_request()) {
        zt_login_auth($id, 'accepted');
    }
});

add_action('wp_login_failed', function ($username, $error) {
    if ($id = zt_login_request()) {
        zt_login_auth($id, $error->get_error_code() === 'zt_fixture_policy_denied' ? 'policy_denied' : 'invalid');
    }
}, 10, 2);
