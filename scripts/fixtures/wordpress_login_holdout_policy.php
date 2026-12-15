<?php
// Independent scenario policies in the disposable WordPress installation.
if (PHP_SAPI !== 'cli' && PHP_SAPI !== 'cli-server') {
    return;
}

add_action('wp_install', function () {
    $accounts = json_decode(file_get_contents(dirname(__DIR__).'/wp-holdout-accounts.json'), true);
    foreach ($accounts as $name => $account) {
        $id = wp_insert_user(array(
            'user_login' => $name,
            'user_email' => $name.'@example.invalid',
            'user_pass' => $account['password'],
            'role' => $account['role'],
        ));
        if (is_wp_error($id) || !$id) {
            exit(5);
        }
        update_user_meta($id, 'zt_holdout_policy', $account['policy']);
    }
});

add_filter('authenticate', function ($user) {
    if (!zt_login_request() || !($user instanceof WP_User)) {
        return $user;
    }
    $policy = get_user_meta($user->ID, 'zt_holdout_policy', true);
    if (!is_array($policy)) {
        return $user;
    }
    // Fixed policy time isolates window boundaries from machine timing.
    if (!$policy['enabled'] || $policy['from'] > 0 || $policy['until'] <= 0 ||
        !in_array($policy['required_role'], $user->roles, true)) {
        return new WP_Error('zt_fixture_policy_denied', 'Fixture access policy denied login.');
    }
    return $user;
}, 36);
