<?php
declare(strict_types=1);

/* Loaded by WordPress for both the native login and the portal routes. */
add_filter('authenticate', static function ($user) {
    if ($user instanceof WP_User && get_user_meta($user->ID, 'serim_account_suspended', true) === '1') {
        // The existing native-login collector recognizes this WordPress policy outcome.
        return new WP_Error('zt_fixture_policy_denied', 'The employee account is suspended.');
    }
    return $user;
}, 34);
