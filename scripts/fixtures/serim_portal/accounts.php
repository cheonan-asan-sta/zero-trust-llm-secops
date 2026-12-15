<?php
declare(strict_types=1);

function serim_account_suspended(int $id): bool {
    return get_user_meta($id, 'serim_account_suspended', true) === '1';
}

function serim_lock_account(int $id): bool {
    global $wpdb;
    return $wpdb->get_var($wpdb->prepare("SELECT ID FROM $wpdb->users WHERE ID=%d FOR UPDATE", $id)) !== null;
}

function serim_account_change(string $operation): never {
    global $wpdb;
    if (!current_user_can('serim_manage')) {
        serim_audit($operation, 0, 'operator_required');
        serim_error(403, '운영자 권한이 필요합니다', '계정 상태는 보안 운영자가 변경합니다.');
    }
    $employee_id = serim_id($_POST['employee'] ?? null);
    $employee = get_user_by('id', $employee_id);
    if (!$employee || !in_array('serim_employee', $employee->roles, true)) {
        serim_error(422, '직원 계정을 확인하세요', '직원 계정만 상태를 변경할 수 있습니다.');
    }
    $blocked = $operation === 'suspend_account';
    $outcome = serim_write(function () use ($wpdb, $employee_id, $operation, $blocked) {
        if (!serim_lock_account($employee_id)) {
            throw new RuntimeException('Account could not be locked');
        }
        if (serim_account_suspended($employee_id) === $blocked) {
            serim_audit($operation, 0, 'account_unchanged', $employee_id);
            return 'account_unchanged';
        }
        if (update_user_meta($employee_id, 'serim_account_suspended', $blocked ? '1' : '0') === false) {
            throw new RuntimeException('Account status could not be saved');
        }
        if ($blocked) {
            WP_Session_Tokens::get_instance($employee_id)->destroy_all();
            if ($wpdb->last_error !== '') {
                throw new RuntimeException('WordPress sessions could not be ended');
            }
            $grants = serim_table('grants');
            if ($wpdb->query($wpdb->prepare(
                "UPDATE $grants SET revoked_at=UTC_TIMESTAMP()
                 WHERE user_id=%d AND revoked_at IS NULL AND expires_at > UTC_TIMESTAMP()", $employee_id
            )) === false) {
                throw new RuntimeException('Employee grants could not be revoked');
            }
        }
        $outcome = $blocked ? 'account_suspended' : 'account_restored';
        serim_audit($operation, 0, $outcome, $employee_id);
        return $outcome;
    });
    serim_redirect('accounts', $outcome);
}
