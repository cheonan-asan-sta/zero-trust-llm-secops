<?php
declare(strict_types=1);

function serim_requests(?int $employee = null): array {
    global $wpdb;
    $requests = serim_table('requests');
    $documents = serim_table('documents');
    $select = "SELECT r.*, d.title FROM $requests r JOIN $documents d ON d.id=r.document_id";
    if ($employee !== null) {
        $rows = $wpdb->get_results($wpdb->prepare(
            "$select WHERE r.employee_id=%d ORDER BY r.id DESC LIMIT 30", $employee
        ));
    } else {
        $rows = $wpdb->get_results(
            "$select WHERE r.state='pending' ORDER BY r.id ASC LIMIT 50"
        );
    }
    if ($wpdb->last_error !== '') {
        throw new RuntimeException('Approval requests could not be loaded');
    }
    return $rows;
}

function serim_form_text(string $key): string {
    $value = $_POST[$key] ?? null;
    return is_string($value) ? sanitize_text_field(wp_unslash($value)) : '';
}

function serim_workflow(string $operation, int $actor): never {
    if ($operation === 'request_access') {
        serim_request_access($actor);
    }
    serim_review_access($operation);
}

function serim_request_access(int $actor): never {
    global $wpdb;
    $user = wp_get_current_user();
    if (!in_array('serim_employee', $user->roles, true)) {
        serim_error(403, '직원 계정으로 요청하세요', '운영자는 문서 접근 관리에서 승인을 처리할 수 있습니다.');
    }
    $document_id = serim_id($_POST['document_id'] ?? null);
    $purpose = serim_form_text('purpose');
    if ($purpose === '' || mb_strlen($purpose) > 250) {
        serim_error(422, '업무 사유를 확인하세요', '문서가 필요한 이유를 250자 이내로 입력하세요.');
    }
    $outcome = serim_write(function () use ($wpdb, $document_id, $actor, $purpose) {
        $document = serim_document($document_id, false, true);
        if (!$document || $document->compartment !== 'restricted') {
            return 'unavailable';
        }
        if (serim_access($document, $actor) === 'allowed') {
            return 'access_already_active';
        }
        $requests = serim_table('requests');
        $pending_key = $document_id . ':' . $actor;
        $pending = $wpdb->get_var($wpdb->prepare(
            "SELECT id FROM $requests WHERE pending_key=%s", $pending_key
        ));
        if ($wpdb->last_error !== '') {
            throw new RuntimeException('Pending approval could not be checked');
        }
        if ($pending !== null) {
            serim_audit('request_access', $document_id, 'already_pending', $actor, (int) $pending);
            return 'already_pending';
        }
        if ($wpdb->insert($requests, [
            'document_id' => $document_id, 'employee_id' => $actor, 'state' => 'pending',
            'pending_key' => $pending_key, 'purpose' => $purpose,
        ]) !== 1) {
            throw new RuntimeException('Approval request could not be saved');
        }
        serim_audit('request_access', $document_id, 'pending', $actor, (int) $wpdb->insert_id);
        return 'requested';
    });
    if ($outcome === 'unavailable') {
        serim_error(422, '요청할 수 없는 문서입니다', '자료실에서 제한 문서를 선택하세요.');
    }
    serim_redirect('workspace', $outcome);
}

function serim_review_access(string $operation): never {
    global $wpdb;
    if (!current_user_can('serim_manage')) {
        serim_audit($operation, 0, 'operator_required');
        serim_error(403, '운영자 권한이 필요합니다', '문서 요청은 보안 운영자가 검토합니다.');
    }
    $id = serim_id($_POST['workflow_id'] ?? null);
    $note = serim_form_text('decision_note');
    $approved = $operation === 'approve_request';
    if (mb_strlen($note) > 250 || (!$approved && $note === '')) {
        serim_error(422, '검토 의견을 확인하세요', '반려 사유는 필수이며 250자까지 기록할 수 있습니다.');
    }
    $requests = serim_table('requests');
    $reference = $wpdb->get_row($wpdb->prepare("SELECT document_id, employee_id FROM $requests WHERE id=%d", $id));
    if (!$reference) {
        serim_error(404, '요청을 찾을 수 없습니다', '접근 관리에서 대기 중인 요청을 확인하세요.');
    }
    $document_id = (int) $reference->document_id;
    $employee_id = (int) $reference->employee_id;
    $state = $approved ? 'approved' : 'declined';
    $outcome = serim_write(function () use ($wpdb, $requests, $document_id, $employee_id, $id, $note, $state, $approved) {
        if ($approved && (!serim_lock_account($employee_id) || serim_account_suspended($employee_id))) {
            return 'approval_unavailable';
        }
        $document = serim_document((int) $document_id, false, true);
        $request = $wpdb->get_row($wpdb->prepare("SELECT * FROM $requests WHERE id=%d FOR UPDATE", $id));
        if (!$document || !$request || $request->state !== 'pending') {
            return 'stale_review';
        }
        $employee = get_user_by('id', $request->employee_id);
        if ($approved && (!$employee || !in_array('serim_employee', $employee->roles, true)
            || $document->compartment !== 'restricted')) {
            return 'approval_unavailable';
        }
        if ($approved && $wpdb->replace(serim_table('grants'), [
            'document_id' => (int) $document_id, 'user_id' => (int) $request->employee_id,
            'expires_at' => gmdate('Y-m-d H:i:s', time() + 1800), 'revoked_at' => null,
        ]) === false) {
            throw new RuntimeException('Document grant could not be saved');
        }
        if ($wpdb->update($requests, [
            'state' => $state, 'pending_key' => null, 'decision_note' => $note,
            'reviewed_by' => get_current_user_id(), 'reviewed_at' => gmdate('Y-m-d H:i:s'),
        ], ['id' => $id, 'state' => 'pending']) !== 1) {
            throw new RuntimeException('Approval decision could not be saved');
        }
        serim_audit('review_access', (int) $document_id, $state, (int) $request->employee_id, $id);
        return $state;
    });
    if ($outcome === 'stale_review') {
        serim_error(409, '이미 처리된 요청입니다', '다시 조회해 요청 상태를 확인하세요.');
    }
    if ($outcome === 'approval_unavailable') {
        serim_error(409, '이 요청을 승인할 수 없습니다', '직원 계정과 문서 범위를 확인한 뒤 처리하세요.');
    }
    serim_redirect('access', $outcome);
}
