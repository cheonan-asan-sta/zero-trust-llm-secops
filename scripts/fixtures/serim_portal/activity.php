<?php
declare(strict_types=1);

const SERIM_AUDIT_LIMIT = 25;

function serim_audit_view(): array {
    global $wpdb;
    $audit = serim_table('audit');
    $documents = serim_table('documents');
    $id = $_GET['request_id'] ?? '';
    $id = is_string($id) ? strtolower(trim($id)) : '';
    if ($id !== '' && !preg_match('/^[0-9a-f]{32}$/D', $id)) {
        serim_error(400, '요청 ID를 확인하세요', '기록에 표시된 32자리 요청 ID를 입력하세요.');
    }
    $bucket = $_GET['outcome'] ?? '';
    $bucket = is_string($bucket) && in_array($bucket, ['deny', 'approved', 'pending'], true) ? $bucket : '';
    $where = ['1=1'];
    $order = 'ORDER BY a.created_at DESC, a.request_id DESC';
    if ($id !== '') {
        $where[] = $wpdb->prepare('a.request_id=%s', $id);
    }
    if ($bucket === 'deny') {
        $where[] = "a.outcome IN ('approval_missing','device_revoked','approval_revoked','approval_expired',
            'session_required','file_rejected','operator_required','declined','document_missing','account_suspended')";
    } elseif ($bucket === 'approved') {
        $where[] = "a.outcome IN ('allowed','approved','account_restored')";
    } elseif ($bucket === 'pending') {
        $where[] = "a.outcome IN ('pending','already_pending')";
    }
    $cursor = $_GET['before'] ?? '';
    if ($id === '' && is_string($cursor) && preg_match('/^[0-9a-f]{32}$/D', $cursor)) {
        $anchor = $wpdb->get_row($wpdb->prepare(
            "SELECT request_id, created_at FROM $audit WHERE request_id=%s", $cursor
        ));
        if (!$anchor) {
            serim_error(404, '기록 위치를 찾을 수 없습니다', '다시 조회하면 최신 기록을 볼 수 있습니다.');
        }
        $where[] = $wpdb->prepare(
            '(a.created_at < %s OR (a.created_at = %s AND a.request_id < %s))',
            $anchor->created_at, $anchor->created_at, $anchor->request_id
        );
    }
    $sql = implode(' AND ', $where);
    $limit = SERIM_AUDIT_LIMIT + 1;
    $rows = $wpdb->get_results(
        "SELECT a.*, d.title, actor.display_name AS actor_name, employee.display_name AS subject_name
        FROM $audit a LEFT JOIN $documents d ON d.id=a.document_id
        LEFT JOIN $wpdb->users actor ON actor.ID=a.actor
        LEFT JOIN $wpdb->users employee ON employee.ID=a.subject_user_id
        WHERE $sql $order LIMIT $limit"
    );
    if ($wpdb->last_error !== '') {
        throw new RuntimeException('Portal audit records could not be read');
    }
    $next = '';
    if (count($rows) > SERIM_AUDIT_LIMIT) {
        array_pop($rows);
        $anchor = end($rows);
        $next = '/?view=audit&before=' . rawurlencode($anchor->request_id) . '&outcome=' . rawurlencode($bucket);
    }
    return ['rows' => $rows, 'query' => $id, 'outcome' => $bucket, 'next' => $next];
}
