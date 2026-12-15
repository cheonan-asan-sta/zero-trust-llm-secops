<?php
declare(strict_types=1);
$bridge = getenv('ZT_LOGIN_BRIDGE');
if (!$bridge || !hash_equals($bridge, $_SERVER['HTTP_X_FIXTURE_BRIDGE'] ?? '')) {
    http_response_code(403);
    exit;
}
$path = parse_url($_SERVER['REQUEST_URI'], PHP_URL_PATH);
$root = getenv('SERIM_WP_ROOT');
if ($path === '/wp-login.php' && $_SERVER['REQUEST_METHOD'] === 'POST') {
    require $root . '/wp-login.php';
    return;
}
if ($path !== '/' && $path !== '/_serim/audit' && !($path === '/_serim/studio' && getenv('SERIM_STUDIO') === '1')) {
    http_response_code(404);
    exit;
}
require $root . '/wp-load.php';
require __DIR__ . '/portal.php';
require __DIR__ . '/workflow.php';
require __DIR__ . '/activity.php';
require __DIR__ . '/accounts.php';
require __DIR__ . '/ui.php';
nocache_headers();
try {
    if ($path === '/_serim/studio') {
        serim_studio_signal();
    }
    if ($path === '/_serim/audit') {
        if ($_SERVER['REQUEST_METHOD'] !== 'GET') {
            status_header(405);
            exit;
        }
        $journal = serim_audit_view();
        $result = array_map(static function ($row) {
            return [
                'request_id' => $row->request_id, 'document_id' => (int) $row->document_id,
                'subject_id' => $row->subject_user_id !== null ? (int) $row->subject_user_id : null,
                'action' => $row->operation, 'outcome' => $row->outcome, 'recorded_at' => $row->created_at,
            ];
        }, $journal['rows']);
        $payload = ['records' => $result];
        if (serim_studio_enabled() && $journal['query'] === '') {
            $payload['studio'] = ['current' => serim_studio_current()];
        }
        wp_send_json($payload);
    }
    serim_dispatch();
} catch (Throwable $error) {
    error_log('Serim portal request failure: ' . get_class($error));
    serim_error(503, '요청을 완료할 수 없습니다', '잠시 뒤 다시 시도하세요.');
}
