<?php
declare(strict_types=1);

require_once __DIR__ . '/studio.php';

const SERIM_LIMIT = 2097152;

function serim_table(string $name): string {
    global $wpdb;
    return $wpdb->prefix . 'serim_' . $name;
}

function serim_ensure_text_capacity(string $table, array $limits): void {
    global $wpdb;
    // Older XAMPP installs store UTF-8 bytes in latin1 columns. Widen those
    // fields in place so existing bytes and the WordPress connection still agree.
    $columns = $wpdb->get_results("SHOW FULL COLUMNS FROM $table", OBJECT_K);
    $changes = [];
    foreach ($limits as $field => $characters) {
        $column = $columns[$field] ?? null;
        if (!$column || !preg_match('/^varchar\((\d+)\)$/i', $column->Type, $match)) {
            throw new RuntimeException('Unexpected portal text column');
        }
        $bytes = 4 * $characters;
        if (str_starts_with($column->Collation, 'latin1_') && (int) $match[1] < $bytes) {
            $nullable = $column->Null === 'YES' ? 'NULL DEFAULT NULL' : 'NOT NULL';
            $changes[] = "MODIFY COLUMN $field VARCHAR($bytes) $nullable";
        }
    }
    if ($changes && $wpdb->query("ALTER TABLE $table " . implode(', ', $changes)) === false) {
        throw new RuntimeException('Could not expand portal text capacity');
    }
}

function serim_install(): void {
    global $wpdb;
    $documents = serim_table('documents');
    $grants = serim_table('grants');
    $audit = serim_table('audit');
    $requests = serim_table('requests');
    $charset = $wpdb->get_charset_collate();
    $statements = [
        "CREATE TABLE IF NOT EXISTS $documents (
            id bigint unsigned NOT NULL AUTO_INCREMENT PRIMARY KEY,
            title varchar(150) NOT NULL, filename varchar(180) NOT NULL,
            filetype varchar(50) NOT NULL, bytes mediumblob NOT NULL,
            compartment varchar(20) NOT NULL, owner bigint unsigned NOT NULL,
            created_at datetime NOT NULL DEFAULT CURRENT_TIMESTAMP
        ) ENGINE=InnoDB $charset",
        "CREATE TABLE IF NOT EXISTS $grants (
            document_id bigint unsigned NOT NULL, user_id bigint unsigned NOT NULL,
            expires_at datetime NOT NULL, revoked_at datetime DEFAULT NULL,
            PRIMARY KEY (document_id, user_id)
        ) ENGINE=InnoDB $charset",
        "CREATE TABLE IF NOT EXISTS $audit (
            request_id char(32) NOT NULL PRIMARY KEY, actor bigint unsigned NOT NULL,
            operation varchar(24) NOT NULL, document_id bigint unsigned NOT NULL,
            outcome varchar(35) NOT NULL, created_at datetime NOT NULL DEFAULT CURRENT_TIMESTAMP,
            KEY created_at (created_at)
        ) ENGINE=InnoDB $charset",
        "CREATE TABLE IF NOT EXISTS $requests (
            id bigint unsigned NOT NULL AUTO_INCREMENT PRIMARY KEY,
            document_id bigint unsigned NOT NULL, employee_id bigint unsigned NOT NULL,
            state varchar(15) NOT NULL, pending_key varchar(42) DEFAULT NULL,
            purpose varchar(250) NOT NULL, decision_note varchar(250) DEFAULT NULL,
            reviewed_by bigint unsigned DEFAULT NULL, reviewed_at datetime DEFAULT NULL,
            created_at datetime NOT NULL DEFAULT CURRENT_TIMESTAMP,
            UNIQUE KEY pending_key (pending_key), KEY employee_history (employee_id,id),
            KEY queue (state,id)
        ) ENGINE=InnoDB $charset",
    ];
    foreach ($statements as $statement) {
        if ($wpdb->query($statement) === false) {
            throw new RuntimeException('Portal schema migration failed');
        }
    }
    if (serim_studio_enabled()) {
        serim_studio_install();
    }
    serim_ensure_text_capacity($documents, ['title' => 120]);
    serim_ensure_text_capacity($requests, ['purpose' => 250, 'decision_note' => 250]);
    foreach (['subject_user_id', 'workflow_id'] as $column) {
        if ($wpdb->get_var($wpdb->prepare("SHOW COLUMNS FROM $audit WHERE Field = %s", $column)) === null
            && $wpdb->query("ALTER TABLE $audit ADD COLUMN $column bigint unsigned NULL") === false) {
            throw new RuntimeException('Portal audit migration failed');
        }
    }
    add_role('serim_employee', '세림로지스 직원', ['read' => true, 'serim_workspace' => true]);
    add_role('serim_operator', '세림로지스 운영자', [
        'read' => true, 'serim_workspace' => true, 'serim_manage' => true,
    ]);
    $specs = [
        ['operations', '운영팀 직원', 'serim_employee', 'SERIM_EMPLOYEE_PASSWORD'],
        ['dispatch', '배송팀 직원', 'serim_employee', 'SERIM_DISPATCH_PASSWORD'],
        ['security_desk', '보안 운영자', 'serim_operator', 'SERIM_OPERATOR_PASSWORD'],
    ];
    foreach ($specs as [$login, $name, $role, $variable]) {
        if (!username_exists($login)) {
            $user = wp_insert_user([
                'user_login' => $login, 'user_pass' => getenv($variable),
                'display_name' => $name, 'user_email' => $login . '@serim.example',
                'role' => $role,
            ]);
            if (is_wp_error($user)) {
                throw new RuntimeException('Portal account creation failed');
            }
        }
    }
    $owner = (int) get_user_by('login', 'security_desk')->ID;
    $samples = [
        ['야간 운영 인수인계', 'night-shift.txt', 'team',
            "세림로지스 / 운영본부\n\n21:30 가상 주문 출고 마감\n22:00 배송 예외 건 인수인계\n23:00 완료 건수 집계\n"],
        ['배송 예외 처리 기준', 'dispatch-policy.txt', 'restricted',
            "세림로지스 / 운영본부\n\n지연 건에는 사유와 예상 시간을 기록합니다.\n주소 변경 요청은 담당자 승인을 받습니다.\n"],
        ['물류센터 입고 점검표', 'inbound-checklist.txt', 'team',
            "세림로지스 / 센터 운영팀\n\n입고 예정 수량과 실제 수량을 대조합니다.\n파손품은 정상 입고와 분리하여 별도 건으로 기록합니다.\n"],
        ['출고 마감 기준표', 'outbound-cutoff.txt', 'team',
            "세림로지스 / 출고팀\n\n일반 출고 마감은 17:30, 야간 출고 마감은 21:30입니다.\n마감 이후 요청은 다음 작업일로 넘깁니다.\n"],
        ['배송 증빙 자료 정정 절차', 'delivery-proof.txt', 'restricted',
            "세림로지스 / 배송팀\n\n가상 운송장 번호로 증빙의 일치 여부를 확인합니다.\n정정 사유와 승인자를 기록한 뒤 담당자 검토를 요청합니다.\n"],
    ];
    serim_write(function () use ($wpdb, $documents, $samples, $owner) {
        foreach ($samples as [$title, $filename, $compartment, $bytes]) {
            $existing = $wpdb->get_var($wpdb->prepare(
                "SELECT id FROM $documents WHERE owner=%d AND title=%s AND filename=%s",
                $owner, $title, $filename
            ));
            if ($wpdb->last_error !== '') {
                throw new RuntimeException('Portal sample lookup failed');
            }
            if ($existing !== null) {
                continue;
            }
            if ($wpdb->insert($documents, [
                'title' => $title, 'filename' => $filename, 'compartment' => $compartment,
                'bytes' => $bytes, 'filetype' => 'text/plain', 'owner' => $owner,
            ]) !== 1) {
                throw new RuntimeException('Portal sample creation failed');
            }
        }
    });
}

function serim_audit(string $operation, int $document_id, string $outcome,
    ?int $subject = null, ?int $workflow = null): void {
    global $wpdb;
    $request_id = $_SERVER['HTTP_X_REQUEST_ID'] ?? '';
    if (!preg_match('/^[0-9a-f]{32}$/D', $request_id) || $wpdb->insert(serim_table('audit'), [
        'request_id' => $request_id, 'actor' => get_current_user_id(),
        'operation' => $operation, 'document_id' => $document_id, 'outcome' => $outcome,
        'subject_user_id' => $subject, 'workflow_id' => $workflow,
    ]) !== 1) {
        throw new RuntimeException('Portal audit write failed');
    }
    if (serim_studio_enabled()) {
        serim_studio_track($operation, $document_id, $outcome, $subject, $request_id);
    }
}

function serim_workspace_documents(int $actor): array {
    global $wpdb;
    $documents = serim_table('documents');
    $grants = serim_table('grants');
    $query = $_GET['q'] ?? '';
    $query = is_string($query) ? mb_substr(sanitize_text_field(wp_unslash($query)), 0, 90) : '';
    $scope = $_GET['scope'] ?? '';
    $scope = in_array($scope, ['team', 'restricted'], true) ? $scope : '';
    $before = serim_id($_GET['before'] ?? null);
    $where = ['1=1'];
    $args = [$actor];
    if ($query !== '') {
        $token = '%' . $wpdb->esc_like($query) . '%';
        $where[] = '(d.title LIKE %s OR d.filename LIKE %s)';
        array_push($args, $token, $token);
    }
    if ($scope !== '') {
        $where[] = 'd.compartment=%s';
        $args[] = $scope;
    }
    if ($before) {
        $where[] = 'd.id < %d';
        $args[] = $before;
    }
    $condition = implode(' AND ', $where);
    $docs = $wpdb->get_results($wpdb->prepare(
        "SELECT d.id, d.title, d.filename, d.compartment, g.expires_at,
            g.revoked_at IS NULL AND g.expires_at > UTC_TIMESTAMP() AS current_approval
            FROM $documents d LEFT JOIN $grants g ON g.document_id=d.id AND g.user_id=%d
            WHERE $condition ORDER BY d.id DESC LIMIT 21", $args
    ));
    if ($wpdb->last_error !== '') {
        throw new RuntimeException('Portal documents could not be listed');
    }
    $next = '';
    if (count($docs) > 20) {
        array_pop($docs);
        $last = end($docs);
        $next = '/?' . http_build_query(['q' => $query, 'scope' => $scope, 'before' => $last->id]);
    }
    return compact('docs', 'query', 'scope', 'next');
}

function serim_document(int $id, bool $include_bytes = false, bool $lock = false): ?object {
    global $wpdb;
    $documents = serim_table('documents');
    $fields = $include_bytes ? '*' : 'id, title, filename, filetype, compartment, owner, created_at';
    $clause = $lock ? ' FOR UPDATE' : '';
    return $wpdb->get_row($wpdb->prepare("SELECT $fields FROM $documents WHERE id = %d$clause", $id));
}

function serim_id(mixed $value): int {
    if (!is_string($value) || !preg_match('/^[1-9][0-9]{0,17}$/D', $value)) {
        return 0;
    }
    return (int) $value;
}

function serim_access(object $document, int $actor): string {
    global $wpdb;
    if (current_user_can('serim_manage') || $document->compartment === 'team') {
        return 'allowed';
    }
    $grants = serim_table('grants');
    $grant = $wpdb->get_row($wpdb->prepare(
        "SELECT *, expires_at > UTC_TIMESTAMP() AS valid_now FROM $grants WHERE user_id=%d AND document_id=%d",
        $actor, $document->id
    ));
    if ($grant === null) {
        return 'approval_missing';
    }
    if ($grant->revoked_at !== null) {
        return !empty($grant->risk_ref) ? 'device_revoked' : 'approval_revoked';
    }
    return (int) $grant->valid_now === 1 ? 'allowed' : 'approval_expired';
}

function serim_error(int $status, string $title, string $message): never {
    status_header($status);
    serim_render('error', compact('title', 'message'));
    exit;
}

function serim_redirect(string $view, string $message = ''): never {
    $url = '/?view=' . $view;
    if ($message !== '') {
        $url .= '&notice=' . $message;
    }
    header('Location: ' . $url, true, 303);
    exit;
}

/** Both the state transition and its audit row commit together. */
function serim_write(callable $action): mixed {
    global $wpdb;
    if ($wpdb->query('START TRANSACTION') === false) {
        throw new RuntimeException('Portal transaction could not start');
    }
    try {
        $result = $action();
        if ($wpdb->query('COMMIT') === false) {
            throw new RuntimeException('Portal transaction could not commit');
        }
        return $result;
    } catch (Throwable $error) {
        $wpdb->query('ROLLBACK');
        throw $error;
    }
}

function serim_post(): never {
    global $wpdb;
    $op = $_POST['operation'] ?? '';
    $nonce = $_POST['_wpnonce'] ?? '';
    $nonce_action = in_array($op, ['approve_request', 'decline_request'], true) ? 'review_access' : $op;
    if (!is_string($nonce_action) || !is_string($nonce) || !wp_verify_nonce($nonce, 'serim_' . $nonce_action)) {
        serim_error(403, '요청을 확인할 수 없습니다', '페이지를 다시 열고 같은 작업을 시도하세요.');
    }
    $actor = get_current_user_id();
    switch ($op) {
        case 'suspend_account':
        case 'restore_account':
            serim_account_change($op);
        case 'request_access':
        case 'approve_request':
        case 'decline_request':
            serim_workflow($op, $actor);
        case 'logout':
            wp_logout();
            serim_redirect('login');
        case 'upload':
            $file = $_FILES['document'] ?? null;
            $compartment = $_POST['compartment'] ?? 'team';
            if (!in_array($compartment, ['team', 'restricted'], true)) {
                serim_audit('upload', 0, 'file_rejected');
                serim_error(422, '공개 범위를 확인하세요', '직원 공용 또는 제한 문서를 선택하세요.');
            }
            if ($compartment === 'restricted' && !current_user_can('serim_manage')) {
                serim_audit('upload', 0, 'operator_required');
                serim_error(403, '운영자 권한이 필요합니다', '제한 문서는 보안 운영자가 등록할 수 있습니다.');
            }
            $title = isset($_POST['title']) && is_string($_POST['title'])
                ? sanitize_text_field(wp_unslash($_POST['title'])) : '';
            if (!$file || $file['error'] !== UPLOAD_ERR_OK || !is_uploaded_file($file['tmp_name'])
                || $file['size'] < 1 || $file['size'] > SERIM_LIMIT || $title === '' || mb_strlen($title) > 120) {
                serim_audit('upload', 0, 'file_rejected');
                serim_error(422, '문서를 올릴 수 없습니다', '문서 제목과 2 MB 이하의 PDF 또는 TXT 파일을 확인하세요.');
            }
            $type = (new finfo(FILEINFO_MIME_TYPE))->file($file['tmp_name']);
            $ext = strtolower(pathinfo($file['name'], PATHINFO_EXTENSION));
            if (!(($ext === 'pdf' && $type === 'application/pdf') || ($ext === 'txt' && $type === 'text/plain'))) {
                serim_audit('upload', 0, 'file_rejected');
                serim_error(422, '지원하지 않는 파일입니다', 'PDF 또는 TXT 파일을 올려 주세요.');
            }
            $bytes = file_get_contents($file['tmp_name']);
            if ($bytes === false || strlen($bytes) !== $file['size']) {
                throw new RuntimeException('Uploaded bytes could not be read');
            }
            serim_write(function () use ($wpdb, $title, $file, $type, $ext, $bytes, $actor, $compartment) {
                $safe_name = sanitize_file_name($file['name']);
                $filename = mb_strcut(pathinfo($safe_name, PATHINFO_FILENAME), 0, 160) ?: 'document';
                if ($wpdb->insert(serim_table('documents'), [
                    'title' => $title, 'filename' => $filename . '.' . $ext,
                    'filetype' => $type, 'bytes' => $bytes, 'compartment' => $compartment, 'owner' => $actor,
                ]) !== 1) {
                    throw new RuntimeException('Document upload failed');
                }
                serim_audit('upload', (int) $wpdb->insert_id, 'allowed');
            });
            serim_redirect('workspace', 'uploaded');
        case 'grant':
        case 'revoke':
            if (!current_user_can('serim_manage')) {
                serim_audit($op, 0, 'operator_required');
                serim_error(403, '운영자 권한이 필요합니다', '문서 승인과 회수는 보안 운영자가 처리합니다.');
            }
            $id = serim_id($_POST['document_id'] ?? null);
            $member = get_user_by('id', serim_id($_POST['employee'] ?? null));
            $document = serim_document($id);
            if (!$member || !in_array('serim_employee', $member->roles, true)
                || !$document || $document->compartment !== 'restricted') {
                serim_error(422, '대상을 확인하세요', '제한 문서와 직원 계정을 선택하세요.');
            }
            $outcome = serim_write(function () use ($wpdb, $op, $id, $member) {
                if (!serim_lock_account((int) $member->ID)) {
                    throw new RuntimeException('Employee account no longer exists');
                }
                if ($op === 'grant' && serim_account_suspended((int) $member->ID)) {
                    return 'approval_unavailable';
                }
                if (!serim_document($id, false, true)) {
                    throw new RuntimeException('Approval document no longer exists');
                }
                $grants = serim_table('grants');
                if ($op === 'grant') {
                    $result = $wpdb->replace($grants, [
                        'document_id' => $id, 'user_id' => $member->ID,
                        'expires_at' => gmdate('Y-m-d H:i:s', time()+1800), 'revoked_at' => null,
                    ]);
                } else {
                    $result = $wpdb->query($wpdb->prepare(
                        "UPDATE $grants SET revoked_at=UTC_TIMESTAMP() WHERE document_id=%d AND user_id=%d AND revoked_at IS NULL AND expires_at > UTC_TIMESTAMP()",
                        $id, $member->ID
                    ));
                }
                if ($result === false) {
                    throw new RuntimeException('Portal approval write failed');
                }
                serim_audit($op, $id, $result === 0 ? 'no_active_approval' : 'allowed', (int) $member->ID);
                return $op === 'grant' ? 'granted' : ($result === 0 ? 'no_active_approval' : 'revoked');
            });
            if ($outcome === 'approval_unavailable') {
                serim_error(409, '정지된 계정은 승인할 수 없습니다', '직원 계정 상태를 확인하세요.');
            }
            serim_redirect('access', $outcome);
        default:
            serim_error(400, '작업을 확인하세요', '업무 포털에서 지원하는 작업을 다시 선택하세요.');
    }
}

function serim_dispatch(): void {
    global $wpdb;
    $view = isset($_GET['view']) && is_string($_GET['view']) ? $_GET['view'] : 'workspace';
    if (!is_user_logged_in()) {
        if ($view === 'download') {
            serim_audit('download', serim_id($_GET['id'] ?? null), 'session_required');
            serim_error(401, '직원 로그인이 필요합니다', '로그인한 뒤 문서를 다시 요청하세요.');
        }
        serim_render('login');
        return;
    }
    if (!current_user_can('serim_workspace')) {
        serim_error(403, '포털 이용 권한이 없습니다', '계정 상태를 보안 운영자에게 확인하세요.');
    }
    if (serim_account_suspended(get_current_user_id())) {
        serim_error(403, '정지된 계정입니다', '계정 상태를 보안 운영자에게 확인하세요.');
    }
    if (($_SERVER['REQUEST_METHOD'] ?? '') === 'POST') {
        serim_post();
    }
    if ($view === 'download') {
        $id = serim_id($_GET['id'] ?? null);
        [$outcome, $body] = serim_write(function () use ($id) {
            $document = serim_document($id, false, true);
            if (!$document) {
                serim_audit('download', $id, 'document_missing');
                return ['document_missing', null];
            }
            $outcome = serim_access($document, get_current_user_id());
            $body = $outcome === 'allowed' ? serim_document($id, true) : null;
            if ($outcome === 'allowed' && !$body) {
                throw new RuntimeException('Document bytes could not be read');
            }
            serim_audit('download', $id, $outcome);
            return [$outcome, $body];
        });
        if ($outcome === 'document_missing') {
            serim_error(404, '문서를 찾을 수 없습니다', '자료실에서 문서를 다시 선택하세요.');
        }
        if ($outcome !== 'allowed') {
            $reason = match ($outcome) {
                'device_revoked' => '시연 기기에서 위험 신호가 확인되어 이 문서의 열람 권한을 회수했습니다.',
                'approval_revoked' => '보안 운영자가 이 문서의 승인을 회수했습니다.',
                'approval_expired' => '이 문서의 승인 시간이 만료됐습니다.',
                'approval_missing' => '이 문서를 열려면 보안 운영자의 승인이 필요합니다.',
                default => '이 문서에 필요한 현재 승인을 확인하세요.',
            };
            status_header(403);
            serim_render('error', [
                'title' => '문서 접근이 거부됐습니다',
                'message' => $reason,
                'denied_document' => $id,
                'denied_title' => $outcome === 'device_revoked' ? serim_document($id)?->title : null,
            ]);
            exit;
        }
        header('Content-Type: ' . $body->filetype);
        header("Content-Disposition: attachment; filename*=UTF-8''" . rawurlencode($body->filename));
        header('Content-Length: ' . strlen($body->bytes));
        echo $body->bytes;
        return;
    }
    if ($view === 'request') {
        $document = serim_document(serim_id($_GET['id'] ?? null));
        if (current_user_can('serim_manage') || !$document || $document->compartment !== 'restricted') {
            serim_error(404, '요청할 수 없는 문서입니다', '자료실에서 제한 문서를 선택하세요.');
        }
        serim_render('request', compact('document'));
        return;
    }
    if (in_array($view, ['access', 'audit', 'accounts'], true) && !current_user_can('serim_manage')) {
        serim_error(403, '운영자 권한이 필요합니다', '직원용 자료실로 돌아가세요.');
    }
    if ($view === 'audit') {
        serim_render('audit', serim_audit_view());
        return;
    }
    if ($view === 'accounts') {
        $members = get_users(['role' => 'serim_employee', 'fields' => ['ID','display_name','user_login']]);
        serim_render('accounts', compact('members'));
        return;
    }
    if ($view === 'access') {
        $documents = serim_table('documents');
        $docs = $wpdb->get_results("SELECT id, title, compartment FROM $documents WHERE compartment='restricted' ORDER BY id DESC LIMIT 100");
        if ($wpdb->last_error !== '') {
            throw new RuntimeException('Portal restricted documents could not be listed');
        }
        $members = get_users(['role' => 'serim_employee', 'fields' => ['ID', 'display_name']]);
        $grants = serim_table('grants');
        $approvals = $wpdb->get_results(
            "SELECT document_id, user_id, expires_at, revoked_at, expires_at > UTC_TIMESTAMP() AS valid_now FROM $grants ORDER BY expires_at DESC LIMIT 100"
        );
        $requests = serim_requests();
        serim_render('access', compact('docs', 'members', 'approvals', 'requests'));
    } elseif (in_array($view, ['workspace','login'], true)) {
        $workspace = serim_workspace_documents(get_current_user_id());
        $requests = serim_requests(get_current_user_id());
        serim_render('workspace', $workspace + compact('requests'));
    } else {
        serim_error(404, '페이지를 찾을 수 없습니다', '자료실에서 작업을 다시 선택하세요.');
    }
}
