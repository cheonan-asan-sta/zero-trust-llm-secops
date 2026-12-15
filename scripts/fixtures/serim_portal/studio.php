<?php
declare(strict_types=1);

// Available only on the loopback fixture bridge. A fresh approval starts a new
// run. The append-only audit rows for previous runs remain searchable.
function serim_studio_enabled(): bool {
    return getenv('SERIM_STUDIO') === '1';
}

function serim_studio_install(): void {
    global $wpdb;
    $g = serim_table('grants');
    $changes = [];
    foreach (['grant_ref', 'allowed_ref', 'risk_ref', 'denied_ref'] as $name) {
        if (!$wpdb->get_var($wpdb->prepare("SHOW COLUMNS FROM $g WHERE Field = %s", $name))) {
            $changes[] = "ADD $name char(32) NULL";
        }
    }
    if (!$wpdb->get_var("SHOW COLUMNS FROM $g WHERE Field = 'studio_seq'")) {
        $changes[] = "ADD studio_seq bigint unsigned NOT NULL AUTO_INCREMENT UNIQUE";
    }
    if (!$wpdb->get_var("SHOW COLUMNS FROM $g WHERE Field = 'policy_result'")) {
        $changes[] = "ADD policy_result text NULL";
    }
    if ($changes && $wpdb->query("ALTER TABLE $g " . implode(', ', $changes)) === false) {
        throw new RuntimeException('Studio migration failed');
    }
}

function serim_studio_track(string $op, int $doc, string $result, ?int $subject, string $ref): void {
    global $wpdb;
    $g = serim_table('grants');
    if (($op === 'grant' && $result === 'allowed') || ($op === 'review_access' && $result === 'approved')) {
        if (!$subject || $wpdb->update($g, ['grant_ref' => $ref], ['user_id' => $subject, 'document_id' => $doc]) !== 1) {
            throw new RuntimeException('Approval reference missing');
        }
    } elseif ($op === 'download' && in_array($result, ['allowed', 'device_revoked'], true)) {
        $field = $result === 'allowed' ? 'allowed_ref' : 'denied_ref';
        if ($wpdb->query($wpdb->prepare(
            "UPDATE $g SET $field=%s WHERE user_id=%d AND document_id=%d AND grant_ref IS NOT NULL AND $field IS NULL",
            $ref, get_current_user_id(), $doc
        )) === false) {
            throw new RuntimeException('Download reference unavailable');
        }
    }
}

function serim_studio_current(): ?array {
    global $wpdb;
    $g = serim_table('grants');
    $a = serim_table('audit');
    $d = serim_table('documents');
    $row = $wpdb->get_row(
        "SELECT g.*, d.title, u.display_name, p.created_at AS approved_at, f.created_at AS allowed_at,
            r.created_at AS risk_at, b.created_at AS denied_at, g.expires_at > UTC_TIMESTAMP() AS valid_now
        FROM $g g JOIN $d d ON d.id=g.document_id JOIN $wpdb->users u ON u.ID=g.user_id
        JOIN $a p ON p.request_id=g.grant_ref LEFT JOIN $a f ON f.request_id=g.allowed_ref
        LEFT JOIN $a r ON r.request_id=g.risk_ref LEFT JOIN $a b ON b.request_id=g.denied_ref
        WHERE d.compartment='restricted' ORDER BY g.studio_seq DESC LIMIT 1"
    );
    if ($wpdb->last_error !== '') {
        throw new RuntimeException('Studio journal unavailable');
    }
    if (!$row) {
        return null;
    }
    return [
        'document_id' => (int) $row->document_id, 'subject_id' => (int) $row->user_id,
        'title' => $row->title, 'employee' => $row->display_name,
        'active' => $row->revoked_at === null && (bool) $row->valid_now,
        'grant_ref' => $row->grant_ref, 'approved_at' => $row->approved_at,
        'allowed_ref' => $row->allowed_ref, 'allowed_at' => $row->allowed_at,
        'risk_ref' => $row->risk_ref, 'risk_at' => $row->risk_at,
        'denied_ref' => $row->denied_ref, 'denied_at' => $row->denied_at,
        'policy' => $row->policy_result ? json_decode($row->policy_result, true, 8, JSON_THROW_ON_ERROR) : null,
    ];
}

function serim_studio_signal(): never {
    global $wpdb;
    if ($_SERVER['REQUEST_METHOD'] !== 'POST' || !serim_studio_enabled()) {
        wp_send_json([], 405);
    }
    $body = json_decode(file_get_contents('php://input'), true, 8, JSON_THROW_ON_ERROR);
    $ref = $_SERVER['HTTP_X_REQUEST_ID'] ?? '';
    if (!preg_match('/^[0-9a-f]{32}$/D', $ref) || ($body['policy']['status'] ?? '') !== 'REVOKED') {
        wp_send_json([], 400);
    }
    $ok = serim_write(static function () use ($wpdb, $body, $ref) {
        $doc = (int) $body['document_id'];
        $user = (int) $body['subject_id'];
        $document = serim_document($doc, false, true);
        if (!$document || $document->compartment !== 'restricted') {
            return false;
        }
        $g = serim_table('grants');
        $changed = $wpdb->query($wpdb->prepare(
            "UPDATE $g SET revoked_at=UTC_TIMESTAMP(), risk_ref=%s, policy_result=%s
            WHERE document_id=%d AND user_id=%d AND grant_ref=%s AND allowed_ref=%s
            AND revoked_at IS NULL AND expires_at > UTC_TIMESTAMP() AND risk_ref IS NULL",
            $ref, wp_json_encode($body['policy']), $doc, $user, $body['grant_ref'], $body['allowed_ref']
        ));
        if ($changed === false) {
            throw new RuntimeException('Studio write failed');
        }
        if ($changed !== 1) {
            return false;
        }
        serim_audit('device_risk', $doc, 'device_revoked', $user);
        return true;
    });
    wp_send_json(['risk_ref' => $ok ? $ref : null], $ok ? 200 : 409);
}
