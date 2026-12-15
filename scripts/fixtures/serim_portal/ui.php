<?php
declare(strict_types=1);

function serim_approval_time(string $utc): string {
    $time = new DateTimeImmutable($utc, new DateTimeZone('UTC'));
    return $time->setTimezone(new DateTimeZone('Asia/Seoul'))->format('m/d H:i');
}

function serim_render(string $view, array $values = []): void {
    $request_id = $_SERVER['HTTP_X_REQUEST_ID'] ?? '';
    $user = wp_get_current_user();
    $operator = current_user_can('serim_manage');
    $titles = [
        'login' => '임직원 로그인', 'workspace' => '운영 문서함', 'access' => '문서 접근 관리',
        'audit' => '문서 활동 기록', 'request' => '문서 승인 요청', 'accounts' => '직원 계정 관리',
        'error' => $values['title'] ?? '요청 결과',
    ];
    $title = $titles[$view];
    $notices = [
        'uploaded' => '새 문서를 운영 문서함에 등록했습니다.', 'granted' => '문서 접근을 30분 승인했습니다.',
        'revoked' => '승인을 회수했습니다. 직원이 다음에 이 문서를 요청하면 접근이 거부됩니다.',
        'no_active_approval' => '회수할 유효한 승인이 없습니다. 현재 승인 상태를 확인하세요.',
        'login_failed' => '로그인할 수 없습니다. 계정 또는 이용 상태를 확인하세요.',
        'requested' => '문서 승인 요청을 보냈습니다. 처리 결과는 아래 신청 내역에 표시됩니다.',
        'already_pending' => '이 문서에는 이미 검토 중인 요청이 있습니다.',
        'access_already_active' => '현재 승인으로 문서를 내려받을 수 있습니다.',
        'approved' => '직원의 문서 요청을 30분 승인했습니다. 만료 시각은 아래 현재 승인에서 확인하세요.',
        'declined' => '요청을 반려했습니다. 반려 사유는 요청자에게 표시됩니다.',
        'account_suspended' => '계정을 정지했습니다. 기존 로그인과 유효 문서 승인이 종료됐습니다.',
        'account_restored' => '계정을 복구했습니다. 직원은 새로 로그인할 수 있습니다.',
        'account_unchanged' => '계정 상태는 이미 요청하신 상태입니다.',
    ];
    $notice_key = is_string($_GET['notice'] ?? null) ? $_GET['notice'] : '';
    $notice = $notices[$notice_key] ?? '';
    $notice_tone = match ($notice_key) {
        'revoked', 'account_suspended', 'declined' => 'withdrawn',
        'requested', 'already_pending', 'no_active_approval', 'account_unchanged' => 'info',
        default => 'success',
    };
    $labels = [
        'allowed' => '완료', 'approval_missing' => '승인 없음', 'approval_revoked' => '승인 회수', 'device_revoked' => '기기 위험 · 권한 회수',
        'approval_expired' => '승인 만료', 'session_required' => '로그인 필요',
        'file_rejected' => '파일 거부', 'operator_required' => '운영자 권한 필요',
        'no_active_approval' => '유효 승인 없음',
        'pending' => '검토 대기', 'approved' => '승인', 'declined' => '반려',
        'already_pending' => '기존 요청 유지', 'document_missing' => '문서 없음',
        'account_suspended' => '계정 정지', 'account_restored' => '계정 복구', 'account_unchanged' => '상태 유지',
    ];
    header('Content-Type: text/html; charset=UTF-8');
    ?>
<!doctype html>
<html lang="ko" data-type="software">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1, viewport-fit=cover">
<meta name="page-type" content="software">
<meta name="site-kind" content="software">
<title><?= esc_html($title) ?> | 세림로지스</title>
<link rel="stylesheet" href="/portal.css">
<?php if (serim_studio_enabled() && $view === 'workspace' && !$operator): ?>
<script defer src="/receipt.js"></script>
<?php endif; ?>
</head>
<body data-screen="<?= esc_attr($view) ?>">
<header class="topbar"><div class="frame top">
<a class="skip-link" href="#top">본문으로 건너뛰기</a>
<a class="brand" href="/"><svg class="mark" viewBox="0 0 38 32" aria-hidden="true"><path d="M9 1h29l-9 8H14l-1 3h15l-3 8H2z" fill="#006449"/><path d="M8 23h16l-3 8H0z" fill="#36ae75"/></svg><span>세림로지스</span></a>
<?php if ($user->exists()): ?>
<div class="profile"><span class="initial" aria-hidden="true"><svg class="glyph" aria-hidden="true" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M5 21v-2a6 5 0 0 1 6-5h2a6 5 0 0 1 6 5v2M16 7a4 4 0 1 1-8 0 4 4 0 1 1 8 0"/></svg></span><span><?= esc_html($user->display_name) ?></span></div>
<?php else: ?>
<span class="sub system"><svg class="glyph" aria-hidden="true" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M5 10h14v11H5zM8 10V7a4 4 0 0 1 8 0v3M12 14v3"/></svg>임직원 업무 시스템</span>
<?php endif; ?>
</div></header>
<?php if ($view === 'login'): ?>
<main class="frame login-shell" id="top">
<section class="login-grid" data-enter>
<div class="login-intro">
<p class="eyebrow">세림로지스 · 물류 운영본부</p>
<h1>운영 자료실</h1>
<p>출고와 배송 업무에 필요한 인수인계 자료를 한곳에서 확인하세요.</p>
<?php require __DIR__ . '/freight.svg'; ?>
</div>
<div class="login-main">
<h2>임직원 로그인</h2>
<p class="sub">등록된 사내 계정으로 계속하세요.</p>
<?php if ($notice):
    $reference = $_GET['ref'] ?? '';
    $reference = is_string($reference) && preg_match('/^[0-9a-f]{32}$/D', $reference) ? $reference : '';
?><p class="notice denied" role="alert"><?= esc_html($notice) ?><?php if ($reference): ?><small>요청 ID <?= esc_html($reference) ?></small><?php endif; ?></p><?php endif; ?>
<form action="/wp-login.php" method="post">
<label for="account">사내 계정</label><div class="input-icon"><svg class="glyph" aria-hidden="true" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M5 21v-2a6 5 0 0 1 6-5h2a6 5 0 0 1 6 5v2M16 7a4 4 0 1 1-8 0 4 4 0 1 1 8 0"/></svg><input id="account" name="log" autocomplete="username" required maxlength="60"></div>
<label for="password">비밀번호</label><div class="input-icon"><svg class="glyph" aria-hidden="true" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M5 10h14v11H5zM8 10V7a4 4 0 0 1 8 0v3M12 14v3"/></svg><input id="password" name="pwd" type="password" autocomplete="current-password" required maxlength="128"></div>
<button class="button wide" type="submit">로그인<svg class="glyph" aria-hidden="true" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M4 12h16m-6-6 6 6-6 6"/></svg></button>
</form>
</div>
</section>
</main>
<?php else: ?>
<div class="frame workspace">
<aside class="sidebar">
<p class="label"><?= $operator ? '보안 운영' : '직원 업무' ?></p>
<nav aria-label="업무 메뉴">
<a href="/?view=workspace" <?= $view === 'workspace' ? 'aria-current="page"' : '' ?>><svg class="glyph" aria-hidden="true" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M3 7V5h7l2 3h9v12H3zM3 11h18"/></svg>운영 문서함</a>
<?php if ($operator): ?>
<a href="/?view=access" <?= $view === 'access' ? 'aria-current="page"' : '' ?>><svg class="glyph" aria-hidden="true" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M12 22s8-3 8-11V5l-8-3-8 3v6c0 8 8 11 8 11Zm-4-10 3 3 5-6"/></svg>문서 접근 관리</a>
<a href="/?view=accounts" <?= $view === 'accounts' ? 'aria-current="page"' : '' ?>><svg class="glyph" aria-hidden="true" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M2 21v-2a5 5 0 0 1 5-5h4a5 5 0 0 1 5 5v2M13 7a4 4 0 1 1-8 0 4 4 0 1 1 8 0m4-3a4 4 0 0 1 0 7m1 4q4 1 4 6"/></svg>직원 계정 관리</a>
<a href="/?view=audit" <?= $view === 'audit' ? 'aria-current="page"' : '' ?>><svg class="glyph" aria-hidden="true" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M3 12a9 9 0 1 0 2-6L3 8m0-5v5h5m4-1v5l4 2"/></svg>문서 활동 기록</a>
<a href="/monitor" target="_blank" rel="noopener"><svg class="glyph" aria-hidden="true" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M3 4h18v13H3zM8 21h8m-4 0v-4M6 11h3l2-4 2 7 2-4h3"/></svg>보안 관제 열기 ↗</a>
<?php endif; ?>
<?php if ($view === 'workspace'): ?>
<?php if (!empty($values['requests'])): ?>
<a href="#my-requests"><svg class="glyph" aria-hidden="true" viewBox="0 0 24 24" stroke="currentColor" stroke-width="1.8" fill="none"><circle cx="12" cy="12" r="9"/><path d="M12 6v6l4 2"/></svg>신청 내역</a>
<?php endif; ?>
<a href="#upload"><svg class="glyph" aria-hidden="true" viewBox="0 0 24 24" stroke="currentColor" stroke-width="1.8" fill="none"><path d="M4 15v5h16v-5M12 16V3m-5 5 5-5 5 5"/></svg>파일 올리기</a>
<?php endif; ?>
</nav>
<form method="post" action="/" class="sign-out">
<?php wp_nonce_field('serim_logout', '_wpnonce', false); ?>
<button name="operation" value="logout" class="button secondary"><svg class="glyph" aria-hidden="true" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M10 4H4v16h6m-1-8h12m-5-5 5 5-5 5"/></svg>로그아웃</button>
</form>
<div class="rail-art" aria-hidden="true"><?php require __DIR__ . '/freight.svg'; ?></div>
</aside>
<main id="top" class="content" data-enter>
<header class="page-heading"><div><p class="label">세림로지스 <span aria-hidden="true">/</span> 업무 포털</p><h1><?php if ($view === 'error'): ?><svg class="glyph" aria-hidden="true" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M5 10h14v11H5zM8 10V7a4 4 0 0 1 8 0v3M12 14v3"/></svg><?php endif; ?><?= esc_html($title) ?></h1></div>
<?php if ($view === 'workspace'): ?><a class="button" href="#upload"><svg class="glyph" aria-hidden="true" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M12 16V3m-5 5 5-5 5 5M4 15v5h16v-5"/></svg>문서 등록</a><?php endif; ?>
</header>
<?php if ($notice): ?>
<p class="notice result-notice <?= esc_attr($notice_tone) ?>" role="status">
<svg class="glyph" aria-hidden="true" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
<circle cx="12" cy="12" r="9"/>
<?php if ($notice_tone === 'withdrawn'): ?><path d="M6 18 18 6"/>
<?php elseif ($notice_tone === 'info'): ?><path d="M12 11v5m0-9v.1"/>
<?php else: ?><path d="m8 12 3 3 5-6"/><?php endif; ?>
</svg>
<?= esc_html($notice) ?>
</p>
<?php endif; ?>
<?php if ($view === 'workspace'): ?>
<section class="panel" aria-labelledby="docs-title"><div class="panel-header"><h2 id="docs-title">운영 자료</h2><span class="sub"><?= count($values['docs']) ?>개 표시</span></div>
<form class="audit-query" action="/" method="get">
<div class="doc-search"><label for="docs-query">문서 검색</label><svg class="glyph" aria-hidden="true" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><circle cx="10" cy="10" r="7"/><path d="m15 15 6 6"/></svg><input type="search" id="docs-query" name="q" maxlength="90" value="<?= esc_attr($values['query']) ?>" placeholder="문서 제목 또는 파일명"></div>
<div><label for="docs-scope">문서 종류</label><select id="docs-scope" name="scope">
<?php foreach (['' => '전체 문서', 'team' => '직원 공용', 'restricted' => '제한 문서'] as $key => $option): ?>
<option value="<?= esc_attr($key) ?>" <?= $values['scope'] === $key ? 'selected' : '' ?>><?= esc_html($option) ?></option>
<?php endforeach; ?>
</select></div><button type="submit" class="button secondary">문서 조회</button>
</form>
<?php if (!$values['docs']): ?><p class="empty">검색 조건에 맞는 문서가 없습니다.</p><?php endif; ?>
<ul class="documents">
<?php foreach ($values['docs'] as $doc): ?>
<li class="doc-line" data-scope="<?= esc_attr($doc->compartment) ?>"><span class="file-symbol" aria-hidden="true"><?= esc_html(strtoupper(pathinfo($doc->filename, PATHINFO_EXTENSION))) ?></span>
<div class="doc-copy"><strong><?= esc_html($doc->title) ?></strong><small><?= esc_html($doc->filename) ?><?php if (!$operator && (int) $doc->current_approval === 1): ?> <span class="valid-until">승인 만료 <?= esc_html(serim_approval_time($doc->expires_at)) ?> (KST)</span><?php endif; ?></small></div>
<?php $approval_required = $doc->compartment === 'restricted' && !$operator && !(int) $doc->current_approval; ?>
<span class="tag <?= $approval_required ? 'restricted' : '' ?>"><?php if ($doc->compartment === 'restricted'): ?><svg class="glyph" aria-hidden="true" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M5 10h14v11H5zM8 10V7a4 4 0 0 1 8 0v3M12 14v3"/></svg><?php endif; ?><?= $approval_required ? '승인 필요' : ($doc->compartment === 'restricted' ? ($operator ? '제한 문서' : '열람 승인') : '직원 공용') ?></span>
<?php if ($approval_required): ?>
<a href="/?view=request&amp;id=<?= (int) $doc->id ?>" class="button request-button" aria-label="<?= esc_attr($doc->title . ' 승인 요청') ?>">승인 요청</a>
<?php endif; ?>
<?php $sample = serim_studio_enabled() && !$operator && $doc->compartment === 'restricted'
    && (int) $doc->current_approval === 1 && $doc->filename === 'dispatch-policy.txt'; ?>
<a <?= $sample ? 'data-receipt="sample"' : '' ?> href="/?view=download&amp;id=<?= (int) $doc->id ?>" class="button secondary" aria-label="<?= esc_attr($doc->title . ' 다운로드') ?>"><svg class="glyph" aria-hidden="true" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M12 3v12m-5-5 5 5 5-5M4 15v5h16v-5"/></svg>다운로드</a></li>
<?php endforeach; ?>
</ul><?php if ($values['next']): ?><div class="panel-footer"><a class="button secondary" href="<?= esc_url($values['next']) ?>">이전 문서 더 보기</a></div><?php endif; ?></section>
<?php if ($values['requests']): ?>
<section class="panel" aria-labelledby="my-requests"><div class="panel-header"><h2 id="my-requests">내 승인 신청 내역</h2></div>
<ul class="documents">
<?php foreach ($values['requests'] as $request): ?>
<li><div class="doc-copy"><strong><?= esc_html($request->title) ?></strong><small>요청 #<?= (int) $request->id ?> · <?= esc_html($request->purpose) ?></small>
<?php if ($request->decision_note): ?><small>검토 의견 · <?= esc_html($request->decision_note) ?></small><?php endif; ?></div>
<span class="tag <?= $request->state === 'declined' ? 'restricted' : ($request->state === 'pending' ? 'pending' : '') ?>"><?= esc_html($labels[$request->state]) ?></span></li>
<?php endforeach; ?>
</ul></section>
<?php endif; ?>
<section class="panel upload" id="upload" aria-labelledby="upload-title"><div class="panel-header"><h2 id="upload-title">업무 문서 등록</h2></div>
<form action="/" method="post" enctype="multipart/form-data"<?= $operator ? ' class="with-compartment"' : '' ?>>
<?php wp_nonce_field('serim_upload', '_wpnonce', false); ?>
<div><label for="title">문서 제목</label><input id="title" name="title" required maxlength="120" placeholder="예: 오늘의 출고 인수인계"></div>
<div><label for="document">파일 · PDF 또는 TXT, 최대 2 MB</label><input id="document" type="file" name="document" accept=".txt,.pdf" required></div>
<?php if ($operator): ?><div><label for="new-compartment">공개 범위</label><select id="new-compartment" name="compartment"><option value="team">직원 공용</option><option value="restricted">승인 필요</option></select></div><?php endif; ?>
<button class="button" name="operation" value="upload">문서 등록</button>
<?php if (!$operator): ?><p class="upload-hint sub">등록한 파일은 모든 직원이 열 수 있습니다.</p><?php endif; ?>
</form></section>
<?php elseif ($view === 'request'): ?>
<section class="panel request-form" aria-labelledby="request-document">
<div class="panel-header"><h2 id="request-document"><svg class="glyph" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7" aria-hidden="true"><path d="M5 2h10l5 5v15H5ZM14 2v6h6M8 12h9m-9 4h7"/></svg><?= esc_html($values['document']->title) ?></h2><span class="tag restricted">제한 문서</span></div>
<form action="/" method="post">
<?php wp_nonce_field('serim_request_access', '_wpnonce', false); ?>
<input type="hidden" name="document_id" value="<?= (int) $values['document']->id ?>">
<label for="purpose">업무 사유</label><textarea id="purpose" name="purpose" rows="3" required maxlength="250" placeholder="이 문서가 필요한 업무를 적어 주세요."></textarea>
<div class="actions"><button class="button" name="operation" value="request_access">승인 요청 보내기</button><a class="button secondary" href="/">문서함으로 돌아가기</a></div>
</form></section>
<?php elseif ($view === 'access'): ?>
<section class="panel" aria-labelledby="approval-queue"><div class="panel-header"><h2 id="approval-queue">검토 대기 요청</h2><span class="sub"><?= count($values['requests']) ?>건</span></div>
<?php if (!$values['requests']): ?><p class="empty">검토할 문서 요청이 없습니다.</p><?php endif; ?>
<?php foreach ($values['requests'] as $request): $employee = get_user_by('id', $request->employee_id); ?>
<article class="review-row request-form">
<h3><?= esc_html($request->title) ?></h3>
<p class="sub">요청 #<?= (int) $request->id ?> · <?= esc_html($employee->display_name ?? '계정 없음') ?></p>
<p class="purpose-title">신청 사유</p>
<p class="request-purpose"><?= esc_html($request->purpose) ?></p>
<form action="/" method="post">
<?php wp_nonce_field('serim_review_access', '_wpnonce', false); ?>
<input type="hidden" name="workflow_id" value="<?= (int) $request->id ?>">
<label for="review-<?= (int) $request->id ?>">검토 의견 <span class="sub">반려 시 필수</span></label>
<textarea id="review-<?= (int) $request->id ?>" name="decision_note" rows="2" maxlength="250"></textarea>
<div class="actions"><span class="approval-window">승인 시 이 문서만 30분간 열람할 수 있습니다.</span><button class="button" name="operation" value="approve_request">요청 승인</button><button class="button secondary" name="operation" value="decline_request">요청 반려</button></div>
</form></article>
<?php endforeach; ?>
</section>
<section class="panel upload" aria-labelledby="grant-title"><div class="panel-header"><h2 id="grant-title">직원 문서 승인</h2></div>
<form action="/" method="post">
<?php wp_nonce_field('serim_grant', '_wpnonce', false); ?>
<div><label for="employee">직원</label><select id="employee" name="employee" required>
<?php foreach ($values['members'] as $member): ?><option value="<?= (int) $member->ID ?>"><?= esc_html($member->display_name) ?></option><?php endforeach; ?>
</select></div>
<div><label for="document-id">제한 문서</label><select id="document-id" name="document_id" required>
<?php foreach ($values['docs'] as $doc): if ($doc->compartment !== 'restricted') continue; ?>
<option value="<?= (int) $doc->id ?>"><?= esc_html($doc->title) ?></option>
<?php endforeach; ?>
</select></div>
<button class="button" name="operation" value="grant">30분 승인</button>
</form></section>
<section class="panel" aria-labelledby="approvals-title"><div class="panel-header"><h2 id="approvals-title">현재 승인</h2></div>
<?php if (!$values['approvals']): ?><p class="empty">등록된 문서 승인이 없습니다.</p><?php endif; ?>
<ul class="documents">
<?php foreach ($values['approvals'] as $grant):
$doc = serim_document((int) $grant->document_id);
$member = get_user_by('id', $grant->user_id);
$active = $grant->revoked_at === null && (int) $grant->valid_now === 1;
?>
<li><div class="doc-copy"><strong><?= esc_html($doc->title ?? '(삭제된 문서)') ?></strong><small><?= esc_html($member->display_name ?? '(삭제된 직원)') ?> · <?= $grant->revoked_at ? '회수' : '만료' ?> <?= esc_html(serim_approval_time($grant->revoked_at ?? $grant->expires_at)) ?> (KST)</small></div>
<span class="tag <?= $active ? '' : 'restricted' ?>"><?= $active ? '승인 중' : ($grant->revoked_at ? '회수됨' : '만료됨') ?></span>
<?php if ($active): ?>
<form action="/" method="post">
<?php wp_nonce_field('serim_revoke', '_wpnonce', false); ?>
<input type="hidden" name="document_id" value="<?= (int) $grant->document_id ?>">
<input type="hidden" name="employee" value="<?= (int) $grant->user_id ?>">
<button class="button secondary" name="operation" value="revoke">승인 회수</button>
</form>
<?php endif; ?></li>
<?php endforeach; ?>
</ul></section>
<?php elseif ($view === 'accounts'): ?>
<section class="panel" aria-labelledby="employees"><div class="panel-header"><h2 id="employees">직원 계정</h2></div>
<ul class="documents">
<?php foreach ($values['members'] as $member): $suspended = serim_account_suspended((int) $member->ID); ?>
<li><div class="doc-copy"><strong><?= esc_html($member->display_name) ?></strong><small><?= esc_html($member->user_login) ?></small></div>
<span class="tag <?= $suspended ? 'restricted' : '' ?>"><?= $suspended ? '이용 정지' : '이용 가능' ?></span>
<form action="/" method="post">
<?php wp_nonce_field($suspended ? 'serim_restore_account' : 'serim_suspend_account', '_wpnonce', false); ?>
<input type="hidden" name="employee" value="<?= (int) $member->ID ?>">
<button class="button secondary" name="operation" value="<?= $suspended ? 'restore_account' : 'suspend_account' ?>" aria-label="<?= esc_attr($member->display_name . ($suspended ? ' 계정 복구' : ' 계정 정지')) ?>"><?= $suspended ? '계정 복구' : '계정 정지' ?></button>
</form></li>
<?php endforeach; ?>
</ul></section>
<?php elseif ($view === 'audit'): ?>
<section class="panel" aria-labelledby="audit-title"><div class="panel-header"><h2 id="audit-title">최근 문서 요청</h2><a href="/monitor/documents" target="_blank" rel="noopener">관제에서 문서 기록 열기 ↗</a></div>
<form class="audit-query" action="/" method="get">
<input type="hidden" name="view" value="audit">
<div><label for="request-id">요청 ID</label><input id="request-id" name="request_id" value="<?= esc_attr($values['query']) ?>" maxlength="32" placeholder="32자리 요청 ID"></div>
<div><label for="audit-outcome">처리 상태</label><select id="audit-outcome" name="outcome">
<?php foreach (['' => '전체', 'deny' => '거부·반려', 'approved' => '완료·승인', 'pending' => '검토 대기'] as $key => $option): ?>
<option value="<?= esc_attr($key) ?>" <?= $values['outcome'] === $key ? 'selected' : '' ?>><?= esc_html($option) ?></option>
<?php endforeach; ?>
</select></div>
<button class="button" type="submit">기록 조회</button>
</form>
<?php if (!$values['rows']): ?><p class="empty">아직 기록된 문서 요청이 없습니다.</p><?php endif; ?>
<ul class="documents audit">
<?php $operations = ['device_risk' => '기기 위험 감지', 'upload' => '문서 등록', 'download' => '다운로드', 'grant' => '승인', 'revoke' => '회수',
    'request_access' => '승인 요청', 'review_access' => '승인 검토', 'suspend_account' => '계정 정지',
    'restore_account' => '계정 복구'];
foreach ($values['rows'] as $row): ?>
<li><div class="doc-copy"><strong><?= esc_html(($operations[$row->operation] ?? $row->operation) . ' · ' . ($row->title ?? $row->subject_name ?? '문서 미확인')) ?></strong>
<small><?= esc_html(($row->operation === 'device_risk' ? '시연 정책 엔진' : ($row->actor_name ?? '미인증')) . ' · ' . $row->created_at) ?><?php if ($row->subject_name): ?> · 대상 <?= esc_html($row->subject_name) ?><?php endif; ?><?php if ($row->workflow_id): ?> · 신청 #<?= (int) $row->workflow_id ?><?php endif; ?></small><code><?= esc_html($row->request_id) ?></code></div>
<?php $outcome_tone = match ($row->outcome) {
    'allowed', 'approved', 'account_restored' => '',
    'pending', 'already_pending' => 'pending',
    'no_active_approval', 'account_unchanged' => 'neutral',
    default => 'restricted',
}; ?>
<span class="tag <?= esc_attr($outcome_tone) ?>"><?= esc_html($labels[$row->outcome] ?? $row->outcome) ?></span></li>
<?php endforeach; ?>
</ul><?php if ($values['next']): ?><div class="panel-footer"><a class="button secondary" href="<?= esc_url($values['next']) ?>">이전 기록 더 보기</a></div><?php endif; ?></section>
<?php else: ?>
<section class="panel error" role="alert">
<?php if (isset($values['denied_document'])): ?>
<p class="denial-label"><?php if (serim_studio_enabled() && !empty($values['denied_title'])): ?><?= esc_html($values['denied_title']) ?> · <?php endif; ?>문서 #<?= (int) $values['denied_document'] ?> · 다운로드 차단</p>
<?php endif; ?>
<p class="denial-reason"><?= esc_html($values['message']) ?></p>
<?php if (isset($values['denied_document'])): ?>
<p class="sub">파일은 전송되지 않았습니다. 업무에 필요하면 문서함에서 승인을 요청하세요.</p>
<?php endif; ?>
<p class="sub reference">요청 ID <code><?= esc_html($request_id) ?></code></p>
<a href="/" class="button secondary">업무 포털로 돌아가기</a></section>
<?php endif; ?>
</main></div>
<?php endif; ?>
<footer class="frame footer"><span>세림로지스 업무 포털</span><span>가상 기업 · 로컬 환경</span></footer>
<?php if (serim_studio_enabled() && $view === 'workspace' && !$operator): ?>
<dialog id="receipt" aria-labelledby="receiptVerdict">
 <div class="receipt-content">
  <div class="receipt-meta"><span id="receiptDoc"></span><span id="receiptSize"></span></div>
  <h2 id="receiptVerdict"></h2>
  <pre id="receiptText"></pre>
  <p class="sub reference">요청 ID <code id="receiptId"></code></p>
  <form method="dialog"><button class="button" autofocus>문서함으로 돌아가기</button></form>
 </div>
</dialog>
<?php endif; ?>
</body>
</html>
<?php
}
