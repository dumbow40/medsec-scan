<?php
// medsec 규칙 시험 코드 — 일부러 취약하게 작성한 코드이며 실행용이 아니다.

function q($db, $id) {
    // ruleid: medsec.php.sql-injection
    $db->query("SELECT * FROM patient WHERE id = " . $id);
    // ok: medsec.php.sql-injection
    $st = $db->prepare("SELECT * FROM patient WHERE id = ?");
}

function c($f, $code) {
    // ruleid: medsec.php.os-command
    system("convert " . $f);
    // ok: medsec.php.os-command
    system("ls");
    // ruleid: medsec.php.code-injection
    eval($code);
}

function inc($page) {
    // ruleid: medsec.php.file-inclusion
    include $page;
    // ok: medsec.php.file-inclusion
    require_once __DIR__ . "/config.php";
}

function ser($data) {
    // ruleid: medsec.php.unserialize
    $o = unserialize($data);
    // ok: medsec.php.unserialize
    $o2 = unserialize($data, ["allowed_classes" => false]);
    // ruleid: medsec.php.weak-hash
    $h = md5($data);
    // ok: medsec.php.weak-hash
    $h2 = hash('sha256', $data);
}

function tls($ch) {
    // ruleid: medsec.php.tls-verify-disabled
    curl_setopt($ch, CURLOPT_SSL_VERIFYPEER, false);
    // ok: medsec.php.tls-verify-disabled
    curl_setopt($ch, CURLOPT_SSL_VERIFYPEER, true);
}

function out() {
    // ruleid: medsec.php.reflected-xss
    echo $_GET['name'];
    // ok: medsec.php.reflected-xss
    echo htmlspecialchars($_GET['name']);
}
