<?php
// CLI-only, offline test: no external investigation worker is required.
if (PHP_SAPI !== 'cli') {
    http_response_code(404);
    exit;
}
require __DIR__ . '/threat_intelligence.php';
MailThreatIntelligence::configure('');
if (MailThreatIntelligence::renderDomain('example.com') !== '') {
    throw new RuntimeException('Disabled integration should not render');
}
MailThreatIntelligence::configure('relative/path');
if (MailThreatIntelligence::renderDomain('example.com') !== '') {
    throw new RuntimeException('Relative cache path should be rejected');
}
$root = sys_get_temp_dir() . '/mailclassification-test-' . bin2hex(random_bytes(8));
mkdir($root, 0700);
try {
    putenv('MAILCLASSIFICATION_THREAT_CACHE=' . $root);
    MailThreatIntelligence::configure();
    $out = MailThreatIntelligence::renderDomain('example.com');
    if (!str_contains($out, 'indisponível')) {
        throw new RuntimeException('Missing worker should not claim investigation');
    }
    mkdir($root . '/domains', 0700);
    $file = $root . '/domains/' . hash('sha384', 'example.net') . '.json';
    file_put_contents($file, json_encode([
        'domain' => 'example.net', 'expires' => time() + 60,
        'dns_results' => ['verified'], 'ipv4' => [], 'ipv6' => [],
    ]));
    $out = MailThreatIntelligence::renderDomain('example.net');
    if (!str_contains($out, 'Resposta DNS validada')) {
        throw new RuntimeException('Configured cache should be read');
    }
} finally {
    if (isset($file) && is_file($file)) unlink($file);
    if (is_dir($root . '/domains')) rmdir($root . '/domains');
    rmdir($root);
}
echo "Threat cache configuration tests passed\n";
