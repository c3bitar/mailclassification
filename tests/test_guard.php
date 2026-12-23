<?php
class rcube_plugin {}
class rcube_utils {
    const INPUT_POST = 2;
    static function get_input_string($name, ...$rest) { return $_POST[$name] ?? ''; }
}
class rcmail_action {
    static function get_uids(...$args) { return $_POST['selection']; }
}
class rcmail {
    static $rc;
    static function get_instance() { return self::$rc; }
    function get_storage() { return $this; }
    function get_folder() { return $_POST['_mbox'] ?? 'INBOX'; }
    function get_hierarchy_delimiter() { return '.'; }
    function get_plugin($name) { return $name === 'mailfolderaccess'; }
    function get($name, $default = null) { return $name === 'trash_mbox' ? 'Trash' : $default; }
    public $plugins, $config;
}
require __DIR__ . '/../mailclassification.php';
$rc = rcmail::$rc = new rcmail();
$rc->config = $rc->plugins = $rc;
$plugin = new mailclassification();
foreach ([
    ['INBOX', 'Phishing', true], ['Spam', 'phishing', true],
    ['Phishing', 'Indesejados', true], ['Phishing', 'Trash', true],
    ['Phishing', 'Phishing.Hide', false], ['Phishing', 'Spam.Hide', true],
    ['Spam.Hide', 'Phishing.Hide', false], ['Phishing.Hide', 'Phishing', false],
    ['INBOX', 'Spam', false], ['Spam', 'Indesejados', false],
] as [$from, $to, $blocked]) {
    $out = $plugin->guard_move(['source_folder' => $from, 'target_folder' => $to]);
    if (($out['abort'] ?? false) !== $blocked) throw new Exception("$from -> $to");
}
foreach ([
    ['copy', 'Spam', 'Phishing', true], ['copy', 'Phishing', 'Trash', true],
    ['move', 'Phishing', 'Trash', false], ['move', 'Phishing', 'Spam', true],
    ['move', 'INBOX', 'Indesejados', false], ['copy', 'INBOX', 'Spam', false],
    ['plugin.markasjunk.junk', 'Phishing', '', true], ['import', 'Phishing', '', true],
    ['delete', 'Phishing', '', false], ['plugin.mailfolderaccess_remove', 'Phishing', '', false],
] as [$action, $from, $to, $blocked]) {
    $_POST = ['selection' => ['INBOX' => [1], $from => [2]], '_target_mbox' => $to, '_mbox' => $from];
    $out = $plugin->guard_action(['action' => $action]);
    if (($out['action'] !== $action) !== $blocked) throw new Exception("$action $from -> $to");
}
echo "20 checks passed\n";
