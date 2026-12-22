<?php

/** Fresh Rspamd verdicts for deletion. Never use message-supplied verdict headers. */
final class MailClassificationExternalVerifier
{
    // With this server's composite, LOCAL_PHISHING_CONFIRMED requires a feed hit.
    private const PHISHING = [
        'PHISHED_OPENPHISH', 'PHISHED_PHISHTANK', 'DBL_PHISH', 'DBL_ABUSE_PHISH',
        'SURBL_HASHBL_PHISH', 'PH_SURBL_MULTI', 'LOCAL_PHISHING_CONFIRMED',
    ];
    private const SPAM = [
        'DBL_SPAM', 'DBL_ABUSE_SPAM', 'DBL_ABUSE', 'URIBL_SBL', 'URIBL_SBL_CSS',
        'RBL_SPAMHAUS_SBL', 'RBL_SPAMHAUS_CSS', 'SPAMHAUS_SBL', 'SPAMHAUS_CSS',
        'FUZZY_DENIED', 'FUZZY_FORBIDDEN', 'PYZOR', 'RAZOR', 'RSPAMD_EMAILBL',
        'MSBL_EBL', 'URIBL_BLACK', 'RBL_MAILSPIKE_WORST', 'RBL_MAILSPIKE_VERYBAD',
    ];

    public static function verdict(array $result): ?string
    {
        if (($result['is_skipped'] ?? true) !== false || empty($result['symbols'])
            || !is_array($result['symbols']) || !is_string($result['action'] ?? null)
            || isset($result['error'])) {
            return null;
        }
        $symbols = array_keys($result['symbols']);
        if (array_intersect(self::PHISHING, $symbols)) {
            return 'phishing';
        }
        foreach ($symbols as $symbol) {
            if (preg_match('/^(?:PHISHED_|PHISHING_|DBL_|SURBL_|URIBL_|SPAMHAUS_|RBL_SPAMHAUS_|FUZZY_|PYZOR_|RAZOR_).*(?:BLOCKED|PROHIBIT|DNSFAIL|NA_DNS|ERROR|TIMEOUT|_FAIL)(?:_|$)/', $symbol)) {
                return null;
            }
        }
        return array_intersect(self::SPAM, $symbols) ? 'spam' : 'none';
    }

    /** The caller supplies a bounded batch of explicit IMAP UIDs from one mailbox. */
    public static function scan($storage, string $folder, array $uids, string $endpoint): array
    {
        if (!preg_match('~^https?://[^/?#]+/checkv2$~iD', $endpoint)
            || !extension_loaded('curl') || count($uids) > 4) {
            return [];
        }
        $previous = $storage->get_folder();
        $multi = curl_multi_init();
        $requests = [];
        $verdicts = [];
        try {
            $storage->set_folder($folder);
            foreach ($uids as $uid) {
                if (!preg_match('/^[1-9][0-9]*$/D', (string) $uid)) {
                    continue;
                }
                $header = $storage->get_message_headers($uid, $folder, true);
                $size = (int) ($header->size ?? 0);
                if ($size < 1 || $size > 67108864) {
                    continue;
                }
                // BODY.PEEK[] preserves flags. Stream attachments instead of
                // holding several complete messages in the PHP heap.
                $fp = fopen('php://temp/maxmemory:1048576', 'w+b');
                if (!$fp) {
                    continue;
                }
                if (!$storage->get_raw_body($uid, $fp) || ftell($fp) !== $size || !rewind($fp)) {
                    fclose($fp);
                    continue;
                }
                $ch = curl_init($endpoint);
                if (!$ch || !curl_setopt_array($ch, [
                    CURLOPT_FOLLOWLOCATION => false,
                    CURLOPT_PROXY => '',
                    CURLOPT_CONNECTTIMEOUT => 3,
                    CURLOPT_TIMEOUT => 42,
                    CURLOPT_UPLOAD => true,
                    CURLOPT_CUSTOMREQUEST => 'POST',
                    CURLOPT_INFILE => $fp,
                    CURLOPT_INFILESIZE => $size,
                    CURLOPT_HTTPHEADER => ['Content-Type: message/rfc822', 'Flags: no_log,no_stat', 'Expect:'],
                    CURLOPT_RETURNTRANSFER => true,
                ]) || curl_multi_add_handle($multi, $ch) !== CURLM_OK) {
                    fclose($fp);
                    continue;
                }
                $requests[$uid] = [$ch, $fp];
            }

            do {
                if (curl_multi_exec($multi, $active) !== CURLM_OK) {
                    return [];
                }
                if ($active && curl_multi_select($multi, 1.0) === -1) {
                    usleep(10000);
                }
            } while ($active);

            foreach ($requests as $uid => [$ch]) {
                if (curl_errno($ch) || curl_getinfo($ch, CURLINFO_HTTP_CODE) !== 200) {
                    continue;
                }
                $result = json_decode((string) curl_multi_getcontent($ch), true);
                if (is_array($result)) {
                    $verdicts[$uid] = self::verdict($result);
                }
            }
            return $verdicts;
        } finally {
            foreach ($requests as [$ch, $fp]) {
                curl_multi_remove_handle($multi, $ch);
                fclose($fp);
            }
            $storage->set_folder($previous);
        }
    }
}
