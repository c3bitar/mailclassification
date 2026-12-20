<?php

final class MailThreatIntelligence
{
    private static function esc(string $value): string
    {
        return htmlspecialchars(
            $value,
            ENT_QUOTES | ENT_SUBSTITUTE,
            'UTF-8'
        );
    }

    private static function row(
        string $label,
        string $value
    ): string {
        if ($value === '') {
            return '';
        }

        return '<span class="threat-intel-row">'
            . '<span class="threat-intel-label">'
            . self::esc($label)
            . '</span>'
            . '<span class="threat-intel-value">'
            . self::esc($value)
            . '</span></span>';
    }


    private static function requestDiscovery(
        string $target
    ): void {
        static $submitted = [];

        if (
            strlen($target) > 253 ||
            isset($submitted[$target]) ||
            count($submitted) >= 5
        ) {
            return;
        }

        $submitted[$target] = true;

        $socket = __DIR__
            . '/threat-cache/discovery/request.sock';

        $connection = @stream_socket_client(
            'unix://' . $socket,
            $errno,
            $error,
            0.05
        );

        if ($connection === false) {
            return;
        }

        try {
            stream_set_blocking($connection, false);

            $payload = json_encode([
                'target' => $target
            ]);

            if ($payload !== false) {
                @fwrite(
                    $connection,
                    $payload . "\n"
                );
            }
        } finally {
            fclose($connection);
        }
    }

    public static function render(string $ip): string
    {
        if (!filter_var(
            $ip,
            FILTER_VALIDATE_IP,
            FILTER_FLAG_NO_PRIV_RANGE |
            FILTER_FLAG_NO_RES_RANGE
        )) {
            return '';
        }

        $packed = inet_pton($ip);

        if ($packed === false) {
            return '';
        }

        $ip = inet_ntop($packed);

        $path = __DIR__ . '/threat-cache/'
            . hash('sha384', $ip) . '.json';

        if (!is_file($path) || !is_readable($path)) {
            self::requestDiscovery($ip);

            return self::row(
                'Inteligência de ameaças',
                'Investigação em segundo plano'
            );
        }

        $raw = @file_get_contents(
            $path,
            false,
            null,
            0,
            32769
        );

        if (
            $raw === false ||
            strlen($raw) > 32768
        ) {
            return '';
        }

        $data = json_decode($raw, true, 16);

        if (
            !is_array($data) ||
            ($data['ip'] ?? '') !== $ip ||
            !is_int($data['expires'] ?? null) ||
            $data['expires'] <= time()
        ) {
            return '';
        }

        $out = '<span class="threat-intel">'
            . '<span class="threat-intel-title">'
            . 'INTELIGÊNCIA DE AMEAÇAS'
            . '</span>';

        foreach (
            array_slice($data['operators'] ?? [], 0, 5)
            as $operator
        ) {
            if (
                !is_array($operator) ||
                !is_int($operator['asn'] ?? null)
            ) {
                continue;
            }

            $out .= self::row(
                'ASN',
                'AS' . $operator['asn']
            );

            if (is_string($operator['holder'] ?? null)) {
                $out .= self::row(
                    'Operador da rede',
                    $operator['holder']
                );
            }
        }

        foreach ([
            'network' => 'Rede registrada',
            'prefix' => 'Prefixo',
            'registry' => 'Registro regional',
            'country_registry' => 'País cadastral'
        ] as $key => $label) {
            if (is_string($data[$key] ?? null)) {
                $out .= self::row($label, $data[$key]);
            }
        }

        foreach (
            array_slice($data['abuse_contacts'] ?? [], 0, 5)
            as $contact
        ) {
            if (
                is_string($contact) &&
                filter_var($contact, FILTER_VALIDATE_EMAIL)
            ) {
                $out .= self::row(
                    'Contato de abuso',
                    $contact
                );
            }
        }

        $out .= self::row(
            'Reputação',
            'Ainda não consultada'
        );

        $out .= '<span class="threat-intel-note">'
            . 'Fontes: RDAP e RIPEstat. '
            . 'Identificação da infraestrutura, '
            . 'não da autoria da fraude.'
            . '</span>';

        return $out . '</span>';
    }

    public static function renderDomain(
        string $domain
    ): string {
        $domain = strtolower(rtrim($domain, '.'));

        // Exclusao exclusiva da inteligencia de infraestrutura.
        // Nao altera a classificacao antispam ou phishing.
        if (in_array($domain, [
            'wa.me',
            'www.wa.me',
            'api.whatsapp.com',
            'web.whatsapp.com',
            'whatsapp.com',
            'www.whatsapp.com'
        ], true)) {
            return '';
        }


        if (
            strlen($domain) > 253 ||
            !preg_match(
                '/^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/D',
                $domain
            )
        ) {
            return '';
        }

        $path = __DIR__ . '/threat-cache/domains/'
            . hash('sha384', $domain) . '.json';

        if (!is_readable($path)) {
            self::requestDiscovery($domain);

            return self::row(
                'Inteligência de ameaças',
                'Investigação em segundo plano'
            );
        }

        $raw = @file_get_contents(
            $path, false, null, 0, 32769
        );

        if ($raw === false || strlen($raw) > 32768) {
            return '';
        }

        $data = json_decode($raw, true, 16);

        if (
            !is_array($data) ||
            ($data['domain'] ?? '') !== $domain ||
            !is_int($data['expires'] ?? null) ||
            $data['expires'] <= time()
        ) {
            return self::row(
                'Inteligência de ameaças',
                'Aguardando atualização'
            );
        }

        $out = '<span class="threat-intel">';

        $out .= self::row(
            'DNSSEC do destino',
            in_array(
                'verified',
                $data['dns_results'] ?? [],
                true
            )
                ? 'Resposta DNS validada'
                : 'Não verificado'
        );

        $addresses = array_slice(
            array_merge(
                $data['ipv4'] ?? [],
                $data['ipv6'] ?? []
            ),
            0,
            4
        );

        foreach ($addresses as $ip) {
            if (
                !is_string($ip) ||
                !filter_var(
                    $ip,
                    FILTER_VALIDATE_IP,
                    FILTER_FLAG_NO_PRIV_RANGE |
                    FILTER_FLAG_NO_RES_RANGE
                )
            ) {
                continue;
            }

            $out .= self::row('IP associado', $ip);
            $out .= self::render($ip);
        }

        if (!$addresses) {
            $out .= self::row(
                'Resolução DNS',
                'Nenhum endereço público identificado'
            );
        }

        return $out . '</span>';
    }

}
