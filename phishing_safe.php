<?php

require_once __DIR__ . '/threat_intelligence.php';

final class MailPhishingSafe
{
    private const TAGS = [
        'div', 'span', 'p', 'br', 'hr',
        'table', 'thead', 'tbody', 'tfoot',
        'tr', 'td', 'th', 'caption',
        'h1', 'h2', 'h3', 'h4', 'h5', 'h6',
        'b', 'strong', 'i', 'em', 'u', 's',
        'small', 'big', 'sub', 'sup',
        'ul', 'ol', 'li', 'blockquote',
        'pre', 'code', 'center', 'font'
    ];

    private const DROP = [
        'script', 'style', 'head', 'link',
        'meta', 'base', 'iframe', 'frame',
        'frameset', 'object', 'embed',
        'svg', 'math', 'template', 'noscript',
        'audio', 'video', 'source', 'track',
        'input', 'textarea', 'select',
        'option', 'canvas'
    ];

    private const CSS = [
        'color', 'background-color',
        'font-family', 'font-size',
        'font-weight', 'font-style',
        'text-align', 'text-decoration',
        'text-transform', 'line-height',
        'letter-spacing', 'word-spacing',
        'vertical-align', 'white-space',
        'border', 'border-color',
        'border-width', 'border-style',
        'border-top', 'border-bottom',
        'border-left', 'border-right',
        'border-radius', 'border-collapse',
        'border-spacing', 'padding',
        'padding-top', 'padding-bottom',
        'padding-left', 'padding-right',
        'margin', 'margin-top',
        'margin-bottom', 'margin-left',
        'margin-right', 'width',
        'max-width', 'height', 'max-height',
        'table-layout', 'list-style-type'
    ];

    private static function esc(string $s): string
    {
        return htmlspecialchars(
            $s,
            ENT_QUOTES | ENT_SUBSTITUTE,
            'UTF-8'
        );
    }

    private static function style(string $css): string
    {
        if (strlen($css) > 8192) {
            return '';
        }

        $out = [];

        foreach (explode(';', $css) as $rule) {
            $parts = explode(':', $rule, 2);

            if (count($parts) !== 2) {
                continue;
            }

            $key = strtolower(trim($parts[0]));
            $value = trim($parts[1]);

            if (!in_array($key, self::CSS, true)) {
                continue;
            }

            if ($value === '' || strlen($value) > 256) {
                continue;
            }

            // Sem escapes CSS, comentarios, URLs ou funcoes
            // capazes de referenciar recursos externos.
            if (!preg_match(
                '~\A[a-zA-Z0-9\s#.,%\'"()!+\-]+\z~D',
                $value
            )) {
                continue;
            }

            if (preg_match(
                '~url|expression|import|var\s*\(|'
                . 'image\s*\(|image-set|attr\s*\(~i',
                $value
            )) {
                continue;
            }

            if (str_contains($value, '(')) {
                if (!preg_match(
                    '~\A(?:rgb|rgba|hsl|hsla)'
                    . '\([0-9.,%\s+\-]+\)\z~iD',
                    $value
                )) {
                    continue;
                }
            }

            $out[] = $key . ':' . $value;
        }

        return implode(';', $out);
    }


    private static function whatsapp(string $url): ?string
    {
        if (preg_match('~[\x00-\x20\x7f\\\\]~', $url)) {
            return null;
        }

        $candidate = $url;

        if (str_starts_with($candidate, '//')) {
            $candidate = 'https:' . $candidate;
        } elseif (preg_match(
            '~^(?:(?:www\.)?wa\.me|api\.whatsapp\.com|web\.whatsapp\.com)/~i',
            $candidate
        )) {
            $candidate = 'https://' . $candidate;
        }

        $p = parse_url($candidate);

        if (!is_array($p) ||
            !isset($p['host'], $p['scheme']) ||
            !in_array(strtolower($p['scheme']),
                ['http', 'https'], true) ||
            isset($p['user']) ||
            isset($p['pass'])) {
            return null;
        }

        $host = strtolower(rtrim($p['host'], '.'));

        if (!in_array($host, [
            'wa.me',
            'www.wa.me',
            'api.whatsapp.com',
            'web.whatsapp.com',
            'whatsapp.com',
            'www.whatsapp.com'
        ], true)) {
            return null;
        }

        $phone = '';
        $username = '';
        $path = rawurldecode($p['path'] ?? '');

        if (in_array($host, ['wa.me', 'www.wa.me'], true)) {
            if (preg_match(
                '~^/(\+?[1-9][0-9]{6,14})/?$~D',
                $path,
                $m
            )) {
                $phone = ltrim($m[1], '+');
            } elseif (preg_match(
                '~^/(@[a-zA-Z0-9_.-]{1,64})/?$~D',
                $path,
                $m
            )) {
                $username = $m[1];
            }
        }

        if ($phone === '' && $username === '') {
            $query = $p['query'] ?? '';

            if (strlen($query) <= 8192) {
                $phones = [];

                foreach (explode('&', $query) as $part) {
                    $kv = explode('=', $part, 2);

                    if (count($kv) === 2 &&
                        urldecode($kv[0]) === 'phone') {
                        $phones[] = rawurldecode($kv[1]);
                    }
                }

                if (count($phones) === 1 &&
                    preg_match(
                        '~^\+?[1-9][0-9]{6,14}$~D',
                        $phones[0]
                    )) {
                    $phone = ltrim($phones[0], '+');
                }
            }
        }

        $label = 'IDENTIFICADOR DE DESTINO';
        $value = 'Contato não identificado';

        if ($phone !== '') {
            $label = 'TELEFONE DE DESTINO';
            $value = '+' . $phone;

            if (preg_match(
                '~^55([0-9]{2})([0-9]{4,5})([0-9]{4})$~D',
                $phone,
                $m
            )) {
                $value = '+55 (' . $m[1] . ') '
                    . $m[2] . '-' . $m[3];
            }
        } elseif ($username !== '') {
            $label = 'NOME DE USUÁRIO';
            $value = $username;
        }

        return '<span class="phishing-blocked-url">'
            . '<span class="phishing-evidence-title">'
            . 'CONTATO SUSPEITO BLOQUEADO</span>'
            . '<span class="phishing-destination-label">'
            . self::esc($label) . '</span>'
            . '<span class="phishing-destination-host">'
            . self::esc($value) . '</span>'
            . '<span class="threat-intel">'
            . '<span class="threat-intel-label">'
            . 'PLATAFORMA UTILIZADA</span>'
            . '<span class="threat-intel-value">'
            . 'WhatsApp — serviço legítimo</span>'
            . '<span class="phishing-evidence-address">'
            . 'NÃO ENTRE EM CONTATO'
            . '</span>'
            . '<span class="threat-intel-value">'
            . 'Você poderá ser vítima de um golpe. '
            . 'Não envie mensagens, documentos, senhas, '
            . 'códigos de segurança ou pagamentos.'
            . '</span>'
            . '<span class="threat-intel-note">'
            . 'Identidade do responsável não confirmada. '
            . 'Infraestrutura oficial não investigada.'
            . '</span></span>'
            . '<span class="phishing-evidence-footer">'
            . 'Contato desativado por segurança'
            . '</span></span>';
    }

    private static function url(string $url): string
    {
        $url = trim($url);

        $whatsapp = self::whatsapp($url);

        if ($whatsapp !== null) {
            return $whatsapp;
        }


        $destination = '';
        $destinationType = '';

        $parsed = parse_url(
            str_starts_with($url, '//')
                ? 'https:' . $url
                : $url
        );

        if (is_array($parsed) && isset($parsed['host'])) {
            $host = trim($parsed['host'], '[]');

            if (filter_var($host, FILTER_VALIDATE_IP)) {
                $destination = $host;
                $destinationType = 'IP DE DESTINO';
            } elseif (
                strlen($host) <= 253 &&
                preg_match('~^[a-zA-Z0-9.-]+$~D', $host)
            ) {
                $destination = str_replace('.', '[.]', $host);
                $destinationType = 'DOMINIO DE DESTINO';
            }
        }


        if (preg_match('~^data:~i', $url)) {
            $url = 'Dados incorporados bloqueados';
        } elseif (preg_match(
            '~^(javascript|vbscript|blob|file):~i',
            $url
        )) {
            $url = 'Endereco potencialmente perigoso bloqueado';
        } else {
            $url = preg_replace(
                '~^https?://~i',
                'hxxp' .
                (str_starts_with(strtolower($url), 'https')
                    ? 's://' : '://'),
                $url
            );

            $url = str_replace('.', '[.]', $url);

            if (strlen($url) > 512) {
                $url = mb_strcut($url, 0, 512, 'UTF-8')
                    . ' [endereco abreviado]';
            }
        }

        return '<span class="phishing-blocked-url">'
            . '<span class="phishing-evidence-title">'
            . 'DESTINO SUSPEITO BLOQUEADO</span>'
            . ($destination !== ''
                ? '<span class="phishing-destination-label">'
                    . self::esc($destinationType)
                    . '</span>'
                    . '<span class="phishing-destination-host">'
                    . self::esc($destination)
                    . '</span>'
                : '')
            . '<span class="phishing-evidence-address">'
            . self::esc($url)
            . '</span>'
            . ($destinationType === 'IP DE DESTINO'
                ? MailThreatIntelligence::render($destination)
                : MailThreatIntelligence::renderDomain(
                    str_replace('[.]', '.', $destination)
                ))
            . '<span class="phishing-evidence-footer">'
            . 'Link desativado por seguranca'
            . '</span>'
            . '</span>';
    }

    private static function text(string $text): string
    {
        $pattern =
            '~(?:https?://|ftp://|www\.|(?<![\p{L}\p{N}_.@/-])(?:wa\.me|api\.whatsapp\.com|web\.whatsapp\.com)/)[^\s<>"\']+~iu';

        $result = preg_match_all(
            $pattern,
            $text,
            $matches,
            PREG_OFFSET_CAPTURE
        );

        if ($result === false) {
            return self::esc($text);
        }

        $out = '';
        $offset = 0;

        foreach ($matches[0] as [$url, $position]) {
            $out .= self::esc(substr(
                $text,
                $offset,
                $position - $offset
            ));

            $out .= self::url($url);

            $offset = $position + strlen($url);
        }

        return $out . self::esc(substr($text, $offset));
    }

    private static function dimension(
        string $value,
        int $default,
        int $max
    ): int {
        if (!preg_match('~^\d{1,5}(?:px)?$~iD', $value)) {
            return $default;
        }

        return max(1, min($max, (int) $value));
    }

    private static function image(DOMElement $node): string
    {
        $width = self::dimension(
            $node->getAttribute('width'),
            320,
            900
        );

        $height = self::dimension(
            $node->getAttribute('height'),
            100,
            500
        );

        // Imagens minusculas podem ser pixels de rastreamento.
        if ($width <= 2 || $height <= 2) {
            return '';
        }

        $alt = mb_strcut(
            $node->getAttribute('alt'),
            0,
            200,
            'UTF-8'
        );

        return '<span class="phishing-protected-image"'
            . ' style="width:' . $width . 'px;'
            . 'height:' . $height . 'px">'
            . '<span class="phishing-image-eye"'
            . ' aria-hidden="true"></span>'
            . '<span>Imagem protegida</span>'
            . ($alt !== ''
                ? '<small>' . self::esc($alt) . '</small>'
                : '')
            . '</span>';
    }

    private static function node(
        DOMNode $node,
        int $depth = 0
    ): string {
        if ($depth > 64) {
            return '';
        }

        if ($node instanceof DOMText) {
            return self::text($node->nodeValue ?? '');
        }

        if (!$node instanceof DOMElement) {
            return '';
        }

        $tag = strtolower($node->tagName);

        if (in_array($tag, self::DROP, true)) {
            return '';
        }

        if ($tag === 'img') {
            return self::image($node);
        }

        $children = '';

        foreach ($node->childNodes as $child) {
            $children .= self::node($child, $depth + 1);
        }

        $style = self::style(
            $node->getAttribute('style')
        );

        $attrs = $style !== ''
            ? ' style="' . self::esc($style) . '"'
            : '';

        if ($tag === 'a') {
            $target = $node->getAttribute('href');

            return '<span' . $attrs . '>'
                . $children
                . '</span>'
                . ($target !== ''
                    ? '<span class="phishing-link-target">'
                        . self::url($target) . '</span>'
                    : '');
        }

        if ($tag === 'button') {
            return '<span' . $attrs . '>'
                . $children
                . '</span>';
        }

        if (!in_array($tag, self::TAGS, true)) {
            return $children;
        }

        foreach (
            ['align', 'valign', 'width', 'height',
             'colspan', 'rowspan', 'cellpadding',
             'cellspacing', 'border', 'bgcolor',
             'color', 'face', 'size']
            as $name
        ) {
            if (!$node->hasAttribute($name)) {
                continue;
            }

            $value = $node->getAttribute($name);

            if (
                strlen($value) <= 128 &&
                preg_match(
                    '~\A[a-zA-Z0-9\s#.,%+\-]+\z~D',
                    $value
                )
            ) {
                $attrs .= ' ' . $name . '="'
                    . self::esc($value) . '"';
            }
        }

        if ($tag === 'br' || $tag === 'hr') {
            return '<' . $tag . $attrs . '>';
        }

        return '<' . $tag . $attrs . '>'
            . $children
            . '</' . $tag . '>';
    }

    public static function render(
        string $body,
        string $type
    ): string {
        $warning =
            '<div class="phishing-safe-warning">'
            . 'PHISHING — POSSÍVEL TENTATIVA DE FRAUDE'
            . '<small>Links e recursos externos bloqueados.'
            . ' Não informe senhas ou dados bancários.</small>'
            . '</div>';

        if (strlen($body) > 2097152) {
            return $warning
                . '<p>Conteúdo ocultado por segurança.</p>';
        }

        if ($type !== 'html') {
            return $warning
                . '<div class="phishing-safe-text">'
                . self::text($body)
                . '</div>';
        }

        $dom = new DOMDocument();
        $previous = libxml_use_internal_errors(true);

        try {
            $ok = $dom->loadHTML(
                '<?xml encoding="UTF-8">' . $body,
                LIBXML_NONET |
                LIBXML_NOERROR |
                LIBXML_NOWARNING
            );

            if (!$ok) {
                return $warning
                    . '<p>Conteúdo HTML ocultado.</p>';
            }

            $root = $dom->getElementsByTagName('body')
                ->item(0);

            if (!$root) {
                return $warning;
            }

            $content = '';

            foreach ($root->childNodes as $child) {
                $content .= self::node($child);
            }

            $style = self::style(
                $root->getAttribute('style')
            );

            return $warning
                . '<div class="phishing-safe-html" style="'
                . self::esc($style) . '">'
                . $content
                . '</div>';

        } finally {
            libxml_clear_errors();
            libxml_use_internal_errors($previous);
        }
    }
}
