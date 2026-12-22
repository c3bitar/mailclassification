<?php

class mailclassification extends rcube_plugin
{
    public $task = 'mail';

    private array $phishing_parts = [];

    private function phishing_folder(): bool
    {
        $folder = rcmail::get_instance()
            ->get_storage()->get_folder();

        return preg_match(
            '~(?:^|[/.])Phishing$~i',
            (string) $folder
        ) === 1;
    }

    public function phishing_before($args)
    {
        if (!$this->phishing_folder()) {
            return $args;
        }

        require_once __DIR__ . '/phishing_safe.php';
        MailThreatIntelligence::configure(
            rcmail::get_instance()->config
                ->get('mailclassification_threat_cache')
        );


        $id = (string) ($args['id'] ?? '');

        try {
            $this->phishing_parts[$id] =
                MailPhishingSafe::render(
                    (string) ($args['body'] ?? ''),
                    (string) ($args['type'] ?? 'plain')
                );
        } catch (Throwable $e) {
            $this->phishing_parts[$id] =
                '<div class="phishing-safe-warning">'
                . 'Conteúdo ocultado por segurança.'
                . '</div>';
        }

        $args['safe'] = false;
        $args['type'] = 'plain';
        $args['body'] = '';

        return $args;
    }

    public function phishing_after($args)
    {
        $id = (string) ($args['id'] ?? '');

        if (isset($this->phishing_parts[$id])) {
            $args['body'] = $this->phishing_parts[$id];
            unset($this->phishing_parts[$id]);
        }

        return $args;
    }


    public function init()
    {
        $this->add_hook('mailclassification_external_check', [$this, 'external_check']);
        $this->add_texts('localization/', true);
        $this->include_script('classification.js');
        $this->include_stylesheet('classification.css');

        $this->add_hook(
            'message_part_before',
            [$this, 'phishing_before']
        );

        $this->add_hook(
            'message_part_after',
            [$this, 'phishing_after']
        );


        $this->add_button([
            'command' => 'plugin.classification_menu',
            'type' => 'link',
            'class' => 'button disabled classify-menu',
            'classact' => 'button classify-menu',
            'label' => 'mailclassification.classify',
            'title' => 'mailclassification.classify',
            'innerclass' => 'inner',
        ], 'toolbar');
    }

    public function external_check($args)
    {
        require_once __DIR__ . '/external_verifier.php';
        $rc = rcmail::get_instance();
        $args['verdicts'] = MailClassificationExternalVerifier::scan(
            $rc->get_storage(),
            $args['folder'],
            $args['uids'],
            (string) $rc->config->get('mailclassification_rspamd_endpoint', '')
        );
        return $args;
    }
}
