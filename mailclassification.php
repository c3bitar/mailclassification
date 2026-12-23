<?php

class mailclassification extends rcube_plugin
{
    public $task = 'mail|settings';

    private array $phishing_parts = [];
    private string $unwanted_folder;
    private string $phishing_name = 'Phishing';

    /** Translate the visible name only. IMAP and Sieve use the original ID. */
    public function label_mailboxes($args)
    {
        if (is_array($args['list'] ?? null)) {
            $this->label_unwanted_folder($args['list']);
        }
        return $args;
    }

    private function label_unwanted_folder(array &$folders): void
    {
        foreach ($folders as &$folder) {
            if (($folder['id'] ?? null) === $this->unwanted_folder) {
                $folder['name'] = $this->gettext('unwanted');
                $classes = $folder['class'] ?? '';
                if (!in_array('classification-unwanted', explode(' ', $classes), true)) {
                    $folder['class'] = trim($classes . ' classification-unwanted');
                }
                $folder['realname'] = true;
                return;
            }
            if (!empty($folder['folders']) && is_array($folder['folders'])) {
                $this->label_unwanted_folder($folder['folders']);
            }
        }
    }

    public function label_subscription($args)
    {
        if (isset($args['list'][$this->unwanted_folder])) {
            $row = &$args['list'][$this->unwanted_folder];
            $label = rcube::Q($this->gettext('unwanted'));
            // Keep the subscription checkbox and its IMAP value intact.
            $row['content'] = str_replace(
                html::a(['href' => '#'], $row['display']),
                html::a(['href' => '#'], $label),
                $row['content']
            );
            $row['display'] = $label;
            $row['class'] .= ' classification-unwanted';
        }
        return $args;
    }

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


    private function system_folder($name): bool
    {
        return is_string($name) && strcasecmp($name, $this->phishing_name) === 0;
    }

    // Copy and import have no pre-storage hook in Roundcube. Check the same
    // selection the action will use, including multifolder search and select-all.
    public function guard_action($args)
    {
        $action = $args['action'] ?? '';
        if (!in_array($action, ['move', 'copy', 'import', 'plugin.archive',
            'plugin.markasjunk.junk', 'plugin.markasjunk.not_junk'], true)) {
            return $args;
        }

        $rc = rcmail::get_instance();
        $target = rcube_utils::get_input_string('_target_mbox', rcube_utils::INPUT_POST, true);
        $blocked = $this->system_folder($target);
        if ($action === 'import') {
            $blocked = $blocked || $this->system_folder($rc->get_storage()->get_folder())
                || $this->system_folder($_POST['_mbox'] ?? $_GET['_mbox'] ?? '');
        } else {
            $mixed = false;
            $sources = rcmail_action::get_uids(null, null, $mixed, rcube_utils::INPUT_POST);
            foreach (array_keys($sources) as $source) {
                if ($this->system_folder($source ?: $rc->get_storage()->get_folder())) {
                    // MailFolderAccess handles a delete via the real trash mailbox.
                    $deleting = $action === 'move' && $target !== ''
                        && $target === $rc->config->get('trash_mbox');
                    $blocked = $blocked || !$deleting;
                }
            }
        }
        if ($blocked) {
            $args['action'] = 'plugin.mailclassification_protected';
        }
        return $args;
    }

    public function protected_action()
    {
        $out = rcmail::get_instance()->output;
        $out->command('display_message', $this->gettext('automatic'), 'error');
        $out->command('list');
        $out->send('plugin');
    }

    public function guard_move($args)
    {
        $source = (string) ($args['source_folder'] ?? '');
        $target = (string) ($args['target_folder'] ?? '');
        if (!$this->system_folder($source) && !$this->system_folder($target)) {
            return $args;
        }
        $rc = rcmail::get_instance();
        $delimiter = $rc->get_storage()->get_hierarchy_delimiter();
        $suffix = $delimiter . $rc->config->get('mailfolderaccess_hide_name', 'Hide');
        // MailFolderAccess additionally checks the exact batch UIDs and destination,
        // or the password-confirmed recovery in the same request.
        $moderation = $this->system_folder($source)
            && strcasecmp($target, $this->phishing_name . $suffix) === 0;
        $recovery = $this->system_folder($target) && str_ends_with($source, $suffix);
        if ((!$moderation && !$recovery) || !$rc->plugins->get_plugin('mailfolderaccess')) {
            $args['abort'] = true;
        }
        return $args;
    }

    public function init()
    {
        $rc = rcmail::get_instance();
        $this->unwanted_folder = (string) $rc->config->get('mailfolderaccess_unwanted_folder', 'Indesejados');
        $this->add_texts('localization/', true);
        $this->add_hook('render_mailboxlist', [$this, 'label_mailboxes']);
        $this->add_hook('render_folder_selector', [$this, 'label_mailboxes']);
        $this->include_stylesheet('classification.css');
        if ($rc->task === 'settings') {
            $this->add_hook('folders_list', [$this, 'label_subscription']);
            return;
        }

        $rc->output->set_env('mailclassification_unwanted_folder', $this->unwanted_folder);
        $this->phishing_name = (string) $rc->config->get('mailfolderaccess_phishing_folder', 'Phishing');
        $rc->output->set_env('mailclassification_phishing_folder', $this->phishing_name);
        $this->register_action('plugin.mailclassification_protected', [$this, 'protected_action']);
        $this->add_hook('ready', [$this, 'guard_action']);
        $this->add_hook('message_move', [$this, 'guard_move']);
        $this->add_hook('mailclassification_external_check', [$this, 'external_check']);
        $this->include_script('classification.js');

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
