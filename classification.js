(function () {
    'use strict';

    if (!window.rcmail) return;

    var menu = null;

    function unwantedFolder() {
        return rcmail.env.mailclassification_unwanted_folder || 'Indesejados';
    }

    // Roundcube sets the page title separately from its localized folder tree.
    function updateFolderTitle() {
        if (rcmail.env.mailbox !== unwantedFolder() ||
            (rcmail.env.action && rcmail.env.action !== 'list')) return;

        var label = rcmail.get_label('unwanted', 'mailclassification');
        var title = document.title;
        if (title === unwantedFolder() || title.endsWith(' :: ' + unwantedFolder())) {
            document.title = title.slice(0, -unwantedFolder().length) + label;
        }
        var heading = rcmail.gui_objects.mailboxname;
        if (heading && heading.textContent.trim() === unwantedFolder()) {
            heading.textContent = label;
        }
    }

    function inHideFolder() {
        var folder = String(rcmail.env.mailbox || '').toLowerCase();
        var map = rcmail.env.mailfolderaccess_hide_map || {};
        var delimiter = String(rcmail.env.mailfolderaccess_delimiter || '.').toLowerCase();

        return Object.keys(map).some(function (parent) {
            var hide = String(map[parent] || '').toLowerCase();
            return folder === hide || folder.startsWith(hide + delimiter);
        }) || (!folder && !!rcmail.env.mailfolderaccess_is_hide);
    }

    function closeMenu() {
        if (menu) {
            menu.remove();
            menu = null;
        }

        document.querySelectorAll('a.classify-menu')
            .forEach(function (a) {
                a.setAttribute('aria-expanded', 'false');
            });
    }

    function selected() {
        if (rcmail.env.uid) {
            return [rcmail.env.uid];
        }

        return rcmail.message_list
            ? rcmail.message_list.get_selection()
            : [];
    }

    function phishing(folder) {
        return String(folder || '').toLowerCase() ===
            String(rcmail.env.mailclassification_phishing_folder || 'Phishing').toLowerCase();
    }

    function protectedSelection(uids) {
        return phishing(rcmail.env.mailbox) || Array.from(uids || selected()).some(function (uid) {
            var match = /^\d+-(.+)$/.exec(String(uid));
            return match && phishing(match[1]);
        });
    }

    function guardTransfers() {
        ['move_messages', 'copy_messages'].forEach(function (name) {
            var original = rcmail[name];
            if (typeof original !== 'function') return;
            rcmail[name] = function (target, event, uids) {
                var destination = typeof target === 'string' ? target : target && target.id;
                var deleting = name === 'move_messages' && destination && destination === this.env.trash_mailbox;
                if (phishing(destination) || (!deleting && protectedSelection((target && target.uids) || uids))) {
                    this.display_message(this.get_label('automatic', 'mailclassification'), 'warning');
                    return false;
                }
                return original.apply(this, arguments);
            };
        });
    }

    function moveTo(folder) {
        var uids = selected();

        closeMenu();

        if (!uids || !uids.length) return;

        if (folder === rcmail.env.mailbox &&
            !rcmail.is_multifolder_listing()) {
            return;
        }

        rcmail.move_messages({
            id: folder,
            uids: uids
        });
    }

    function openMenu() {
        if (inHideFolder() || protectedSelection()) return;

        if (menu) {
            closeMenu();
            return;
        }

        if (!selected().length) return;

        var anchor = document.querySelector(
            'a.classify-menu'
        );

        if (!anchor) return;

        menu = document.createElement('div');
        menu.id = 'classification-popup';
        menu.setAttribute('role', 'menu');

        var options = [
            [rcmail.get_label('unwanted', 'mailclassification'), unwantedFolder(), 'unwanted'],
            ['Spam', rcmail.env.junk_mailbox || 'Spam', 'spam']
        ];

        options.forEach(function (item) {
            var button = document.createElement('button');

            button.type = 'button';
            button.className = 'classification-option ' + item[2];
            button.setAttribute('role', 'menuitem');
            button.textContent = item[0];

            button.addEventListener('click', function (event) {
                event.stopPropagation();
                moveTo(item[1]);
            });

            menu.appendChild(button);
        });

        document.body.appendChild(menu);

        var rect = anchor.getBoundingClientRect();

        menu.style.top = Math.min(
            rect.bottom + 5,
            window.innerHeight - menu.offsetHeight - 8
        ) + 'px';

        menu.style.left = Math.max(
            8,
            Math.min(
                rect.left,
                window.innerWidth - menu.offsetWidth - 8
            )
        ) + 'px';

        anchor.setAttribute('aria-expanded', 'true');

        menu.querySelector('button').focus();
    }

    function updateFolderIcons() {
        document.querySelectorAll('#mailboxlist li')
            .forEach(function (item) {
                var link = item.querySelector(':scope > a');

                if (!link) return;

                var name = link.textContent.trim();

                if (/^Phishing(?:\s*\d+)?$/i.test(name)) {
                    item.classList.add('classification-phishing');
                }

                if (link.getAttribute('rel') === unwantedFolder()) {
                    item.classList.add('classification-unwanted');
                }
            });
    }

    function updateSelection() {
        var locked = protectedSelection();
        rcmail.enable_command('plugin.classification_menu', selected().length > 0 && !inHideFolder() && !locked);
        if (locked) {
            closeMenu();
            rcmail.enable_command('plugin.markasjunk.junk', 'plugin.markasjunk.not_junk', false);
        }
    }

    rcmail.addEventListener('init', function () {
        rcmail.register_command(
            'plugin.classification_menu',
            openMenu,
            selected().length > 0
        );

        document.querySelectorAll('a.classify-menu')
            .forEach(function (a) {
                a.setAttribute('aria-haspopup', 'menu');
                a.setAttribute('aria-expanded', 'false');
                if (inHideFolder()) a.remove();
            });

        if (rcmail.message_list) {
            rcmail.message_list.addEventListener(
                'select', updateSelection
            );
        }

        guardTransfers();
        updateSelection();
        updateFolderIcons();
        updateFolderTitle();

        var list = document.getElementById('mailboxlist');

        if (list) {
            new MutationObserver(updateFolderIcons)
                .observe(list, {
                    childList: true,
                    subtree: true
                });
        }

        document.addEventListener('click', function (event) {
            if (menu &&
                !menu.contains(event.target) &&
                !event.target.closest('a.classify-menu')) {
                closeMenu();
            }
        });

        document.addEventListener('keydown', function (event) {
            if (event.key === 'Escape') closeMenu();
        });

        window.addEventListener('resize', closeMenu);
    });

    rcmail.addEventListener('listupdate', function () {
        closeMenu();
        updateSelection();
        updateFolderIcons();
        updateFolderTitle();
    });
})();

/* Agrupamento visual das caixas de classificacao. */
(function () {
    'use strict';

    if (!window.rcmail) return;

    function organizeFolders() {
        var list = document.getElementById('mailboxlist');

        if (!list) return;

        var spam = null;
        var unwanted = null;
        var phishing = null;

        list.querySelectorAll('li').forEach(function (item) {
            var link = item.querySelector(':scope > a');

            if (!link) return;

            var name = link.textContent.trim();

            if (/^(Spam|Junk)(?:\s*\d+)?$/i.test(name)) {
                spam = item;
            }

            if (item.classList.contains('classification-unwanted')) {
                unwanted = item;
            }

            if (/^Phishing(?:\s*\d+)?$/i.test(name)) {
                phishing = item;
            }
        });

        if (!spam || !unwanted || !phishing) return;

        // Nao movimentar subpastas particulares.
        if (spam.parentNode !== unwanted.parentNode ||
            spam.parentNode !== phishing.parentNode) {
            return;
        }

        unwanted.classList.add('classification-unwanted');
        phishing.classList.add('classification-phishing');

        if (spam.nextElementSibling !== unwanted) {
            spam.after(unwanted);
        }

        if (unwanted.nextElementSibling !== phishing) {
            unwanted.after(phishing);
        }
    }

    rcmail.addEventListener('init', function () {
        organizeFolders();

        var list = document.getElementById('mailboxlist');

        if (list) {
            new MutationObserver(organizeFolders)
                .observe(list, {
                    childList: true,
                    subtree: true
                });
        }
    });

    rcmail.addEventListener('listupdate', organizeFolders);
})();


/* BEGIN painelglobal-folder-menu-v1 */
(function () {
    'use strict';
    if (!window.rcmail) return;

    // Each top-level folder travels with its descendants.
    function plan(env) {
        var list = env.mailboxes_list, boxes = env.mailboxes;
        if (!Array.isArray(list) || !boxes || !list.length) return null;
        var groups = [], ids = new Set();
        for (var i = 0; i < list.length; i++) {
            var id = list[i], box = boxes[id];
            if (typeof id !== 'string' || !box || ids.has(id)) return null;
            ids.add(id);
            var level = Number(box.level || 0);
            if (!Number.isInteger(level) || level < 0) return null;
            if (!level) groups.push({id: id, box: box, items: []});
            if (!groups.length) return null;
            groups[groups.length - 1].items.push(id);
        }

        function exact(group, name) {
            return !group.box.virtual &&
                String(group.id).toLowerCase() === name;
        }
        var unwantedId = String(env.mailclassification_unwanted_folder || 'Indesejados').toLowerCase();
        var unwanted = groups.find(function (g) { return exact(g, unwantedId); });
        var phishing = groups.find(function (g) { return exact(g, String(env.mailclassification_phishing_folder || 'Phishing').toLowerCase()); });
        var spam = groups.find(function (g) {
            return !g.box.virtual && env.junk_mailbox &&
                (g.id === env.junk_mailbox || g.box.id === env.junk_mailbox);
        }) || groups.find(function (g) {
            return !g.box.virtual && /^(spam|junk)$/i.test(g.id);
        });
        if (!unwanted && !phishing) return null;

        // Follow sidebar order for all matching top-level entries.
        // Entries not rendered in the sidebar retain their original slots.
        var rank = new Map();
        document.querySelectorAll('#mailboxlist > li > a[rel]').forEach(function (a, index) {
            rank.set(a.getAttribute('rel'), index);
        });
        function position(g) {
            if (rank.has(g.id)) return rank.get(g.id);
            return rank.get(g.box.id);
        }
        var visible = groups.filter(function (g) { return position(g) !== undefined; });
        visible.sort(function (a, b) { return position(a) - position(b); });
        var cursor = 0;
        groups = groups.map(function (g) {
            return position(g) === undefined ? g : visible[cursor++];
        });

        // Mirror the existing sidebar classification grouping, including
        // clients where the sidebar markup does not expose folder IDs.
        if (spam && spam !== unwanted && spam !== phishing) {
            var special = [unwanted, phishing].filter(Boolean);
            groups = groups.filter(function (g) { return special.indexOf(g) < 0; });
            groups.splice.apply(groups, [groups.indexOf(spam) + 1, 0].concat(special));
        }

        var decorated = Object.assign({}, boxes);
        function icon(g, name) {
            if (!g) return;
            decorated[g.id] = Object.assign({}, g.box, {
                class: String(g.box.class || '') + ' ' + name
            });
        }
        icon(unwanted, 'pg-selector-unwanted');
        icon(phishing, 'pg-selector-phishing');

        var ordered = [];
        groups.forEach(function (g) {
            // Keep children (including authorized Hide folders) and the sidebar intact.
            ordered = ordered.concat(g === phishing ? g.items.slice(1) : g.items);
        });
        return {
            list: ordered,
            boxes: decorated,
            signature: JSON.stringify([ordered, unwanted && unwanted.id, phishing && phishing.id])
        };
    }

    function install() {
        if (rcmail._pg_folder_menu_v1 ||
            typeof rcmail.folder_selector !== 'function') return;
        var original = rcmail.folder_selector, previous = null;

        rcmail.folder_selector = function () {
            var env = this.env, p = plan(env);
            if (!p) return original.apply(this, arguments);
            var savedList = env.mailboxes_list, savedBoxes = env.mailboxes;
            // The native selector caches its rows. Invalidate only when
            // its visual folder plan changes. Do not replace its callbacks.
            if (this.entity_selectors && this.entity_selectors['folder-selector'] &&
                previous !== p.signature) {
                if (typeof this.destroy_entity_selector !== 'function') {
                    return original.apply(this, arguments);
                }
                this.destroy_entity_selector('folder-selector');
            }

            try {
                env.mailboxes_list = p.list;
                env.mailboxes = p.boxes;
                var result = original.apply(this, arguments);
                previous = p.signature;
                return result;
            } finally {
                env.mailboxes_list = savedList;
                env.mailboxes = savedBoxes;
            }
        };
        rcmail._pg_folder_menu_v1 = true;
    }

    rcmail.addEventListener('init', install);
})();
/* END painelglobal-folder-menu-v1 */
