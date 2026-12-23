'use strict';
const assert = require('node:assert/strict');
const vm = require('node:vm');
const fs = require('node:fs');

const handlers = {}, commands = {}, enabled = {}, moved = [];
const env = {
    mailbox: 'INBOX', trash_mailbox: 'Trash', junk_mailbox: 'Spam',
    mailboxes_list: ['INBOX','Spam','Phishing','Indesejados','Archive'],
    mailboxes: Object.fromEntries(['INBOX','Spam','Phishing','Indesejados','Archive'].map(id => [id,{id}]))
};
let menu, selection = [1];
function element() {
    return {style:{}, setAttribute(){}, addEventListener(){}, remove(){}, focus(){},
        getBoundingClientRect(){return {bottom:100,left:60};},
        children:[], appendChild(button){this.children.push(button);},querySelector(){return this.children[0];}};
}
const doc = {querySelectorAll(){return [];}, querySelector(){return element();},
    getElementById(){return null;},addEventListener(){},createElement:element,
    body:{appendChild(el){menu = el;}}};
const rcmail = {env,gui_objects:{},message_list:{get_selection(){return selection;},addEventListener(){}},
    addEventListener(name,callback){(handlers[name] ||= []).push(callback);},
    register_command(name,callback){commands[name] = callback;},
    enable_command(...args){const value = args.pop();for(const name of args) enabled[name]=value;},
    get_label(key){return key;},display_message(){},is_multifolder_listing(){return false;},
    move_messages(destination){moved.push(destination);},copy_messages(destination){moved.push(destination);},
    folder_selector(){return this.env.mailboxes_list;}};
vm.runInNewContext(fs.readFileSync(__dirname+'/../classification.js','utf8'),
    {document:doc,window:{rcmail,addEventListener(){}},rcmail});
handlers.init.forEach(callback=>callback());
commands['plugin.classification_menu']();
assert.deepEqual(menu.children.map(b=>b.textContent),['unwanted','Spam']);
assert(!rcmail.folder_selector().includes('Phishing'));
assert(env.mailboxes_list.includes('Phishing'));
assert.equal(rcmail.move_messages('Phishing'),false);
assert.equal(rcmail.copy_messages({id:'phishing'}),false);
rcmail.move_messages('Spam');
rcmail.move_messages('Indesejados');
selection = ['10-Phishing','11-Spam'];
assert.equal(rcmail.move_messages({id:'INBOX'}),false);
selection = [2];
env.mailbox='Phishing';
handlers.listupdate.forEach(callback=>callback());
assert.equal(enabled['plugin.classification_menu'],false);
assert.equal(rcmail.move_messages('Spam'),false);
assert.equal(rcmail.copy_messages('INBOX'),false);
rcmail.move_messages('Trash');
assert.deepEqual(moved,['Spam','Indesejados','Trash']);
console.log('Classification menu, search, transfer and deletion checks passed');
