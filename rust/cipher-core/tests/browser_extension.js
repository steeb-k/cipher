// SPDX-License-Identifier: GPL-3.0-only
// Runs the extension's own background code against the handler. Run by
// browser_extension.rs, which gives the extension's directory and answers on
// standard input what is written to standard output.
'use strict';

const fs = require('fs');
const path = require('path');
const vm = require('vm');
const readline = require('readline');
const assert = require('assert');

const extension = process.argv[2];
// Against the running application the clock is the real one.
const live = process.argv[3] === 'live';
const errors = [];
const storage = {};
const context = vm.createContext({
    console: { debug: () => {}, log: () => {}, error: () => {}, warn: () => {} },
    setTimeout, clearTimeout, setInterval, clearInterval, TextEncoder, TextDecoder,
    atob, btoa, AbortSignal,
    crypto: require('crypto').webcrypto,
    navigator: { locks: { request: async (_name, run) => run() } },
    browser: {
        storage: { local: {
            get: async (defaults) => ({ ...defaults, ...storage }),
            set: async (values) => Object.assign(storage, values),
        } },
        runtime: { lastError: null },
        tabs: { query: async () => [], sendMessage: async () => {} },
        i18n: { getMessage: (key) => key },
    },
    tr: (key) => key,
    logDebug: () => {},
    tabs: { tabList: new Map(), updateTabValues: (_id, values) => {
        if (values.errorMessage) {
            errors.push(values.errorMessage);
        }
    }, getTabFromId: () => undefined },
    browserAction: { showDefault: () => {} },
    // From credentials.js, which is not loaded.
    credentials: { clearSubmittedCredentials: async () => {} },
    page: {
        settings: { connectionMethod: undefined, downloadFaviconAfterSave: false },
        clearAllLogins: () => {},
    },
});
context.self = context;
context.window = context;

for (const file of [
    'common/global.js', 'background/nacl.min.js', 'background/nacl-util.min.js',
    'background/client.js', 'background/keepass.js',
]) {
    vm.runInContext(fs.readFileSync(path.join(extension, file), 'utf8'), context, { filename: file });
}

context.send = (request) => process.stdout.write(JSON.stringify(request) + '\n');
// From page.js, which is not loaded.
context.ConnectionMethod = { NATIVE_MESSAGING: 'native', WEBSOCKET: 'websocket' };
vm.runInContext(`
    page.settings.connectionMethod = ConnectionMethod.NATIVE_MESSAGING;
    keepassClient.nativePort = { postMessage: send, disconnect: () => {} };
    keepass.isConnected = true;
`, context);

readline.createInterface({ input: process.stdin }).on('line', (line) => {
    context.reply = line;
    vm.runInContext('keepassClient.onNativeMessage(JSON.parse(reply))', context);
});

const run = (code) => vm.runInContext(`(async () => { ${code} })()`, context);
const plain = (value) => JSON.parse(JSON.stringify(value ?? null));

async function main() {
    const tab = { id: 1 };
    context.tab = tab;

    await run('keepass.generateNewKeyPair(); if (!await keepass.changePublicKeys(tab)) throw new Error("keys")');
    assert.strictEqual(await run('return keepass.currentKeePassXC'), '2.7.0');
    const features = plain(await run('return keepass.featuresList'));
    assert(features.passwordGenerator && features.newTotp && features.downloadFaviconAfterSave);
    assert(!features.passkeys);

    assert.strictEqual(
        await run('return await keepass.associate(tab)'),
        await run('return AssociatedAction.NEW_ASSOCIATION'),
    );
    assert.strictEqual(await run('return await keepass.testAssociation(tab)'), true);

    const url = 'https://example.com/login';
    context.url = url;
    let entries = plain(await run('return await keepass.retrieveCredentials(tab, [ url, url ])'));
    assert.strictEqual(entries.length, 1, errors.join());
    assert.strictEqual(entries[0].password, 'secret');
    context.uuid = entries[0].uuid;

    const totp = await run('return await keepass.getTotp(tab, [ uuid, "" ])');
    if (live) {
        assert.match(totp, /^[0-9]{6}$/);
    } else {
        assert.strictEqual(totp, '996554');
    }
    assert.strictEqual((await run('return await keepass.generatePassword(tab)')).length, 16);

    assert.strictEqual(
        await run('return await keepass.updateCredentials(tab, [ uuid, "alice", "changed", url ])'),
        'updated',
    );
    assert.strictEqual(
        await run('return await keepass.addCredentials(tab, [ "bo\\"b", "pw", url ])'),
        'created',
    );
    entries = plain(await run('return await keepass.retrieveCredentials(tab, [ url, url ])'));
    assert.deepStrictEqual(entries.map((e) => e.login).sort(), ['alice', 'bo"b']);

    const group = plain(await run('return await keepass.createNewGroup(tab, [ "A/B" ])'));
    assert.strictEqual(group.name, 'B');
    const groups = plain(await run('return await keepass.getDatabaseGroups(tab)'));
    assert.strictEqual(groups.groups[0].children[0].children[0].uuid, group.uuid);

    // A failure ends the request and is shown.
    errors.length = 0;
    assert.strictEqual(
        await run('return await keepass.updateCredentials(tab, [ uuid, "alice", "", url ])'),
        'error',
    );
    assert.deepStrictEqual(errors, ['Cipher does not store an empty password']);
    errors.length = 0;
    context.none = 'https://nothing.example/';
    assert.deepStrictEqual(plain(await run('return await keepass.retrieveCredentials(tab, [ none, none ])')), []);
    assert.deepStrictEqual(errors, ['No logins found']);

    assert.strictEqual(await run('return await keepass.lockDatabase(tab)'), false);
    assert.strictEqual(await run('return keepass.isDatabaseClosed'), true);

    process.stdout.write(JSON.stringify({ done: true }) + '\n');
    process.exit(0);
}

main().catch((error) => {
    process.stderr.write(`${error.stack ?? error}\n${errors.join('\n')}\n`);
    process.exit(1);
});
