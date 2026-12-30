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
const life = process.argv[3] === 'life';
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
        // As Firefox has it; an extension that does not ask sends nothing.
        runtime: { lastError: null, getBrowserInfo: async () => ({ name: 'Firefox' }) },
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

// In "life" mode the test does something to the application when it is told to,
// and says when it has: `{"step": NAME}` in both directions.
let stepDone;
const step = (name) => new Promise((resolve) => {
    stepDone = resolve;
    process.stdout.write(JSON.stringify({ step: name }) + '\n');
});

readline.createInterface({ input: process.stdin }).on('line', (line) => {
    if (line.startsWith('{"step"')) {
        stepDone();
        return;
    }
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
    const generated = (await run('return await keepass.generatePassword(tab)')).length;
    // The running application goes by the user's settings.
    assert(live ? generated >= 8 : generated === 16, `${generated} characters`);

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

// A pairing over time: locked, renamed, the browser started again, a second
// safe, and access taken away.
async function longLife() {
    context.tab = { id: 1 };
    const url = context.url = 'https://example.com/login';
    const connect = 'if (!await keepass.changePublicKeys(tab)) throw new Error("keys");';
    const associate = () => run('return await keepass.associate(tab)');
    const associated = await run('return AssociatedAction.NEW_ASSOCIATION');
    const test = () => run('return await keepass.testAssociation(tab)');
    const passwords = async () => plain(await run('return await keepass.retrieveCredentials(tab, [ url, url ])'))
        .map((entry) => entry.password).sort();
    const ring = async () => plain(await run('return keepass.keyRing'));

    // Up to 0.9.12 only a restart of the browser gets it to ask again.
    const forget = async () => {
        if (!fs.readFileSync(path.join(extension, 'background/keepass.js'), 'utf8').includes('browserName')) {
            await run('keepass.associated = { value: false, hash: null }');
        }
    };

    await run(`keepass.generateNewKeyPair(); ${connect}`);
    assert.strictEqual(await associate(), associated);
    assert.deepStrictEqual(await passwords(), ['secret']);
    const [ first ] = Object.keys(await ring());

    await step('lock');
    assert.deepStrictEqual(await passwords(), []);
    assert.strictEqual(await run('return keepass.isDatabaseClosed'), true);
    await step('unlock');
    assert.strictEqual(await test(), true);
    assert.deepStrictEqual(await passwords(), ['secret']);

    await step('rename');
    assert.strictEqual(await test(), true);
    assert.deepStrictEqual(await passwords(), ['secret']);

    // The browser is started again: all that is left is what it stored.
    context.stored = JSON.parse(JSON.stringify(storage.keyRing));
    await run(`keepass.associated = { value: false, hash: null }; keepass.databaseHash = '';
        keepass.keyRing = stored; keepass.generateNewKeyPair(); ${connect}`);
    assert.strictEqual(await test(), true);
    assert.deepStrictEqual(await passwords(), ['secret']);
    assert.strictEqual(
        await run('return await keepass.addCredentials(tab, [ "bob", "saved", url ])'), 'created');
    assert.deepStrictEqual(await passwords(), ['saved', 'secret']);

    // What the browser still offers is deleted in the application, and then
    // updated here, with the password that the site has just been given.
    const offered = plain(await run('return await keepass.retrieveCredentials(tab, [ url, url ])'));
    context.uuid = offered.find((entry) => entry.login === 'bob').uuid;
    await step('delete bob');
    assert.deepStrictEqual(await passwords(), ['secret']);
    const updated = await run('return await keepass.updateCredentials(tab, [ uuid, "bob", "saved", url ])');
    // Up to 0.9.12 it is said to be updated.
    const knows = fs.readFileSync(path.join(extension, 'background/keepass.js'), 'utf8').includes('savedAsNew');
    assert.strictEqual(updated, knows ? 'created' : 'updated');
    const now = plain(await run('return await keepass.retrieveCredentials(tab, [ url, url ])'));
    assert.deepStrictEqual(now.map((entry) => entry.password).sort(), ['saved', 'secret']);
    assert(now.every((entry) => entry.uuid !== context.uuid));

    await step('second safe');
    assert.strictEqual(await test(), false);
    assert.deepStrictEqual(await passwords(), []);
    assert.strictEqual(await associate(), associated);
    assert.deepStrictEqual(await passwords(), ['of the second']);
    let keys = await ring();
    assert.strictEqual(Object.keys(keys).length, 2);
    assert.notStrictEqual(...Object.values(keys).map((key) => key.key));
    await step('first safe');
    assert.strictEqual(await test(), true);
    assert.deepStrictEqual(await passwords(), ['saved', 'secret']);

    // Taken away in the application: said so, nothing given, and a new
    // question on request.
    await step('revoke');
    errors.length = 0;
    assert.strictEqual(await test(), false);
    assert(errors.length > 0, 'nothing was said');
    assert.deepStrictEqual(await passwords(), []);
    const before = (await ring())[first];
    await forget();
    assert.strictEqual(await associate(), associated);
    assert.deepStrictEqual(await passwords(), ['saved', 'secret']);
    keys = await ring();
    assert.notStrictEqual(keys[first].key, before?.key);
    assert.strictEqual(Object.keys(keys).length, 2);

    // Refused without a question. Every version ends the request with an error,
    // and can ask again when the application does.
    await step('refuse');
    assert.strictEqual(await test(), false);
    await forget();
    errors.length = 0;
    const says = await run('return AssociatedAction.REFUSED_FOR_NOW');
    assert.strictEqual(await associate(), says ?? await run('return AssociatedAction.NOT_ASSOCIATED'));
    assert.strictEqual(errors.at(-1), says ? 'errorMessageTooManyRequests' : 'errorMessageAssociate');
    assert.strictEqual(await run('return keepass.isAssociating'), false);
    await step('ask again');
    await forget();
    assert.strictEqual(await associate(), associated);
    assert.deepStrictEqual(await passwords(), ['saved', 'secret']);

    process.stdout.write(JSON.stringify({ done: true }) + '\n');
    process.exit(0);
}

(life ? longLife : main)().catch((error) => {
    process.stderr.write(`${error.stack ?? error}\n${errors.join('\n')}\n`);
    process.exit(1);
});
