// Run with: node --test src/net/tcp-bridge/hotline-user-name.test.mjs

import assert from "node:assert/strict";
import test from "node:test";
import {createUserNameRewriter, sanitizeUserIcon, sanitizeUserName} from "./hotline-user-name.mjs";

const enc = new TextEncoder();
const dec = new TextDecoder();

const HANDSHAKE = Uint8Array.from([
    ...enc.encode("TRTPHOTL"),
    0, 1,
    0, 2,
]);

function field(id, data) {
    const bytes = typeof data === "string" ? enc.encode(data) : Uint8Array.from(data);
    return {id, data: bytes};
}

function transaction(type, fields, {isReply = 0, id = 1} = {}) {
    const bodySize = 2 + fields.reduce((sum, f) => sum + 4 + f.data.length, 0);
    const tx = new Uint8Array(20 + bodySize);
    const view = new DataView(tx.buffer);
    view.setUint8(1, isReply);
    view.setUint16(2, type);
    view.setUint32(4, id);
    view.setUint32(12, bodySize);
    view.setUint32(16, bodySize);
    view.setUint16(20, fields.length);
    let offset = 22;
    for (const f of fields) {
        view.setUint16(offset, f.id);
        view.setUint16(offset + 2, f.data.length);
        tx.set(f.data, offset + 4);
        offset += 4 + f.data.length;
    }
    return tx;
}

function concat(...parts) {
    const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
    let offset = 0;
    for (const p of parts) {
        out.set(p, offset);
        offset += p.length;
    }
    return out;
}

// Parses a client-to-server stream back into the handshake and transactions.
function parseStream(bytes) {
    const handshake = bytes.subarray(0, 12);
    const txs = [];
    let offset = 12;
    while (offset < bytes.length) {
        const view = new DataView(bytes.buffer, bytes.byteOffset + offset);
        const type = view.getUint16(2);
        const totalSize = view.getUint32(12);
        const dataSize = view.getUint32(16);
        assert.equal(totalSize, dataSize);
        const count = view.getUint16(20);
        const fields = {};
        let p = 22;
        for (let i = 0; i < count; i++) {
            const id = view.getUint16(p);
            const size = view.getUint16(p + 2);
            fields[id] = bytes.subarray(offset + p + 4, offset + p + 4 + size);
            p += 4 + size;
        }
        assert.equal(p, 20 + dataSize);
        txs.push({type, fields});
        offset += 20 + dataSize;
    }
    return {handshake, txs};
}

function run(rewriter, chunks) {
    return concat(...chunks.flatMap((chunk) => rewriter(chunk)));
}

const login = transaction(107, [
    field(105, [0xff]),
    field(106, []),
    field(102, "Mac Guest"),
    field(104, [0, 128]),
]);
const agreed = transaction(121, [field(102, "Mac Guest"), field(104, [0, 128]), field(113, [0, 0])], {id: 2});
const chat = transaction(105, [field(101, "hello")], {id: 3});

test("rewrites the name in Login and Agreed", () => {
    const rewriter = createUserNameRewriter("Visitor");
    const {handshake, txs} = parseStream(run(rewriter, [HANDSHAKE, login, agreed, chat]));
    assert.deepEqual(handshake, HANDSHAKE);
    assert.deepEqual(txs.map((t) => t.type), [107, 121, 105]);
    assert.equal(dec.decode(txs[0].fields[102]), "Visitor");
    assert.deepEqual([...txs[0].fields[105]], [0xff]);
    assert.deepEqual([...txs[0].fields[104]], [0, 128]);
    assert.equal(dec.decode(txs[1].fields[102]), "Visitor");
    assert.equal(dec.decode(txs[2].fields[101]), "hello");
});

test("keeps the selected icon and name independent of later client edits", () => {
    const renamed = transaction(304, [field(102, "New"), field(104, [0, 128])]);
    const changedIcon = transaction(304, [field(102, "Mac Guest"), field(104, [0, 150])]);
    const stream = concat(HANDSHAKE, login, agreed, renamed, changedIcon);
    const chunks = Array.from(stream, (byte) => Uint8Array.of(byte));
    const {txs} = parseStream(run(createUserNameRewriter("Visitor", 414), chunks));
    assert.deepEqual(txs.map(t => dec.decode(t.fields[102])), ["Visitor", "Visitor", "New", "Visitor"]);
    assert.deepEqual(txs.map(t => [...t.fields[104]]), [[1, 158], [1, 158], [1, 158], [0, 150]]);
});

test("an icon-only override leaves names and non-Hotline traffic alone", () => {
    const rewriter = createUserNameRewriter(undefined, 31337);
    const {txs} = parseStream(run(rewriter, [HANDSHAKE, login, agreed]));
    assert.equal(dec.decode(txs[0].fields[102]), "Mac Guest");
    assert.deepEqual([...txs[1].fields[104]], [0x7a, 0x69]);
    const transfer = concat(enc.encode("HTXF"), new Uint8Array(12), login);
    assert.deepEqual(run(createUserNameRewriter(undefined, 414), [transfer]), transfer);
});

test("sanitizeUserIcon accepts positive decimal resource IDs", () => {
    assert.equal(sanitizeUserIcon("414"), 414);
    assert.equal(sanitizeUserIcon("31337"), 31337);
    for (const value of [null, undefined, "", "0", "-1", "32768", "1.5", "2e3", "414x"]) {
        assert.equal(sanitizeUserIcon(value), undefined);
    }
});

test("handles a stream split at every byte", () => {
    const stream = concat(HANDSHAKE, login, agreed, chat);
    const rewriter = createUserNameRewriter("Visitor");
    const chunks = Array.from(stream, (byte) => Uint8Array.of(byte));
    const {txs} = parseStream(run(rewriter, chunks));
    assert.deepEqual(txs.map((t) => dec.decode(t.fields[102] ?? new Uint8Array())), [
        "Visitor",
        "Visitor",
        "",
    ]);
});

test("rewrites Set Client User Info only while it carries the client's default name", () => {
    const rewriter = createUserNameRewriter("Visitor");
    const sameName = transaction(304, [field(102, "Mac Guest"), field(104, [0, 128])], {id: 4});
    const renamed = transaction(304, [field(102, "Chosen In Client"), field(104, [0, 128])], {id: 5});
    const {txs} = parseStream(run(rewriter, [HANDSHAKE, login, sameName, renamed]));
    assert.equal(dec.decode(txs[1].fields[102]), "Visitor");
    assert.equal(dec.decode(txs[2].fields[102]), "Chosen In Client");
});

test("leaves replies and other sessions alone", () => {
    const rewriter = createUserNameRewriter("Visitor");
    const reply = transaction(107, [field(102, "Mac Guest")], {isReply: 1});
    const out = run(rewriter, [HANDSHAKE, reply]);
    assert.deepEqual(out, concat(HANDSHAKE, reply));

    const transfer = concat(enc.encode("HTXF"), new Uint8Array(12), login);
    const other = createUserNameRewriter("Visitor");
    assert.deepEqual(run(other, [transfer.subarray(0, 5), transfer.subarray(5)]), transfer);
});

test("forwards each chunk in one piece", () => {
    // Servers read the 16-byte transfer handshake in one go: splitting it breaks downloads and
    // the server banner.
    const transfer = concat(enc.encode("HTXF"), Uint8Array.of(1, 2, 3, 4, 0, 0, 0, 0, 0, 2, 0, 0));
    assert.deepEqual(createUserNameRewriter("Visitor")(transfer), [transfer]);

    const session = createUserNameRewriter("Visitor")(concat(HANDSHAKE, login, chat));
    assert.equal(session.length, 1);
    assert.equal(dec.decode(parseStream(session[0]).txs[0].fields[102]), "Visitor");
});

test("passes a large non-login transaction through without waiting for all of it", () => {
    const rewriter = createUserNameRewriter("Visitor");
    const big = transaction(103, [field(101, "x".repeat(60000))], {id: 6});
    const firstHalf = rewriter(concat(HANDSHAKE, big.subarray(0, 30000)));
    assert.equal(concat(...firstHalf).length, 12 + 30000);
    assert.deepEqual(concat(...firstHalf, ...rewriter(big.subarray(30000))), concat(HANDSHAKE, big));
});

test("sanitizeUserName keeps printable ASCII up to 31 characters", () => {
    assert.equal(sanitizeUserName("  Visitor  "), "Visitor");
    assert.equal(sanitizeUserName("Zoë 🐿️ Fox"), "Zo  Fox");
    assert.equal(sanitizeUserName("a".repeat(40)), "a".repeat(31));
    assert.equal(sanitizeUserName(null), "");
});
