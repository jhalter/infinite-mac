// Swaps in a visitor-chosen name and icon while a classic Hotline client logs in.
//
// The rewriter watches the client-to-server half of a TCP connection. It only acts on a Hotline
// session (the "TRTPHOTL" handshake); trackers, file transfers and anything else pass through
// untouched. Within a session it rewrites User Name (102) and User Icon ID (104) in Login
// (107) and Agreed (121). For Set Client User Info (304) only replace fields still carrying
// their original values, so the visitor can change either preference in the client.

const HANDSHAKE_SIZE = 12;
const HOTLINE_MAGIC = "TRTPHOTL";
const HEADER_SIZE = 20;
const TRAN_LOGIN = 107;
const TRAN_AGREED = 121;
const TRAN_SET_CLIENT_USER_INFO = 304;
const FIELD_USER_NAME = 102;
const FIELD_USER_ICON = 104;
// Login transactions are tiny; anything bigger is not one we rewrite.
const MAX_REWRITE_SIZE = 64 * 1024;

export const MAX_USER_NAME_LENGTH = 31;

/**
 * Reduces a name to what the classic client can show: printable ASCII, at most 31 characters.
 * @param {unknown} name
 * @returns {string} the cleaned name, or "" if nothing usable is left
 */
export function sanitizeUserName(name) {
    return String(name ?? "")
        .replace(/[^\x20-\x7e]/g, "")
        .trim()
        .slice(0, MAX_USER_NAME_LENGTH)
        .trim();
}

/**
 * @param {unknown} icon
 * @returns {number | undefined} a positive classic Mac resource ID
 */
export function sanitizeUserIcon(icon) {
    if (typeof icon !== "string" || !/^[1-9]\d{0,4}$/.test(icon)) return undefined;
    const id = Number(icon);
    return id <= 32767 ? id : undefined;
}

/**
 * @param {string} [userName] - already sanitized, non-empty
 * @param {number} [userIcon] - sanitized icon resource ID
 * @returns {(chunk: Uint8Array) => Uint8Array[]} feed each client-to-server chunk in order;
 *          returns the bytes to forward, in order (possibly none while a transaction is
 *          incomplete).
 */
export function createUserNameRewriter(userName, userIcon) {
    const replacements = new Map();
    if (userName) replacements.set(FIELD_USER_NAME, new TextEncoder().encode(userName));
    if (userIcon) replacements.set(FIELD_USER_ICON, Uint8Array.of(userIcon >> 8, userIcon & 255));
    const defaults = new Map();
    let pending = new Uint8Array(0);
    let state = "handshake"; // "handshake" | "session" | "passthrough"
    let passthroughLeft = 0; // body bytes of the current non-rewritten transaction

    function rewriteTransaction(tx, type) {
        const fields = parseFields(tx.subarray(HEADER_SIZE));
        if (!fields) return tx;
        let changed = false;
        for (const [id, replacement] of replacements) {
            const field = fields.find((field) => field.id === id);
            if (!field) continue;
            if (type === TRAN_SET_CLIENT_USER_INFO) {
                if (!defaults.has(id) || !bytesEqual(field.data, defaults.get(id))) continue;
            } else if (!defaults.has(id)) {
                defaults.set(id, field.data.slice());
            }
            field.data = replacement;
            changed = true;
        }
        return changed ? buildTransaction(tx.subarray(0, HEADER_SIZE), fields) : tx;
    }

    return function rewrite(chunk) {
        if (state === "passthrough") return [chunk];
        const out = [];
        pending = concat(pending, chunk);
        let offset = 0;
        while (offset < pending.length) {
            const remaining = pending.length - offset;
            if (state === "passthrough") {
                out.push(pending.subarray(offset));
                offset = pending.length;
                break;
            }
            if (state === "handshake") {
                if (remaining < HANDSHAKE_SIZE) break;
                const handshake = pending.subarray(offset, offset + HANDSHAKE_SIZE);
                const magic = String.fromCharCode(...handshake.subarray(0, 8));
                state = magic === HOTLINE_MAGIC ? "session" : "passthrough";
                out.push(handshake);
                offset += HANDSHAKE_SIZE;
                continue;
            }
            if (passthroughLeft > 0) {
                const n = Math.min(passthroughLeft, remaining);
                out.push(pending.subarray(offset, offset + n));
                passthroughLeft -= n;
                offset += n;
                continue;
            }
            if (remaining < HEADER_SIZE) break;
            const view = new DataView(pending.buffer, pending.byteOffset + offset, HEADER_SIZE);
            const isReply = view.getUint8(1) !== 0;
            const type = view.getUint16(2);
            const totalSize = view.getUint32(12);
            const dataSize = view.getUint32(16);
            const isCandidate =
                !isReply &&
                (type === TRAN_LOGIN ||
                    type === TRAN_AGREED ||
                    type === TRAN_SET_CLIENT_USER_INFO) &&
                dataSize === totalSize &&
                dataSize <= MAX_REWRITE_SIZE;
            if (!isCandidate) {
                out.push(pending.subarray(offset, offset + HEADER_SIZE));
                offset += HEADER_SIZE;
                passthroughLeft = dataSize;
                continue;
            }
            if (remaining < HEADER_SIZE + dataSize) break;
            const tx = pending.subarray(offset, offset + HEADER_SIZE + dataSize);
            out.push(rewriteTransaction(tx, type));
            offset += HEADER_SIZE + dataSize;
        }
        pending = pending.slice(offset);
        // Forward everything that arrived together as one chunk: each becomes its own
        // WebSocket message and TCP write, and servers may expect a whole request (such as the
        // 16-byte "HTXF" file transfer handshake) in a single read.
        return out.length > 1 ? [out.reduce(concat)] : out;
    };
}

function parseFields(body) {
    if (body.length < 2) return undefined;
    const view = new DataView(body.buffer, body.byteOffset, body.length);
    const count = view.getUint16(0);
    const fields = [];
    let offset = 2;
    for (let i = 0; i < count; i++) {
        if (offset + 4 > body.length) return undefined;
        const id = view.getUint16(offset);
        const size = view.getUint16(offset + 2);
        offset += 4;
        if (offset + size > body.length) return undefined;
        fields.push({id, data: body.subarray(offset, offset + size)});
        offset += size;
    }
    return offset === body.length ? fields : undefined;
}

function buildTransaction(header, fields) {
    const bodySize = 2 + fields.reduce((sum, field) => sum + 4 + field.data.length, 0);
    const tx = new Uint8Array(HEADER_SIZE + bodySize);
    tx.set(header);
    const view = new DataView(tx.buffer);
    view.setUint32(12, bodySize);
    view.setUint32(16, bodySize);
    view.setUint16(HEADER_SIZE, fields.length);
    let offset = HEADER_SIZE + 2;
    for (const field of fields) {
        view.setUint16(offset, field.id);
        view.setUint16(offset + 2, field.data.length);
        tx.set(field.data, offset + 4);
        offset += 4 + field.data.length;
    }
    return tx;
}

function concat(a, b) {
    if (a.length === 0) return b;
    const joined = new Uint8Array(a.length + b.length);
    joined.set(a);
    joined.set(b, a.length);
    return joined;
}

function bytesEqual(a, b) {
    return a.length === b.length && a.every((byte, i) => byte === b[i]);
}
