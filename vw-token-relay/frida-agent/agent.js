// ── Frida globals ──
// Module is shadowed by the bundler's Node.js polyfill.
// Use Process (Frida-specific, never shadowed) to find native exports.
function findNativeExport(name) {
    var mods = Process.enumerateModules();
    for (var i = 0; i < mods.length; i++) {
        var addr = mods[i].findExportByName(name);
        if (addr) return addr;
    }
    return null;
}

function findAllNativeExports(name) {
    var matches = [];
    var mods = Process.enumerateModules();
    for (var i = 0; i < mods.length; i++) {
        try {
            var addr = mods[i].findExportByName(name);
            if (addr) {
                matches.push({ module: mods[i], addr: addr });
            }
        } catch (e) {}
    }
    return matches;
}

// ── VW Token Relay — Frida Agent v3.5 (Multi-Module Native SSL Hooks) ──
//
// Changes from v3.4:
//   - Hook ALL loaded modules exporting BoringSSL SSL_* symbols (not just
//     the first match). On Android 10-13+ (e.g. Pixel 4 XL / SDK 33),
//     /system/lib64/libssl.so is loaded first in Zygote while OkHttp /
//     Java SSLSocket uses /apex/com.android.conscrypt/lib64/libssl.so.
//   - Watch dlopen / android_dlopen_ext (plus post-resume rescans and
//     rehook() scans) so SSL libraries loaded after spawn-resume are also
//     hooked automatically.
//   - Log which SSL/Conscrypt/Cronet modules are hooked vs. unhooked, and
//     handle case-insensitive Host/Authorization headers and split POST bodies.
//
// Changes from v3.3:
//   - Restore dynamic VW API header capture via native SSL_write hook
//     (the Java bridge captureAppHeaders was lost when v3.3 removed
//     frida-java-bridge; now extracts headers from raw HTTP requests)
//   - Relay mirrors the actual VW app headers (x-app-version, device
//     model, etc.) instead of relying on hardcoded defaults
//
// v3.3: Java bridge REMOVED — frida-java-bridge crashes with SIGSEGV on
// Android 16 (art::FindFieldJNI null pointer in ART runtime init).
//
// Hooks BoringSSL's SSL_write/SSL_read via Interceptor.attach (native C
// function patching). Forces HTTP/1.1 by modifying ALPN negotiation at
// both SSL_CTX and per-SSL levels.
//
// Why this is GC-safe:
//   Interceptor.attach patches the first instruction of NATIVE functions
//   (SSL_write, SSL_read, etc.) — no ART method structs touched, no
//   CodeInfo corruption, no GC crash.
//
// No .implementation. No Java.registerClass. Pure native interception.

// ── Config ──
var API_PATHS = [
    '/oidc/', '/account/v1/', '/rrs/v1/', '/rvs/v1/', '/ev/v1/',
    '/lockunlock/v1/', '/honkandflash/', '/fas/v1/', '/climatisation/',
    '/charging/', '/mps/v1/', '/ss/v1/', '/pairing/', '/rst/v1/',
    '/res/v1/', '/vhs/', '/history/v1/', '/pair/v1/',
];

function isApiPath(p) {
    for (var i = 0; i < API_PATHS.length; i++) {
        if (p.indexOf(API_PATHS[i]) !== -1) return true;
    }
    return false;
}

// ── Dynamic header capture (native) ──
// Mirrors the VW app's actual HTTP headers so the relay uses the
// same values instead of hardcoded defaults.  Sent once after first
// API request and again whenever a header value changes.
var VW_HEADER_NAMES = [
    'x-user-agent', 'x-app-uuid', 'x-user-country',
    'x-app-version', 'x-app-device-model', 'x-app-device-os',
    'x-user-locale', 'user-agent'
];
var _lastAppHeaders = null;

function captureAppHeaders(rawHeaders) {
    // rawHeaders is the header block from the raw HTTP request
    // (everything between the request line and the body separator)
    var lines = rawHeaders.split('\r\n');
    var captured = {};
    var count = 0;
    for (var i = 0; i < lines.length; i++) {
        var colonPos = lines[i].indexOf(': ');
        if (colonPos === -1) continue;
        var hName = lines[i].substring(0, colonPos);
        var hLower = hName.toLowerCase();
        for (var j = 0; j < VW_HEADER_NAMES.length; j++) {
            if (hLower === VW_HEADER_NAMES[j]) {
                captured[hName] = lines[i].substring(colonPos + 2);
                count++;
                break;
            }
        }
    }
    if (count === 0) return;
    // Only send if changed from last capture
    var sig = JSON.stringify(captured);
    if (sig !== _lastAppHeaders) {
        _lastAppHeaders = sig;
        send({ type: 'app_headers', headers: captured });
    }
}

// ── Connection state per SSL* pointer ──
// Tracks request info so we can correlate responses with their URLs.
var conns = {};

// ── Lifetime counters (cumulative, never auto-reset) ──
var _authCount = 0;
var _tokenRespCount = 0;
var _apiRespCount = 0;
var _hooksInstalled = false;
var _alpnForced = false;         // per-SSL ALPN hook fired at least once
var _alpnCtxForced = false;      // per-CTX ALPN hook fired at least once
var _hookedAddrs = {};           // addr.toString() -> symbol name
var _hookedModules = {};         // module.path -> [symbol, ...]
var _dlopenHooked = false;

// ── Diagnostic counters (cumulative since agent boot) ──
// Used by rehook()/getStats() so Python keepalive can determine
// whether hooks are alive (SSL activity) vs. no OIDC traffic.
var _diag = {
    sslWriteCalls: 0,        // total SSL_write hook entries
    sslWriteParsed: 0,       // successfully parsed as HTTP/1.x request
    sslWriteSkipped: 0,      // skipped (too small, binary, not HTTP)
    sslWriteError: 0,        // caught exceptions in SSL_write hook
    sslReadCalls: 0,         // total SSL_read onLeave entries (bytes>0)
    sslReadTracked: 0,       // matched to a tracked connection
    sslReadUntracked: 0,     // started new untracked response entry
    sslReadError: 0,         // caught exceptions in SSL_read hook
    alpnPerSslCalls: 0,      // SSL_set_alpn_protos calls intercepted
    alpnPerSslH2Stripped: 0, // h2 stripped at per-SSL level
    alpnCtxCalls: 0,         // SSL_CTX_set_alpn_protos calls intercepted
    alpnCtxH2Stripped: 0,    // h2 stripped at per-CTX level
    responsesCompleted: 0,   // processCompleteResponse calls
    h2Detected: 0,           // possible HTTP/2 binary frames in SSL_write
};

// Snapshot counters for periodic delta reporting
var _diagSnapshot = {};
var _diagStartTime = Date.now();
var _lastStatsReport = Date.now();

function snapshotDiag() {
    var snap = {};
    for (var k in _diag) snap[k] = _diag[k];
    return snap;
}

function diagDelta(prev, curr) {
    var d = {};
    for (var k in curr) d[k] = curr[k] - (prev[k] || 0);
    return d;
}

// ── ALPN forcing helper (shared between per-SSL and per-CTX hooks) ──
function forceHttp11Alpn(args, hookCtx) {
    try {
        var protosLen = args[2].toInt32();
        if (protosLen <= 0 || protosLen > 256) return false;
        var protosBytes = args[1].readByteArray(protosLen);
        if (!protosBytes) return false;
        var arr = new Uint8Array(protosBytes);
        // Check if h2 is offered (byte sequence: 0x02 0x68 0x32)
        var hasH2 = false;
        for (var i = 0; i < arr.length - 2; i++) {
            if (arr[i] === 0x02 && arr[i + 1] === 0x68 && arr[i + 2] === 0x32) {
                hasH2 = true;
                break;
            }
        }
        if (hasH2) {
            // Replace with http/1.1 only: \x08http/1.1
            var h11 = Memory.alloc(9);
            h11.writeByteArray([0x08, 0x68, 0x74, 0x74, 0x70, 0x2f, 0x31, 0x2e, 0x31]);
            args[1] = h11;
            args[2] = ptr(9);
            hookCtx._mem = h11; // prevent GC
            return true;
        }
    } catch (e) {
        send({ type: 'hook_error', error: 'ALPN force error: ' + e.toString() });
    }
    return false;
}

function recordHookedModule(modPath, symName) {
    if (!_hookedModules[modPath]) {
        _hookedModules[modPath] = [];
    }
    if (_hookedModules[modPath].indexOf(symName) === -1) {
        _hookedModules[modPath].push(symName);
    }
}

function getSslModuleInventory() {
    var hooked = [];
    var unhooked = [];
    var mods = Process.enumerateModules();
    for (var i = 0; i < mods.length; i++) {
        var path = mods[i].path || mods[i].name || '';
        if (_hookedModules[path]) {
            hooked.push(path + ' [' + _hookedModules[path].join(',') + ']');
        } else if (/ssl|conscrypt|cronet|javacrypto|boring/i.test(path)) {
            unhooked.push(path);
        }
    }
    return { hooked: hooked, unhooked: unhooked };
}

function attachAlpnHook(mod, addr, isCtx) {
    var symName = isCtx ? 'SSL_CTX_set_alpn_protos' : 'SSL_set_alpn_protos';
    var addrKey = addr.toString();
    if (_hookedAddrs[addrKey]) return false;
    try {
        Interceptor.attach(addr, {
            onEnter: function (args) {
                if (isCtx) {
                    _diag.alpnCtxCalls++;
                    if (forceHttp11Alpn(args, this)) {
                        _alpnCtxForced = true;
                        _diag.alpnCtxH2Stripped++;
                    }
                } else {
                    _diag.alpnPerSslCalls++;
                    if (forceHttp11Alpn(args, this)) {
                        _alpnForced = true;
                        _diag.alpnPerSslH2Stripped++;
                    }
                }
            }
        });
        _hookedAddrs[addrKey] = symName;
        recordHookedModule(mod.path || mod.name, symName);
        return true;
    } catch (e) {
        send({ type: 'hook_error', error: 'Attach ' + symName + ' in ' + (mod.path || mod.name) + ' failed: ' + e.toString() });
        return false;
    }
}

function attachSslWriteHook(mod, addr) {
    var addrKey = addr.toString();
    if (_hookedAddrs[addrKey]) return false;
    try {
        Interceptor.attach(addr, {
            onEnter: function (args) {
                _diag.sslWriteCalls++;
                var num = args[2].toInt32();
                if (num < 16 || num > 65536) {
                    _diag.sslWriteSkipped++;
                    return;
                }
                try {
                    var data = args[1].readUtf8String(num);
                    if (!data) {
                        _diag.sslWriteSkipped++;
                        return;
                    }

                    // Quick check: is this an HTTP/1.x request line?
                    var firstByte = data.charCodeAt(0);
                    var key = args[0].toString();
                    if (firstByte < 0x41 || firstByte > 0x5A) {
                        // Not an uppercase ASCII letter.
                        // If a POST was just sent on this SSL* without its body
                        // (OkHttp can flush headers and body in two SSL_write calls),
                        // attach the body chunk to the tracked request.
                        var pendingConn = conns[key];
                        if (pendingConn && pendingConn.method === 'POST' && !pendingConn.reqBody && num <= 16384 && firstByte >= 0x20 && firstByte <= 0x7E) {
                            pendingConn.reqBody = data;
                            return;
                        }
                        // HTTP/2 binary frames start with length (0x00-0xFF) + type;
                        // common frame types: DATA=0x00, HEADERS=0x01, SETTINGS=0x04.
                        if (num >= 9 && (firstByte === 0x00 || firstByte === 0x01 ||
                                         firstByte === 0x04 || firstByte === 0x08)) {
                            _diag.h2Detected++;
                        }
                        _diag.sslWriteSkipped++;
                        return;
                    }
                    var nlPos = data.indexOf('\r\n');
                    if (nlPos < 10 || nlPos > 2048) {
                        var pendingConn2 = conns[key];
                        if (pendingConn2 && pendingConn2.method === 'POST' && !pendingConn2.reqBody && num <= 16384) {
                            pendingConn2.reqBody = data;
                            return;
                        }
                        _diag.sslWriteSkipped++;
                        return;
                    }

                    var reqLine = data.substring(0, nlPos);
                    var reqMatch = reqLine.match(/^(GET|POST|PUT|DELETE|PATCH|HEAD|OPTIONS) ([^\s]+) HTTP\/1\.[01]$/);
                    if (!reqMatch) {
                        var pendingConn3 = conns[key];
                        if (pendingConn3 && pendingConn3.method === 'POST' && !pendingConn3.reqBody && num <= 16384) {
                            pendingConn3.reqBody = data;
                            return;
                        }
                        _diag.sslWriteSkipped++;
                        return;
                    }

                    _diag.sslWriteParsed++;
                    var method = reqMatch[1];
                    var path = reqMatch[2];

                    // Extract Host header (case-insensitive)
                    var hostMatch = data.match(/\r\nHost:\s*([^\r\n]+)/i);
                    var host = hostMatch ? hostMatch[1].trim() : 'unknown';
                    var url = 'https://' + host + path;

                    // ── Authorization header (case-insensitive) ──
                    var authMatch = data.match(/\r\nAuthorization:\s*Bearer\s+([^\r\n]+)/i);
                    if (authMatch && authMatch[1].length > 50) {
                        send({ type: 'auth_header', url: url, token: authMatch[1].trim() });
                        _authCount++;
                    }

                    // ── idToken in URL ──
                    if (path.indexOf('idToken=') !== -1) {
                        send({ type: 'id_token_url', url: url });
                    }

                    // ── Capture VW app headers for relay mirroring ──
                    if (isApiPath(path)) {
                        var hdrSection = data.split('\r\n\r\n')[0];
                        // Skip request line (first line) — headers start after it
                        var firstCrLf = hdrSection.indexOf('\r\n');
                        if (firstCrLf !== -1) {
                            captureAppHeaders(hdrSection.substring(firstCrLf + 2));
                        }
                    }

                    // ── Track OIDC requests for diagnostics ──
                    if (path.indexOf('/oidc/') !== -1) {
                        // Extract ALL request headers for OIDC calls (identity mismatch diag)
                        var hdrBlock = data.split('\r\n\r\n')[0];
                        send({ type: 'hook_debug', msg: 'oidc_request', method: method, url: url, headers: hdrBlock });
                    }

                    // ── Extract POST body ──
                    var reqBody = null;
                    if (method === 'POST') {
                        var bodyStart = data.indexOf('\r\n\r\n');
                        if (bodyStart !== -1 && bodyStart + 4 < data.length) {
                            reqBody = data.substring(bodyStart + 4);
                        }
                    }

                    // Store for response correlation
                    conns[key] = {
                        url: url,
                        host: host,
                        method: method,
                        path: path,
                        reqBody: reqBody,
                        // Response accumulation
                        respRaw: '',
                        headersParsed: false,
                        contentLength: -1,
                        isChunked: false,
                        isGzip: false,
                        bodyStart: -1,
                        statusCode: 0,
                        // Raw byte tracking for gzip support
                        rawBytesTotal: 0,
                        rawBodyChunks: null,  // lazy init when isGzip
                    };
                } catch (e) {
                    _diag.sslWriteError++;
                }
            }
        });
        _hookedAddrs[addrKey] = 'SSL_write';
        recordHookedModule(mod.path || mod.name, 'SSL_write');
        return true;
    } catch (e) {
        send({ type: 'hook_error', error: 'Attach SSL_write in ' + (mod.path || mod.name) + ' failed: ' + e.toString() });
        return false;
    }
}

function attachSslReadHook(mod, addr) {
    var addrKey = addr.toString();
    if (_hookedAddrs[addrKey]) return false;
    try {
        Interceptor.attach(addr, {
            onEnter: function (args) {
                this._ssl = args[0];
                this._buf = args[1];
            },
            onLeave: function (retval) {
                var bytesRead = retval.toInt32();
                if (bytesRead <= 0) return;

                _diag.sslReadCalls++;
                var key = this._ssl.toString();
                var conn = conns[key];

                // If no tracked request for this connection, check for HTTP response start
                if (!conn) {
                    try {
                        // Peek at the first few bytes
                        var peek = this._buf.readUtf8String(Math.min(bytesRead, 20));
                        if (peek && peek.indexOf('HTTP/1.') === 0) {
                            // Untracked response — create minimal entry
                            conn = {
                                url: 'unknown', host: 'unknown', method: '?',
                                path: '?', reqBody: null, respRaw: '',
                                headersParsed: false, contentLength: -1,
                                isChunked: false, isGzip: false, bodyStart: -1, statusCode: 0,
                                rawBytesTotal: 0, rawBodyChunks: null,
                            };
                            conns[key] = conn;
                            _diag.sslReadUntracked++;
                        } else {
                            return;
                        }
                    } catch (e) {
                        _diag.sslReadError++;
                        return;
                    }
                } else {
                    _diag.sslReadTracked++;
                }

                // Track total raw bytes received (not corrupted by UTF-8 decoding)
                conn.rawBytesTotal += bytesRead;

                try {
                    var chunk = this._buf.readUtf8String(bytesRead);
                    if (!chunk) return;
                    conn.respRaw += chunk;
                } catch (e) {
                    // Binary data — if gzip, we can't easily parse as string
                    _diag.sslReadError++;
                    // Still need header parsing, so return if headers not yet parsed
                    if (!conn.headersParsed) return;
                }

                // Store raw byte chunks for potential gzip decompression.
                // Before headers are parsed, we must store all chunks because we
                // do not yet know if the response is gzip. After headers, only
                // store if isGzip to save memory on non-gzip responses.
                if (!conn.headersParsed || conn.isGzip) {
                    if (!conn.rawBodyChunks) conn.rawBodyChunks = [];
                    try {
                        var rawCopy = Memory.alloc(bytesRead);
                        Memory.copy(rawCopy, this._buf, bytesRead);
                        conn.rawBodyChunks.push({ ptr: rawCopy, len: bytesRead });
                    } catch (e) { /* non-critical */ }
                }

                // Parse headers if we haven't yet
                if (!conn.headersParsed) {
                    var hdrEnd = conn.respRaw.indexOf('\r\n\r\n');
                    if (hdrEnd === -1) return; // need more data for headers

                    conn.headersParsed = true;
                    conn.bodyStart = hdrEnd + 4;

                    var hdrStr = conn.respRaw.substring(0, hdrEnd);

                    // Status code
                    var stMatch = hdrStr.match(/^HTTP\/1\.[01] (\d+)/);
                    conn.statusCode = stMatch ? parseInt(stMatch[1]) : 0;

                    // Content-Length
                    var clMatch = hdrStr.match(/\r\nContent-Length:\s*(\d+)/i);
                    conn.contentLength = clMatch ? parseInt(clMatch[1]) : -1;

                    // Transfer-Encoding / Content-Encoding
                    conn.isChunked = /\r\nTransfer-Encoding:\s*chunked/i.test(hdrStr);
                    conn.isGzip = /\r\nContent-Encoding:\s*gzip/i.test(hdrStr);
                }

                // Free raw chunks for non-gzip responses (save memory)
                if (conn.headersParsed && !conn.isGzip && conn.rawBodyChunks) {
                    conn.rawBodyChunks = null;
                }

                // Check if response body is complete
                // Use raw byte count for gzip (string length != byte count for binary data)
                var bodyBytes = conn.isGzip
                    ? (conn.rawBytesTotal - conn.bodyStart)
                    : (conn.respRaw.length - conn.bodyStart);

                var complete = false;
                if (conn.contentLength >= 0 && bodyBytes >= conn.contentLength) {
                    complete = true;
                } else if (conn.isChunked) {
                    // For chunked: check raw byte stream for terminator
                    // Note: string check still works for non-gzip; for gzip
                    // we rely on content-length or safety cap
                    if (!conn.isGzip) {
                        var bodyStr = conn.respRaw.substring(conn.bodyStart);
                        if (bodyStr.indexOf('\r\n0\r\n') !== -1) {
                            complete = true;
                        }
                    } else {
                        // For gzip+chunked, use safety cap or raw length heuristic
                        if (bodyBytes > 0 && conn.rawBytesTotal > conn.bodyStart + 20) {
                            complete = true;  // gzip+chunked: process what we have
                        }
                    }
                }
                // Safety cap: don't accumulate more than 256KB
                if (bodyBytes > 262144) {
                    complete = true;
                }

                if (complete) {
                    _diag.responsesCompleted++;
                    processCompleteResponse(conn);
                    delete conns[key];
                }
            }
        });
        _hookedAddrs[addrKey] = 'SSL_read';
        recordHookedModule(mod.path || mod.name, 'SSL_read');
        return true;
    } catch (e) {
        send({ type: 'hook_error', error: 'Attach SSL_read in ' + (mod.path || mod.name) + ' failed: ' + e.toString() });
        return false;
    }
}

// ── Scan ALL loaded modules and hook every BoringSSL export ──
function scanAndHookSslModules(trigger) {
    var newlyHooked = {};
    var count = 0;

    function addNew(mod, sym) {
        var p = mod.path || mod.name;
        if (!newlyHooked[p]) newlyHooked[p] = [];
        newlyHooked[p].push(sym);
        count++;
    }

    var alpnSslMatches = findAllNativeExports('SSL_set_alpn_protos');
    for (var i = 0; i < alpnSslMatches.length; i++) {
        if (attachAlpnHook(alpnSslMatches[i].module, alpnSslMatches[i].addr, false)) {
            addNew(alpnSslMatches[i].module, 'SSL_set_alpn_protos');
        }
    }

    var alpnCtxMatches = findAllNativeExports('SSL_CTX_set_alpn_protos');
    for (var j = 0; j < alpnCtxMatches.length; j++) {
        if (attachAlpnHook(alpnCtxMatches[j].module, alpnCtxMatches[j].addr, true)) {
            addNew(alpnCtxMatches[j].module, 'SSL_CTX_set_alpn_protos');
        }
    }

    var writeMatches = findAllNativeExports('SSL_write');
    for (var k = 0; k < writeMatches.length; k++) {
        if (attachSslWriteHook(writeMatches[k].module, writeMatches[k].addr)) {
            addNew(writeMatches[k].module, 'SSL_write');
        }
    }

    var readMatches = findAllNativeExports('SSL_read');
    for (var m = 0; m < readMatches.length; m++) {
        if (attachSslReadHook(readMatches[m].module, readMatches[m].addr)) {
            addNew(readMatches[m].module, 'SSL_read');
        }
    }

    if (writeMatches.length > 0 && readMatches.length > 0) {
        _hooksInstalled = true;
    }

    var newPaths = Object.keys(newlyHooked);
    if (newPaths.length > 0) {
        var summary = [];
        for (var n = 0; n < newPaths.length; n++) {
            summary.push(newPaths[n] + ' [' + newlyHooked[newPaths[n]].join(', ') + ']');
        }
        send({
            type: 'status',
            msg: 'Hooked native SSL exports (' + (trigger || 'scan') + '): ' + summary.join(' ; ')
        });
    }
    return count;
}

// ── Watch dlopen / android_dlopen_ext for late-loaded SSL libraries ──
// When Frida attaches via spawn-gating (process suspended), Conscrypt APEX
// (/apex/com.android.conscrypt/lib64/libssl.so), GMS Conscrypt, or Cronet
// may not be mapped yet. Hooking dlopen catches them the moment they load.
function installDlopenHooks() {
    if (_dlopenHooked) return;
    var dlSyms = ['android_dlopen_ext', 'dlopen'];
    var attached = 0;
    for (var s = 0; s < dlSyms.length; s++) {
        var symName = dlSyms[s];
        var matches = findAllNativeExports(symName);
        for (var i = 0; i < matches.length; i++) {
            var addrKey = matches[i].addr.toString();
            if (_hookedAddrs[addrKey]) continue;
            try {
                Interceptor.attach(matches[i].addr, {
                    onEnter: function (args) {
                        this._interesting = false;
                        this._libPath = null;
                        if (!args[0].isNull()) {
                            try {
                                var p = args[0].readCString();
                                if (p && /ssl|conscrypt|cronet|javacrypto|boring|curl/i.test(p)) {
                                    this._interesting = true;
                                    this._libPath = p;
                                }
                            } catch (e) {}
                        }
                    },
                    onLeave: function (retval) {
                        if (this._interesting && !retval.isNull()) {
                            try {
                                scanAndHookSslModules('dlopen:' + this._libPath);
                            } catch (e) {}
                        }
                    }
                });
                _hookedAddrs[addrKey] = symName;
                attached++;
            } catch (e) {}
        }
    }
    if (attached > 0) {
        _dlopenHooked = true;
        send({ type: 'status', msg: 'dlopen watcher active (' + attached + ' export(s)) — will hook late-loaded SSL libraries' });
    }
}

// ── Install native SSL hooks ──
function installNativeHooks() {
    installDlopenHooks();
    var hooked = scanAndHookSslModules('boot');

    if (!_hooksInstalled) {
        send({ type: 'status', msg: 'WARN: No SSL_write/SSL_read found at boot — waiting for dlopen / rescan' });
    } else {
        send({ type: 'status', msg: 'Native SSL hooks installed (' + hooked + ' export(s)) — capturing HTTP traffic (GC-safe!)' });
    }

    // Fallback rescans after resume() in case a library loaded via an internal
    // linker path or before the dlopen watcher attached.
    var delays = [2000, 5000, 15000, 30000];
    for (var i = 0; i < delays.length; i++) {
        (function (ms) {
            setTimeout(function () {
                scanAndHookSslModules('rescan_' + (ms / 1000) + 's');
                if (ms === 5000) {
                    var inv = getSslModuleInventory();
                    send({
                        type: 'status',
                        msg: 'SSL_MODULES (5s): hooked=' + JSON.stringify(inv.hooked) +
                             ' | unhooked=' + JSON.stringify(inv.unhooked)
                    });
                }
            }, ms);
        })(delays[i]);
    }
}

// ── Process a complete HTTP response ──
function processCompleteResponse(conn) {
    if (conn.bodyStart < 0) return;

    var body = conn.respRaw.substring(conn.bodyStart);

    // For chunked encoding, strip chunk framing
    if (conn.isChunked && !conn.isGzip) {
        body = dechunk(body);
    }

    // If gzip, try native decompression from raw bytes
    if (conn.isGzip) {
        try {
            if (conn.rawBodyChunks && conn.rawBodyChunks.length > 0) {
                body = nativeGunzipFromChunks(conn.rawBodyChunks, conn.bodyStart, conn.rawBytesTotal);
            } else {
                body = nativeGunzip(conn.respRaw, conn.bodyStart);
            }
        } catch (e) {
            // Can't decompress — check if body has readable tokens anyway
            // (sometimes Content-Encoding header is wrong)
            send({ type: 'hook_debug', msg: 'gzip_fail', url: conn.url, error: e.toString() });
            if (body.indexOf('access_token') === -1) return;
        }
    }

    if (!body || body.length === 0) return;

    var url = conn.url;
    var isOidc = url.indexOf('/oidc/') !== -1;
    var hasToken = body.indexOf('access_token') !== -1 || body.indexOf('id_token') !== -1;
    var isApi = isApiPath(conn.path);

    // Log all completed response URLs for diagnostics
    if (isOidc) {
        send({ type: 'hook_debug', msg: 'oidc_response_complete', url: url,
               status: conn.statusCode, bodyLen: body.length, isGzip: conn.isGzip });
    }

    // ── OIDC token response ──
    if (isOidc || hasToken) {
        // Extract JSON body
        var jsonStart = body.indexOf('{');
        if (jsonStart !== -1) {
            var jsonBody = body.substring(jsonStart);
            send({ type: 'token_response', url: url, method: conn.method,
                   requestBody: conn.reqBody, body: jsonBody });
            _tokenRespCount++;
        }
    }

    // ── API response ──
    if (isApi && !isOidc) {
        var apiJsonStart = body.indexOf('{');
        if (apiJsonStart === -1) apiJsonStart = body.indexOf('[');
        if (apiJsonStart !== -1) {
            var apiBody = body.substring(apiJsonStart);
            if (apiBody.length > 131072) apiBody = apiBody.substring(0, 131072);
            send({ type: 'api_response', url: url, method: conn.method, body: apiBody });
            _apiRespCount++;
        }
    }
}

// ── Strip HTTP chunked transfer encoding ──
function dechunk(raw) {
    var result = '';
    var pos = 0;
    while (pos < raw.length) {
        var nlPos = raw.indexOf('\r\n', pos);
        if (nlPos === -1) break;
        var sizeStr = raw.substring(pos, nlPos).trim();
        var chunkSize = parseInt(sizeStr, 16);
        if (isNaN(chunkSize) || chunkSize === 0) break;
        var chunkStart = nlPos + 2;
        if (chunkStart + chunkSize > raw.length) {
            result += raw.substring(chunkStart);
            break;
        }
        result += raw.substring(chunkStart, chunkStart + chunkSize);
        pos = chunkStart + chunkSize + 2; // skip chunk data + \r\n
    }
    return result || raw; // fallback to raw if dechunking fails
}

// ── Native gzip decompression via zlib ──
function nativeGunzip(fullResp, bodyStartOffset) {
    var inflateInit2Ptr = findNativeExport('inflateInit2_');
    var inflatePtr      = findNativeExport('inflate');
    var inflateEndPtr   = findNativeExport('inflateEnd');

    if (!inflateInit2Ptr || !inflatePtr || !inflateEndPtr) {
        throw new Error('zlib not found');
    }

    var inflateInit2 = new NativeFunction(inflateInit2Ptr, 'int', ['pointer', 'int', 'pointer', 'int']);
    var inflateF     = new NativeFunction(inflatePtr,      'int', ['pointer', 'int']);
    var inflateEnd   = new NativeFunction(inflateEndPtr,   'int', ['pointer']);

    // Extract raw body bytes
    var bodyStr = fullResp.substring(bodyStartOffset);
    var inLen = bodyStr.length;
    var inBuf = Memory.alloc(inLen);
    inBuf.writeUtf8String(bodyStr);

    // Output buffer (4x input)
    var outLen = inLen * 4;
    if (outLen < 16384) outLen = 16384;
    var outBuf = Memory.alloc(outLen);

    // z_stream struct (112 bytes on arm64)
    var stream = Memory.alloc(128);
    stream.writeByteArray(new Array(128).fill(0));

    // z_stream fields: next_in(ptr), avail_in(uint), total_in(ulong),
    //                  next_out(ptr), avail_out(uint), ...
    stream.writePointer(inBuf);                          // next_in
    stream.add(8).writeU32(inLen);                       // avail_in
    stream.add(16).writePointer(outBuf);                 // next_out (offset 16 on 64-bit)
    stream.add(24).writeU32(outLen);                     // avail_out

    // ZLIB version string
    var zlibVer = Memory.allocUtf8String('1.2.11');

    // inflateInit2_(stream, windowBits=15+16=31 for gzip, version, stream_size)
    var ret = inflateInit2(stream, 31, zlibVer, 128);
    if (ret !== 0) throw new Error('inflateInit2 failed: ' + ret);

    // inflate with Z_FINISH (4)
    ret = inflateF(stream, 4);

    // Read output regardless (Z_STREAM_END=1 is success, Z_OK=0 means partial)
    var bytesWritten = outLen - stream.add(24).readU32();
    inflateEnd(stream);

    if (bytesWritten > 0) {
        return outBuf.readUtf8String(bytesWritten);
    }
    throw new Error('inflate produced 0 bytes, ret=' + ret);
}

// ── Native gzip decompression from raw byte chunks (fixes UTF-8 corruption) ──
// The original nativeGunzip receives a string that was read via readUtf8String,
// which corrupts binary gzip bytes (replacing invalid UTF-8 with U+FFFD).
// This version works from the raw byte copies stored during SSL_read.
function nativeGunzipFromChunks(chunks, headerByteLen, totalRawBytes) {
    var inflateInit2Ptr = findNativeExport('inflateInit2_');
    var inflatePtr      = findNativeExport('inflate');
    var inflateEndPtr   = findNativeExport('inflateEnd');

    if (!inflateInit2Ptr || !inflatePtr || !inflateEndPtr) {
        throw new Error('zlib not found');
    }

    var inflateInit2 = new NativeFunction(inflateInit2Ptr, 'int', ['pointer', 'int', 'pointer', 'int']);
    var inflateF     = new NativeFunction(inflatePtr,      'int', ['pointer', 'int']);
    var inflateEnd   = new NativeFunction(inflateEndPtr,   'int', ['pointer']);

    // Concatenate raw body chunks into a single buffer, skipping header bytes
    // The first chunk(s) contain headers; we need to skip headerByteLen bytes total
    var bodyLen = totalRawBytes - headerByteLen;
    if (bodyLen <= 0) throw new Error('no body bytes');

    var inBuf = Memory.alloc(bodyLen);
    var written = 0;
    var skipped = 0;

    for (var i = 0; i < chunks.length; i++) {
        var chk = chunks[i];
        var chkStart = 0;

        // Skip header bytes from the first chunk(s)
        if (skipped < headerByteLen) {
            var toSkip = Math.min(chk.len, headerByteLen - skipped);
            skipped += toSkip;
            chkStart = toSkip;
        }

        var remaining = chk.len - chkStart;
        if (remaining > 0 && written < bodyLen) {
            var toCopy = Math.min(remaining, bodyLen - written);
            Memory.copy(inBuf.add(written), chk.ptr.add(chkStart), toCopy);
            written += toCopy;
        }
    }

    if (written === 0) throw new Error('no body bytes after skipping headers');

    // Output buffer (4x input size, min 16KB)
    var outLen = written * 4;
    if (outLen < 16384) outLen = 16384;
    if (outLen > 1048576) outLen = 1048576; // cap at 1MB
    var outBuf = Memory.alloc(outLen);

    // z_stream struct (112 bytes on arm64)
    var stream = Memory.alloc(128);
    stream.writeByteArray(new Array(128).fill(0));

    stream.writePointer(inBuf);
    stream.add(8).writeU32(written);
    stream.add(16).writePointer(outBuf);
    stream.add(24).writeU32(outLen);

    var zlibVer = Memory.allocUtf8String('1.2.11');
    var ret = inflateInit2(stream, 31, zlibVer, 128);
    if (ret !== 0) throw new Error('inflateInit2 failed: ' + ret);

    ret = inflateF(stream, 4); // Z_FINISH

    var bytesWritten = outLen - stream.add(24).readU32();
    inflateEnd(stream);

    if (bytesWritten > 0) {
        return outBuf.readUtf8String(bytesWritten);
    }
    throw new Error('inflate produced 0 bytes, ret=' + ret);
}


// ── Connection cleanup timer ──
// Remove stale connections every 30s to prevent memory leaks
setInterval(function () {
    var keys = Object.keys(conns);
    if (keys.length > 200) {
        // Too many tracked connections — clear old ones
        var sorted = keys.sort();
        for (var i = 0; i < sorted.length - 50; i++) {
            delete conns[sorted[i]];
        }
    }
}, 30000);

// ── Periodic diagnostics report (every 120s) ──
// Sends a delta of hook activity so the addon log shows whether hooks
// are firing even when no tokens are being captured.
_diagSnapshot = snapshotDiag();
setInterval(function () {
    var current = snapshotDiag();
    var delta = diagDelta(_diagSnapshot, current);
    _diagSnapshot = current;

    // Only send if there was any activity
    var totalActivity = delta.sslWriteCalls + delta.sslReadCalls +
                        delta.alpnPerSslCalls + delta.alpnCtxCalls;
    if (totalActivity > 0) {
        send({
            type: 'diag_stats',
            period_seconds: 120,
            delta: delta,
            cumulative: {
                auth: _authCount,
                tokenResp: _tokenRespCount,
                apiResp: _apiRespCount,
                trackedConns: Object.keys(conns).length,
                responsesCompleted: _diag.responsesCompleted,
                sslReadErrors: _diag.sslReadError,
            },
            alpn: {
                perSslForced: _alpnForced,
                perCtxForced: _alpnCtxForced,
            },
        });
    }
}, 120000);

// ── Boot ──
send({ type: 'status', msg: 'Agent v3.5 loaded — Multi-module Native SSL + dlopen + CTX ALPN hooks + header capture (GC-safe, no Java bridge)' });
installNativeHooks();

// ── RPC exports ──
// Native hooks are permanent and GC-safe; rehook() also rescans for any
// newly loaded SSL modules. Java bridge RPCs disabled in v3.3 — return stub errors.
var _JAVA_STUB_ERROR = JSON.stringify({ error: 'Java bridge disabled in agent v3.3 (Android 16 ART crash)' });

rpc.exports = {
    rehook: function () {
        var added = scanAndHookSslModules('rehook');
        return JSON.stringify({
            status: 'native_hooks_permanent',
            hooksInstalled: _hooksInstalled,
            newlyHooked: added,
            alpnForced: _alpnForced,
            alpnCtxForced: _alpnCtxForced,
            hookedModules: _hookedModules,
            sslModules: getSslModuleInventory(),
            stats: { auth: _authCount, tokenResp: _tokenRespCount, apiResp: _apiRespCount },
            diag: snapshotDiag(),
            uptimeSeconds: Math.floor((Date.now() - _diagStartTime) / 1000),
            trackedConns: Object.keys(conns).length,
        });
    },

    unhook: function () {
        return JSON.stringify({ status: 'native_hooks_permanent', msg: 'GC-safe — no unhook needed' });
    },

    hookStatus: function () {
        return JSON.stringify({
            hooked: _hooksInstalled,
            approach: 'native_ssl_v3.5_multi_module',
            alpnForced: _alpnForced,
            alpnCtxForced: _alpnCtxForced,
            hookedModules: _hookedModules,
            sslModules: getSslModuleInventory(),
            stats: { auth: _authCount, tokenResp: _tokenRespCount, apiResp: _apiRespCount },
            diag: snapshotDiag(),
            uptimeSeconds: Math.floor((Date.now() - _diagStartTime) / 1000),
        });
    },

    getStats: function () {
        return JSON.stringify({
            hooksInstalled: _hooksInstalled,
            approach: 'native_ssl_v3.5_multi_module',
            alpnForced: _alpnForced,
            alpnCtxForced: _alpnCtxForced,
            hookedModules: _hookedModules,
            sslModules: getSslModuleInventory(),
            stats: { auth: _authCount, tokenResp: _tokenRespCount, apiResp: _apiRespCount },
            diag: snapshotDiag(),
            uptimeSeconds: Math.floor((Date.now() - _diagStartTime) / 1000),
            trackedConns: Object.keys(conns).length,
        });
    },

    // ── Java bridge stubs (disabled in v3.3) ──
    listKeystoreAliases: function () { return _JAVA_STUB_ERROR; },
    readSharedPrefs: function (prefName) { return _JAVA_STUB_ERROR; },
    evalReactNative: function (jsCode) { return _JAVA_STUB_ERROR; },
    signWithKeystore: function (dataBase64, alias) { return _JAVA_STUB_ERROR; },
};
