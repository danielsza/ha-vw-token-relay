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

// ── VW Token Relay — Frida Agent v3.8 (Zero-Detach Multi-SSL + .data.rel.ro Conscrypt JNI) ──
//
// Changes from v3.7:
//   - Eliminate ALL live libart.so patching and ALL Interceptor.detach() calls:
//     1. Discover GMS Conscrypt's NativeCrypto methods by scanning
//        libconscrypt_*_jni.so's own .data.rel.ro JNINativeMethod table
//        (zero bytes of libart.so touched, no JNI_OnLoad/RegisterNatives hook,
//        also works on FRIDA_RUNNING reattach).
//     2. Soft-disable linker64!__loader_android_dlopen_ext (never call .detach(),
//        strictly match /\/linker(64)?$/i, skip if conscrypt_jni is already loaded).
//     3. Skip Chromium/Cronet/WebView modules in ALPN, SSL_write, and SSL_read
//        (no Cronet DCHECK, no HTTP/2 UTF-8 exception storm on Cortex-A53).
//     4. Use a single static _H11_ALPN_BUF allocated once at boot (no UAF in
//        onEnter-only ALPN hooks), single-pass module scan, ExceptionClear (17)
//        on NewByteArray OOM, and strict I,I / size guards on Conscrypt JNI hooks.
//
// Changes from v3.5:
//   - Intercept GMS dynamic Conscrypt (libconscrypt_gmscore_jni.so), which
//     statically links BoringSSL without exporting SSL_write/SSL_read.
//     Hooks JNI_OnLoad -> JNIEnv::RegisterNatives (pure C/JNI vtable pointers,
//     no frida-java-bridge, 100% GC-safe) to attach to NativeCrypto's
//     setApplicationProtocols, SSL_write/SSL_read, and ENGINE_SSL_write/read_*.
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
var _dlopenDone = false;
var _conscryptTableScanned = {}; // module.path -> true
var _conscryptJniHooked = {};    // methodName -> true

// Static HTTP/1.1 ALPN wire-format buffer (\x08http/1.1), allocated once at
// boot so onEnter-only ALPN hooks never risk V8 GC freeing the buffer while
// BoringSSL is still reading it.
var _H11_ALPN_BUF = Memory.alloc(9);
_H11_ALPN_BUF.writeByteArray([0x08, 0x68, 0x74, 0x74, 0x70, 0x2f, 0x31, 0x2e, 0x31]);

// Chromium / Cronet / WebView libraries: VW token traffic rides OkHttp
// (Conscrypt/BoringSSL), never Cronet/WebView. Skipping them avoids both
// Chromium's ALPN DCHECK abort and HTTP/2 UTF-8 decode exception storms.
var _SKIP_SSL_MOD_RE = /cronet|tethering|webview|monochrome|trichrome|chromium/i;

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
function forceHttp11Alpn(args) {
    try {
        if (!args[1] || args[1].isNull()) return false;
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
            // Replace with static http/1.1 only buffer: \x08http/1.1
            args[1] = _H11_ALPN_BUF;
            args[2] = ptr(9);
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
    var alpnModPath = mod.path || mod.name || '';
    if (_SKIP_SSL_MOD_RE.test(alpnModPath)) {
        _hookedAddrs[addrKey] = 'skipped:chromium';
        send({ type: 'status', msg: 'ALPN HTTP/1.1 downgrade skipped for Chromium/Cronet: ' + alpnModPath });
        return false;
    }
    try {
        Interceptor.attach(addr, {
            onEnter: function (args) {
                if (isCtx) {
                    _diag.alpnCtxCalls++;
                    if (forceHttp11Alpn(args)) {
                        _alpnCtxForced = true;
                        _diag.alpnCtxH2Stripped++;
                    }
                } else {
                    _diag.alpnPerSslCalls++;
                    if (forceHttp11Alpn(args)) {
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

// ── Shared HTTP/1.x request/response parsers (used by both BoringSSL and GMS Conscrypt hooks) ──
function handleSslWriteBuffer(key, bufPtr, num) {
    _diag.sslWriteCalls++;
    if (!bufPtr || bufPtr.isNull() || num < 16 || num > 65536) {
        _diag.sslWriteSkipped++;
        return;
    }
    try {
        var data = bufPtr.readUtf8String(num);
        if (!data) {
            _diag.sslWriteSkipped++;
            return;
        }

        // Quick check: is this an HTTP/1.x request line?
        var firstByte = data.charCodeAt(0);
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

function handleSslReadBuffer(key, bufPtr, bytesRead) {
    if (bytesRead <= 0) return;

    _diag.sslReadCalls++;
    var conn = conns[key];

    // If no tracked request for this connection, check for HTTP response start
    if (!conn) {
        try {
            // Peek at the first few bytes
            var peek = bufPtr.readUtf8String(Math.min(bytesRead, 20));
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
        var chunk = bufPtr.readUtf8String(bytesRead);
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
            Memory.copy(rawCopy, bufPtr, bytesRead);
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

function attachSslWriteHook(mod, addr) {
    var addrKey = addr.toString();
    if (_hookedAddrs[addrKey]) return false;
    var modPath = mod.path || mod.name || '';
    if (_SKIP_SSL_MOD_RE.test(modPath)) {
        _hookedAddrs[addrKey] = 'skipped:chromium';
        return false;
    }
    try {
        Interceptor.attach(addr, {
            onEnter: function (args) {
                handleSslWriteBuffer(args[0].toString(), args[1], args[2].toInt32());
            }
        });
        _hookedAddrs[addrKey] = 'SSL_write';
        recordHookedModule(modPath, 'SSL_write');
        return true;
    } catch (e) {
        send({ type: 'hook_error', error: 'Attach SSL_write in ' + modPath + ' failed: ' + e.toString() });
        return false;
    }
}

function attachSslReadHook(mod, addr) {
    var addrKey = addr.toString();
    if (_hookedAddrs[addrKey]) return false;
    var modPath = mod.path || mod.name || '';
    if (_SKIP_SSL_MOD_RE.test(modPath)) {
        _hookedAddrs[addrKey] = 'skipped:chromium';
        return false;
    }
    try {
        Interceptor.attach(addr, {
            onEnter: function (args) {
                this._ssl = args[0];
                this._buf = args[1];
            },
            onLeave: function (retval) {
                var bytesRead = retval.toInt32();
                if (bytesRead <= 0) return;
                handleSslReadBuffer(this._ssl.toString(), this._buf, bytesRead);
            }
        });
        _hookedAddrs[addrKey] = 'SSL_read';
        recordHookedModule(modPath, 'SSL_read');
        return true;
    } catch (e) {
        send({ type: 'hook_error', error: 'Attach SSL_read in ' + modPath + ' failed: ' + e.toString() });
        return false;
    }
}

// ── Pure-native JNI hooks for GMS Conscrypt (libconscrypt_gmscore_jni.so) ──
// Google Play Services' ProviderInstaller loads libconscrypt_gmscore_jni.so
// after startup and installs it as Security Provider #1. Its BoringSSL is
// statically linked with hidden symbols (no SSL_write/SSL_read exports).
// Instead of hooking libart.so!RegisterNatives (unsafe under live multi-
// threaded ARMv8.0-A / Android 15 W^X), we locate NativeCrypto's static
// JNINativeMethod[] table directly inside libconscrypt_*_jni.so's own
// .data.rel.ro section and attach to those functions directly. Zero bytes of
// libart.so are ever touched, zero Interceptor.detach() calls exist, and it
// works on both spawn-gating and FRIDA_RUNNING attaches.
var _jniFns = null;

function ensureJniHelpers(env) {
    if (_jniFns) return _jniFns;
    var vtable = env.readPointer();
    var pSize = Process.pointerSize;
    _jniFns = {
        ExceptionClear:     new NativeFunction(vtable.add(17 * pSize).readPointer(),  'void',    ['pointer']),
        GetArrayLength:     new NativeFunction(vtable.add(171 * pSize).readPointer(), 'int',     ['pointer', 'pointer']),
        NewByteArray:       new NativeFunction(vtable.add(176 * pSize).readPointer(), 'pointer', ['pointer', 'int']),
        GetByteArrayRegion: new NativeFunction(vtable.add(200 * pSize).readPointer(), 'void',    ['pointer', 'pointer', 'int', 'int', 'pointer']),
        SetByteArrayRegion: new NativeFunction(vtable.add(208 * pSize).readPointer(), 'void',    ['pointer', 'pointer', 'int', 'int', 'pointer']),
        ExceptionCheck:     new NativeFunction(vtable.add(228 * pSize).readPointer(), 'uint8',   ['pointer']),
    };
    return _jniFns;
}

function parseJniParams(sig) {
    var params = [];
    if (!sig || sig.charAt(0) !== '(') return params;
    var i = 1;
    while (i < sig.length && sig.charAt(i) !== ')') {
        var prefix = '';
        while (i < sig.length && sig.charAt(i) === '[') {
            prefix += '[';
            i++;
        }
        if (i >= sig.length) break;
        var ch = sig.charAt(i);
        if (ch === 'L') {
            var semi = sig.indexOf(';', i);
            if (semi === -1) break;
            params.push(prefix + 'L');
            i = semi + 1;
        } else {
            params.push(prefix + ch);
            i++;
        }
    }
    return params;
}

function attachConscryptJniMethod(mod, name, sig, fnPtr) {
    var addrKey = fnPtr.toString();
    if (_hookedAddrs[addrKey]) return false;
    var params = parseJniParams(sig);
    var modPath = mod.path || mod.name;

    // 1. ALPN: setApplicationProtocols / SSL_set_alpn_protos / SSL_CTX_set_alpn_protos
    if (name === 'setApplicationProtocols' || name === 'SSL_set_alpn_protos' || name === 'SSL_CTX_set_alpn_protos') {
        var protoParamIdx = params.indexOf('[B');
        if (protoParamIdx === -1) return false;
        var protoArgIdx = 2 + protoParamIdx;
        var isCtx = (name === 'SSL_CTX_set_alpn_protos');
        try {
            Interceptor.attach(fnPtr, {
                onEnter: function (args) {
                    if (isCtx) _diag.alpnCtxCalls++;
                    else _diag.alpnPerSslCalls++;
                    try {
                        var env = args[0];
                        if (!env || env.isNull()) return;
                        var jni = ensureJniHelpers(env);
                        if (jni.ExceptionCheck(env)) return;
                        var jarr = args[protoArgIdx];
                        if (!jarr || jarr.isNull()) return;
                        var len = jni.GetArrayLength(env, jarr);
                        if (len <= 0 || len > 256) return;
                        var tmp = Memory.alloc(len);
                        jni.GetByteArrayRegion(env, jarr, 0, len, tmp);
                        var arr = new Uint8Array(tmp.readByteArray(len));
                        var hasH2 = false;
                        for (var i = 0; i < arr.length - 2; i++) {
                            if (arr[i] === 0x02 && arr[i + 1] === 0x68 && arr[i + 2] === 0x32) {
                                hasH2 = true;
                                break;
                            }
                        }
                        if (hasH2) {
                            var newJarr = jni.NewByteArray(env, 9);
                            if (newJarr && !newJarr.isNull()) {
                                jni.SetByteArrayRegion(env, newJarr, 0, 9, _H11_ALPN_BUF);
                                args[protoArgIdx] = newJarr;
                                if (isCtx) {
                                    _alpnCtxForced = true;
                                    _diag.alpnCtxH2Stripped++;
                                } else {
                                    _alpnForced = true;
                                    _diag.alpnPerSslH2Stripped++;
                                }
                            } else if (jni.ExceptionCheck(env)) {
                                jni.ExceptionClear(env);
                            }
                        }
                    } catch (e) {
                        send({ type: 'hook_error', error: 'Conscrypt JNI ALPN error: ' + e.toString() });
                    }
                }
            });
            _hookedAddrs[addrKey] = 'jni:' + name;
            _conscryptJniHooked[name] = true;
            recordHookedModule(modPath, 'jni:' + name);
            return true;
        } catch (e) {
            send({ type: 'hook_error', error: 'Attach JNI ' + name + ' failed: ' + e.toString() });
            return false;
        }
    }

    // 2. Heap byte[] writes: SSL_write / ENGINE_SSL_write_heap
    if (name === 'SSL_write' || name === 'ENGINE_SSL_write_heap') {
        var bIdx = params.indexOf('[B');
        if (bIdx === -1 || bIdx + 2 >= params.length ||
            params[bIdx + 1] !== 'I' || params[bIdx + 2] !== 'I') return false;
        var bufArgIdx = 2 + bIdx;
        var offArgIdx = bufArgIdx + 1;
        var lenArgIdx = bufArgIdx + 2;
        try {
            Interceptor.attach(fnPtr, {
                onEnter: function (args) {
                    try {
                        var env = args[0];
                        if (!env || env.isNull()) return;
                        var jni = ensureJniHelpers(env);
                        if (jni.ExceptionCheck(env)) return;
                        var jarr = args[bufArgIdx];
                        var off = args[offArgIdx].toInt32();
                        var len = args[lenArgIdx].toInt32();
                        if (!jarr || jarr.isNull() || off < 0 || len <= 0 || len > 65536) return;
                        var arrLen = jni.GetArrayLength(env, jarr);
                        if (off + len > arrLen) return;
                        var tmp = Memory.alloc(len);
                        jni.GetByteArrayRegion(env, jarr, off, len, tmp);
                        handleSslWriteBuffer('gms:' + args[2].toString(), tmp, len);
                    } catch (e) {
                        _diag.sslWriteError++;
                    }
                }
            });
            _hookedAddrs[addrKey] = 'jni:' + name;
            _conscryptJniHooked[name] = true;
            recordHookedModule(modPath, 'jni:' + name);
            return true;
        } catch (e) {
            send({ type: 'hook_error', error: 'Attach JNI ' + name + ' failed: ' + e.toString() });
            return false;
        }
    }

    // 3. Direct ByteBuffer write: ENGINE_SSL_write_direct (ssl, [holder], addr, len, ...)
    if (name === 'ENGINE_SSL_write_direct') {
        var secondJ = params.indexOf('J', 1);
        if (secondJ === -1 || secondJ + 1 >= params.length ||
            params[secondJ + 1] !== 'I') return false;
        var addrArgIdx = 2 + secondJ;
        var dLenArgIdx = addrArgIdx + 1;
        try {
            Interceptor.attach(fnPtr, {
                onEnter: function (args) {
                    try {
                        var bufPtr = args[addrArgIdx];
                        var len = args[dLenArgIdx].toInt32();
                        if (!bufPtr || bufPtr.isNull() || len <= 0) return;
                        handleSslWriteBuffer('gms:' + args[2].toString(), bufPtr, len);
                    } catch (e) {
                        _diag.sslWriteError++;
                    }
                }
            });
            _hookedAddrs[addrKey] = 'jni:' + name;
            _conscryptJniHooked[name] = true;
            recordHookedModule(modPath, 'jni:' + name);
            return true;
        } catch (e) {
            send({ type: 'hook_error', error: 'Attach JNI ' + name + ' failed: ' + e.toString() });
            return false;
        }
    }

    // 4. Heap byte[] reads: SSL_read / ENGINE_SSL_read_heap
    if (name === 'SSL_read' || name === 'ENGINE_SSL_read_heap') {
        var rbIdx = params.indexOf('[B');
        if (rbIdx === -1 || rbIdx + 2 >= params.length ||
            params[rbIdx + 1] !== 'I' || params[rbIdx + 2] !== 'I') return false;
        var rBufArgIdx = 2 + rbIdx;
        var rOffArgIdx = rBufArgIdx + 1;
        try {
            Interceptor.attach(fnPtr, {
                onEnter: function (args) {
                    this._env = args[0];
                    this._sslKey = 'gms:' + args[2].toString();
                    this._jarr = args[rBufArgIdx];
                    this._off = args[rOffArgIdx].toInt32();
                },
                onLeave: function (retval) {
                    var bytesRead = retval.toInt32();
                    if (bytesRead <= 0 || bytesRead > 262144) return;
                    if (!this._env || this._env.isNull() || !this._jarr || this._jarr.isNull() || this._off < 0) return;
                    try {
                        var jni = ensureJniHelpers(this._env);
                        if (jni.ExceptionCheck(this._env)) return;
                        var arrLen = jni.GetArrayLength(this._env, this._jarr);
                        if (this._off + bytesRead > arrLen) return;
                        var tmp = Memory.alloc(bytesRead);
                        jni.GetByteArrayRegion(this._env, this._jarr, this._off, bytesRead, tmp);
                        handleSslReadBuffer(this._sslKey, tmp, bytesRead);
                    } catch (e) {
                        _diag.sslReadError++;
                    }
                }
            });
            _hookedAddrs[addrKey] = 'jni:' + name;
            _conscryptJniHooked[name] = true;
            recordHookedModule(modPath, 'jni:' + name);
            return true;
        } catch (e) {
            send({ type: 'hook_error', error: 'Attach JNI ' + name + ' failed: ' + e.toString() });
            return false;
        }
    }

    // 5. Direct ByteBuffer read: ENGINE_SSL_read_direct (ssl, [holder], addr, len, ...)
    if (name === 'ENGINE_SSL_read_direct') {
        var rSecondJ = params.indexOf('J', 1);
        if (rSecondJ === -1) return false;
        var rAddrArgIdx = 2 + rSecondJ;
        try {
            Interceptor.attach(fnPtr, {
                onEnter: function (args) {
                    this._sslKey = 'gms:' + args[2].toString();
                    this._bufPtr = args[rAddrArgIdx];
                },
                onLeave: function (retval) {
                    var bytesRead = retval.toInt32();
                    if (bytesRead <= 0 || bytesRead > 262144 || !this._bufPtr || this._bufPtr.isNull()) return;
                    handleSslReadBuffer(this._sslKey, this._bufPtr, bytesRead);
                }
            });
            _hookedAddrs[addrKey] = 'jni:' + name;
            _conscryptJniHooked[name] = true;
            recordHookedModule(modPath, 'jni:' + name);
            return true;
        } catch (e) {
            send({ type: 'hook_error', error: 'Attach JNI ' + name + ' failed: ' + e.toString() });
            return false;
        }
    }

    return false;
}

function strToNullTermHexPattern(s) {
    var hex = [];
    for (var i = 0; i < s.length; i++) {
        hex.push(('0' + s.charCodeAt(i).toString(16)).slice(-2));
    }
    hex.push('00');
    return hex.join(' ');
}

function ptrToHexPattern(ptrVal) {
    var pSize = Process.pointerSize;
    var buf = Memory.alloc(pSize);
    buf.writePointer(ptrVal);
    var bytes = new Uint8Array(buf.readByteArray(pSize));
    var hex = [];
    for (var i = 0; i < bytes.length; i++) {
        hex.push(('0' + bytes[i].toString(16)).slice(-2));
    }
    return hex.join(' ');
}

function stripPtrTag(p) {
    if (p && typeof p.strip === 'function') {
        try { return p.strip(); } catch (e) {}
    }
    return p;
}

// ── Discover NativeCrypto JNINativeMethod[] inside libconscrypt_*_jni.so ──
// Scans the module's own .data.rel.ro / .data ranges for the static
// JNINativeMethod table anchored on "setApplicationProtocols" / "SSL_write".
// Touches ZERO bytes of libart.so and performs ZERO Interceptor.detach() calls.
function hookConscryptFromNativeTable(mod) {
    var modPath = mod.path || mod.name || '';
    if (!/conscrypt.*jni/i.test(modPath)) return 0;
    if (_conscryptTableScanned[modPath]) return 0;
    _conscryptTableScanned[modPath] = true;

    try {
        var pSize = Process.pointerSize;
        var entrySize = 3 * pSize;

        var allReadable = mod.enumerateRanges('r--');
        var dataRanges = [];
        var execRanges = [];
        for (var i = 0; i < allReadable.length; i++) {
            var rng = allReadable[i];
            if (rng.protection.indexOf('x') !== -1) {
                execRanges.push(rng);
            } else {
                dataRanges.push(rng);
            }
        }
        if (dataRanges.length === 0 || execRanges.length === 0) return 0;

        // Check actual readable ranges (not raw mod.base..mod.size) so Android 15
        // PROT_NONE (---p) ELF PT_LOAD alignment guard pages are never touched.
        function findReadableRange(p) {
            if (!p || p.isNull()) return null;
            var sp = stripPtrTag(p);
            for (var r = 0; r < allReadable.length; r++) {
                var rr = allReadable[r];
                if (sp.compare(rr.base) >= 0 && sp.compare(rr.base.add(rr.size)) < 0) {
                    return rr;
                }
            }
            return null;
        }

        function readBoundedCString(p, maxLen) {
            var rr = findReadableRange(p);
            if (!rr) return null;
            var sp = stripPtrTag(p);
            var avail = rr.base.add(rr.size).sub(sp).toInt32();
            if (avail <= 0) return null;
            var toRead = Math.min(maxLen || 256, avail);
            var bytes = sp.readByteArray(toRead);
            if (!bytes) return null;
            var arr = new Uint8Array(bytes);
            var nul = -1;
            for (var k = 0; k < arr.length; k++) {
                if (arr[k] === 0) {
                    nul = k;
                    break;
                }
            }
            if (nul <= 0) return null;
            return sp.readUtf8String(nul);
        }

        function inExec(p) {
            if (!p || p.isNull()) return false;
            var sp = stripPtrTag(p);
            for (var e = 0; e < execRanges.length; e++) {
                var er = execRanges[e];
                if (sp.compare(er.base) >= 0 && sp.compare(er.base.add(er.size)) < 0) {
                    return true;
                }
            }
            return false;
        }

        // Step 1 & 2: try each anchor string until we find a valid JNINativeMethod
        // { namePtr, sigPtr, fnPtr } entry in .data.rel.ro / .data.
        var anchors = ['setApplicationProtocols', 'ENGINE_SSL_write_direct', 'SSL_write'];
        var foundRange = null;
        var foundEntry = null;
        for (var a = 0; a < anchors.length && !foundEntry; a++) {
            var pat = strToNullTermHexPattern(anchors[a]);
            var anchorAddrs = [];
            var searchLists = [dataRanges, execRanges];
            for (var sl = 0; sl < searchLists.length && anchorAddrs.length === 0; sl++) {
                var list = searchLists[sl];
                for (var r = 0; r < list.length; r++) {
                    var rng2 = list[r];
                    var hits = [];
                    try { hits = Memory.scanSync(rng2.base, rng2.size, pat); } catch (e) {}
                    for (var h = 0; h < hits.length; h++) {
                        var addr = hits[h].address;
                        // Ensure exact match (preceded by NUL byte unless at range start)
                        if (addr.compare(rng2.base) > 0) {
                            try {
                                if (addr.sub(1).readU8() !== 0) continue;
                            } catch (e) { continue; }
                        }
                        anchorAddrs.push(addr);
                    }
                }
            }

            for (var ai = 0; ai < anchorAddrs.length && !foundEntry; ai++) {
                var anchorPtr = anchorAddrs[ai];
                var ptrPat = ptrToHexPattern(anchorPtr);
                for (var dr = 0; dr < dataRanges.length && !foundEntry; dr++) {
                    var dRng = dataRanges[dr];
                    var dEnd = dRng.base.add(dRng.size);
                    var ptrHits = [];
                    try { ptrHits = Memory.scanSync(dRng.base, dRng.size, ptrPat); } catch (e) {}
                    for (var ph = 0; ph < ptrHits.length; ph++) {
                        var cand = ptrHits[ph].address;
                        if (!cand.and(pSize - 1).equals(0)) continue;
                        if (cand.add(entrySize).compare(dEnd) > 0) continue;
                        try {
                            var sigPtr = cand.add(pSize).readPointer();
                            var fnPtr = cand.add(2 * pSize).readPointer();
                            if (inExec(fnPtr)) {
                                var candSig = readBoundedCString(sigPtr, 256);
                                if (candSig && candSig.charAt(0) === '(' && candSig.indexOf(')') !== -1) {
                                    foundRange = dRng;
                                    foundEntry = cand;
                                    break;
                                }
                            }
                        } catch (e) {}
                    }
                }
            }
        }

        if (!foundEntry) {
            send({ type: 'status', msg: 'INFO: Conscrypt JNINativeMethod table not found in .data.rel.ro of ' + modPath });
            return 0;
        }

        // Step 3: walk backward and forward across the contiguous JNINativeMethod[] array
        var rStart = foundRange.base;
        var rEnd = foundRange.base.add(foundRange.size);

        function readEntry(addr) {
            if (addr.compare(rStart) < 0 || addr.add(entrySize).compare(rEnd) > 0) return null;
            try {
                var namePtr = addr.readPointer();
                var sigPtr = addr.add(pSize).readPointer();
                var fnPtr = addr.add(2 * pSize).readPointer();
                if (!inExec(fnPtr)) return null;
                var mName = readBoundedCString(namePtr, 128);
                var mSig = readBoundedCString(sigPtr, 256);
                if (!mName || !mSig || mSig.charAt(0) !== '(' || mSig.indexOf(')') === -1) return null;
                return { name: mName, sig: mSig, fnPtr: stripPtrTag(fnPtr) };
            } catch (e) {
                return null;
            }
        }

        var tableStart = foundEntry;
        for (var back = 0; back < 500; back++) {
            var prev = tableStart.sub(entrySize);
            if (!readEntry(prev)) break;
            tableStart = prev;
        }

        var hookedHere = [];
        var cur = tableStart;
        var entries = [];
        for (var fwd = 0; fwd < 1000; fwd++) {
            var ent = readEntry(cur);
            if (!ent) break;
            entries.push(ent);
            cur = cur.add(entrySize);
        }

        // Batch all NativeCrypto attaches into a single W^X transaction
        if (entries.length > 0) {
            var hasTx = typeof Interceptor.beginTransaction === 'function';
            if (hasTx) Interceptor.beginTransaction();
            try {
                for (var ei = 0; ei < entries.length; ei++) {
                    if (attachConscryptJniMethod(mod, entries[ei].name, entries[ei].sig, entries[ei].fnPtr)) {
                        hookedHere.push(entries[ei].name);
                    }
                }
            } finally {
                if (hasTx) Interceptor.endTransaction();
            }
        }

        if (hookedHere.length > 0) {
            _hooksInstalled = true;
            _dlopenDone = true;
            send({
                type: 'status',
                msg: 'Hooked Conscrypt JNI methods via .data.rel.ro in ' + modPath + ': [' + hookedHere.join(', ') + ']'
            });
        }
        return hookedHere.length;
    } catch (e) {
        send({ type: 'hook_error', error: 'Conscrypt .data.rel.ro scan failed for ' + modPath + ': ' + e.toString() });
        return 0;
    }
}

// ── Single-pass scan of ALL loaded modules for BoringSSL + Conscrypt JNI ──
function scanAndHookSslModules(trigger) {
    var newlyHooked = {};
    var count = 0;
    var sawWrite = false;
    var sawRead = false;

    function addNew(mod, sym) {
        var p = mod.path || mod.name;
        if (!newlyHooked[p]) newlyHooked[p] = [];
        newlyHooked[p].push(sym);
        count++;
    }

    var mods = Process.enumerateModules();
    for (var i = 0; i < mods.length; i++) {
        var mod = mods[i];
        var modPath = mod.path || mod.name || '';

        // GMS / bundled Conscrypt JNI: scan .data.rel.ro JNINativeMethod[] table
        if (/conscrypt.*jni/i.test(modPath)) {
            count += hookConscryptFromNativeTable(mod);
            continue;
        }

        if (_SKIP_SSL_MOD_RE.test(modPath)) {
            continue;
        }

        try {
            var alpnSsl = mod.findExportByName('SSL_set_alpn_protos');
            if (alpnSsl && attachAlpnHook(mod, alpnSsl, false)) {
                addNew(mod, 'SSL_set_alpn_protos');
            }
            var alpnCtx = mod.findExportByName('SSL_CTX_set_alpn_protos');
            if (alpnCtx && attachAlpnHook(mod, alpnCtx, true)) {
                addNew(mod, 'SSL_CTX_set_alpn_protos');
            }
            var sslWrite = mod.findExportByName('SSL_write');
            if (sslWrite) {
                sawWrite = true;
                if (attachSslWriteHook(mod, sslWrite)) {
                    addNew(mod, 'SSL_write');
                }
            }
            var sslRead = mod.findExportByName('SSL_read');
            if (sslRead) {
                sawRead = true;
                if (attachSslReadHook(mod, sslRead)) {
                    addNew(mod, 'SSL_read');
                }
            }
        } catch (e) {}
    }

    if (sawWrite && sawRead) {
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

// ── Watch linker64's __loader_android_dlopen_ext for GMS Conscrypt JNI ──
// Never hook libdl.so's dlopen/android_dlopen_ext stubs (which read x30 via
// __builtin_return_address(0) for linker namespaces) and never call .detach()
// on linker64 while multi-threaded. Instead patch strictly /linker(64)?$ once
// at boot (only if conscrypt_jni isn't already loaded) and soft-disable via
// _dlopenDone = true once conscrypt_jni loads or after 30s.
function installDlopenHooks() {
    if (_dlopenHooked || _dlopenDone) return;
    // Never live-patch linker64 on an already-running multi-threaded process
    // (e.g. FRIDA_RUNNING reattach where RenderThread / mqt_js already exist).
    // Boot + timed rescans + rehook() already discover loaded libraries via
    // .data.rel.ro scanning without touching linker64.
    try {
        var threads = Process.enumerateThreads();
        for (var ti = 0; ti < threads.length; ti++) {
            if (/RenderThread|mqt_js/i.test(threads[ti].name || '')) {
                _dlopenDone = true;
                send({ type: 'status', msg: 'INFO: Running process detected (' + threads[ti].name + ') — skipping linker64 hook' });
                return;
            }
        }
    } catch (e) {}
    var matches = findAllNativeExports('__loader_android_dlopen_ext');
    var target = null;
    for (var i = 0; i < matches.length; i++) {
        var mp = (matches[i].module.path || matches[i].module.name || '').toLowerCase();
        if (/\/linker(64)?$/.test(mp) || mp === 'linker64' || mp === 'linker') {
            target = matches[i];
            break;
        }
    }
    if (!target) {
        send({ type: 'status', msg: 'INFO: linker64!__loader_android_dlopen_ext not found — relying on timed scans' });
        return;
    }
    var addrKey = target.addr.toString();
    if (_hookedAddrs[addrKey]) return;
    try {
        Interceptor.attach(target.addr, {
            onEnter: function (args) {
                this._isConscryptJni = false;
                if (_dlopenDone || !args[0] || args[0].isNull()) return;
                try {
                    var p = args[0].readCString();
                    if (p && /conscrypt.*jni/i.test(p)) {
                        this._isConscryptJni = true;
                        this._libPath = p;
                    }
                } catch (e) {}
            },
            onLeave: function (retval) {
                if (this._isConscryptJni && retval && !retval.isNull()) {
                    _dlopenDone = true;
                    try {
                        var mods = Process.enumerateModules();
                        for (var m = 0; m < mods.length; m++) {
                            var mp2 = mods[m].path || mods[m].name || '';
                            if (/conscrypt.*jni/i.test(mp2)) {
                                hookConscryptFromNativeTable(mods[m]);
                            }
                        }
                    } catch (e) {}
                }
            }
        });
        _hookedAddrs[addrKey] = '__loader_android_dlopen_ext';
        _dlopenHooked = true;
        send({
            type: 'status',
            msg: 'linker64 watcher active on ' + (target.module.path || target.module.name) + '!__loader_android_dlopen_ext (soft-disable, conscrypt_jni only)'
        });
    } catch (e) {
        send({ type: 'hook_error', error: 'Attach __loader_android_dlopen_ext failed: ' + e.toString() });
    }
}

// ── Install native SSL hooks ──
function installNativeHooks() {
    // Cache zlib pointers once at boot so nativeGunzip never calls
    // Process.enumerateModules() (g_dl_mutex) on active SSL threads.
    ensureZlibFns();

    // Scan already-loaded modules first; if conscrypt_jni is already loaded
    // (e.g. FRIDA_RUNNING attach), _dlopenDone is set and linker64 is never touched.
    var hooked = scanAndHookSslModules('boot');
    installDlopenHooks();

    if (!_hooksInstalled) {
        send({ type: 'status', msg: 'WARN: No SSL_write/SSL_read found at boot — waiting for conscrypt_jni / rescan' });
    } else {
        send({ type: 'status', msg: 'Native SSL hooks installed (' + hooked + ' export(s)) — capturing HTTP traffic (GC-safe!)' });
    }

    // Fallback rescans after resume() in case a library loaded via an internal
    // linker path. Skip redundant scans once hooks and conscrypt_jni are settled.
    var delays = [2000, 5000, 15000, 30000];
    for (var i = 0; i < delays.length; i++) {
        (function (ms) {
            setTimeout(function () {
                if (!_hooksInstalled || !_dlopenDone) {
                    scanAndHookSslModules('rescan_' + (ms / 1000) + 's');
                }
                if (ms === 5000) {
                    var inv = getSslModuleInventory();
                    send({
                        type: 'status',
                        msg: 'SSL_MODULES (5s): hooked=' + JSON.stringify(inv.hooked) +
                             ' | unhooked=' + JSON.stringify(inv.unhooked)
                    });
                }
                if (ms === 30000 && !_dlopenDone) {
                    _dlopenDone = true;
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

// ── Cached zlib functions (resolved once at boot, avoids g_dl_mutex on SSL threads) ──
var _zlibFns = null;

function ensureZlibFns() {
    if (_zlibFns) return _zlibFns;
    var inflateInit2Ptr = findNativeExport('inflateInit2_');
    var inflatePtr      = findNativeExport('inflate');
    var inflateEndPtr   = findNativeExport('inflateEnd');
    if (!inflateInit2Ptr || !inflatePtr || !inflateEndPtr) return null;
    _zlibFns = {
        inflateInit2: new NativeFunction(inflateInit2Ptr, 'int', ['pointer', 'int', 'pointer', 'int']),
        inflateF:     new NativeFunction(inflatePtr,      'int', ['pointer', 'int']),
        inflateEnd:   new NativeFunction(inflateEndPtr,   'int', ['pointer']),
    };
    return _zlibFns;
}

// ── Native gzip decompression via zlib ──
function nativeGunzip(fullResp, bodyStartOffset) {
    var z = ensureZlibFns();
    if (!z) {
        throw new Error('zlib not found');
    }

    var inflateInit2 = z.inflateInit2;
    var inflateF     = z.inflateF;
    var inflateEnd   = z.inflateEnd;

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
    var z = ensureZlibFns();
    if (!z) {
        throw new Error('zlib not found');
    }

    var inflateInit2 = z.inflateInit2;
    var inflateF     = z.inflateF;
    var inflateEnd   = z.inflateEnd;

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
send({ type: 'status', msg: 'Agent v3.8 loaded — Zero-detach Multi-SSL + .data.rel.ro GMS Conscrypt JNI + linker64 watcher (GC-safe, no Java bridge)' });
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
            approach: 'native_ssl_v3.8_rodata_conscrypt',
            alpnForced: _alpnForced,
            alpnCtxForced: _alpnCtxForced,
            hookedModules: _hookedModules,
            conscryptJniHooked: _conscryptJniHooked,
            sslModules: getSslModuleInventory(),
            stats: { auth: _authCount, tokenResp: _tokenRespCount, apiResp: _apiRespCount },
            diag: snapshotDiag(),
            uptimeSeconds: Math.floor((Date.now() - _diagStartTime) / 1000),
        });
    },

    getStats: function () {
        return JSON.stringify({
            hooksInstalled: _hooksInstalled,
            approach: 'native_ssl_v3.8_rodata_conscrypt',
            alpnForced: _alpnForced,
            alpnCtxForced: _alpnCtxForced,
            hookedModules: _hookedModules,
            conscryptJniHooked: _conscryptJniHooked,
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
