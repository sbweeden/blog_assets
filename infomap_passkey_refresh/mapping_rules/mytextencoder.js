// mytextencoder.js

/**
 * Minimal UTF-8 TextEncoder / TextDecoder and atob / btoa polyfill for engines that lack them (e.g. the Rhino JS
 * engine used by IBM Verify Identity Access mapping rules).
 *
 * Written in plain ES5 (no class, let/const, arrow functions) so that it loads on older Rhino versions.
 *
 * Only defines each global (TextEncoder, TextDecoder, atob, btoa) when it does not already exist, so it is harmless
 * in browsers and Node. Import it before myencodingutils.js, e.g.:
 *
 *     importMappingRule("MyTextEncoder");
 *     importMappingRule("MyEncodingUtils");
 *
 * Supported API (UTF-8 only):
 *  - new TextEncoder().encode(string)              -> Uint8Array. Lone surrogates become U+FFFD.
 *  - new TextDecoder(label, {fatal, ignoreBOM}).decode(input)
 *        input: Uint8Array / other typed array / DataView / ArrayBuffer / array of byte values.
 *        Malformed input becomes U+FFFD, or throws TypeError when `fatal` is true. A leading BOM is removed
 *        unless `ignoreBOM` is true. The `stream` option is not supported.
 *
 *  - btoa(binaryString) -> base64 (throws InvalidCharacterError for char codes > 255)
 *  - atob(base64)       -> binary string (ignores ASCII whitespace, padding optional, throws InvalidCharacterError
 *                          on invalid input)
 *
 * Also works as a Node module (`require('./mytextencoder.js')` returns { TextEncoder, TextDecoder, atob, btoa }).
 */
(function () {
    // Sloppy-mode function, so `this` is the global object even where globalThis is not defined.
    var root = (function () { return this; })() ||
        (typeof globalThis !== 'undefined' ? globalThis : undefined);

    // String.fromCharCode.apply chunk size
    var CHUNK = 0x2000;

    function codeUnitsToString(units) {
        var parts = [];
        for (var i = 0; i < units.length; i += CHUNK) {
            parts.push(String.fromCharCode.apply(null, units.slice(i, i + CHUNK)));
        }
        return parts.join('');
    }

    function isUtf8Label(label) {
        var l = String(label).replace(/^[\s]+|[\s]+$/g, '').toLowerCase();
        return l === 'utf-8' || l === 'utf8' || l === 'unicode-1-1-utf-8';
    }

    // ------------------------------------------------------------------ TextEncoder

    function TextEncoder() {
        if (!(this instanceof TextEncoder)) {
            throw new TypeError("Failed to construct 'TextEncoder': Please use the 'new' operator");
        }
    }

    TextEncoder.prototype.encoding = 'utf-8';

    TextEncoder.prototype.encode = function (input) {
        var s = input === undefined ? '' : String(input);
        var bytes = [];
        for (var i = 0; i < s.length; i++) {
            var c = s.charCodeAt(i);
            if (c >= 0xD800 && c <= 0xDBFF) {
                var d = i + 1 < s.length ? s.charCodeAt(i + 1) : 0;
                if (d >= 0xDC00 && d <= 0xDFFF) {
                    c = 0x10000 + ((c - 0xD800) << 10) + (d - 0xDC00);
                    i++;
                } else {
                    c = 0xFFFD; // lone high surrogate
                }
            } else if (c >= 0xDC00 && c <= 0xDFFF) {
                c = 0xFFFD; // lone low surrogate
            }

            if (c < 0x80) {
                bytes.push(c);
            } else if (c < 0x800) {
                bytes.push(0xC0 | (c >> 6), 0x80 | (c & 0x3F));
            } else if (c < 0x10000) {
                bytes.push(0xE0 | (c >> 12), 0x80 | ((c >> 6) & 0x3F), 0x80 | (c & 0x3F));
            } else {
                bytes.push(0xF0 | (c >> 18), 0x80 | ((c >> 12) & 0x3F), 0x80 | ((c >> 6) & 0x3F),
                    0x80 | (c & 0x3F));
            }
        }
        var u8 = new Uint8Array(bytes.length);
        for (var j = 0; j < bytes.length; j++) {
            u8[j] = bytes[j];
        }
        return u8;
    };

    // ------------------------------------------------------------------ TextDecoder

    function TextDecoder(label, options) {
        if (!(this instanceof TextDecoder)) {
            throw new TypeError("Failed to construct 'TextDecoder': Please use the 'new' operator");
        }
        if (label !== undefined && !isUtf8Label(label)) {
            throw new RangeError("The encoding label provided ('" + label + "') is invalid or unsupported.");
        }
        this.encoding = 'utf-8';
        this.fatal = !!(options && options.fatal);
        this.ignoreBOM = !!(options && options.ignoreBOM);
    }

    function toUint8Array(input) {
        if (input instanceof Uint8Array) {
            return input;
        }
        if (typeof ArrayBuffer !== 'undefined' && input instanceof ArrayBuffer) {
            return new Uint8Array(input);
        }
        if (input !== null && typeof input === 'object') {
            if (input.buffer instanceof ArrayBuffer && typeof input.byteLength === 'number') {
                // other typed array or DataView: view as raw bytes
                return new Uint8Array(input.buffer, input.byteOffset || 0, input.byteLength);
            }
            if (typeof input.length === 'number') {
                var u8 = new Uint8Array(input.length);
                for (var i = 0; i < input.length; i++) {
                    u8[i] = input[i];
                }
                return u8;
            }
        }
        throw new TypeError("Failed to execute 'decode' on 'TextDecoder': The provided value is not of type "
            + "'(ArrayBuffer or ArrayBufferView)'");
    }

    // Decoder follows the WHATWG Encoding Standard UTF-8 decoder state machine.
    TextDecoder.prototype.decode = function (input) {
        var u8 = input === undefined ? new Uint8Array(0) : toUint8Array(input);
        var n = u8.length;
        var fatal = this.fatal;
        var units = [];
        var i = 0;

        if (!this.ignoreBOM && n >= 3 && u8[0] === 0xEF && u8[1] === 0xBB && u8[2] === 0xBF) {
            i = 3;
        }

        var cp = 0, needed = 0, seen = 0, lower = 0x80, upper = 0xBF;

        function error() {
            if (fatal) {
                throw new TypeError('The encoded data was not valid for encoding utf-8');
            }
            units.push(0xFFFD);
        }

        while (i < n) {
            var b = u8[i];
            if (needed === 0) {
                if (b <= 0x7F) {
                    units.push(b);
                } else if (b >= 0xC2 && b <= 0xDF) {
                    needed = 1;
                    cp = b & 0x1F;
                } else if (b >= 0xE0 && b <= 0xEF) {
                    if (b === 0xE0) { lower = 0xA0; }
                    if (b === 0xED) { upper = 0x9F; }
                    needed = 2;
                    cp = b & 0x0F;
                } else if (b >= 0xF0 && b <= 0xF4) {
                    if (b === 0xF0) { lower = 0x90; }
                    if (b === 0xF4) { upper = 0x8F; }
                    needed = 3;
                    cp = b & 0x07;
                } else {
                    error();
                }
                i++;
            } else if (b < lower || b > upper) {
                // invalid continuation byte: emit an error, then reprocess this byte as a lead byte
                cp = needed = seen = 0;
                lower = 0x80;
                upper = 0xBF;
                error();
            } else {
                lower = 0x80;
                upper = 0xBF;
                cp = (cp << 6) | (b & 0x3F);
                seen++;
                i++;
                if (seen === needed) {
                    if (cp > 0xFFFF) {
                        cp -= 0x10000;
                        units.push(0xD800 + (cp >> 10), 0xDC00 + (cp & 0x3FF));
                    } else {
                        units.push(cp);
                    }
                    cp = needed = seen = 0;
                }
            }
        }
        if (needed !== 0) {
            error(); // truncated sequence at end of input
        }
        return codeUnitsToString(units);
    };

    // ------------------------------------------------------------------ btoa / atob

    var B64 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';

    function invalidCharacter(msg) {
        var e = new Error(msg);
        e.name = 'InvalidCharacterError';
        return e;
    }

    /** Binary string (each char code 0-255) -> base64 with padding. */
    function btoa(input) {
        var s = String(input);
        var out = [];
        for (var i = 0; i < s.length; i += 3) {
            var a = s.charCodeAt(i);
            var hasB = i + 1 < s.length;
            var hasC = i + 2 < s.length;
            var b = hasB ? s.charCodeAt(i + 1) : 0;
            var c = hasC ? s.charCodeAt(i + 2) : 0;
            if (a > 255 || b > 255 || c > 255) {
                throw invalidCharacter("Failed to execute 'btoa': The string to be encoded contains characters "
                    + "outside of the Latin1 range.");
            }
            var n = (a << 16) | (b << 8) | c;
            out.push(B64.charAt((n >> 18) & 63), B64.charAt((n >> 12) & 63),
                hasB ? B64.charAt((n >> 6) & 63) : '=', hasC ? B64.charAt(n & 63) : '=');
        }
        return out.join('');
    }

    /** base64 -> binary string. ASCII whitespace is ignored; padding is optional. */
    function atob(input) {
        var s = String(input).replace(/[\t\n\f\r ]+/g, '');
        if (s.length % 4 === 0) {
            s = s.replace(/==?$/, '');
        }
        if (s.length % 4 === 1 || /[^A-Za-z0-9+\/]/.test(s)) {
            throw invalidCharacter("Failed to execute 'atob': The string to be decoded is not correctly encoded.");
        }
        var out = [];
        var bits = 0, nbits = 0;
        for (var i = 0; i < s.length; i++) {
            bits = (bits << 6) | B64.indexOf(s.charAt(i));
            nbits += 6;
            if (nbits >= 8) {
                nbits -= 8;
                out.push(String.fromCharCode((bits >> nbits) & 255));
                bits &= (1 << nbits) - 1;
            }
        }
        return out.join('');
    }

    // ------------------------------------------------------------------ exports

    if (typeof module === 'object' && module && module.exports) {
        module.exports = { TextEncoder: TextEncoder, TextDecoder: TextDecoder, atob: atob, btoa: btoa };
    }
    if (root) {
        if (typeof root.atob === 'undefined') {
            root.atob = atob;
        }
        if (typeof root.btoa === 'undefined') {
            root.btoa = btoa;
        }
        if (typeof root.TextEncoder === 'undefined') {
            root.TextEncoder = TextEncoder;
        }
        if (typeof root.TextDecoder === 'undefined') {
            root.TextDecoder = TextDecoder;
        }
    }
})();
