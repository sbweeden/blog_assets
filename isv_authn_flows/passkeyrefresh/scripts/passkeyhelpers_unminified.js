// myencodingutil.js

/**
 * Encoding / conversion utilities (base64, base64url, hex, UTF-8, PEM, byte arrays).
 *
 * Built only on standard primitives (atob/btoa, TextEncoder/TextDecoder, typed arrays); no Buffer, no window,
 * no third-party code.
 *
 * Works as a browser global (`myencodingutil`) and as a Node module (`require('./myencodingutil.js')`).
 *
 * Conventions
 *  - "bytes" outputs are plain JS Arrays of integers 0-255, because
 *    existing callers use .concat(), new Uint8Array(arr), JSON.stringify, etc.
 *  - "bytes" inputs may be a plain Array / array-like of integers, a Uint8Array (or any typed array /
 *    DataView, viewed as raw bytes) or an ArrayBuffer. Values are taken modulo 256.
 *  - hex output is lower-case; hex input may be upper or lower case.
 *  - Non-string input where a string is required throws TypeError.
 *
 * Input tolerance:
 *  - base64 decoders skip every character outside the alphabet (whitespace, newlines, ...), stop at the
 *    first '=', and accept missing padding.
 *  - base64url decoders additionally accept the standard alphabet ('+', '/') and padding.
 *  - hex decoders ignore whitespace, accept upper/lower case, left-pad an odd-length string with '0'.
 */
(function (root, factory) {
    if (typeof module === 'object' && module.exports) {
        module.exports = factory();
    } else {
        root.myencodingutil = factory();
    }
})(typeof globalThis !== 'undefined' ? globalThis : this, function () {
    'use strict';

    // Chunk size used with String.fromCharCode.apply; must be a multiple of 3 so that base64 of
    // consecutive chunks can simply be concatenated.
    var CHUNK = 0x3000;

    var HEX_CHARS = '0123456789abcdef';
    var HEX_TABLE = [];
    (function () {
        for (var i = 0; i < 256; i++) {
            HEX_TABLE.push(HEX_CHARS.charAt(i >> 4) + HEX_CHARS.charAt(i & 15));
        }
    })();

    var textEncoder = new TextEncoder();
    var textDecoder = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true });

    function requireString(s, name) {
        if (typeof s !== 'string') {
            throw new TypeError(name + ': expected a string');
        }
        return s;
    }

    /**
     * Normalises any supported "bytes" input to a Uint8Array (may share memory with the input).
     */
    function toUint8Array(b) {
        if (b instanceof Uint8Array) {
            return b;
        }
        if (b instanceof ArrayBuffer) {
            return new Uint8Array(b);
        }
        if (ArrayBuffer.isView(b)) {
            return new Uint8Array(b.buffer, b.byteOffset, b.byteLength);
        }
        if (b != null && typeof b === 'object' && typeof b.length === 'number') {
            return Uint8Array.from(b);
        }
        throw new TypeError('expected a byte array, Uint8Array or ArrayBuffer');
    }

    function u8ToBinaryString(u8) {
        var parts = [];
        for (var i = 0; i < u8.length; i += CHUNK) {
            parts.push(String.fromCharCode.apply(null, u8.subarray(i, i + CHUNK)));
        }
        return parts.join('');
    }

    function binaryStringToU8(bin) {
        var u8 = new Uint8Array(bin.length);
        for (var i = 0; i < bin.length; i++) {
            u8[i] = bin.charCodeAt(i);
        }
        return u8;
    }

    function u8ToB64(u8) {
        var parts = [];
        for (var i = 0; i < u8.length; i += CHUNK) {
            parts.push(btoa(String.fromCharCode.apply(null, u8.subarray(i, i + CHUNK))));
        }
        return parts.join('');
    }

    /**
     * Decodes base64 text, tolerant of sloppy input: characters outside the alphabet are
     * skipped, decoding stops at the first '=', padding is optional. A single trailing base64 character
     * (6 bits, cannot form a byte) is dropped.
     */
    function b64ToU8(s, allowUrlAlphabet) {
        requireString(s, 'base64');
        var end = s.indexOf('=');
        if (end >= 0) {
            s = s.substring(0, end);
        }
        if (allowUrlAlphabet) {
            s = s.replace(/-/g, '+').replace(/_/g, '/');
        }
        s = s.replace(/[^A-Za-z0-9+\/]/g, '');
        var rem = s.length % 4;
        if (rem === 1) {
            s = s.substring(0, s.length - 1);
        } else if (rem === 2) {
            s += '==';
        } else if (rem === 3) {
            s += '=';
        }
        return binaryStringToU8(atob(s));
    }

    function hexToU8(hex) {
        requireString(hex, 'hex');
        hex = hex.replace(/\s+/g, '');
        if (/[^0-9a-fA-F]/.test(hex)) {
            throw new Error('hex: invalid character');
        }
        if (hex.length % 2 === 1) {
            hex = '0' + hex;
        }
        var u8 = new Uint8Array(hex.length / 2);
        for (var i = 0; i < u8.length; i++) {
            u8[i] = parseInt(hex.substr(2 * i, 2), 16);
        }
        return u8;
    }

    function u8ToHex(u8) {
        var parts = new Array(u8.length);
        for (var i = 0; i < u8.length; i++) {
            parts[i] = HEX_TABLE[u8[i]];
        }
        return parts.join('');
    }

    function u8ToUtf8(u8) {
        // throws TypeError on malformed UTF-8
        return textDecoder.decode(u8);
    }

    function utf8ToU8(s) {
        requireString(s, 'utf8');
        // TextEncoder would silently replace lone surrogates with U+FFFD, so throw instead.
        for (var i = 0; i < s.length; i++) {
            var c = s.charCodeAt(i);
            if (c >= 0xD800 && c <= 0xDBFF) {
                var d = i + 1 < s.length ? s.charCodeAt(i + 1) : 0;
                if (d < 0xDC00 || d > 0xDFFF) {
                    throw new Error('utf8: malformed string (lone surrogate)');
                }
                i++;
            } else if (c >= 0xDC00 && c <= 0xDFFF) {
                throw new Error('utf8: malformed string (lone surrogate)');
            }
        }
        return textEncoder.encode(s);
    }

    function toArray(u8) {
        return Array.from(u8);
    }

    // ---------------------------------------------------------------- bytes <-> base64 / hex

    /** base64 string -> plain Array of bytes. */
    function b64ToBytes(b64) { return toArray(b64ToU8(b64, false)); }

    /** base64url (or base64) string -> plain Array of bytes. */
    function b64uToBytes(b64u) { return toArray(b64ToU8(b64u, true)); }

    /** bytes -> base64 string with padding. */
    function bytesToB64(bytes) { return u8ToB64(toUint8Array(bytes)); }

    /** bytes -> base64url string without padding. */
    function bytesToB64u(bytes) { return b64ToB64u(bytesToB64(bytes)); }

    /** hex string -> plain Array of bytes. */
    function hexToBytes(hex) { return toArray(hexToU8(hex)); }

    /** bytes -> lower-case hex string. */
    function bytesToHex(bytes) { return u8ToHex(toUint8Array(bytes)); }

    // ---------------------------------------------------------------- string <-> string

    /** hex -> base64 with padding. */
    function hexToB64(hex) { return u8ToB64(hexToU8(hex)); }

    /** hex -> base64url without padding. */
    function hexToB64u(hex) { return b64ToB64u(hexToB64(hex)); }

    /** base64 -> lower-case hex. */
    function b64ToHex(b64) { return u8ToHex(b64ToU8(b64, false)); }

    /** base64url (or base64) -> lower-case hex. */
    function b64uToHex(b64u) { return u8ToHex(b64ToU8(b64u, true)); }

    /**
     * base64 -> base64url: removes '=' and maps '+' '/' to '-' '_'.
     * Pure string transform; other characters (e.g. newlines) are left untouched.
     */
    function b64ToB64u(b64) {
        requireString(b64, 'base64');
        return b64.replace(/=/g, '').replace(/\+/g, '-').replace(/\//g, '_');
    }

    /**
     * base64url -> base64: maps '-' '_' to '+' '/' and adds '=' padding when the
     * length is not a multiple of 4. Pure string transform; other characters are left untouched.
     */
    function b64uToB64(b64u) {
        requireString(b64u, 'base64url');
        var r = b64u;
        if (r.length % 4 === 2) {
            r += '==';
        } else if (r.length % 4 === 3) {
            r += '=';
        }
        return r.replace(/-/g, '+').replace(/_/g, '/');
    }

    // ---------------------------------------------------------------- UTF-8

    /** string -> UTF-8 bytes (plain Array). */
    function utf8ToBytes(s) { return toArray(utf8ToU8(s)); }

    /** UTF-8 bytes -> string. Throws on malformed UTF-8. A leading BOM is preserved. */
    function bytesToUtf8(bytes) { return u8ToUtf8(toUint8Array(bytes)); }

    /** hex of UTF-8 bytes -> string. */
    function hexToUtf8(hex) { return u8ToUtf8(hexToU8(hex)); }

    /** base64 of UTF-8 bytes -> string. */
    function b64ToUtf8(b64) { return u8ToUtf8(b64ToU8(b64, false)); }

    /** base64url of UTF-8 bytes -> string. */
    function b64uToUtf8(b64u) { return u8ToUtf8(b64ToU8(b64u, true)); }

    /** string -> lower-case hex of its UTF-8 bytes. */
    function utf8ToHex(s) { return u8ToHex(utf8ToU8(s)); }

    /** string -> base64 of its UTF-8 bytes. */
    function utf8ToB64(s) { return u8ToB64(utf8ToU8(s)); }

    /** string -> base64url of its UTF-8 bytes. */
    function utf8ToB64u(s) { return b64ToB64u(utf8ToB64(s)); }

    // ---------------------------------------------------------------- PEM

    /**
     * Returns the base64 body of the first PEM block in `pem`. If `label` (e.g. "CERTIFICATE") is given,
     * the first block with that label is used. Throws when no matching block is found.
     */
    function pemBody(pem, label) {
        requireString(pem, 'pem');
        var re = label === undefined
            ? /-----BEGIN ([^-]+)-----([^]*?)-----END \1-----/
            : new RegExp('-----BEGIN ' + label.replace(/[.*+?^${}()|[\]\\]/g, '\\$&') + '-----([^]*?)-----END '
                + label.replace(/[.*+?^${}()|[\]\\]/g, '\\$&') + '-----');
        var m = re.exec(pem);
        if (m === null) {
            throw new Error("can't find PEM block" + (label === undefined ? '' : ': ' + label));
        }
        return label === undefined ? m[2] : m[1];
    }

    /** PEM text -> plain Array of DER bytes. */
    function pemToBytes(pem, label) { return toArray(b64ToU8(pemBody(pem, label), false)); }

    /** PEM text -> lower-case hex of the DER bytes. */
    function pemToHex(pem, label) { return u8ToHex(b64ToU8(pemBody(pem, label), false)); }

    /**
     * bytes -> PEM text: "-----BEGIN <label>-----\n", base64 in lines of 64 characters, "-----END <label>-----\n"
     * (same layout as fidotools.certToPEM). `label` defaults to "CERTIFICATE".
     */
    function bytesToPem(bytes, label) {
        if (label === undefined) {
            label = 'CERTIFICATE';
        }
        var b64 = bytesToB64(bytes);
        var result = '-----BEGIN ' + label + '-----\n';
        for (var i = 0; i < b64.length; i += 64) {
            result += b64.substring(i, i + 64) + '\n';
        }
        return result + '-----END ' + label + '-----\n';
    }

    /** hex of DER bytes -> PEM text (see bytesToPem). */
    function hexToPem(hex, label) { return bytesToPem(hexToU8(hex), label); }

    // ---------------------------------------------------------------- generic helpers

    /** ArrayBuffer / Uint8Array / typed array / array-like -> plain Array of bytes. */
    function arrayBufferToBytes(buf) { return toArray(toUint8Array(buf)); }

    /** bytes -> a new ArrayBuffer containing a copy of the bytes. */
    function bytesToArrayBuffer(bytes) { return toUint8Array(bytes).slice().buffer; }

    /** Concatenates any number of byte inputs into one plain Array. */
    function concatBytes() {
        var result = [];
        for (var i = 0; i < arguments.length; i++) {
            var u8 = toUint8Array(arguments[i]);
            for (var j = 0; j < u8.length; j++) {
                result.push(u8[j]);
            }
        }
        return result;
    }

    /** True when both byte inputs hold the same bytes. */
    function equalBytes(a, b) {
        var x = toUint8Array(a);
        var y = toUint8Array(b);
        if (x.length !== y.length) {
            return false;
        }
        for (var i = 0; i < x.length; i++) {
            if (x[i] !== y[i]) {
                return false;
            }
        }
        return true;
    }

    // ---------------------------------------------------------------- hashing and random bytes

    /**
     * Returns the WebCrypto object (browsers, Node 19+). Looked up lazily, so that this file still loads in an
     * environment without it; only a call to digest() / randomBytes() throws.
     */
    function getCrypto() {
        var c = typeof globalThis !== 'undefined' ? globalThis.crypto : undefined;
        if (!c || typeof c.getRandomValues !== 'function') {
            throw new Error('WebCrypto (crypto) is not available in this environment');
        }
        return c;
    }

    /**
     * Hash of `bytes` using WebCrypto. `algorithmName` is a WebCrypto name: "SHA-1", "SHA-256", "SHA-384" or
     * "SHA-512". Returns a Promise of a plain Array of bytes.
     */
    function digest(algorithmName, bytes) {
        return new Promise(function (resolve) {
            var c = getCrypto();
            if (!c.subtle || typeof c.subtle.digest !== 'function') {
                throw new Error('WebCrypto (crypto.subtle) is not available in this environment');
            }
            var u8 = toUint8Array(bytes);
            resolve(c.subtle.digest(algorithmName, u8.slice()));
        }).then(function (result) {
            // new Uint8Array(buffer) also works for an ArrayBuffer from another realm (e.g. a vm sandbox)
            return toArray(new Uint8Array(result));
        });
    }

    /** SHA-1 of bytes; Promise of a plain Array. */
    function sha1(bytes) { return digest('SHA-1', bytes); }

    /** SHA-256 of bytes; Promise of a plain Array. */
    function sha256(bytes) { return digest('SHA-256', bytes); }

    /** SHA-384 of bytes; Promise of a plain Array. */
    function sha384(bytes) { return digest('SHA-384', bytes); }

    /** SHA-512 of bytes; Promise of a plain Array. */
    function sha512(bytes) { return digest('SHA-512', bytes); }

    // crypto.getRandomValues accepts at most 65536 bytes per call
    var RANDOM_QUOTA = 65536;

    /**
     * `n` cryptographically secure random bytes (synchronous), as a plain Array. `n` must be a non-negative
     * integer.
     */
    function randomBytes(n) {
        if (typeof n !== 'number' || !isFinite(n) || Math.floor(n) !== n || n < 0) {
            throw new TypeError('randomBytes: expected a non-negative integer length');
        }
        var c = getCrypto();
        var u8 = new Uint8Array(n);
        for (var i = 0; i < n; i += RANDOM_QUOTA) {
            c.getRandomValues(u8.subarray(i, Math.min(i + RANDOM_QUOTA, n)));
        }
        return toArray(u8);
    }

    return {
        // bytes <-> base64 / base64url / hex
        b64ToBytes: b64ToBytes,
        b64uToBytes: b64uToBytes,
        bytesToB64: bytesToB64,
        bytesToB64u: bytesToB64u,
        hexToBytes: hexToBytes,
        bytesToHex: bytesToHex,
        // string <-> string
        hexToB64: hexToB64,
        hexToB64u: hexToB64u,
        b64ToHex: b64ToHex,
        b64uToHex: b64uToHex,
        b64ToB64u: b64ToB64u,
        b64uToB64: b64uToB64,
        // UTF-8
        utf8ToBytes: utf8ToBytes,
        bytesToUtf8: bytesToUtf8,
        hexToUtf8: hexToUtf8,
        b64ToUtf8: b64ToUtf8,
        b64uToUtf8: b64uToUtf8,
        utf8ToHex: utf8ToHex,
        utf8ToB64: utf8ToB64,
        utf8ToB64u: utf8ToB64u,
        // PEM
        pemToBytes: pemToBytes,
        pemToHex: pemToHex,
        bytesToPem: bytesToPem,
        hexToPem: hexToPem,
        // generic
        arrayBufferToBytes: arrayBufferToBytes,
        bytesToArrayBuffer: bytesToArrayBuffer,
        concatBytes: concatBytes,
        equalBytes: equalBytes,
        // hashing (async, WebCrypto) and random bytes
        digest: digest,
        sha1: sha1,
        sha256: sha256,
        sha384: sha384,
        sha512: sha512,
        randomBytes: randomBytes
    };
});


/*
 * The MIT License (MIT)
 *
 * Copyright (c) 2014-2016 Patrick Gansterer <paroga@paroga.com>
 *
 * Permission is hereby granted, free of charge, to any person obtaining a copy
 * of this software and associated documentation files (the "Software"), to deal
 * in the Software without restriction, including without limitation the rights
 * to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
 * copies of the Software, and to permit persons to whom the Software is
 * furnished to do so, subject to the following conditions:
 *
 * The above copyright notice and this permission notice shall be included in all
 * copies or substantial portions of the Software.
 *
 * THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
 * IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
 * FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
 * AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
 * LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
 * OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
 * SOFTWARE.
 */

(function(global, undefined) { "use strict";
var POW_2_24 = 5.960464477539063e-8,
    POW_2_32 = 4294967296,
    POW_2_53 = 9007199254740992;

function encode(value) {
  var data = new ArrayBuffer(256);
  var dataView = new DataView(data);
  var lastLength;
  var offset = 0;

  function prepareWrite(length) {
    var newByteLength = data.byteLength;
    var requiredLength = offset + length;
    while (newByteLength < requiredLength)
      newByteLength <<= 1;
    if (newByteLength !== data.byteLength) {
      var oldDataView = dataView;
      data = new ArrayBuffer(newByteLength);
      dataView = new DataView(data);
      var uint32count = (offset + 3) >> 2;
      for (var i = 0; i < uint32count; ++i)
        dataView.setUint32(i << 2, oldDataView.getUint32(i << 2));
    }

    lastLength = length;
    return dataView;
  }
  function commitWrite() {
    offset += lastLength;
  }
  function writeFloat64(value) {
    commitWrite(prepareWrite(8).setFloat64(offset, value));
  }
  function writeUint8(value) {
    commitWrite(prepareWrite(1).setUint8(offset, value));
  }
  function writeUint8Array(value) {
    var dataView = prepareWrite(value.length);
    for (var i = 0; i < value.length; ++i)
      dataView.setUint8(offset + i, value[i]);
    commitWrite();
  }
  function writeUint16(value) {
    commitWrite(prepareWrite(2).setUint16(offset, value));
  }
  function writeUint32(value) {
    commitWrite(prepareWrite(4).setUint32(offset, value));
  }
  function writeUint64(value) {
    var low = value % POW_2_32;
    var high = (value - low) / POW_2_32;
    var dataView = prepareWrite(8);
    dataView.setUint32(offset, high);
    dataView.setUint32(offset + 4, low);
    commitWrite();
  }
  function writeTypeAndLength(type, length) {
    if (length < 24) {
      writeUint8(type << 5 | length);
    } else if (length < 0x100) {
      writeUint8(type << 5 | 24);
      writeUint8(length);
    } else if (length < 0x10000) {
      writeUint8(type << 5 | 25);
      writeUint16(length);
    } else if (length < 0x100000000) {
      writeUint8(type << 5 | 26);
      writeUint32(length);
    } else {
      writeUint8(type << 5 | 27);
      writeUint64(length);
    }
  }

  function encodeItem(value) {
    var i;

    if (value === false)
      return writeUint8(0xf4);
    if (value === true)
      return writeUint8(0xf5);
    if (value === null)
      return writeUint8(0xf6);
    if (value === undefined)
      return writeUint8(0xf7);

    switch (typeof value) {
      case "number":
        if (Math.floor(value) === value) {
          if (0 <= value && value <= POW_2_53)
            return writeTypeAndLength(0, value);
          if (-POW_2_53 <= value && value < 0)
            return writeTypeAndLength(1, -(value + 1));
        }
        writeUint8(0xfb);
        return writeFloat64(value);

      case "string":
        var utf8data = [];
        for (i = 0; i < value.length; ++i) {
          var charCode = value.charCodeAt(i);
          if (charCode < 0x80) {
            utf8data.push(charCode);
          } else if (charCode < 0x800) {
            utf8data.push(0xc0 | charCode >> 6);
            utf8data.push(0x80 | charCode & 0x3f);
          } else if (charCode < 0xd800) {
            utf8data.push(0xe0 | charCode >> 12);
            utf8data.push(0x80 | (charCode >> 6)  & 0x3f);
            utf8data.push(0x80 | charCode & 0x3f);
          } else {
            charCode = (charCode & 0x3ff) << 10;
            charCode |= value.charCodeAt(++i) & 0x3ff;
            charCode += 0x10000;

            utf8data.push(0xf0 | charCode >> 18);
            utf8data.push(0x80 | (charCode >> 12)  & 0x3f);
            utf8data.push(0x80 | (charCode >> 6)  & 0x3f);
            utf8data.push(0x80 | charCode & 0x3f);
          }
        }

        writeTypeAndLength(3, utf8data.length);
        return writeUint8Array(utf8data);

      default:
        var length;
        if (Array.isArray(value)) {
          length = value.length;
          writeTypeAndLength(4, length);
          for (i = 0; i < length; ++i)
            encodeItem(value[i]);
        } else if (value instanceof Uint8Array) {
          writeTypeAndLength(2, value.length);
          writeUint8Array(value);
        } else {
		  // SHANE: sort keys before encoding to map
          //var keys = Object.keys(value);
		  var keys = Object.keys(value).sort();
          length = keys.length;
          writeTypeAndLength(5, length);
          for (i = 0; i < length; ++i) {
            var key = keys[i];
            encodeItem(key);
            encodeItem(value[key]);
          }
        }
    }
  }

  encodeItem(value);

  if ("slice" in data)
    return data.slice(0, offset);

  var ret = new ArrayBuffer(offset);
  var retView = new DataView(ret);
  for (var i = 0; i < offset; ++i)
    retView.setUint8(i, dataView.getUint8(i));
  return ret;
}

/*
 * This function added by Shane to deal with the case where
 * data could be more bytes than just an encoded object. If
 * it is, offset will return the index into the data of the
 * next byte after the end of the decoded object. If the bytes
 * in data were completely processed, offset will be -1.
 * 
 * Either way, decodedObj should be the decoded object so far.
 */
function decodeVariable(data, tagger, simpleValue) {
  try {
      var result = { "decodedObj": decode(data, tagger, simpleValue), "offset": -1 };
      return result;
  } catch (e) {
      if (e["decodedObj"] != null && e["offset"] != null) {
        // this is a partial decode with remaining bytes
        return e;
      } else {
        throw e;
      }
  }
}

function decode(data, tagger, simpleValue) {
  var dataView = new DataView(data);
  var offset = 0;

  if (typeof tagger !== "function")
    tagger = function(value) { return value; };
  if (typeof simpleValue !== "function")
    simpleValue = function() { return undefined; };

  function commitRead(length, value) {
    offset += length;
    return value;
  }
  function readArrayBuffer(length) {
    return commitRead(length, new Uint8Array(data, offset, length));
  }
  function readFloat16() {
    var tempArrayBuffer = new ArrayBuffer(4);
    var tempDataView = new DataView(tempArrayBuffer);
    var value = readUint16();

    var sign = value & 0x8000;
    var exponent = value & 0x7c00;
    var fraction = value & 0x03ff;

    if (exponent === 0x7c00)
      exponent = 0xff << 10;
    else if (exponent !== 0)
      exponent += (127 - 15) << 10;
    else if (fraction !== 0)
      return (sign ? -1 : 1) * fraction * POW_2_24;

    tempDataView.setUint32(0, sign << 16 | exponent << 13 | fraction << 13);
    return tempDataView.getFloat32(0);
  }
  function readFloat32() {
    return commitRead(4, dataView.getFloat32(offset));
  }
  function readFloat64() {
    return commitRead(8, dataView.getFloat64(offset));
  }
  function readUint8() {
    return commitRead(1, dataView.getUint8(offset));
  }
  function readUint16() {
    return commitRead(2, dataView.getUint16(offset));
  }
  function readUint32() {
    return commitRead(4, dataView.getUint32(offset));
  }
  function readUint64() {
    return readUint32() * POW_2_32 + readUint32();
  }
  function readBreak() {
    if (dataView.getUint8(offset) !== 0xff)
      return false;
    offset += 1;
    return true;
  }
  function readLength(additionalInformation) {
    if (additionalInformation < 24)
      return additionalInformation;
    if (additionalInformation === 24)
      return readUint8();
    if (additionalInformation === 25)
      return readUint16();
    if (additionalInformation === 26)
      return readUint32();
    if (additionalInformation === 27)
      return readUint64();
    if (additionalInformation === 31)
      return -1;
    throw "Invalid length encoding";
  }
  function readIndefiniteStringLength(majorType) {
    var initialByte = readUint8();
    if (initialByte === 0xff)
      return -1;
    var length = readLength(initialByte & 0x1f);
    if (length < 0 || (initialByte >> 5) !== majorType)
      throw "Invalid indefinite length element";
    return length;
  }

  function appendUtf16Data(utf16data, length) {
    for (var i = 0; i < length; ++i) {
      var value = readUint8();
      if (value & 0x80) {
        if (value < 0xe0) {
          value = (value & 0x1f) <<  6
                | (readUint8() & 0x3f);
          length -= 1;
        } else if (value < 0xf0) {
          value = (value & 0x0f) << 12
                | (readUint8() & 0x3f) << 6
                | (readUint8() & 0x3f);
          length -= 2;
        } else {
          value = (value & 0x0f) << 18
                | (readUint8() & 0x3f) << 12
                | (readUint8() & 0x3f) << 6
                | (readUint8() & 0x3f);
          length -= 3;
        }
      }

      if (value < 0x10000) {
        utf16data.push(value);
      } else {
        value -= 0x10000;
        utf16data.push(0xd800 | (value >> 10));
        utf16data.push(0xdc00 | (value & 0x3ff));
      }
    }
  }

  function decodeItem() {
    var initialByte = readUint8();
    var majorType = initialByte >> 5;
    var additionalInformation = initialByte & 0x1f;
    var i;
    var length;

    if (majorType === 7) {
      switch (additionalInformation) {
        case 25:
          return readFloat16();
        case 26:
          return readFloat32();
        case 27:
          return readFloat64();
      }
    }

    length = readLength(additionalInformation);
    if (length < 0 && (majorType < 2 || 6 < majorType))
      throw "Invalid length";

    switch (majorType) {
      case 0:
        return length;
      case 1:
        return -1 - length;
      case 2:
        if (length < 0) {
          var elements = [];
          var fullArrayLength = 0;
          while ((length = readIndefiniteStringLength(majorType)) >= 0) {
            fullArrayLength += length;
            elements.push(readArrayBuffer(length));
          }
          var fullArray = new Uint8Array(fullArrayLength);
          var fullArrayOffset = 0;
          for (i = 0; i < elements.length; ++i) {
            fullArray.set(elements[i], fullArrayOffset);
            fullArrayOffset += elements[i].length;
          }
          return fullArray;
        }
        return readArrayBuffer(length);
      case 3:
        var utf16data = [];
        if (length < 0) {
          while ((length = readIndefiniteStringLength(majorType)) >= 0)
            appendUtf16Data(utf16data, length);
        } else
          appendUtf16Data(utf16data, length);
        return String.fromCharCode.apply(null, utf16data);
      case 4:
        var retArray;
        if (length < 0) {
          retArray = [];
          while (!readBreak())
            retArray.push(decodeItem());
        } else {
          retArray = new Array(length);
          for (i = 0; i < length; ++i)
            retArray[i] = decodeItem();
        }
        return retArray;
      case 5:
        var retObject = {};
        for (i = 0; i < length || length < 0 && !readBreak(); ++i) {
          var key = decodeItem();
          retObject[key] = decodeItem();
        }
        return retObject;
      case 6:
        return tagger(decodeItem(), length);
      case 7:
        switch (length) {
          case 20:
            return false;
          case 21:
            return true;
          case 22:
            return null;
          case 23:
            return undefined;
          default:
            return simpleValue(length);
        }
    }
  }

  var ret = decodeItem();

  // SHANE: deal with remaining bytes a different way
  // so we can implement decodeVariable
  if (offset !== data.byteLength) {
      var result = {};
      result["decodedObj"] = ret;
      result["datalen"] = data.byteLength;
      result["offset"] = offset;
      throw result;
    }
  //if (offset !== datalen) {
  //  throw "Remaining bytes";
  //}

  return ret;
}

var obj = { encode: encode, decode: decode, decodeVariable: decodeVariable };

if (typeof define === "function" && define.amd)
  define("cbor/cbor", obj);
else if (typeof module !== "undefined" && module.exports)
  module.exports = obj;
else if (!global.CBOR)
  global.CBOR = obj;

})(this);


// from cbormods.js
/*
* Override the CBOR decode method with a slightly modified version that handles remaining bytes in a 
* way that allows implementation of CBOR.decodeVariable
*/
CBOR.decode = function(data, tagger, simpleValue) {
  // These constants live inside the IIFE in cbor.js and are not visible here
  var POW_2_24 = 5.960464477539063e-8,
      POW_2_32 = 4294967296;
  var dataView = new DataView(data);
  var offset = 0;

  if (typeof tagger !== "function")
    tagger = function(value) { return value; };
  if (typeof simpleValue !== "function")
    simpleValue = function() { return undefined; };

  function commitRead(length, value) {
    offset += length;
    return value;
  }
  function readArrayBuffer(length) {
    return commitRead(length, new Uint8Array(data, offset, length));
  }
  function readFloat16() {
    var tempArrayBuffer = new ArrayBuffer(4);
    var tempDataView = new DataView(tempArrayBuffer);
    var value = readUint16();

    var sign = value & 0x8000;
    var exponent = value & 0x7c00;
    var fraction = value & 0x03ff;

    if (exponent === 0x7c00)
      exponent = 0xff << 10;
    else if (exponent !== 0)
      exponent += (127 - 15) << 10;
    else if (fraction !== 0)
      return (sign ? -1 : 1) * fraction * POW_2_24;

    tempDataView.setUint32(0, sign << 16 | exponent << 13 | fraction << 13);
    return tempDataView.getFloat32(0);
  }
  function readFloat32() {
    return commitRead(4, dataView.getFloat32(offset));
  }
  function readFloat64() {
    return commitRead(8, dataView.getFloat64(offset));
  }
  function readUint8() {
    return commitRead(1, dataView.getUint8(offset));
  }
  function readUint16() {
    return commitRead(2, dataView.getUint16(offset));
  }
  function readUint32() {
    return commitRead(4, dataView.getUint32(offset));
  }
  /*
   * Returns a Number when the value is a safe integer (<= 2^53 - 1), otherwise a BigInt so that
   * no precision is silently lost (e.g. the 64-bit MTC serial number).
   */
  function readUint64() {
    var high = readUint32();
    var low = readUint32();
    if (high < 0x200000) // high * 2^32 + low < 2^53
      return high * POW_2_32 + low;
    return (BigInt(high) << 32n) | BigInt(low);
  }
  function readBreak() {
    if (dataView.getUint8(offset) !== 0xff)
      return false;
    offset += 1;
    return true;
  }
  function readLength(additionalInformation) {
    if (additionalInformation < 24)
      return additionalInformation;
    if (additionalInformation === 24)
      return readUint8();
    if (additionalInformation === 25)
      return readUint16();
    if (additionalInformation === 26)
      return readUint32();
    if (additionalInformation === 27) {
      var length64 = readUint64();
      if (typeof length64 === "bigint")
        throw "Length too large";
      return length64;
    }
    if (additionalInformation === 31)
      return -1;
    throw "Invalid length encoding";
  }
  function readIndefiniteStringLength(majorType) {
    var initialByte = readUint8();
    if (initialByte === 0xff)
      return -1;
    var length = readLength(initialByte & 0x1f);
    if (length < 0 || (initialByte >> 5) !== majorType)
      throw "Invalid indefinite length element";
    return length;
  }

  function appendUtf16Data(utf16data, length) {
    for (var i = 0; i < length; ++i) {
      var value = readUint8();
      if (value & 0x80) {
        if (value < 0xe0) {
          value = (value & 0x1f) <<  6
                | (readUint8() & 0x3f);
          length -= 1;
        } else if (value < 0xf0) {
          value = (value & 0x0f) << 12
                | (readUint8() & 0x3f) << 6
                | (readUint8() & 0x3f);
          length -= 2;
        } else {
          value = (value & 0x0f) << 18
                | (readUint8() & 0x3f) << 12
                | (readUint8() & 0x3f) << 6
                | (readUint8() & 0x3f);
          length -= 3;
        }
      }

      if (value < 0x10000) {
        utf16data.push(value);
      } else {
        value -= 0x10000;
        utf16data.push(0xd800 | (value >> 10));
        utf16data.push(0xdc00 | (value & 0x3ff));
      }
    }
  }

  function decodeItem() {
    var initialByte = readUint8();
    var majorType = initialByte >> 5;
    var additionalInformation = initialByte & 0x1f;
    var i;
    var length;

    if (majorType === 7) {
      switch (additionalInformation) {
        case 25:
          return readFloat16();
        case 26:
          return readFloat32();
        case 27:
          return readFloat64();
      }
    }

    // Major types 0 and 1 carry an integer value that may be a full 64-bit unsigned (returned as BigInt if > 2^53 - 1)
    if ((majorType === 0 || majorType === 1) && additionalInformation === 27) {
      var big = readUint64();
      if (majorType === 0)
        return big;
      return typeof big === "bigint" ? -1n - big : -1 - big;
    }

    length = readLength(additionalInformation);
    if (length < 0 && (majorType < 2 || 6 < majorType))
      throw "Invalid length";

    switch (majorType) {
      case 0:
        return length;
      case 1:
        return -1 - length;
      case 2:
        if (length < 0) {
          var elements = [];
          var fullArrayLength = 0;
          while ((length = readIndefiniteStringLength(majorType)) >= 0) {
            fullArrayLength += length;
            elements.push(readArrayBuffer(length));
          }
          var fullArray = new Uint8Array(fullArrayLength);
          var fullArrayOffset = 0;
          for (i = 0; i < elements.length; ++i) {
            fullArray.set(elements[i], fullArrayOffset);
            fullArrayOffset += elements[i].length;
          }
          return fullArray;
        }
        return readArrayBuffer(length);
      case 3:
        var utf16data = [];
        if (length < 0) {
          while ((length = readIndefiniteStringLength(majorType)) >= 0)
            appendUtf16Data(utf16data, length);
        } else
          appendUtf16Data(utf16data, length);
        return String.fromCharCode.apply(null, utf16data);
      case 4:
        var retArray;
        if (length < 0) {
          retArray = [];
          while (!readBreak())
            retArray.push(decodeItem());
        } else {
          retArray = new Array(length);
          for (i = 0; i < length; ++i)
            retArray[i] = decodeItem();
        }
        return retArray;
      case 5:
        var retObject = {};
        for (i = 0; i < length || length < 0 && !readBreak(); ++i) {
          var key = decodeItem();
          retObject[key] = decodeItem();
        }
        return retObject;
      case 6:
        return tagger(decodeItem(), length);
      case 7:
        switch (length) {
          case 20:
            return false;
          case 21:
            return true;
          case 22:
            return null;
          case 23:
            return undefined;
          default:
            return simpleValue(length);
        }
    }
  }

  var ret = decodeItem();

  /*
   * Here is the modification: deal with remaining bytes a different way so we can implement decodeVariable
   */
  //if (offset !== datalen) {
  //  throw "Remaining bytes";
  //}
  if (offset !== data.byteLength) {
      var result = {};
      result["decodedObj"] = ret;
      result["datalen"] = data.byteLength;
      result["offset"] = offset;
      throw result;
    }

  return ret;
}

/*
* Added this extra CBOR function to allow extraction of CBOR from a larger byte array
*/
CBOR.decodeVariable = function(data, tagger, simpleValue) {
	try {
		var result = { "decodedObj": CBOR.decode(data, tagger, simpleValue), "offset": -1 };
		return result;
	} catch (e) {
		if (e["decodedObj"] != null && e["offset"] != null) {
			// this is a partial decode with remaining bytes
			return e;
		} else {
			throw e;
		}
	}
}

/*
* Override the encode function so that when encoding a JSON object the map keys are sorted.
* The only difference between this and the original is this one line where I added a call to sort() .....
* var keys = Object.keys(value).sort();
*/
CBOR.encode = function encode(value) {
  var POW_2_32 = 4294967296,
      POW_2_53 = 9007199254740992;
  var data = new ArrayBuffer(256);
  var dataView = new DataView(data);
  var lastLength;
  var offset = 0;

  function prepareWrite(length) {
    var newByteLength = data.byteLength;
    var requiredLength = offset + length;
    while (newByteLength < requiredLength)
      newByteLength <<= 1;
    if (newByteLength !== data.byteLength) {
      var oldDataView = dataView;
      data = new ArrayBuffer(newByteLength);
      dataView = new DataView(data);
      var uint32count = (offset + 3) >> 2;
      for (var i = 0; i < uint32count; ++i)
        dataView.setUint32(i << 2, oldDataView.getUint32(i << 2));
    }

    lastLength = length;
    return dataView;
  }
  function commitWrite() {
    offset += lastLength;
  }
  function writeFloat64(value) {
    commitWrite(prepareWrite(8).setFloat64(offset, value));
  }
  function writeUint8(value) {
    commitWrite(prepareWrite(1).setUint8(offset, value));
  }
  function writeUint8Array(value) {
    var dataView = prepareWrite(value.length);
    for (var i = 0; i < value.length; ++i)
      dataView.setUint8(offset + i, value[i]);
    commitWrite();
  }
  function writeUint16(value) {
    commitWrite(prepareWrite(2).setUint16(offset, value));
  }
  function writeUint32(value) {
    commitWrite(prepareWrite(4).setUint32(offset, value));
  }
  function writeUint64(value) {
    var low = value % POW_2_32;
    var high = (value - low) / POW_2_32;
    var dataView = prepareWrite(8);
    dataView.setUint32(offset, high);
    dataView.setUint32(offset + 4, low);
    commitWrite();
  }
  function writeTypeAndLength(type, length) {
    if (length < 24) {
      writeUint8(type << 5 | length);
    } else if (length < 0x100) {
      writeUint8(type << 5 | 24);
      writeUint8(length);
    } else if (length < 0x10000) {
      writeUint8(type << 5 | 25);
      writeUint16(length);
    } else if (length < 0x100000000) {
      writeUint8(type << 5 | 26);
      writeUint32(length);
    } else {
      writeUint8(type << 5 | 27);
      writeUint64(length);
    }
  }

  function encodeItem(value) {
    var i;

    if (value === false)
      return writeUint8(0xf4);
    if (value === true)
      return writeUint8(0xf5);
    if (value === null)
      return writeUint8(0xf6);
    if (value === undefined)
      return writeUint8(0xf7);

    switch (typeof value) {
      case "number":
        if (Math.floor(value) === value) {
          if (0 <= value && value <= POW_2_53)
            return writeTypeAndLength(0, value);
          if (-POW_2_53 <= value && value < 0)
            return writeTypeAndLength(1, -(value + 1));
        }
        writeUint8(0xfb);
        return writeFloat64(value);

      case "string":
        var utf8data = [];
        for (i = 0; i < value.length; ++i) {
          var charCode = value.charCodeAt(i);
          if (charCode < 0x80) {
            utf8data.push(charCode);
          } else if (charCode < 0x800) {
            utf8data.push(0xc0 | charCode >> 6);
            utf8data.push(0x80 | charCode & 0x3f);
          } else if (charCode < 0xd800) {
            utf8data.push(0xe0 | charCode >> 12);
            utf8data.push(0x80 | (charCode >> 6)  & 0x3f);
            utf8data.push(0x80 | charCode & 0x3f);
          } else {
            charCode = (charCode & 0x3ff) << 10;
            charCode |= value.charCodeAt(++i) & 0x3ff;
            charCode += 0x10000;

            utf8data.push(0xf0 | charCode >> 18);
            utf8data.push(0x80 | (charCode >> 12)  & 0x3f);
            utf8data.push(0x80 | (charCode >> 6)  & 0x3f);
            utf8data.push(0x80 | charCode & 0x3f);
          }
        }

        writeTypeAndLength(3, utf8data.length);
        return writeUint8Array(utf8data);

      default:
        var length;
        if (Array.isArray(value)) {
          length = value.length;
          writeTypeAndLength(4, length);
          for (i = 0; i < length; ++i)
            encodeItem(value[i]);
        } else if (value instanceof Uint8Array) {
          writeTypeAndLength(2, value.length);
          writeUint8Array(value);
        } else {
          var keys = Object.keys(value).sort();
          length = keys.length;
          writeTypeAndLength(5, length);
          for (i = 0; i < length; ++i) {
            var key = keys[i];
            encodeItem(key);
            encodeItem(value[key]);
          }
        }
    }
  }

  encodeItem(value);

  if ("slice" in data)
    return data.slice(0, offset);

  var ret = new ArrayBuffer(offset);
  var retView = new DataView(ret);
  for (var i = 0; i < offset; ++i)
    retView.setUint8(i, dataView.getUint8(i));
  return ret;
}

/*
* CTAP2 canonical CBOR check (WebAuthn section 2.4, CTAP2 section 6, RFC 8949 section 4.2.1).
* Walks the encoded bytes without building values, so the decoder's own leniency (overwritten duplicate
* keys, non-minimal arguments) cannot hide a problem. Rejects: non-minimal arguments, indefinite lengths,
* tags, unsorted map keys and duplicate map keys. Keys are ordered on their encoded bytes, bytewise.
* Floats are not re-encoded (CTAP2 keeps the float size as part of the value), so they are only length-checked.
* Input: ArrayBuffer or Uint8Array. Returns the offset just past the first item so callers can detect trailing bytes.
* Throws an Error naming the first violation.
*/
CBOR.checkCanonical = function(data) {
  var bytes = data instanceof Uint8Array ? data : new Uint8Array(data);
  var view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  var offset = 0;

  function fail(reason) {
    throw new Error("CBOR is not in CTAP2 canonical form: " + reason + " (byte offset " + offset + ")");
  }
  function need(n) {
    if (offset + n > bytes.length) {
      fail("truncated item");
    }
  }
  // Reads the argument for an initial byte and enforces the shortest form (RFC 8949 4.2.1)
  function readArgument(additionalInformation) {
    if (additionalInformation < 24) {
      return additionalInformation;
    }
    if (additionalInformation === 31) {
      fail("indefinite length");
    }
    var size = additionalInformation === 24 ? 1 : additionalInformation === 25 ? 2 : additionalInformation === 26 ? 4 : 8;
    if (additionalInformation > 27) {
      fail("reserved additional information " + additionalInformation);
    }
    need(size);
    var value;
    if (size === 1) {
      value = view.getUint8(offset);
    } else if (size === 2) {
      value = view.getUint16(offset);
    } else if (size === 4) {
      value = view.getUint32(offset);
    } else {
      value = view.getUint32(offset) * 4294967296 + view.getUint32(offset + 4);
    }
    var minimum = size === 1 ? 24 : size === 2 ? 256 : size === 4 ? 65536 : 4294967296;
    if (value < minimum) {
      fail("argument is not encoded in the shortest form");
    }
    offset += size;
    return value;
  }
  // Compares two encoded map keys bytewise (RFC 8949 4.2.1): the first differing byte decides, else the shorter key sorts first
  function bytewiseCompare(a, b) {
    var n = Math.min(a.length, b.length);
    for (var k = 0; k < n; k++) {
      if (a[k] !== b[k]) {
        return a[k] < b[k] ? -1 : 1;
      }
    }
    return a.length === b.length ? 0 : (a.length < b.length ? -1 : 1);
  }
  function walk() {
    need(1);
    var initial = view.getUint8(offset);
    var majorType = initial >> 5;
    var additionalInformation = initial & 0x1f;
    if (majorType === 6) {
      fail("tag present");
    }
    if (majorType === 7) {
      // simple values and floats: the float size is part of the value, so no re-encoding check is made
      if (additionalInformation === 31) {
        fail("indefinite length");
      }
      var floatSize = additionalInformation === 25 ? 2 : additionalInformation === 26 ? 4 : additionalInformation === 27 ? 8 : 0;
      offset += 1;
      need(floatSize);
      offset += floatSize;
      return;
    }
    offset += 1;
    var length = readArgument(additionalInformation);
    switch (majorType) {
      case 0:
      case 1:
        return;
      case 2:
      case 3:
        need(length);
        offset += length;
        return;
      case 4:
        for (var i = 0; i < length; i++) {
          walk();
        }
        return;
      case 5:
        var previousKey = null;
        for (var j = 0; j < length; j++) {
          var keyStart = offset;
          walk();
          var key = bytes.subarray(keyStart, offset);
          if (previousKey !== null) {
            var order = bytewiseCompare(previousKey, key);
            if (order === 0) {
              fail("duplicate map key");
            }
            if (order > 0) {
              fail("map keys are not sorted in bytewise lexicographic order");
            }
          }
          previousKey = key;
          walk();
        }
        return;
    }
  }

  walk();
  return offset;
};
// end from cbormods.js







// myasn1util.js

/**
 * Generic ASN.1 / BER / DER primitives shared by mykeyutil.js and mycertutil.js.
 *
 * Environment-neutral (UMD) module; depends only on myencodingutil.js and the JavaScript language itself.
 * This file is shared, byte-for-byte identical, between fido2-node-clients, fido2viewer and the CMS.
 *
 * Node:    const myasn1util = require('./myasn1util.js');
 * Browser: <script src="myencodingutil.js"></script> first, then <script src="myasn1util.js"></script> => global `myasn1util`
 *
 * Browser script order for the shared utilities:
 *   myencodingutil.js, myasn1util.js, mykeyutil.js, mycertutil.js
 */
(function (root, factory) {
    if (typeof module === 'object' && module.exports) {
        module.exports = factory(require('./myencodingutil.js'));
    } else {
        root.myasn1util = factory(root.myencodingutil);
    }
})(typeof globalThis !== 'undefined' ? globalThis : this, function (enc) {

/**
 * Extracts the bytes from an array beginning at index start, and continuing until
 * index end-1 or the end of the array is reached. Pass -1 for end if you want to
 * parse till the end of the array.
 */
function bytesFromArray(o, start, end) {
	// o may be a normal array of bytes, or it could be a JSON encoded Uint8Array
	let len = o.length;
	if (len == null) {
		len = Object.keys(o).length;
	}

	let result = [];
	for (let i = start; (end == -1 || i < end) && i < len; i++) {
		result.push(o[i]);
	}
	return result;
}

function berToJavaScript(byteArray) {
    "use strict";
    var result = {};
    var position = 0;

    result.cls              = getClass();
    result.structured       = getStructured();
    result.tag              = getTag();
    var length              = getLength(); // As encoded, which may be special value 0

    if (length === 0x80) {
        length = 0;
        while (byteArray[position + length] !== 0 || byteArray[position + length + 1] !== 0) {
            length += 1;
        }
        result.byteLength   = position + length + 2;
        result.contents     = bytesFromArray(byteArray, position, position + length);
    } else {
        result.byteLength   = position + length;
        result.contents     = bytesFromArray(byteArray, position, result.byteLength);
    }

    result.raw              = bytesFromArray(byteArray,0, result.byteLength); // May not be the whole input array
    return result;

    function getClass() {
        var cls = (byteArray[position] & 0xc0) / 64;
        // Consumes no bytes
        return cls;
    }

    function getStructured() {
        var structured = ((byteArray[0] & 0x20) === 0x20);
        // Consumes no bytes
        return structured;
    }

    function getTag() {
        var tag = byteArray[0] & 0x1f;
        position += 1;
        if (tag === 0x1f) {
            tag = 0;
            while (byteArray[position] >= 0x80) {
                tag = tag * 128 + byteArray[position] - 0x80;
                position += 1;
            }
            tag = tag * 128 + (byteArray[position] & 0x7f);
            position += 1;
        }
        return tag;
    }

    function getLength() {
        var length = 0;

        if (byteArray[position] < 0x80) {
            length = byteArray[position];
            position += 1;
        } else {
            var numberOfDigits = byteArray[position] & 0x7f;
            position += 1;
            length = 0;
            for (var i=0; i<numberOfDigits; i++) {
                length = length * 256 + byteArray[position];
                position += 1;
            }
        }
        return length;
    }
}

function berListToJavaScript(byteArray) {
    var result = new Array();
    var nextPosition = 0;
    while (nextPosition < byteArray.length) {
        var nextPiece = berToJavaScript(bytesFromArray(byteArray,nextPosition, -1));
        result.push(nextPiece);
        nextPosition += nextPiece.byteLength;
    }
    return result;
}

/**
 * Decodes one BER/DER TLV and, recursively, everything inside its constructed elements.
 * @param {number[]} byteArray the TLV bytes (anything after the first complete TLV is ignored)
 * @returns {{cls: number, structured: boolean, tag: number, byteLength: number, contents: number[], raw: number[], sub: Array|null}}
 *   the berToJavaScript result with an extra `sub`: the decoded children (in order) of a constructed element, or null for a
 *   primitive one. Use berTypeName(node) for a readable name, and node.contents for the V bytes.
 */
function berDecode(byteArray) {
    return berDecodeTree(berToJavaScript(byteArray));
}

function berDecodeTree(piece) {
    piece.sub = piece.structured ? berListToJavaScript(piece.contents).map(berDecodeTree) : null;
    return piece;
}

const UNIVERSAL_TYPE_NAMES = {
    0: "EOC", 1: "BOOLEAN", 2: "INTEGER", 3: "BIT_STRING", 4: "OCTET_STRING", 5: "NULL", 6: "OBJECT_IDENTIFIER",
    7: "ObjectDescriptor", 8: "EXTERNAL", 9: "REAL", 10: "ENUMERATED", 11: "EMBEDDED_PDV", 12: "UTF8String",
    16: "SEQUENCE", 17: "SET", 18: "NumericString", 19: "PrintableString", 20: "TeletexString", 21: "VideotexString",
    22: "IA5String", 23: "UTCTime", 24: "GeneralizedTime", 25: "GraphicString", 26: "VisibleString",
    27: "GeneralString", 28: "UniversalString", 30: "BMPString"
};

/**
 * @param {{cls: number, tag: number}} piece a berToJavaScript / berDecode result
 * @returns {string} the universal type name ("SEQUENCE", "OCTET_STRING", ...), "[n]" for a context-specific tag,
 *   or "Universal_n", "Application_n" or "Private_n" for anything else
 */
function berTypeName(piece) {
    switch (piece.cls) {
    case 0: return UNIVERSAL_TYPE_NAMES[piece.tag] || ("Universal_" + piece.tag);
    case 1: return "Application_" + piece.tag;
    case 2: return "[" + piece.tag + "]";
    default: return "Private_" + piece.tag;
    }
}

function berBitStringValue(byteArray) {
    return {
        unusedBits: byteArray[0],
        bytes: bytesFromArray(byteArray, 1, -1)
    };
}

function berObjectIdentifierValue(byteArray) {
    var oid = Math.floor(byteArray[0] / 40) + "." + byteArray[0] % 40;
    var position = 1;
    while(position < byteArray.length) {
        var nextInteger = 0;
        while (byteArray[position] >= 0x80) {
            nextInteger = nextInteger * 0x80 + (byteArray[position] & 0x7f);
            position += 1;
        }
        nextInteger = nextInteger * 0x80 + byteArray[position];
        position += 1;
        oid += "." + nextInteger;
    }
    return oid;
}

function isSequence(piece) {
    return piece.cls === 0 && piece.tag === 16 && piece.structured;
}

/**
 * Normalises a certificate to DER bytes.
 * @param input DER bytes (Array, Uint8Array, ArrayBuffer), a PEM string, or a bare base64 body string
 * @returns {number[]} DER bytes as a plain Array
 */
function certToDERBytes(input) {
    let bytes;
    if (typeof input === "string") {
        bytes = (input.indexOf("-----BEGIN") >= 0) ? enc.pemToBytes(input) : enc.b64ToBytes(input);
    } else {
        bytes = enc.arrayBufferToBytes(input);
    }
    if (bytes.length === 0 || bytes[0] !== 0x30) {
        throw new Error("Not an X.509 certificate: expected DER bytes starting with a SEQUENCE");
    }
    return bytes;
}

/**
 * Extracts the SubjectPublicKeyInfo of an X.509 certificate without parsing anything else in it (so, unlike a full
 * certificate parse, an unusual extension can not make it fail). Handles v1 certificates (no [0] version element).
 * @param input the certificate: DER bytes (Array, Uint8Array, ArrayBuffer), a PEM string, or a bare base64 body string
 * @returns {{algorithm: string, spkiBytes: number[], keyBitsBytes: number[]}}
 *   algorithm: the OID of the SubjectPublicKeyInfo algorithm, e.g. "1.2.840.10045.2.1" for EC.
 *   spkiBytes: DER of the whole SubjectPublicKeyInfo.
 *   keyBitsBytes: the subjectPublicKey BIT STRING contents without the unused-bits byte.
 */
function getCertificateSPKI(input) {
    const top = berToJavaScript(certToDERBytes(input));
    if (!isSequence(top)) {
        throw new Error("Not an X.509 certificate: wrong data type");
    }
    const parts = berListToJavaScript(top.contents);
    if (parts.length !== 3 || !isSequence(parts[0]) || !isSequence(parts[1])
        || parts[2].cls !== 0 || parts[2].tag !== 3 || parts[2].structured) {
        throw new Error("Not an X.509 certificate: bad top level structure");
    }
    const tbsKids = berListToJavaScript(parts[0].contents);
    const hasVersion = tbsKids.length > 0 && tbsKids[0].cls === 2 && tbsKids[0].tag === 0;
    const offset = hasVersion ? 1 : 0; // index of the serialNumber element
    if (tbsKids.length < offset + 6) {
        throw new Error("Bad TBS Certificate. There are fewer than the required children.");
    }
    const spki = tbsKids[offset + 5];
    if (!isSequence(spki)) {
        throw new Error("Bad SPKI. Not a SEQUENCE.");
    }
    const pieces = berListToJavaScript(spki.contents);
    if (pieces.length !== 2 || !isSequence(pieces[0]) || pieces[1].cls !== 0 || pieces[1].tag !== 3 || pieces[1].structured) {
        throw new Error("Bad SubjectPublicKeyInfo. Wrong child objects.");
    }
    const algPieces = berListToJavaScript(pieces[0].contents);
    if (algPieces.length < 1 || algPieces[0].cls !== 0 || algPieces[0].tag !== 6 || algPieces[0].structured) {
        throw new Error("Bad algorithm identifier. Does not begin with an OBJECT IDENTIFIER.");
    }
    return {
        algorithm: berObjectIdentifierValue(algPieces[0].contents),
        spkiBytes: spki.raw,
        keyBitsBytes: berBitStringValue(pieces[1].contents).bytes
    };
}

// ---------------------------------------------------------------- DER encoding
// Generic DER encoders. Every function returns a plain Array of bytes; "bytes" arguments may be anything
// that myencodingutil accepts (Array, Uint8Array, ArrayBuffer).

/** DER length octets for a content length. */
function derLength(len) {
    if (typeof len !== 'number' || !isFinite(len) || len < 0 || Math.floor(len) !== len) {
        throw new Error("Bad DER length: " + len);
    }
    if (len < 0x80) {
        return [len];
    }
    var bytes = [];
    while (len > 0) {
        bytes.unshift(len % 256);
        len = Math.floor(len / 256);
    }
    return [0x80 | bytes.length].concat(bytes);
}

/** Tag, length and the concatenation of the contents. `tag` is the single identifier octet. */
function tlv(tag) {
    var contents = Array.prototype.slice.call(arguments, 1);
    var content = enc.concatBytes.apply(null, contents);
    return [tag].concat(derLength(content.length), content);
}

function derSequence() { return tlv.apply(null, [0x30].concat(Array.prototype.slice.call(arguments))); }
function derSet() { return tlv.apply(null, [0x31].concat(Array.prototype.slice.call(arguments))); }
function derBoolean(v) { return tlv(0x01, [v ? 0xff : 0x00]); }
function derOctetString(bytes) { return tlv(0x04, bytes); }
function derBitString(bytes, unusedBits) { return tlv(0x03, [unusedBits || 0], bytes); }

/** Non-negative INTEGER from big-endian magnitude bytes: leading zeros are removed, 0x00 is added if the top bit is set. */
function derInteger(bytes) {
    var b = enc.concatBytes(bytes);
    var i = 0;
    while (i < b.length - 1 && b[i] === 0) { i++; }
    b = b.slice(i);
    if (b.length === 0) {
        b = [0];
    }
    return tlv(0x02, (b[0] & 0x80) ? [0].concat(b) : b);
}

/** OBJECT IDENTIFIER from a dotted string such as "1.2.840.10045.4.3.2". */
function derOID(oid) {
    var parts = String(oid).split(".").map(function (p) {
        if (!/^[0-9]+$/.test(p)) {
            throw new Error("Bad OID: " + oid);
        }
        return parseInt(p, 10);
    });
    if (parts.length < 2) {
        throw new Error("Bad OID: " + oid);
    }
    var values = [parts[0] * 40 + parts[1]].concat(parts.slice(2));
    var bytes = [];
    values.forEach(function (v) {
        var arc = [v % 128];
        for (v = Math.floor(v / 128); v > 0; v = Math.floor(v / 128)) {
            arc.unshift((v % 128) | 0x80);
        }
        bytes = bytes.concat(arc);
    });
    return tlv(0x06, bytes);
}

return {
    bytesFromArray: bytesFromArray,
    berToJavaScript: berToJavaScript,
    berListToJavaScript: berListToJavaScript,
    berDecode: berDecode,
    berTypeName: berTypeName,
    berBitStringValue: berBitStringValue,
    berObjectIdentifierValue: berObjectIdentifierValue,
    isSequence: isSequence,
    certToDERBytes: certToDERBytes,
    getCertificateSPKI: getCertificateSPKI,
    derLength: derLength,
    tlv: tlv,
    derSequence: derSequence,
    derSet: derSet,
    derBoolean: derBoolean,
    derOctetString: derOctetString,
    derBitString: derBitString,
    derInteger: derInteger,
    derOID: derOID
};
});

// mykeyutil.js

/**
 * Uses the SubtleCrypto library to implement a range of utility functions suitable for FIDO operations.
 * Useful examples found at: https://gist.github.com/pedrouid/b4056fd1f754918ddae86b32cf7d803e
 *
 * Environment-neutral (UMD) module; depends on myencodingutil.js, myasn1util.js and WebCrypto.
 * This file is shared, byte-for-byte identical, between fido2-node-clients and fido2viewer.
 *
 * Node:    const mykeyutil = require('./mykeyutil.js');
 * Browser: <script src="myencodingutil.js"></script>, <script src="myasn1util.js"></script>,
 *          then <script src="mykeyutil.js"></script> => global `mykeyutil`
 */

(function (root, factory) {
    if (typeof module === 'object' && module.exports) {
        const nodeCrypto = require('node:crypto');
        const webcrypto = nodeCrypto.webcrypto || root.crypto;
        const CryptoKey = root.CryptoKey || (webcrypto && webcrypto.CryptoKey);
        module.exports = factory(
            require('./myencodingutil.js'),
            require('./myasn1util.js'),
            webcrypto,
            CryptoKey
        );
    } else {
        root.mykeyutil = factory(
            root.myencodingutil,
            root.myasn1util,
            root.crypto,
            root.CryptoKey
        );
    }
})(typeof globalThis !== 'undefined' ? globalThis : this, function (enc, asn1, crypto, CryptoKey) {

// values from IANA COSE Algorithms registry
// https://www.iana.org/assignments/cose/cose.xhtml#algorithms
// if you want to force the client to only support one or a subset of credential algorithms
// change this to the appropriate value
const allAlgorithms = [ -7, -8, -35, -36, -37, -38, -39, -48, -49, -50, -257, -258, -259, -65535 ];

const availableAlgorithms = [];

/**
 * Extracts the bytes from an array beginning at index start, and continuing until
 * index end-1 or the end of the array is reached. Pass -1 for end if you want to
 * parse till the end of the array.
 */
function bytesFromArray(o, start, end) {
	// o may be a normal array of bytes, or it could be a JSON encoded Uint8Array
	let len = o.length;
	if (len == null) {
		len = Object.keys(o).length;
	}

	let result = [];
	for (let i = start; (end == -1 || i < end) && i < len; i++) {
		result.push(o[i]);
	}
	return result;
}

/*
* This array contains a set of objects - one for each of the key algorithms supported by
* these functions. Each object contains the following properties:
*  name: the name of the signing algorithm
*  algId: the algorithm id from the IANA registry (https://www.iana.org/assignments/cose/cose.xhtml#algorithms)
*  coseKeyType: the COSE key type
*  coseKeyAlg: the COSE algorithm id
* createParams: the parameters to use when creating a new key (or importing a key) used by this algorithm
* signParams: the parameters to use when signing a message with this key type
* verifyParams: the parameters to use when verifying a message with this key type
* 
* The createParams and signParams properties are used when creating a new key of this type, or importing a key of this type.
* The verifyParams property is used when verifying a message with this key type.
* 
* The createParams property is an object that is passed to the Web Cryptography API's subtle.generateKey() and subtle.importKey() methods.
* The signParams property is an algorithm identifier that is passed to the Web Cryptography API's subtle.sign() method.
* The verifyParams property is an algorithm identifier that is passed to the Web Cryptography API's subtle.verify() method.
* 
*/
const SUPPORTED_ALGS = [ 
    // RS256, -257
    {
        name: 'RS256',
        algId: -257,
        coseKeyType: 3,
        coseKeyAlg: -257,
        createParams: {
            name: 'RSASSA-PKCS1-v1_5',
            hash: 'SHA-256',
            modulusLength: 2048,
            publicExponent: new Uint8Array([1,0,1])
        },
        signParams: 'RSASSA-PKCS1-v1_5',
        verifyParams: 'RSASSA-PKCS1-v1_5',
        getPublicKeyCOSE: function(kp) {
            return crypto.subtle.exportKey('jwk', (kp instanceof CryptoKey ? kp : kp.publicKey))
            .then((jwkPK) => {
                return {
                        "1": this.coseKeyType, // kty
                        "3": this.coseKeyAlg, // alg
                        "-1": enc.b64uToBytes(jwkPK.n), // n
                        "-2": [1,0,1], // exponent 65537
                };
            });
        },
        getPublicKeyFromCOSE: function(coseKey) {
            let jwkPk = {
                    "alg": this.name,
                    "e": enc.bytesToB64u(coseKey["-2"]),
                    "ext": true,
                    "key_ops": [
                        "verify"
                    ],
                    "kty": "RSA",
                    "n": enc.bytesToB64u(coseKey["-1"])
                };
            return crypto.subtle.importKey(
                "jwk",
                jwkPk,
                this.createParams,
                true,
                ["verify"]
            );
        }
    }, 
    // RS384, -258
    {
        name: 'RS384',
        algId: -258,
        coseKeyType: 3,
        coseKeyAlg: -258,
        createParams: {
            name: 'RSASSA-PKCS1-v1_5',
            hash: 'SHA-384',
            modulusLength: 2048,
            publicExponent: new Uint8Array([1,0,1])
        },
        signParams: 'RSASSA-PKCS1-v1_5',
        verifyParams: 'RSASSA-PKCS1-v1_5',
        getPublicKeyCOSE: function(kp) {
            return crypto.subtle.exportKey('jwk', (kp instanceof CryptoKey ? kp : kp.publicKey))
            .then((jwkPK) => {
                return {
                        "1": this.coseKeyType, // kty
                        "3": this.coseKeyAlg, // alg
                        "-1": enc.b64uToBytes(jwkPK.n), // n
                        "-2": [1,0,1], // exponent 65537
                };
            });
        },
        getPublicKeyFromCOSE: function(coseKey) {
            let jwkPk = {
                    "alg": this.name,
                    "e": enc.bytesToB64u(coseKey["-2"]),
                    "ext": true,
                    "key_ops": [
                        "verify"
                    ],
                    "kty": "RSA",
                    "n": enc.bytesToB64u(coseKey["-1"])
                };
            return crypto.subtle.importKey(
                "jwk",
                jwkPk,
                this.createParams,
                true,
                ["verify"]
            );
        }
    }, 
    // RS512, -259
    {
        name: 'RS512',
        algId: -259,
        coseKeyType: 3,
        coseKeyAlg: -259,
        createParams: {
            name: 'RSASSA-PKCS1-v1_5',
            hash: 'SHA-512',
            modulusLength: 2048,
            publicExponent: new Uint8Array([1,0,1])
        },
        signParams: 'RSASSA-PKCS1-v1_5',
        verifyParams: 'RSASSA-PKCS1-v1_5',
        getPublicKeyCOSE: function(kp) {
            return crypto.subtle.exportKey('jwk', (kp instanceof CryptoKey ? kp : kp.publicKey))
            .then((jwkPK) => {
                return {
                        "1": this.coseKeyType, // kty
                        "3": this.coseKeyAlg, // alg
                        "-1": enc.b64uToBytes(jwkPK.n), // n
                        "-2": [1,0,1], // exponent 65537
                };
            });
        },
        getPublicKeyFromCOSE: function(coseKey) {
            let jwkPk = {
                    "alg": this.name,
                    "e": enc.bytesToB64u(coseKey["-2"]),
                    "ext": true,
                    "key_ops": [
                        "verify"
                    ],
                    "kty": "RSA",
                    "n": enc.bytesToB64u(coseKey["-1"])
                };
            return crypto.subtle.importKey(
                "jwk",
                jwkPk,
                this.createParams,
                true,
                ["verify"]
            );
        }
    }, 
    // RS1, -65535
    {
        name: 'RS1',
        algId: -65535,
        coseKeyType: 3,
        coseKeyAlg: -65535,
        createParams: {
            name: 'RSASSA-PKCS1-v1_5',
            hash: 'SHA-1',
            modulusLength: 2048,
            publicExponent: new Uint8Array([1,0,1])
        },
        signParams: 'RSASSA-PKCS1-v1_5',
        verifyParams: 'RSASSA-PKCS1-v1_5',
        getPublicKeyCOSE: function(kp) {
            return crypto.subtle.exportKey('jwk', (kp instanceof CryptoKey ? kp : kp.publicKey))
            .then((jwkPK) => {
                return {
                        "1": this.coseKeyType, // kty
                        "3": this.coseKeyAlg, // alg
                        "-1": enc.b64uToBytes(jwkPK.n), // n
                        "-2": [1,0,1], // exponent 65537
                };
            });
        },
        getPublicKeyFromCOSE: function(coseKey) {
            let jwkPk = {
                    "alg": this.name,
                    "e": enc.bytesToB64u(coseKey["-2"]),
                    "ext": true,
                    "key_ops": [
                        "verify"
                    ],
                    "kty": "RSA",
                    "n": enc.bytesToB64u(coseKey["-1"])
                };
            return crypto.subtle.importKey(
                "jwk",
                jwkPk,
                this.createParams,
                true,
                ["verify"]
            );
        }
    }, 
    // ES256, -7
    {
        name: 'ES256',
        algId: -7,
        coseKeyType: 2,
        coseKeyAlg: -7,
        createParams: {
            name: 'ECDSA',
            namedCurve: 'P-256'
        },
        signParams: {
            name: 'ECDSA',
            hash: 'SHA-256'
        },
        verifyParams: {
            name: 'ECDSA',
            hash: 'SHA-256'
        },
        getPublicKeyCOSE : function(kp) {
            return crypto.subtle.exportKey('jwk', (kp instanceof CryptoKey ? kp : kp.publicKey))
            .then((jwkPK) => {
                return {
                        "1": this.coseKeyType, // kty
                        "3": this.coseKeyAlg, // alg
                        "-1": 1, // crv
                        "-2": enc.b64uToBytes(jwkPK.x), // xCoordinate
                        "-3": enc.b64uToBytes(jwkPK.y) // yCoordinate
                };
            });
        },
        getPublicKeyFromCOSE: function(coseKey) {
            let jwkPk = {
                    "kty": "EC",
                    "crv": this.createParams.namedCurve,
                    "key_ops": [
                        "verify"
                    ],
                    "ext": true,
                    "x": enc.bytesToB64u(coseKey["-2"]),
                    "y": enc.bytesToB64u(coseKey["-3"])
                };
            return crypto.subtle.importKey(
                "jwk",
                jwkPk,
                this.createParams,
                true,
                ["verify"]
            );
        }
    },
    // Ed25519, -8
    {
        name: 'Ed25519',
        algId: -8,
        coseKeyType: 1,
        coseKeyAlg: -8,
        createParams: 'Ed25519',
        signParams: 'Ed25519',
        verifyParams: 'Ed25519',
        getPublicKeyCOSE: function(kp) {
            return crypto.subtle.exportKey('jwk', (kp instanceof CryptoKey ? kp : kp.publicKey))
            .then((jwkPK) => {
                return {
                        "1": this.coseKeyType, // kty
                        "3": this.coseKeyAlg, // alg
                        "-1": 6, // crv
                        "-2": enc.b64uToBytes(jwkPK.x)// xCoordinate
                };
            });
        },
        getPublicKeyFromCOSE: function(coseKey) {
            let jwkPk = {
                "alg": this.name,
                "crv": this.name,
                "ext": true,
                "key_ops": [
                    "verify"
                ],
                "kty": "OKP",
                "x": enc.bytesToB64u(coseKey["-2"])
            };
            return crypto.subtle.importKey(
                "jwk",
                jwkPk,
                this.createParams,
                true,
                ["verify"]
            );
        }
    },
    // ES384, -35
    {
        name: 'ES384',
        algId: -35,
        coseKeyType: 2,
        coseKeyAlg: -35,
        createParams: {
            name: 'ECDSA',
            namedCurve: 'P-384'
        },
        signParams: {
            name: 'ECDSA',
            hash: 'SHA-384'
        },
        verifyParams: {
            name: 'ECDSA',
            hash: 'SHA-384'
        },
        getPublicKeyCOSE : function(kp) {
            return crypto.subtle.exportKey('jwk', (kp instanceof CryptoKey ? kp : kp.publicKey))
            .then((jwkPK) => {
                return {
                        "1": this.coseKeyType, // kty
                        "3": this.coseKeyAlg, // alg
                        "-1": 2, // crv
                        "-2": enc.b64uToBytes(jwkPK.x), // xCoordinate
                        "-3": enc.b64uToBytes(jwkPK.y) // yCoordinate
                };
            });
        },
        getPublicKeyFromCOSE: function(coseKey) {
            let jwkPk = {
                    "kty": "EC",
                    "crv": this.createParams.namedCurve,
                    "key_ops": [
                        "verify"
                    ],
                    "ext": true,
                    "x": enc.bytesToB64u(coseKey["-2"]),
                    "y": enc.bytesToB64u(coseKey["-3"])
                };
            return crypto.subtle.importKey(
                "jwk",
                jwkPk,
                this.createParams,
                true,
                ["verify"]
            );
        }
    }, 
    // ES512, -36
    {
        name: 'ES512',
        algId: -36,
        coseKeyType: 2,
        coseKeyAlg: -36,
        createParams: {
            name: 'ECDSA',
            namedCurve: 'P-521'
        },
        signParams: {
            name: 'ECDSA',
            hash: 'SHA-512'
        },
        verifyParams: {
            name: 'ECDSA',
            hash: 'SHA-512'
        },
        getPublicKeyCOSE : function(kp) {
            return crypto.subtle.exportKey('jwk', (kp instanceof CryptoKey ? kp : kp.publicKey))
            .then((jwkPK) => {
                return {
                        "1": this.coseKeyType, // kty
                        "3": this.coseKeyAlg, // alg
                        "-1": 3, // crv
                        "-2": enc.b64uToBytes(jwkPK.x), // xCoordinate
                        "-3": enc.b64uToBytes(jwkPK.y) // yCoordinate
                };
            });
        },
        getPublicKeyFromCOSE: function(coseKey) {
            let jwkPk = {
                    "kty": "EC",
                    "crv": this.createParams.namedCurve,
                    "key_ops": [
                        "verify"
                    ],
                    "ext": true,
                    "x": enc.bytesToB64u(coseKey["-2"]),
                    "y": enc.bytesToB64u(coseKey["-3"])
                };
            return crypto.subtle.importKey(
                "jwk",
                jwkPk,
                this.createParams,
                true,
                ["verify"]
            );
        }
    }, 
    // PS256, -37
    {
        name: 'PS256',
        algId: -37,
        coseKeyType: 3,
        coseKeyAlg: -37,
        createParams: {
            name: 'RSA-PSS',
            hash: 'SHA-256',
            modulusLength: 2048,
            publicExponent: new Uint8Array([1,0,1])
        },
        signParams: {
            name: 'RSA-PSS',
            saltLength: 32 // from https://www.rfc-editor.org/rfc/rfc8230.html#section-2 
        },
        verifyParams: {
            name: 'RSA-PSS',
            saltLength: 32 // from https://www.rfc-editor.org/rfc/rfc8230.html#section-2 
        },
        getPublicKeyCOSE: function(kp) {
            return crypto.subtle.exportKey('jwk', (kp instanceof CryptoKey ? kp : kp.publicKey))
            .then((jwkPK) => {
                return {
                        "1": this.coseKeyType, // kty
                        "3": this.coseKeyAlg, // alg
                        "-1": enc.b64uToBytes(jwkPK.n), // n
                        "-2": [1,0,1], // exponent 65537
                };
            });
        },
        getPublicKeyFromCOSE: function(coseKey) {
            let jwkPk = {
                    "alg": this.name,
                    "e": enc.bytesToB64u(coseKey["-2"]),
                    "ext": true,
                    "key_ops": [
                        "verify"
                    ],
                    "kty": "RSA",
                    "n": enc.bytesToB64u(coseKey["-1"])
                };
            return crypto.subtle.importKey(
                "jwk",
                jwkPk,
                this.createParams,
                true,
                ["verify"]
            );
        }
    },
    // PS384, -38
    {
        name: 'PS384',
        algId: -38,
        coseKeyType: 3,
        coseKeyAlg: -38,
        createParams: {
            name: 'RSA-PSS',
            hash: 'SHA-384',
            modulusLength: 2048,
            publicExponent: new Uint8Array([1,0,1])
        },
        signParams: {
            name: 'RSA-PSS',
            saltLength: 48 // from https://www.rfc-editor.org/rfc/rfc8230.html#section-2 
        },
        verifyParams: {
            name: 'RSA-PSS',
            saltLength: 48 // from https://www.rfc-editor.org/rfc/rfc8230.html#section-2 
        },
        getPublicKeyCOSE: function(kp) {
            return crypto.subtle.exportKey('jwk', (kp instanceof CryptoKey ? kp : kp.publicKey))
            .then((jwkPK) => {
                return {
                        "1": this.coseKeyType, // kty
                        "3": this.coseKeyAlg, // alg
                        "-1": enc.b64uToBytes(jwkPK.n), // n
                        "-2": [1,0,1], // exponent 65537
                };
            });
        },
        getPublicKeyFromCOSE: function(coseKey) {
            let jwkPk = {
                    "alg": this.name,
                    "e": enc.bytesToB64u(coseKey["-2"]),
                    "ext": true,
                    "key_ops": [
                        "verify"
                    ],
                    "kty": "RSA",
                    "n": enc.bytesToB64u(coseKey["-1"])
                };
            return crypto.subtle.importKey(
                "jwk",
                jwkPk,
                this.createParams,
                true,
                ["verify"]
            );
        }
    },
    // PS512, -39
    {
        name: 'PS512',
        algId: -39,
        coseKeyType: 3,
        coseKeyAlg: -39,
        createParams: {
            name: 'RSA-PSS',
            hash: 'SHA-512',
            modulusLength: 2048,
            publicExponent: new Uint8Array([1,0,1])
        },
        signParams: {
            name: 'RSA-PSS',
            saltLength: 64 // from https://www.rfc-editor.org/rfc/rfc8230.html#section-2 
        },
        verifyParams: {
            name: 'RSA-PSS',
            saltLength: 64 // from https://www.rfc-editor.org/rfc/rfc8230.html#section-2 
        },
        getPublicKeyCOSE: function(kp) {
            return crypto.subtle.exportKey('jwk', (kp instanceof CryptoKey ? kp : kp.publicKey))
            .then((jwkPK) => {
                return {
                        "1": this.coseKeyType, // kty
                        "3": this.coseKeyAlg, // alg
                        "-1": enc.b64uToBytes(jwkPK.n), // n
                        "-2": [1,0,1], // exponent 65537
                };
            });
        },
        getPublicKeyFromCOSE: function(coseKey) {
            let jwkPk = {
                    "alg": this.name,
                    "e": enc.bytesToB64u(coseKey["-2"]),
                    "ext": true,
                    "key_ops": [
                        "verify"
                    ],
                    "kty": "RSA",
                    "n": enc.bytesToB64u(coseKey["-1"])
                };
            return crypto.subtle.importKey(
                "jwk",
                jwkPk,
                this.createParams,
                true,
                ["verify"]
            );
        }
    },
    // ML-DSA-44, -48
    {
        name: 'ML-DSA-44',
        algId: -48,
        coseKeyType: 7,
        coseKeyAlg: -48,
        createParams: 'ML-DSA-44',
        signParams: 'ML-DSA-44',
        verifyParams: 'ML-DSA-44',
        getPublicKeyCOSE: function(kp) {
            return crypto.subtle.exportKey('jwk', (kp instanceof CryptoKey ? kp : kp.publicKey))
            .then((jwkPK) => {
                return {
                        "1": this.coseKeyType, // kty
                        "3": this.coseKeyAlg, // alg
                        "-1": enc.b64uToBytes(jwkPK.pub) // pub
                };
            });
        },
        getPublicKeyFromCOSE: function(coseKey) {
            let jwkPk = {
                "key_ops": [
                    "verify"
                ],
                "ext": true,
                "kty": "AKP",
                "alg": this.name,
                "pub": enc.bytesToB64u(coseKey["-1"])
            };
            return crypto.subtle.importKey(
                "jwk",
                jwkPk,
                this.createParams,
                true,
                ["verify"]
            );
        }
    },
    // ML-DSA-65, -49
    {
        name: 'ML-DSA-65',
        algId: -49,
        coseKeyType: 7,
        coseKeyAlg: -49,
        createParams: 'ML-DSA-65',
        signParams: 'ML-DSA-65',
        verifyParams: 'ML-DSA-65',
        getPublicKeyCOSE: function(kp) {
            return crypto.subtle.exportKey('jwk', (kp instanceof CryptoKey ? kp : kp.publicKey))
            .then((jwkPK) => {
                return {
                        "1": this.coseKeyType, // kty
                        "3": this.coseKeyAlg, // alg
                        "-1": enc.b64uToBytes(jwkPK.pub) // pub
                };
            });
        },
        getPublicKeyFromCOSE: function(coseKey) {
            let jwkPk = {
                "key_ops": [
                    "verify"
                ],
                "ext": true,
                "kty": "AKP",
                "alg": this.name,
                "pub": enc.bytesToB64u(coseKey["-1"])
            };
            return crypto.subtle.importKey(
                "jwk",
                jwkPk,
                this.createParams,
                true,
                ["verify"]
            );
        }
    },
    // ML-DSA-87, -50
    {
        name: 'ML-DSA-87',
        algId: -50,
        coseKeyType: 7,
        coseKeyAlg: -50,
        createParams: 'ML-DSA-87',
        signParams: 'ML-DSA-87',
        verifyParams: 'ML-DSA-87',
        getPublicKeyCOSE: function(kp) {
            return crypto.subtle.exportKey('jwk', (kp instanceof CryptoKey ? kp : kp.publicKey))
            .then((jwkPK) => {
                return {
                        "1": this.coseKeyType, // kty
                        "3": this.coseKeyAlg, // alg
                        "-1": enc.b64uToBytes(jwkPK.pub) // pub
                };
            });
        },
        getPublicKeyFromCOSE: function(coseKey) {
            let jwkPk = {
                "key_ops": [
                    "verify"
                ],
                "ext": true,
                "kty": "AKP",
                "alg": this.name,
                "pub": enc.bytesToB64u(coseKey["-1"])
            };
            return crypto.subtle.importKey(
                "jwk",
                jwkPk,
                this.createParams,
                true,
                ["verify"]
            );
        }
    }
];

/**
 * The init function should be called once to initialize the availableAlgorithms array.
 * This is done by attempting to generate a keypair for each algorithm listed in allAlgorithms.
 * If an algorithm is supported by the SubtleCrypto API implementation, 
 * it will be added to the availableAlgorithms array.
 * 
 * @returns a Promise that should be resolved before calling any other mykeyutil functions.
 */
function init() {
    let allPromises = [];
    // discovery of available key types from subset of key types
    allAlgorithms.forEach((k) => {
            allPromises.push(
                generateKeypair(k)
                .then(kp => {
                    if (availableAlgorithms.indexOf(k) < 0) {
                        availableAlgorithms.push(k);
                    }                    
                }).catch((e) => {
                }));
            });
    return Promise.all(allPromises).then(() => {
        console.log("The supported algorithms are: ", availableAlgorithms.sort());
        console.log("The unavailable algorithms are: ", allAlgorithms.filter(alg => availableAlgorithms.indexOf(alg) < 0).sort());
    });
}


/**
 * Determine if a particular algorithm ID is supported. Must be called after init()
 * @param algId 
 * @returns true of the algorithm is supported, false otherwise
 */
function supportsPubKeyCredParam(algId) {
    return availableAlgorithms.indexOf(algId) >= 0;
}

/**
 * Attempts to generate a keypair for the specified algorithm ID.
 * @param algId 
 * @returns a Promise that resolves to a keypair object containing the algorithm id, and public and private keys.
 * Will be rejected if the algorithm is not supported.
 */
function generateKeypair(algId) {
    return new Promise((resolve, reject) => {
        let supportedAlgInfo = SUPPORTED_ALGS.find(alg => alg.algId === algId);
        if (supportedAlgInfo) {
            crypto.subtle.generateKey(supportedAlgInfo.createParams, true, ['sign', 'verify'])
            .then(kp => {
                resolve({
                    algId: algId,
                    publicKey: kp.publicKey,
                    privateKey: kp.privateKey
                });
            }).catch((e) => {
                reject(e);
            });
        } else {
            reject(new Error("Unsupported algorithm: " + algId));
        }
    });
}

/**
 * Returns a Promise which will extract the private key as hex string from a private CryptoKey or keypair previously generated with generateKeypair
 * @param kp - can be the keypair, or a private CryptoKey
 * @returns a Promise resolving to the hex string of the private key bytes.
 */
function getPrivateKeyHex(kp) {
    let privKey = (kp instanceof CryptoKey) ? kp : kp.privateKey;
    return crypto.subtle.exportKey('pkcs8', privKey)
    .then((privKeyAB) => {
        return enc.bytesToHex(privKeyAB);
    });
}

/**
 * Returns a Promise which will extract the public key as hex string from a public CryptoKey or keypair previously generated with generateKeypair
 * @param kp - can be the keypair, or a private CryptoKey
 * @returns a Promise resolving to the hex string of the public key bytes.
 */
function getPublicKeyHex(kp) {
    let pubKey = (kp instanceof CryptoKey) ? kp : kp.publicKey;
    return crypto.subtle.exportKey('spki', pubKey)
    .then((pubKeyAB) => {
        return enc.bytesToHex(pubKeyAB);
    });
}

/**
 * Returns a Promise which will resolve to the PEM string of the given CryptoKey
 * @param k - the CryptoKey to convert to PEM
 * @returns a Promise which will resolve to the PEM string of the given CryptoKey
 */

function subtleKeyToPEM(k) {
    const prefix = "-----BEGIN " + (k.type == "private" ? "PRIVATE KEY" : "PUBLIC KEY") + "-----\n";
    const suffix = "\n-----END " + (k.type == "private" ? "PRIVATE KEY" : "PUBLIC KEY") + "-----";

    return crypto.subtle.exportKey(k.type == "private" ? 'pkcs8' : 'spki', k)
    .then((pemStrAB) => {
        return enc.bytesToB64(pemStrAB);
    }).then((pemStr) => {
        // add the prefix and suffix, and split the base64 string into 64 character lines
        return prefix + pemStr.match(/.{1,64}/g).join('\n') + suffix;
    });
}

/**
 * Returns a Promise which resolves to the PEM string of a public key from either a
 * CryptoKey or a keypair previously generated by generateKeypair
 * 
 * @param kp - Either a CryptoKey public key or a keypair previously generated by generateKeypair
 * @returns a Promise which resolves to the PEM string
 */
function getPublicKeyPEM(kp) {
    let pubKey = (kp instanceof CryptoKey) ? kp : kp.publicKey;
    return subtleKeyToPEM(pubKey);
}

/**
 * Returns a Promise which resolves to the PEM string of a private key from either a
 * CryptoKey or a keypair previously generated by generateKeypair
 * 
 * @param kp - Either a CryptoKey private key or a keypair previously generated by generateKeypair
 * @returns a Promise which resolves to the PEM string
 */
function getPrivateKeyPEM(kp) {
    let privKey = (kp instanceof CryptoKey) ? kp : kp.privateKey;
    return subtleKeyToPEM(privKey);
}

/**
 * Given a particular algorithm ID and the private key hex bytes, return a Promise which resolves to
 * the private key as a CryptoKey
 * 
 * @param algId - The desired algId from the supported algorithms
 * @param hex - The hex string of the private key, as previous obtained from getPrivateKeyHex
 * @returns a Promise which resolves to the private key as a CryptoKey
 */
function getPrivateKeyFromHex(algId, hex) {
    return new Promise((resolve, reject) => {
        let supportedAlgInfo = SUPPORTED_ALGS.find(alg => alg.algId === algId);
        if (supportedAlgInfo) {
            crypto.subtle.importKey(
                "pkcs8",
                new Uint8Array(enc.hexToBytes(hex)),
                supportedAlgInfo.createParams,
                true,
                ["sign"]
            ).then(key => {
                resolve(key);
            }).catch((e) => {
                reject(e);
            });
        } else {
            reject(new Error("Unsupported algorithm: " + algId));
        }
    });
}

/**
 * Given a particular algorithm ID and the public key hex bytes, return a Promise which resolves to
 * the public key as a CryptoKey
 * 
 * @param algId - The desired algId from the supported algorithms
 * @param hex - The hex string of the public key, as previous obtained from getPublicKeyHex
 * @returns a Promise which resolves to the public key as a CryptoKey
 */

function getPublicKeyFromHex(algId, hex) {
    return new Promise((resolve, reject) => {
        let supportedAlgInfo = SUPPORTED_ALGS.find(alg => alg.algId === algId);
        if (supportedAlgInfo) {
            crypto.subtle.importKey(
                "spki",
                new Uint8Array(enc.hexToBytes(hex)),
                supportedAlgInfo.createParams,
                true,
                ["verify"]
            ).then(key => {
                resolve(key);
            }).catch((e) => {
                reject(e);
            });
        } else {
            reject(new Error("Unsupported algorithm: " + algId));
        }
    });
}

/**
 * Returns a Promise which resolves to the COSE public key from either a
 * CryptoKey public key or a keypair previously generated by generateKeypair
 * 
 * @param algId - The desired algId from the supported algorithms
 * @param kp - Either a CryptoKey public key or a keypair previously generated by generateKeypair
 * @returns a Promise which resolves to the COSE public key
 */
async function getPublicKeyCOSE(algId, kp) {
    return new Promise((resolve, reject) => {
        let supportedAlgInfo = SUPPORTED_ALGS.find(alg => alg.algId === algId);
        if (supportedAlgInfo) {
            return supportedAlgInfo.getPublicKeyCOSE(kp).then(coseKey => {
                resolve(coseKey);
            }).catch((e) => {
                reject(e);
            });
        } else {
            reject(new Error("Unsupported algorithm: " + algId));
        }
    });
}

/**
 * Returns a Promise which resolves to the CryptoKey public key from a coseKey if possible
 * 
 * @param coseKey - The coseKey from which to generate a public CryptoKey
 * @returns a Promise which resolves to the CryptoKey
 */
function getPublicKeyFromCOSE(coseKey) {
    return new Promise((resolve, reject) => {
        let supportedAlgInfo = SUPPORTED_ALGS.find(alg => alg.coseKeyType == coseKey["1"] && alg.coseKeyAlg == coseKey["3"]);
        if (supportedAlgInfo) {
            supportedAlgInfo.getPublicKeyFromCOSE(coseKey)
            .then((publicKey) => {
                resolve(publicKey);
            }).catch((e) => {
                reject(e);
            });
        } else {
            reject(new Error("Unsupported key type and or algorithm in coseKey: " + JSON.stringify(coseKey)));
        }
    });
}

/**
 * Returns a Promise which resolves to the JWK public key from a coseKey if possible
 * 
 * @param coseKey - The coseKey from which to generate a JWK
 * @returns a Promise which resolves to the JWK
 */
function getJWKPublicKeyFromCOSE(coseKey) {
    return getPublicKeyFromCOSE(coseKey)
    .then((pk) => {
        return crypto.subtle.exportKey('jwk', pk);
    });
}

/**
 * Returns a Promise which resolves to the PEM public key from a coseKey if possible
 * 
 * @param coseKey - The coseKey from which to generate PEM
 * @returns a Promise which resolves to the PEM
 */
function getPEMPublicKeyFromCOSE(coseKey) {
    return getPublicKeyFromCOSE(coseKey)
    .then((pk) => {
        return subtleKeyToPEM(pk);
    });
}

/**
 * Returns a Promise which converts the bytes of an asn1-encoded X509 ceritificate or raw public key
 * into a CryptoKey public key
 * 
 * @param cert - The bytes of the asn1-encoded X509 certificate or raw public key
 * @param verificationAlgorithmId - The verification algorithm id of the public key
 * @returns a Promise which resolves to the CryptoKey public key
 */
function getPublicKeyFromCertBytes(cert, verificationAlgorithmId) {
    return new Promise((resolve, reject) => {
        if (cert != null && cert.length == 65 && cert[0] == 0x04) {
            // assume this is a raw public key EC
            crypto.subtle.importKey(
                "raw",
                new Uint8Array(cert).buffer,
                {
                    name: "ECDSA",
                    namedCurve: "P-256"
                },
                true,
                ["verify"]
            ).then((pk) => {
                resolve(pk);
            }).catch((e) => {
                reject(e);
            });
        } else {
            // assume this is an X509 certificate - we need to extract the spki and import that
            let supportedSPKIAlgorithms = [
                // EC public key
                "1.2.840.10045.2.1",

                // RSA public key
                "1.2.840.113549.1.1.1",

                // ML-DSA-44 (alg -48), ML-DSA-65 (alg -49), ML-DSA-87 (alg -50)
                "2.16.840.1.101.3.4.3.17",
                "2.16.840.1.101.3.4.3.18",
                "2.16.840.1.101.3.4.3.19"
            ];

            // this is really a sanity check for the types of subject public keys we support in a certificate
            let certSPKI = asn1.getCertificateSPKI(cert);
            let spkiAlgorithm = certSPKI.algorithm;
            if (supportedSPKIAlgorithms.indexOf(spkiAlgorithm) < 0) {
                reject("Certificate subject public key algorithm " + spkiAlgorithm + " is not supported yet.");
                return;
            }

            let supportedAlgInfo = SUPPORTED_ALGS.find(alg => alg.algId === verificationAlgorithmId);
            if (supportedAlgInfo == null) {
                reject("Verification algorithm " + verificationAlgorithmId + " is not supported.");
                return;
            }

            crypto.subtle.importKey(
                'spki',
                new Uint8Array(certSPKI.spkiBytes).buffer,
                supportedAlgInfo.createParams,
                true,
                ["verify"]
            ).then((pk) => {
                resolve(pk);
            }).catch((e) => {
                reject(e);
            });
        }
    });
}

/**
 * Encodes a number as an ASN.1 length and returns result as a hex string
 */
function asn1encodeLengthAsHex(len) {
    let result = null;
    if (len > 0 && len < 128) {
        result = len.toString(16);
    } else if (len > 0) {
        // long form encoding
        let lenHex = len.toString(16);
        // prefix with a zero if not an even number of hex chars
        if (lenHex.length%2 != 0) {
            lenHex = "0" + lenHex;
        }
        let numBytesForHexChars = lenHex.length / 2;
        result = (128+numBytesForHexChars).toString(16) + lenHex;

    }
    return result;
}

/**
 * Given an algorithm ID and the private key as a CryptoKey, return a Promise which resolves to 
 * the bytes of a signature over the data in a format suitable for WebAuthn signatures
 * 
 * @param algId - The desired signing algorithm ID
 * @param privateKey - The CryptoKey private key to sign with
 * @param data - The bytes of the data to sign
 * @returns - A Promise which resolves to the bytes of the signature as an array
 */
function signBytesWithPrivateKey(algId, privateKey, data) {
    let supportedAlgInfo = SUPPORTED_ALGS.find(alg => alg.algId === algId);
    return crypto.subtle.sign(supportedAlgInfo.signParams, privateKey, new Uint8Array(data).buffer)
    .then((sigArrayBuffer) => {
        // ECDSA signatures need to be ASN.1 encoded per https://www.w3.org/TR/webauthn-2/#sctn-signature-attestation-types
        // inspiration from: https://stackoverflow.com/questions/39554165/ecdsa-signatures-between-node-js-and-webcrypto-appear-to-be-incompatible
        let result = null;
        if (algId === -7 || algId == -35 || algId == -36) {
            // Extract r and s and format in ASN1
            let signatureHex = enc.bytesToHex(sigArrayBuffer);
            let r = signatureHex.substring(0, signatureHex.length/2);
            let s = signatureHex.substring(signatureHex.length/2);
            let rPre = true;
            let sPre = true;

            // remove any zero-byte prefixes of r
            while(r.indexOf('00') === 0) {
                r = r.substring(2);
                rPre = false;
            }

            // pad r with leading zeros if necessary to make it unsigned
            if (rPre && parseInt(r.substring(0, 2), 16) > 127) {
                r = '00' + r;
            }

            // remove any zero-byte prefixes of s
            while(s.indexOf('00') === 0) {
                s = s.substring(2);
                sPre = false;
            }

            // pad s with leading zeros if necessary to make it unsigned
            if(sPre && parseInt(s.substring(0, 2), 16) > 127) {
                s = '00' + s;
            }

            // encode the two hex bytes of r and s in ASN1 format
            let payloadHex = '02' + asn1encodeLengthAsHex(r.length/2) + r + '02' + asn1encodeLengthAsHex(s.length/2) + s;
            // encode into a sequence
            let der = '30' + asn1encodeLengthAsHex(payloadHex.length/2) + payloadHex;

            // convert hex asn1 to byte array
            result = enc.hexToBytes(der);
        } else {
            // for all other signature types, just supply raw signature output in base64url format
            result = enc.arrayBufferToBytes(sigArrayBuffer);
        }
        return result;
    });
}

/**
 * Given an algorithm ID and the private key as a CryptoKey, return a Promise which resolves to 
 * the bytes of a signature over the data in a format suitable for WebAuthn signatures
 * 
 * @param algId - The desired signature verification  algorithm ID
 * @param publicKey - The CryptoKey public key to verify with
 * @param sigBaseBytes - The bytes of the data to verify the signature over
 * @param sigBytes - The bytes of the signature to verify
 * @returns - A Promise which resolves to true if signature is valid, false otherwise
 */
async function validateSignature(algId, publicKey, sigBaseBytes, sigBytes) {
    let supportedAlgInfo = SUPPORTED_ALGS.find(alg => alg.algId === algId);

    let sigAB = null;

    if (algId === -7 || algId == -35 || algId == -36) {
        // reverse what we did in the signBytesWithPrivateKey function
        let xBytes = null;
        let yBytes = null;
        let sig = asn1.berToJavaScript(sigBytes);
        if (sig.cls == 0 && sig.tag == 16 && sig.structured) {
            let sigSeq = asn1.berListToJavaScript(sig.contents);
            if (sigSeq != null && sigSeq.length == 2) {
                let r = sigSeq[0];
                let s = sigSeq[1];
                if (r.cls == 0 && r.tag == 2 && !r.structured) {
                    xBytes = r.contents;
                    // strip any leading zero bytes
                    while (xBytes.length > 0 && xBytes[0] == 0x00) {
                        xBytes = xBytes.slice(1);
                    }
                } else {
                    console.log("Invalid r value in signature");
                }
                if (s.cls == 0 && s.tag == 2 && !s.structured) {
                    yBytes = s.contents;
                    // strip any leading zero bytes
                    while (yBytes.length > 0 && yBytes[0] == 0x00) {
                        yBytes = yBytes.slice(1);
                    }
                } else {
                    console.log("Invalid s value in signature");
                }
            } else {
                console.log("Invalid DER signature sequence");
            }

            if (xBytes != null && yBytes != null) {
                // WebCrypto wants r and s as fixed-width big-endian values (the curve's field size), so restore any
                // leading zero bytes that were stripped above
                let componentLength = (algId == -7) ? 32 : ((algId == -35) ? 48 : 66);
                while (xBytes.length < componentLength) {
                    xBytes = [0].concat(xBytes);
                }
                while (yBytes.length < componentLength) {
                    yBytes = [0].concat(yBytes);
                }
                // join x and y into an array of bytes and set as ArrayBuffer
                sigAB = new Uint8Array(xBytes.concat(yBytes)).buffer;
            } else {
                console.log("Unable to determine signature components from DER signature");
            }
        } else {
            console.log("Invalid DER signature bytes");
        }
    } else {
        // for all other signature types, just use the bytes as is
        sigAB = new Uint8Array(sigBytes).buffer;
    }

    const sigBaseAB = new Uint8Array(sigBaseBytes).buffer;

    return crypto.subtle.verify(
        supportedAlgInfo.verifyParams,
        publicKey,
        sigAB,
        sigBaseAB
    );
}

/**
 * Utility function that returns a Promise to calculate the hex subject key identifier of a PEM certifcate
 * according to method 1 of https://tools.ietf.org/html/rfc5280#section-4.2.1.2
 * @param certBytes - The bytes of the asn1-encoded X509 certificate or raw public key
 * @returns {Promise<string>} - A Promise that resolves to the hex SKI
*/
function calculateSKI(certBytes) {
    let certSPKI = asn1.getCertificateSPKI(certBytes);
    return crypto.subtle.digest(
        { name: 'SHA-1' },
        new Uint8Array(certSPKI.keyBitsBytes)
    ).then(skiBytesAB => {
        return enc.bytesToHex(skiBytesAB);
    });
}

return {
    init: init,
    supportsPubKeyCredParam: supportsPubKeyCredParam,
    generateKeypair: generateKeypair,
    getPrivateKeyHex: getPrivateKeyHex,
    getPublicKeyHex: getPublicKeyHex,
    getPublicKeyPEM: getPublicKeyPEM,
    getPrivateKeyPEM: getPrivateKeyPEM,
    getPrivateKeyFromHex: getPrivateKeyFromHex,
    getPublicKeyFromHex: getPublicKeyFromHex,
    getPublicKeyCOSE: getPublicKeyCOSE,
    getPublicKeyFromCOSE: getPublicKeyFromCOSE,
    getJWKPublicKeyFromCOSE: getJWKPublicKeyFromCOSE,
    getPEMPublicKeyFromCOSE: getPEMPublicKeyFromCOSE,
    getPublicKeyFromCertBytes: getPublicKeyFromCertBytes,
    signBytesWithPrivateKey: signBytesWithPrivateKey,
    validateSignature: validateSignature,
    calculateSKI: calculateSKI
};

});

// mycertutil.js

// inspiration from https://blog.engelke.com/2014/10/21/web-crypto-and-x-509-certificates/

/**
 * Environment-neutral (UMD) module; depends on myencodingutil.js, myasn1util.js, mykeyutil.js and the JavaScript
 * language itself. mykeyutil.js is used only by the certificate builder (buildCertificate), to sign.
 * This file is shared, byte-for-byte identical, between fido2-node-clients, fido2viewer and the CMS.
 * The BER/DER decoding primitives (berToJavaScript, berListToJavaScript, berDecode, berTypeName, ...) live in
 * myasn1util.js and are not re-exported from here.
 *
 * Node:    const mycertutil = require('./mycertutil.js');
 * Browser: <script src="myencodingutil.js"></script>, <script src="myasn1util.js"></script>,
 *          <script src="mykeyutil.js"></script>, then <script src="mycertutil.js"></script> => global `mycertutil`
 */
(function (root, factory) {
    if (typeof module === 'object' && module.exports) {
        module.exports = factory(require('./myencodingutil.js'), require('./myasn1util.js'), require('./mykeyutil.js'));
    } else {
        root.mycertutil = factory(root.myencodingutil, root.myasn1util, root.mykeyutil);
    }
})(typeof globalThis !== 'undefined' ? globalThis : this, function (enc, asn1, mykeyutil) {

const berToJavaScript = asn1.berToJavaScript;
const berListToJavaScript = asn1.berListToJavaScript;
const berBitStringValue = asn1.berBitStringValue;
const berObjectIdentifierValue = asn1.berObjectIdentifierValue;
const certToDERBytes = asn1.certToDERBytes;
const isSequence = asn1.isSequence;

const EXTENSION_ID_PROCESSORS = {
    "2.5.29.17": parseSubjectAltName
}

const SPK_ALG_PROCESSORS = {
    "1.3.101.112" : parsePublicKeyED25519,
    "1.2.840.10045.2.1": parseECPublicKey,
    "1.2.840.113549.1.1.1": parseRSAKey,
    "2.16.840.1.101.3.4.3.17": parseMLDSA44,
    "2.16.840.1.101.3.4.3.18": parseMLDSA65,
    "2.16.840.1.101.3.4.3.19": parseMLDSA87
}

const OID_TO_COSE_PARAMS = {
    "1.2.840.10045.3.1.7": {
        kty: 2,
        alg: -7,
        crv: 1
    },
    "1.3.132.0.34": {
        kty: 2,
        alg: -35,
        crv: 2
    },
    "1.3.132.0.35": {
        kty: 2,
        alg: -36,
        crv: 3
    }
}


function parseCertificate(byteArray) {
    var asn1 = berToJavaScript(byteArray);
    if (asn1.cls !== 0 || asn1.tag !== 16 || !asn1.structured) {
        throw new Error("This can't be an X.509 certificate. Wrong data type.");
    }

    var cert = {asn1: asn1};  // Include the raw parser result for debugging
    var pieces = berListToJavaScript(asn1.contents);
    if (pieces.length !== 3) {
        throw new Error("Certificate contains more than the three specified children.");
    }

    cert.tbsCertificate     = parseTBSCertificate(pieces[0]);
    cert.signatureAlgorithm = parseAlgorithmIdentifier(pieces[1]);
    cert.signatureValue     = parseSignatureValue(pieces[2]);

    return cert;
}

function parseSignatureValue(asn1) {
    if (asn1.cls !== 0 || asn1.tag !== 3 || asn1.structured) {
        throw new Error("Bad signature value. Not a BIT STRING.");
    }
    var sig = {asn1: asn1};   // Useful for debugging
    sig.bits = berBitStringValue(asn1.contents);
    return sig;
}

function parseAlgorithmIdentifier(asn1) {
    if (asn1.cls !== 0 || asn1.tag !== 16 || !asn1.structured) {
        throw new Error("Bad algorithm identifier. Not a SEQUENCE.");
    }
    var alg = {asn1: asn1};
    var pieces = berListToJavaScript(asn1.contents);
    if (pieces.length > 2) {
        throw new Error("Bad algorithm identifier. Contains too many child objects.");
    }
    var encodedAlgorithm = pieces[0];
    if (encodedAlgorithm.cls !== 0 || encodedAlgorithm.tag !== 6 || encodedAlgorithm.structured) {
        throw new Error("Bad algorithm identifier. Does not begin with an OBJECT IDENTIFIER.");
    }
    alg.algorithm = berObjectIdentifierValue(encodedAlgorithm.contents);
    if (pieces.length === 2) {
        alg.parameters = {asn1: pieces[1]}; // Don't need this now, so not parsing it
    } else {
        alg.parameters = null;  // It is optional
    }
    return alg;
}

function parseTBSCertificate(asn1) {
    if (asn1.cls !== 0 || asn1.tag !== 16 || !asn1.structured) {
        throw new Error("This can't be a TBSCertificate. Wrong data type.");
    }
    var tbs = {asn1: asn1};  // Include the raw parser result for debugging
    var pieces = berListToJavaScript(asn1.contents);
    if (pieces.length < 7) {
        throw new Error("Bad TBS Certificate. There are fewer than the seven required children.");
    }
    tbs.version = pieces[0];
    tbs.serialNumber = pieces[1];
    tbs.signature = parseAlgorithmIdentifier(pieces[2]);
    tbs.issuer = pieces[3];
    tbs.validity = pieces[4];
    tbs.subject = pieces[5];
    tbs.subjectPublicKeyInfo = parseSubjectPublicKeyInfo(pieces[6]);

    if (pieces.length > 7) {
        let extensions = parseExtensions(pieces[7]);
        if (extensions != null && extensions.length > 0) {
            tbs.extensions = extensions;
        }
    }

    return tbs;  // Ignore optional fields for now
}

function parseSubjectPublicKeyInfo(asn1) {
    if (asn1.cls !== 0 || asn1.tag !== 16 || !asn1.structured) {
        throw new Error("Bad SPKI. Not a SEQUENCE.");
    }
    var spki = {asn1: asn1};
    var pieces = berListToJavaScript(asn1.contents);
    if (pieces.length !== 2) {
        throw new Error("Bad SubjectPublicKeyInfo. Wrong number of child objects.");
    }
    spki.algorithm = parseAlgorithmIdentifier(pieces[0]);
    spki.bits = berBitStringValue(pieces[1].contents);
    return spki;
}

function parseExtensions(asn1) {
    let result = null;
    // only a subset of known extensions are implemented
    if (asn1.cls !== 2 || asn1.tag !== 3 || !asn1.structured) {
        throw new Error("Bad Extensions - not a BIT STRING.");
    }

    if (asn1.contents != null && asn1.contents.length > 0) {
        result = parseExtensionsSequence(asn1.contents);
    }

    return result;
}

function parseExtensionsSequence(asn1) {
    let result = [];
    let extSequence = berToJavaScript(asn1);
    if (extSequence.cls !== 0 || extSequence.tag !== 16 || !extSequence.structured) {
        throw new Error("Bad Extensions Sequence - not a SEQUENCE.");
    }

    let extArray = berListToJavaScript(extSequence.contents);
    if (extArray != null && extArray.length > 0) {
        extArray.forEach(ext => {
            let parsedExtension = parseExtension(ext);
            if (parsedExtension != null) {
                result.push(parsedExtension);
            }
        });
    }
    return result;
}

function parseExtension(asn1) {
    let result = null;
    let critical = null;
    if (asn1.cls !== 0 || asn1.tag !== 16 || !asn1.structured) {
        throw new Error("Bad Extension - not a SEQUENCE.");
    }

    let extSequenceElements = berListToJavaScript(asn1.contents);
    if (extSequenceElements == null || (extSequenceElements.length != 2 && extSequenceElements.length != 3)) {
        throw new Error("Bad Extension - not a SEQUENCE of two or three elements.");
    }


    let extnID = berObjectIdentifierValue(extSequenceElements[0].contents);
    let nextIndex = 1;
    if (extSequenceElements.length > 2) {
        critical = parseBoolean(extSequenceElements[nextIndex]);
        if (critical == null) {
            throw new Error("Bad Extension - critical value not a boolean.");
        }
        nextIndex++;
    }
    let extensionOctetString = parseOctetString(extSequenceElements[nextIndex]);

    // what we do next depends entirely on the extension ID
    // this can develop over time, but for now we are only interested in 
    // coding up a solution to a subset of extensions
    let extensionProcessor = EXTENSION_ID_PROCESSORS[extnID];
    if (extensionProcessor != null) {
        let parsedExtensionContent = extensionProcessor(berToJavaScript(extensionOctetString));

        if (parsedExtensionContent != null) {
            result = {
                id: extnID,
                value: parsedExtensionContent
            };
            if (critical != null) {
                result["critical"] = critical;
            }
        }
    } else {
        //console.log("No extension processor defined for extension ID: " + extnID)
    }

    return result;
}

function parseBoolean(asn1) {
    if (asn1.cls !== 0 || asn1.tag !== 1) {
        throw new Error("Bad Boolean - not a BOOLEAN.");
    }
    return asn1.contents[0] === 0xFF;
}

function parseOID(asn1) {
    let result = null;
    if (asn1.cls !== 0 || asn1.tag !== 6) {
        throw new Error("Bad Extensions ID - not an OBJECT IDENTIFIER.");
    }

    if (asn1.contents.length > 0) {
        let resultStr = "";
        let i = 0;
        if (asn1.contents.length >= 1) {
            let firstByteVal = asn1.contents[i];
            resultStr = resultStr + Math.floor(firstByteVal/40) + "." + (firstByteVal % 40);
            i = i + 1;
            while (i < asn1.contents.length) {
                let n = 0;
                let byteVal = 0;
                do {
                    byteVal = asn1.contents[i];
                    n = n * 128 + (0x7F & byteVal)
                    i = i + 1
                } while (byteVal > 127 && i < asn1.contents.length);
                resultStr = resultStr + "." + n
            }
        }
        if (resultStr.length > 0) {
            result = resultStr;
        }
    }

    return result;
}

function parseOctetString(asn1) {
    let result = null;
    if (asn1.cls !== 0 || asn1.tag !== 4) {
        throw new Error("Bad Extensions value - not an OCTECT STRING.");
    }

    result = asn1.contents;

    return result;
}

function parseSubjectAltName(asn1) {
    let result = null;

    /* 
    * there can be several types of subjectAltName extensions.
    * Only the URI type has been implemented at present.
    */
    if (asn1.cls !== 0 || asn1.tag !== 16 || !asn1.structured) {
        throw new Error("Bad subjectAltName - not a SEQUENCE.");
    }

    result = [];

    let subjectAltNames = berListToJavaScript(asn1.contents);
    
    if (subjectAltNames != null && subjectAltNames.length > 0) {
        subjectAltNames.forEach(san => {
            // san.tag is the type of the name, 6 is URI
            if (san.tag === 6) {
                result.push({
                    type: "uri",
                    uri: bytesToString(san.contents)
                });
            } else {
                console.log("Not processing subjectAltName type: " + san.tag);
            }
        });
    }

    return result;
}

function bytesToString(byteArray) {
    return String.fromCharCode.apply(String, byteArray);
}

function removeLeadingZeroBytes(byteArray) {
    let result = byteArray;
    let i = 0;
    while (i < byteArray.length && byteArray[i] === 0) {
        i++;
    }
    if (i > 0) {
        result = byteArray.slice(i);
    }
    return result;
}

function parsePublicKeyED25519(pkSeq) {
    result = null;
    if (pkSeq.length === 2 && pkSeq[1].cls == 0 && pkSeq[1].tag === 3 && !pkSeq[1].structured) {
        result = {
            coseKey: {
                "1": 1, // kty
                "3": -8, // alg
                "-1": 6, // crv
                "-2": removeLeadingZeroBytes(pkSeq[1].contents)
            }
        }
    } else {
        console.log("parsePublicKeyED25519: unexpected pkSeq: " + JSON.stringify(pkSeq));
    }
    return result;
}

function parseECPublicKey(pkSeq) {
    result = null;

    // get the parameters from the algorithm sequence to determine the curve name
    let algIdSeq = berListToJavaScript(pkSeq[0].contents);
    if (algIdSeq.length === 2 && algIdSeq[1].cls === 0 && algIdSeq[1].tag === 6 && !algIdSeq[1].structured) {
        let curveOID = berObjectIdentifierValue(algIdSeq[1].contents);
        let coseParams = OID_TO_COSE_PARAMS[curveOID];
        if (coseParams != null) {
            if (pkSeq.length === 2 && pkSeq[1].cls == 0 && pkSeq[1].tag === 3 && !pkSeq[1].structured) {

                let pkBytesToInspect = removeLeadingZeroBytes(pkSeq[1].contents);
                if (pkBytesToInspect.length >= 1 && pkBytesToInspect[0] === 0x04) {
                    let xBytes = pkBytesToInspect.slice(1, (pkBytesToInspect.length-1) / 2 + 1);
                    let yBytes = pkBytesToInspect.slice((pkBytesToInspect.length-1) / 2 + 1);

                    result = {
                        coseKey: {
                            "1": coseParams.kty,
                            "3": coseParams.alg,
                            "-1": coseParams.crv,
                            "-2": xBytes,
                            "-3": yBytes
                        }
                    };
                } else {
                    console.log("parseECPublicKey: unexpected public key format: " + JSON.stringify(pkBytesToInspect));
                }
            } else {
                console.log("parseECPublicKey: unexpected pkSeq: " + JSON.stringify(pkSeq));
            }
        } else {
            console.log("parseECPublicKey: urecognized curveOID: " + curveOID);
        }
    } else {
        console.log("parseECPublicKey: unexpected algIdSeq: " + JSON.stringify(algIdSeq));
    }

    return result;
}

function parseRSAKey(pkSeq) {
    result = null;

    // get the n and exponent from the subjectPublicKey
    if (pkSeq.length === 2 && pkSeq[1].cls == 0 && pkSeq[1].tag === 3 && !pkSeq[1].structured) {
        let rsaPK = berToJavaScript(removeLeadingZeroBytes(pkSeq[1].contents));
        if (rsaPK.cls === 0 && rsaPK.tag === 16 && rsaPK.structured) {
            let rsaPKSeq = berListToJavaScript(rsaPK.contents);
            if (rsaPKSeq.length === 2 && rsaPKSeq[0].cls == 0 && rsaPKSeq[0].tag === 2 && !rsaPKSeq[0].structured
                && rsaPKSeq[1].cls == 0 && rsaPKSeq[1].tag === 2 && !rsaPKSeq[1].structured) {
                result = {
                    coseKey: {
                        "1": 3, // kty
                        //"3": -257, // alg - there is actually no way to know this with information avaialable in this function
                        "-1": removeLeadingZeroBytes(rsaPKSeq[0].contents), // n
                        "-2": removeLeadingZeroBytes(rsaPKSeq[1].contents), // exponent 65537
                    }
                };
            } else {
                console.log("parseRSAKey: unexpected rsaPKSeq: " + JSON.stringify(rsaPKSeq));    
            }
        } else {
            console.log("parseRSAKey: unexpected rsaPK: " + JSON.stringify(rsaPK));
        }
    } else {
        console.log("parseRSAKey: unexpected pkSeq: " + JSON.stringify(pkSeq));
    }

    return result;
}

function parseMLDSA44(pkSeq) {
    result = null;
    if (pkSeq.length === 2 && pkSeq[1].cls == 0 && pkSeq[1].tag === 3 && !pkSeq[1].structured) {
        result = {
            coseKey: {
                "1": 7, // kty
                "3": -48, // alg
                "-1": removeLeadingZeroBytes(pkSeq[1].contents), // pub
            }
        };
    } else {
        console.log("parseMLDSA44: unexpected pkSeq: " + JSON.stringify(pkSeq));
    }
    return result;
}

function parseMLDSA65(pkSeq) {
    result = null;
    if (pkSeq.length === 2 && pkSeq[1].cls == 0 && pkSeq[1].tag === 3 && !pkSeq[1].structured) {
        result = {
            coseKey: {
                "1": 7, // kty
                "3": -49, // alg
                "-1": removeLeadingZeroBytes(pkSeq[1].contents), // pub
            }
        };
    } else {
        console.log("parseMLDSA65: unexpected pkSeq: " + JSON.stringify(pkSeq));
    }
    return result;
}

function parseMLDSA87(pkSeq) {
    result = null;
    if (pkSeq.length === 2 && pkSeq[1].cls == 0 && pkSeq[1].tag === 3 && !pkSeq[1].structured) {
        result = {
            coseKey: {
                "1": 7, // kty
                "3": -50, // alg
                "-1": removeLeadingZeroBytes(pkSeq[1].contents), // pub
            }
        };
    } else {
        console.log("parseMLDSA87: unexpected pkSeq: " + JSON.stringify(pkSeq));
    }
    return result;
}

function parsePublicKeyBytes(byteArray) {
    let result = {};
    let pk = berToJavaScript(byteArray);
    if (pk.cls == 0 && pk.tag === 16 && pk.structured) {
        let pkSeq = berListToJavaScript(pk.contents);
        if (pkSeq.length === 2 && pkSeq[0].cls == 0 && pkSeq[0].tag === 16 && pkSeq[0].structured) {
            // parse algorithm identifier sequence
            let algIdSeq = berListToJavaScript(pkSeq[0].contents);
            if (algIdSeq.length >= 1 && algIdSeq[0].cls === 0 && algIdSeq[0].tag === 6 && !algIdSeq[0].structured) {
                // parse algorithm identifier
                let algorithmIdOID = berObjectIdentifierValue(algIdSeq[0].contents);
                result.algorithm = algorithmIdOID;

                let algProcessor = SPK_ALG_PROCESSORS[algorithmIdOID];
                if (algProcessor != null) {
                    let spk = algProcessor(pkSeq);
                    if (spk != null) {
                        result.subjectPublicKey = algProcessor(pkSeq);
                    }
                } else {
                    console.log("parsePublicKeyBytes: No subject public key algorithm processor written for algorithm: " + algorithmIdOID);
                }
            } else {
                console.log("parsePublicKeyBytes: Invalid algIdSeq for public key bytes: " + JSON.stringify(byteArray));
            }
        } else {
            console.log("parsePublicKeyBytes: Invalid pkSeq for public key bytes: " + JSON.stringify(byteArray));
        }
    } else {
        console.log("parsePublicKeyBytes: Invalid public key bytes: " + JSON.stringify(byteArray));
    }
    return result;
}


/*
 * ===========================================================================
 * Certificate helpers (X.509 structure, names, validity, extensions, text dump).
 *
 * Every helper takes the certificate as DER bytes (Array / Uint8Array / ArrayBuffer) or a PEM
 * string (with or without the BEGIN/END lines; whitespace and CRLF tolerant). Byte results are
 * plain Arrays of integers and hex strings are lower-case. Each call parses the certificate once.
 * These helpers have their own light-weight structure parse (instead of parseCertificate) so
 * that they also work for v1 certificates and are not affected by extension parsing.
 * ===========================================================================
 */


// signature algorithm OID -> { name, hash, coseAlg (null = none registered) }
const SIGNATURE_ALGORITHMS = {
    "1.2.840.113549.1.1.5":  { name: "SHA1withRSA",     hash: "SHA-1",   coseAlg: -65535 },
    "1.2.840.113549.1.1.11": { name: "SHA256withRSA",   hash: "SHA-256", coseAlg: -257 },
    "1.2.840.113549.1.1.12": { name: "SHA384withRSA",   hash: "SHA-384", coseAlg: -258 },
    "1.2.840.113549.1.1.13": { name: "SHA512withRSA",   hash: "SHA-512", coseAlg: -259 },
    "1.2.840.10045.4.1":     { name: "SHA1withECDSA",   hash: "SHA-1",   coseAlg: null },
    "1.2.840.10045.4.3.2":   { name: "SHA256withECDSA", hash: "SHA-256", coseAlg: -7 },
    "1.2.840.10045.4.3.3":   { name: "SHA384withECDSA", hash: "SHA-384", coseAlg: -35 },
    "1.2.840.10045.4.3.4":   { name: "SHA512withECDSA", hash: "SHA-512", coseAlg: -36 }
};

// SubjectPublicKeyInfo algorithm OID -> key type
const PUBLIC_KEY_TYPES = {
    "1.2.840.10045.2.1": "EC",
    "1.2.840.113549.1.1.1": "RSA",
    "1.3.101.112": "Ed25519",
    "1.3.101.113": "Ed448",
    "2.16.840.1.101.3.4.3.17": "ML-DSA-44",
    "2.16.840.1.101.3.4.3.18": "ML-DSA-65",
    "2.16.840.1.101.3.4.3.19": "ML-DSA-87",
    "1.2.840.113549.1.9.16.3.17": "HSS-LMS"
};

// namedCurve OID -> NIST name
const EC_CURVE_NAMES = {
    "1.2.840.10045.3.1.7": "P-256",
    "1.3.132.0.34": "P-384",
    "1.3.132.0.35": "P-521"
};

/**
 * Normalises a certificate to lower-case DER hex.
 */
function certToHex(input) {
    return enc.bytesToHex(certToDERBytes(input));
}

/**
 * Splits a certificate into its main parts. Handles v1 certificates (no [0] version element).
 */
function parseCertStructure(input) {
    const der = certToDERBytes(input);
    const top = berToJavaScript(der);
    if (!isSequence(top)) {
        throw new Error("Not an X.509 certificate: wrong data type");
    }
    const parts = berListToJavaScript(top.contents);
    if (parts.length !== 3 || !isSequence(parts[0]) || !isSequence(parts[1])
        || parts[2].cls !== 0 || parts[2].tag !== 3 || parts[2].structured) {
        throw new Error("Not an X.509 certificate: bad top level structure");
    }
    const tbsKids = berListToJavaScript(parts[0].contents);
    const hasVersion = tbsKids.length > 0 && tbsKids[0].cls === 2 && tbsKids[0].tag === 0;
    const offset = hasVersion ? 1 : 0; // index of the serialNumber element
    if (tbsKids.length < offset + 6) {
        throw new Error("Bad TBS Certificate. There are fewer than the required children.");
    }
    return { tbs: parts[0], sigAlg: parts[1], sigValue: parts[2], tbsKids: tbsKids, hasVersion: hasVersion, offset: offset };
}

/**
 * @returns {number} certificate version as an integer 1-3 (1 when the [0] version element is absent)
 */
function getVersion(input) {
    const c = parseCertStructure(input);
    if (!c.hasVersion) {
        return 1;
    }
    const intBytes = berToJavaScript(c.tbsKids[0].contents).contents;
    let v = 0;
    for (let i = 0; i < intBytes.length; i++) {
        v = v * 256 + intBytes[i];
    }
    return v + 1;
}

/**
 * @returns {string} the serial number INTEGER contents as lower-case hex, including any leading 00
 */
function getSerialNumberHex(input) {
    const c = parseCertStructure(input);
    const serial = c.tbsKids[c.offset];
    if (serial.cls !== 0 || serial.tag !== 2 || serial.structured) {
        throw new Error("Bad serial number. Not an INTEGER.");
    }
    return enc.bytesToHex(serial.contents);
}

/**
 * @returns {number[]} the DER encoding (tag, length and contents) of the tbsCertificate, i.e. the bytes that are signed
 *  
 */
function getTBSCertificateBytes(input) {
    return parseCertStructure(input).tbs.raw;
}

/**
 * @returns {string} the OID of the outer signatureAlgorithm, e.g. "1.2.840.113549.1.1.11"
 */
function getSignatureAlgorithmOID(input) {
    return parseAlgorithmIdentifier(parseCertStructure(input).sigAlg).algorithm;
}

/**
 * @param oid a signature algorithm OID string
 * @returns {{name: string, hash: string, coseAlg: (number|null)}|null} null when the OID is not one of the known
 *   RSA PKCS#1 v1.5 / ECDSA algorithms. name is e.g. "SHA256withRSA"; coseAlg is null for SHA1withECDSA.
 */
function getSignatureAlgorithmInfo(oid) {
    const info = SIGNATURE_ALGORITHMS[oid];
    return info ? { name: info.name, hash: info.hash, coseAlg: info.coseAlg } : null;
}

/**
 * @returns {number[]} the signature BIT STRING contents without the unused-bits byte
 */
function getSignatureValueBytes(input) {
    return berBitStringValue(parseCertStructure(input).sigValue.contents).bytes;
}

/**
 * @returns {{type: (string|null), curve: (string|null), algorithmOID: string, curveOID: (string|null),
 *   spkiBytes: number[], keyBitsBytes: number[]}}
 *   type: "EC", "RSA", "Ed25519", "Ed448", "ML-DSA-44/65/87", "HSS-LMS" or null for an unknown algorithm OID.
 *   curve: "P-256", "P-384" or "P-521" for EC keys with a known named curve, otherwise null.
 *   spkiBytes: DER of the whole SubjectPublicKeyInfo.
 *   keyBitsBytes: the subjectPublicKey BIT STRING contents without the unused-bits byte (EC: 04||X||Y; RSA: DER RSAPublicKey).
 */
function getPublicKeyInfo(input) {
    const c = parseCertStructure(input);
    const spki = c.tbsKids[c.offset + 5];
    if (!isSequence(spki)) {
        throw new Error("Bad SPKI. Not a SEQUENCE.");
    }
    const pieces = berListToJavaScript(spki.contents);
    if (pieces.length !== 2 || pieces[1].cls !== 0 || pieces[1].tag !== 3 || pieces[1].structured) {
        throw new Error("Bad SubjectPublicKeyInfo. Wrong child objects.");
    }
    const alg = parseAlgorithmIdentifier(pieces[0]);
    const type = PUBLIC_KEY_TYPES[alg.algorithm] || null;
    let curveOID = null;
    if (type === "EC" && alg.parameters != null && alg.parameters.asn1.cls === 0 && alg.parameters.asn1.tag === 6) {
        curveOID = berObjectIdentifierValue(alg.parameters.asn1.contents);
    }
    return {
        type: type,
        curve: (curveOID != null && EC_CURVE_NAMES[curveOID]) || null,
        algorithmOID: alg.algorithm,
        curveOID: curveOID,
        spkiBytes: spki.raw,
        keyBitsBytes: berBitStringValue(pieces[1].contents).bytes
    };
}

// X.500 attribute type OID -> short name.
// An OID that is not in this table is shown as the dotted OID.
const ATTRIBUTE_TYPE_NAMES = {
    "2.5.4.3": "CN", "2.5.4.7": "L", "2.5.4.8": "ST", "2.5.4.10": "O", "2.5.4.11": "OU", "2.5.4.6": "C",
    "2.5.4.9": "STREET", "0.9.2342.19200300.100.1.25": "DC", "0.9.2342.19200300.100.1.1": "UID", "2.5.4.4": "SN",
    "2.5.4.12": "T", "2.5.4.49": "DN", "1.2.840.113549.1.9.1": "E", "2.5.4.13": "description",
    "2.5.4.15": "businessCategory", "2.5.4.17": "postalCode", "2.5.4.5": "serialNumber",
    "2.5.4.45": "uniqueIdentifier", "2.5.4.97": "organizationIdentifier",
    "1.3.6.1.4.1.311.60.2.1.1": "jurisdictionOfIncorporationL",
    "1.3.6.1.4.1.311.60.2.1.2": "jurisdictionOfIncorporationSP",
    "1.3.6.1.4.1.311.60.2.1.3": "jurisdictionOfIncorporationC"
};

/**
 * Decodes the value of an AttributeTypeAndValue. BMPString (tag 30) is UTF-16BE; every other string type is
 * decoded as UTF-8, with a Latin-1 fallback when the bytes are not valid UTF-8 (a malformed value is still displayed).
 */
function decodeNameValue(piece) {
    const bytes = piece.contents;
    if (piece.cls === 0 && piece.tag === 30) {
        let s = "";
        for (let i = 0; i + 1 < bytes.length; i += 2) {
            s += String.fromCharCode(bytes[i] * 256 + bytes[i + 1]);
        }
        return s;
    }
    try {
        return enc.bytesToUtf8(bytes);
    } catch (e) {
        return String.fromCharCode.apply(null, bytes);
    }
}

/**
 * Converts a DER Name (SEQUENCE OF RelativeDistinguishedName) into the string form
 * used by getSubjectString() / getIssuerString(): "/C=SE/O=Yubico AB/CN=name".
 * Multi-valued RDNs are joined with "+". Only the first "+" in each attribute and the first "/" in
 * each RDN are escaped with a backslash (so a value containing several of them is not fully escaped).
 */
function nameToString(name) {
    if (name.cls !== 0 || name.tag !== 16 || !name.structured) {
        throw new Error("Bad Name. Not a SEQUENCE.");
    }
    const rdns = berListToJavaScript(name.contents).map(function (rdn) {
        if (rdn.cls !== 0 || rdn.tag !== 17 || !rdn.structured) {
            throw new Error("Bad RelativeDistinguishedName. Not a SET.");
        }
        const avas = berListToJavaScript(rdn.contents).map(function (ava) {
            const kids = (ava.cls === 0 && ava.tag === 16 && ava.structured) ? berListToJavaScript(ava.contents) : [];
            if (kids.length !== 2 || kids[0].cls !== 0 || kids[0].tag !== 6 || kids[0].structured) {
                throw new Error("Bad AttributeTypeAndValue.");
            }
            const oid = berObjectIdentifierValue(kids[0].contents);
            return (ATTRIBUTE_TYPE_NAMES[oid] || oid) + "=" + decodeNameValue(kids[1]);
        });
        return avas.map(function (a) { return a.replace(/\+/, "\\+"); }).join("+");
    });
    return "/" + rdns.map(function (r) { return r.replace(/\//, "\\/"); }).join("/");
}

/**
 * @returns {string} the subject as "/C=XX/O=org/CN=name"; an empty subject gives "/"
 */
function getSubjectString(input) {
    const c = parseCertStructure(input);
    return nameToString(c.tbsKids[c.offset + 4]);
}

/**
 * @returns {string} the issuer as "/C=XX/O=org/CN=name"
 */
function getIssuerString(input) {
    const c = parseCertStructure(input);
    return nameToString(c.tbsKids[c.offset + 2]);
}

/**
 * @returns {string} lower-case hex of the DER Name of the subject, including tag and length;
 *   an empty subject is "3000"
 */
function getSubjectHex(input) {
    const c = parseCertStructure(input);
    return enc.bytesToHex(c.tbsKids[c.offset + 4].raw);
}

/**
 * @returns {string} lower-case hex of the DER Name of the issuer, including tag and length
 */
function getIssuerHex(input) {
    const c = parseCertStructure(input);
    return enc.bytesToHex(c.tbsKids[c.offset + 2].raw);
}

// validity: [0] = notBefore, [1] = notAfter; returns the Time string exactly as encoded
function getValidityTimeString(input, index) {
    const c = parseCertStructure(input);
    const validity = c.tbsKids[c.offset + 3];
    if (!isSequence(validity)) {
        throw new Error("Bad Validity. Not a SEQUENCE.");
    }
    const times = berListToJavaScript(validity.contents);
    if (times.length !== 2 || times[index].cls !== 0 || (times[index].tag !== 23 && times[index].tag !== 24)) {
        throw new Error("Bad Validity. Expected two UTCTime / GeneralizedTime values.");
    }
    return String.fromCharCode.apply(null, times[index].contents);
}

/**
 * @returns {string} notBefore exactly as encoded: "YYMMDDHHMMSSZ" (UTCTime) or "YYYYMMDDHHMMSSZ" (GeneralizedTime)
 */
function getNotBefore(input) {
    return getValidityTimeString(input, 0);
}

/**
 * @returns {string} notAfter exactly as encoded, see getNotBefore
 */
function getNotAfter(input) {
    return getValidityTimeString(input, 1);
}

/**
 * Converts a certificate Time string ("YYMMDDHHMMSSZ" UTCTime or "YYYYMMDDHHMMSSZ" GeneralizedTime) to a Date.
 * A two digit year of 50 or more is 19YY, otherwise 20YY (RFC 5280 section 4.1.2.5.1).
 * @throws Error if the string is not in one of those two formats
 */
function certTimeToDate(timeString) {
    const m = (typeof timeString === "string") ? /^(\d{2}|\d{4})(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})Z$/.exec(timeString) : null;
    if (m == null || (m[1].length === 2 && timeString.length !== 13) || (m[1].length === 4 && timeString.length !== 15)) {
        throw new Error("Bad certificate time: " + timeString);
    }
    let year = parseInt(m[1], 10);
    if (m[1].length === 2) {
        year += (year >= 50) ? 1900 : 2000;
    }
    const d = new Date(0);
    d.setUTCFullYear(year, parseInt(m[2], 10) - 1, parseInt(m[3], 10));
    d.setUTCHours(parseInt(m[4], 10), parseInt(m[5], 10), parseInt(m[6], 10), 0);
    return d;
}

/**
 * Walks the certificate extensions (the optional [3] element of the tbsCertificate) and returns every
 * extension in certificate order, whatever its OID (parseCertificate only keeps the few it knows about).
 * @returns {{oid: string, critical: boolean, valueBytes: number[], valueTLVBytes: number[]}[]} an empty Array when the
 *   certificate has no extensions. For each entry:
 *   - valueTLVBytes: the contents of the extnValue OCTET STRING, i.e. the complete DER encoding (tag, length, contents)
 *     of the extension value. Pass it straight to myasn1util.berDecode(valueTLVBytes), which takes a plain Array of bytes.
 *   - valueBytes: the contents (V) of that value without its own tag and length
 *     (e.g. the 16 AAGUID bytes of an extension whose value is an OCTET STRING).
 *   - critical: true when the extension has a BOOLEAN that is not 0.
 */
function getExtensions(input) {
    const c = parseCertStructure(input);
    let wrapper = null;
    for (let i = c.offset + 6; i < c.tbsKids.length; i++) {
        if (c.tbsKids[i].cls === 2 && c.tbsKids[i].tag === 3) {
            wrapper = c.tbsKids[i];
        }
    }
    if (wrapper == null) {
        return [];
    }
    const seq = berToJavaScript(wrapper.contents);
    if (!isSequence(seq)) {
        throw new Error("Bad Extensions. Not a SEQUENCE.");
    }
    return berListToJavaScript(seq.contents).map(function (ext) {
        const kids = isSequence(ext) ? berListToJavaScript(ext.contents) : [];
        if (kids.length !== 2 && kids.length !== 3) {
            throw new Error("Bad Extension. Not a SEQUENCE of two or three elements.");
        }
        if (kids[0].cls !== 0 || kids[0].tag !== 6 || kids[0].structured) {
            throw new Error("Bad Extension. The extnID is not an OBJECT IDENTIFIER.");
        }
        let critical = false;
        if (kids.length === 3) {
            if (kids[1].cls !== 0 || kids[1].tag !== 1 || kids[1].structured) {
                throw new Error("Bad Extension. The critical value is not a BOOLEAN.");
            }
            critical = kids[1].contents.length > 0 && kids[1].contents[0] !== 0;
        }
        const octets = kids[kids.length - 1];
        if (octets.cls !== 0 || octets.tag !== 4 || octets.structured) {
            throw new Error("Bad Extension. The extnValue is not an OCTET STRING.");
        }
        const valueTLVBytes = octets.contents;
        return {
            oid: berObjectIdentifierValue(kids[0].contents),
            critical: critical,
            valueBytes: valueTLVBytes.length > 0 ? berToJavaScript(valueTLVBytes).contents : [],
            valueTLVBytes: valueTLVBytes
        };
    });
}

/**
 * Looks up an extension by OID.
 * @param input the certificate (see the input rule above)
 * @param {string} oid dotted OID, e.g. "1.3.6.1.4.1.45724.1.1.4"
 * @returns {{oid: string, critical: boolean, valueBytes: number[], valueTLVBytes: number[]}|null} the first extension with
 *   that OID (see getExtensions for the fields), or null when the certificate has no such extension or no extensions at all
 */
function getExtension(input, oid) {
    const all = getExtensions(input);
    for (let i = 0; i < all.length; i++) {
        if (all[i].oid === oid) {
            return all[i];
        }
    }
    return null;
}

/**
 * @returns {{critical: boolean, kid?: {hex: string}, sn?: {hex: string}}|null} the authorityKeyIdentifier extension
 *   (2.5.29.35): kid.hex is the lower-case keyIdentifier ([0]), present only when the extension has one; sn.hex the authorityCertSerialNumber ([2]). authorityCertIssuer ([1]) is not decoded.
 *   null when the extension is absent. Callers upper-case kid.hex to look it up in akiToMetadata.
 */
function getAuthorityKeyIdentifier(input) {
    const ext = getExtension(input, "2.5.29.35");
    if (ext == null) {
        return null;
    }
    const seq = berToJavaScript(ext.valueTLVBytes);
    if (!isSequence(seq)) {
        throw new Error("Bad authorityKeyIdentifier. Not a SEQUENCE.");
    }
    const result = { critical: ext.critical };
    berListToJavaScript(seq.contents).forEach(function (piece) {
        if (piece.cls === 2 && !piece.structured && piece.tag === 0) {
            result.kid = { hex: enc.bytesToHex(piece.contents) };
        } else if (piece.cls === 2 && !piece.structured && piece.tag === 2) {
            result.sn = { hex: enc.bytesToHex(piece.contents) };
        }
    });
    return result;
}

/**
 * @returns {{critical: boolean, kid: {hex: string}}|null} the subjectKeyIdentifier extension (2.5.29.14)
 *   (kid.hex lower-case), or null when the extension is absent
 */
function getSubjectKeyIdentifier(input) {
    const ext = getExtension(input, "2.5.29.14");
    if (ext == null) {
        return null;
    }
    return { critical: ext.critical, kid: { hex: enc.bytesToHex(ext.valueBytes) } };
}

/**
 * @returns {{critical: boolean, cA: boolean, pathLen?: number}|null} the basicConstraints extension (2.5.29.19), or null
 *   when it is absent. cA is always a boolean (false when the BOOLEAN is absent).
 *   A BOOLEAN that is not 0 is true, as in BER. pathLen is present only when encoded.
 */
function getBasicConstraints(input) {
    const ext = getExtension(input, "2.5.29.19");
    if (ext == null) {
        return null;
    }
    const seq = berToJavaScript(ext.valueTLVBytes);
    if (!isSequence(seq)) {
        throw new Error("Bad basicConstraints. Not a SEQUENCE.");
    }
    const result = { critical: ext.critical, cA: false };
    berListToJavaScript(seq.contents).forEach(function (piece) {
        if (piece.cls === 0 && piece.tag === 1 && !piece.structured) {
            result.cA = piece.contents.length > 0 && piece.contents[0] !== 0;
        } else if (piece.cls === 0 && piece.tag === 2 && !piece.structured) {
            let n = 0;
            piece.contents.forEach(function (b) { n = n * 256 + b; });
            result.pathLen = n;
        } else {
            throw new Error("Bad basicConstraints. Unexpected element.");
        }
    });
    return result;
}

// ---- readable certificate text ----

const KEY_USAGE_NAMES = ["digitalSignature", "nonRepudiation", "keyEncipherment", "dataEncipherment", "keyAgreement",
    "keyCertSign", "cRLSign", "encipherOnly", "decipherOnly"];

const EXTENDED_KEY_USAGE_NAMES = {
    "1.3.6.1.5.5.7.3.1": "serverAuth", "1.3.6.1.5.5.7.3.2": "clientAuth", "1.3.6.1.5.5.7.3.3": "codeSigning",
    "1.3.6.1.5.5.7.3.4": "emailProtection", "1.3.6.1.5.5.7.3.8": "timeStamping", "1.3.6.1.5.5.7.3.9": "OCSPSigning",
    "2.5.29.37.0": "anyExtendedKeyUsage", "2.23.133.8.3": "tcg-kp-AIKCertificate"
};

// extension OID -> display name for the extensions that are decoded by formatExtensionLines (or well known to this app)
const EXTENSION_NAMES = {
    "2.5.29.14": "subjectKeyIdentifier", "2.5.29.15": "keyUsage", "2.5.29.17": "subjectAltName",
    "2.5.29.19": "basicConstraints", "2.5.29.31": "cRLDistributionPoints", "2.5.29.32": "certificatePolicies",
    "2.5.29.35": "authorityKeyIdentifier", "2.5.29.37": "extKeyUsage", "1.3.6.1.5.5.7.1.1": "authorityInfoAccess",
    "1.3.6.1.4.1.45724.1.1.4": "id-fido-gen-ce-aaguid"
};

const MAX_UNKNOWN_EXTENSION_BYTES = 64;

function bytesToAscii(bytes) {
    return String.fromCharCode.apply(null, bytes);
}

function bytesToNumberOrHex(bytes) {
    return bytes.length <= 6 ? String(bytes.reduce(function (n, b) { return n * 256 + b; }, 0)) : "0x" + enc.bytesToHex(bytes);
}

/**
 * Decodes the GeneralName elements of a GeneralNames SEQUENCE (or of the contents of a [0] fullName) into
 * "dns:host", "email:a@b", "uri:http://...", "ip:1.2.3.4", "dn:/C=SE/CN=x", "oid:1.2.3" or "[tag]:hex".
 */
function generalNamesToLines(pieces) {
    return pieces.map(function (p) {
        if (p.cls !== 2) {
            return "other:" + enc.bytesToHex(p.raw);
        }
        switch (p.tag) {
            case 1: return "email:" + bytesToAscii(p.contents);
            case 2: return "dns:" + bytesToAscii(p.contents);
            case 4: return "dn:" + nameToString(berToJavaScript(p.contents));
            case 6: return "uri:" + bytesToAscii(p.contents);
            case 7:
                if (p.contents.length === 4) {
                    return "ip:" + p.contents.join(".");
                }
                if (p.contents.length === 16) {
                    return "ip:" + enc.bytesToHex(p.contents).match(/.{4}/g).join(":");
                }
                return "ip:" + enc.bytesToHex(p.contents);
            case 8: return "oid:" + berObjectIdentifierValue(p.contents);
            default: return "[" + p.tag + "]:" + enc.bytesToHex(p.contents);
        }
    });
}

function expectSequence(piece, what) {
    if (!isSequence(piece)) {
        throw new Error("Bad " + what + ". Not a SEQUENCE.");
    }
    return berListToJavaScript(piece.contents);
}

/**
 * @returns {string[]} the decoded lines (without indentation) for one extension; throws when it cannot be decoded,
 *   in which case formatCertificateText falls back to the generic hex listing.
 */
function formatExtensionLines(input, ext) {
    switch (ext.oid) {
        case "2.5.29.14": // subjectKeyIdentifier
            return [enc.bytesToHex(ext.valueBytes)];
        case "2.5.29.35": { // authorityKeyIdentifier
            const aki = getAuthorityKeyIdentifier(input);
            const lines = [];
            if (aki.kid) { lines.push("kid=" + aki.kid.hex); }
            if (aki.sn) { lines.push("serial=" + aki.sn.hex); }
            return lines.length > 0 ? lines : ["(no keyIdentifier)"];
        }
        case "2.5.29.19": { // basicConstraints
            const bc = getBasicConstraints(input);
            return ["cA=" + bc.cA + (bc.pathLen !== undefined ? ", pathLen=" + bc.pathLen : "")];
        }
        case "2.5.29.15": { // keyUsage
            const bits = berToJavaScript(ext.valueTLVBytes);
            if (bits.cls !== 0 || bits.tag !== 3 || bits.structured || bits.contents.length < 1) {
                throw new Error("Bad keyUsage. Not a BIT STRING.");
            }
            const names = [];
            for (let i = 0; i < KEY_USAGE_NAMES.length; i++) {
                const byte = bits.contents[1 + (i >> 3)];
                if (byte !== undefined && (byte & (0x80 >> (i & 7))) !== 0) {
                    names.push(KEY_USAGE_NAMES[i]);
                }
            }
            return [names.length > 0 ? names.join(", ") : "(none)"];
        }
        case "2.5.29.37": // extKeyUsage
            return [expectSequence(berToJavaScript(ext.valueTLVBytes), "extKeyUsage").map(function (p) {
                const oid = berObjectIdentifierValue(p.contents);
                return EXTENDED_KEY_USAGE_NAMES[oid] || oid;
            }).join(", ")];
        case "2.5.29.17": // subjectAltName
            return generalNamesToLines(expectSequence(berToJavaScript(ext.valueTLVBytes), "subjectAltName"));
        case "2.5.29.32": // certificatePolicies
            return expectSequence(berToJavaScript(ext.valueTLVBytes), "certificatePolicies").map(function (info) {
                return "policy oid: " + berObjectIdentifierValue(expectSequence(info, "PolicyInformation")[0].contents);
            });
        case "2.5.29.31": { // cRLDistributionPoints: only the fullName URIs etc. of each distributionPoint
            let lines = [];
            expectSequence(berToJavaScript(ext.valueTLVBytes), "cRLDistributionPoints").forEach(function (dp) {
                berListToJavaScript(dp.contents).forEach(function (field) {
                    if (field.cls === 2 && field.tag === 0) { // distributionPoint
                        berListToJavaScript(field.contents).forEach(function (name) {
                            if (name.cls === 2 && name.tag === 0) { // fullName
                                lines = lines.concat(generalNamesToLines(berListToJavaScript(name.contents)));
                            }
                        });
                    }
                });
            });
            return lines;
        }
        case "1.3.6.1.5.5.7.1.1": // authorityInfoAccess
            return expectSequence(berToJavaScript(ext.valueTLVBytes), "authorityInfoAccess").map(function (ad) {
                const kids = expectSequence(ad, "AccessDescription");
                const method = berObjectIdentifierValue(kids[0].contents);
                const label = method === "1.3.6.1.5.5.7.48.1" ? "ocsp" : (method === "1.3.6.1.5.5.7.48.2" ? "caissuer" : method);
                return label + ": " + generalNamesToLines([kids[1]])[0].replace(/^uri:/, "");
            });
        case "1.3.6.1.4.1.45724.1.1.4": // FIDO AAGUID: OCTET STRING of 16 bytes
            return [enc.bytesToHex(ext.valueBytes)];
        default:
            throw new Error("No decoder for " + ext.oid);
    }
}

/**
 * Describes the RSA / EC / other public key of a certificate as text lines (without indentation).
 */
function formatPublicKeyLines(pk) {
    const lines = ["key algorithm: " + (pk.type || pk.algorithmOID)];
    if (pk.type === "EC") {
        lines.push("curve: " + (pk.curve || pk.curveOID || "(unknown)"));
    } else if (pk.type === "RSA") {
        try {
            const kids = expectSequence(berToJavaScript(pk.keyBitsBytes), "RSAPublicKey");
            let modulus = kids[0].contents;
            while (modulus.length > 1 && modulus[0] === 0) {
                modulus = modulus.slice(1);
            }
            let topBits = 0;
            for (let b = modulus[0]; b > 0; b >>= 1) { topBits++; }
            lines.push("key size: " + ((modulus.length - 1) * 8 + topBits) + " bits");
            lines.push("public exponent: " + bytesToNumberOrHex(kids[1].contents));
        } catch (e) {
            // an unreadable RSAPublicKey: only the algorithm line is shown
        }
    }
    return lines;
}

function formatCertTime(timeString) {
    try {
        return certTimeToDate(timeString).toISOString().replace(/\.\d+Z$/, "Z");
    } catch (e) {
        return timeString;
    }
}

/**
 * Multi-line, human readable description of a certificate. Lines are separated by "\n" and the text is plain text: escape it before putting it in HTML.
 * Sections: Basic Fields (version, serial number, signature algorithm, issuer, notBefore, notAfter, subject, public key),
 * X509v3 Extensions (certificate order; keyUsage, extKeyUsage, subjectAltName, basicConstraints, SKI, AKI,
 * certificatePolicies, cRLDistributionPoints and authorityInfoAccess are decoded, anything else is listed as OID, critical
 * flag and hex of the DER value, cut after 64 bytes) and the signature. Dates are shown as YYYY-MM-DDTHH:MM:SSZ.
 * @param input the certificate (see the input rule above)
 */
function formatCertificateText(input) {
    const der = certToDERBytes(input);
    const sigOID = getSignatureAlgorithmOID(der);
    const sigInfo = getSignatureAlgorithmInfo(sigOID);
    const sigName = sigInfo ? sigInfo.name : sigOID;
    const sig = getSignatureValueBytes(der);
    const out = [];
    out.push("Basic Fields");
    out.push("  version: " + getVersion(der));
    out.push("  serial number: " + getSerialNumberHex(der));
    out.push("  signature algorithm: " + sigName);
    out.push("  issuer: " + getIssuerString(der));
    out.push("  notBefore: " + formatCertTime(getNotBefore(der)));
    out.push("  notAfter: " + formatCertTime(getNotAfter(der)));
    out.push("  subject: " + getSubjectString(der));
    out.push("  subject public key info:");
    formatPublicKeyLines(getPublicKeyInfo(der)).forEach(function (l) { out.push("    " + l); });

    const exts = getExtensions(der);
    if (exts.length > 0) {
        out.push("X509v3 Extensions:");
    }
    exts.forEach(function (ext) {
        let lines;
        try {
            lines = formatExtensionLines(der, ext);
        } catch (e) {
            const shown = ext.valueTLVBytes.slice(0, MAX_UNKNOWN_EXTENSION_BYTES);
            lines = [enc.bytesToHex(shown) + (ext.valueTLVBytes.length > shown.length ? "... (" + ext.valueTLVBytes.length + " bytes)" : "")];
        }
        out.push("  " + (EXTENSION_NAMES[ext.oid] ? EXTENSION_NAMES[ext.oid] + " (" + ext.oid + ")" : ext.oid) + (ext.critical ? " CRITICAL" : "") + ":");
        lines.forEach(function (l) { out.push("    " + l); });
    });

    out.push("signature algorithm: " + sigName);
    const shownSig = sig.slice(0, 16);
    out.push("signature: " + enc.bytesToHex(shownSig) + (sig.length > shownSig.length ? "... (" + sig.length + " bytes)" : ""));
    return out.join("\n");
}

// ---------------------------------------------------------------- X.509 certificate builder
// All functions return plain Arrays of bytes (DER) unless stated otherwise.

const derSequence = asn1.derSequence;
const derSet = asn1.derSet;
const derBoolean = asn1.derBoolean;
const derOctetString = asn1.derOctetString;
const derBitString = asn1.derBitString;
const derInteger = asn1.derInteger;
const derOID = asn1.derOID;
const tlv = asn1.tlv;

const CERT_DAYS = 9999; // default validity, same as -days 9999 for openssl

const DN_ATTRIBUTE_OIDS = { C: "2.5.4.6", O: "2.5.4.10", OU: "2.5.4.11", CN: "2.5.4.3" };

/**
 * Date -> DER Time. RFC 5280: UTCTime up to and including 2049, GeneralizedTime from 2050.
 */
function derTime(d) {
    const p = function (n) { return String(n).padStart(2, "0"); };
    const rest = p(d.getUTCMonth() + 1) + p(d.getUTCDate()) + p(d.getUTCHours()) + p(d.getUTCMinutes()) + p(d.getUTCSeconds()) + "Z";
    const year = d.getUTCFullYear();
    return (year < 2050)
        ? tlv(0x17, enc.utf8ToBytes(p(year % 100) + rest))
        : tlv(0x18, enc.utf8ToBytes(String(year) + rest));
}

/**
 * Converts an openssl style subject string like "/C=US/O=IBM/CN=Example" to a DER encoded Name. The string ""
 * gives an empty Name. Supported attribute types are C (PrintableString), O, OU and CN (UTF8String).
 */
function derName(dn) {
    const rdns = String(dn).split("/").filter(function (s) { return s.length > 0; }).map(function (pair) {
        const idx = pair.indexOf("=");
        const type = pair.substring(0, idx);
        if (idx < 0 || !Object.prototype.hasOwnProperty.call(DN_ATTRIBUTE_OIDS, type)) {
            throw new Error("Unsupported distinguished name attribute: " + pair);
        }
        const value = enc.utf8ToBytes(pair.substring(idx + 1));
        return derSet(derSequence(derOID(DN_ATTRIBUTE_OIDS[type]), tlv(type === "C" ? 0x13 : 0x0c, value)));
    });
    return derSequence.apply(null, rdns);
}

/**
 * X.509v3 extension: extnID, critical flag (omitted when false) and the DER encoded extension value.
 */
function derExtension(oid, critical, valueDER) {
    return derSequence(derOID(oid), critical ? derBoolean(true) : [], derOctetString(valueDER));
}

/**
 * The key identifier (RFC 5280 4.2.1.2 method 1) of a SubjectPublicKeyInfo: the SHA-1 of the value of the
 * subjectPublicKey BIT STRING. Returns a Promise of the 20 bytes.
 */
function computeKeyIdentifier(spkiDER) {
    return Promise.resolve().then(function () {
        const spki = berToJavaScript(enc.concatBytes(spkiDER));
        if (!isSequence(spki)) {
            throw new Error("Bad SubjectPublicKeyInfo. Not a SEQUENCE.");
        }
        const pieces = berListToJavaScript(spki.contents);
        if (pieces.length !== 2 || pieces[1].cls !== 0 || pieces[1].tag !== 3 || pieces[1].structured) {
            throw new Error("Bad SubjectPublicKeyInfo. Wrong child objects.");
        }
        return enc.sha1(berBitStringValue(pieces[1].contents).bytes);
    });
}

/** SubjectKeyIdentifier extension for the key identifier bytes (see computeKeyIdentifier). */
function extSubjectKeyIdentifier(keyIdentifier) {
    return derExtension("2.5.29.14", false, derOctetString(keyIdentifier));
}

/** AuthorityKeyIdentifier extension (keyIdentifier form) for the issuer's key identifier bytes. */
function extAuthorityKeyIdentifier(issuerKeyIdentifier) {
    return derExtension("2.5.29.35", false, derSequence(tlv(0x80, issuerKeyIdentifier)));
}

/** Critical basicConstraints, with an optional pathLenConstraint. */
function extBasicConstraints(isCA, pathLen) {
    return derExtension("2.5.29.19", true, derSequence(
        isCA ? derBoolean(true) : [],
        (pathLen !== undefined && pathLen !== null) ? derInteger([pathLen]) : []));
}

/**
 * Critical keyUsage. keyUsageByte holds the first 8 named bits (digitalSignature = 0x80 ... keyCertSign = 0x04,
 * cRLSign = 0x02); unusedBits is the number of unused trailing bits in that byte.
 */
function extKeyUsageBits(keyUsageByte, unusedBits) {
    return derExtension("2.5.29.15", true, derBitString([keyUsageByte], unusedBits));
}

/** The FIDO AAGUID extension: an OCTET STRING containing the 16 byte AAGUID (a UUID string, dashes optional). */
function extFidoAAGUID(aaguid) {
    return derExtension("1.3.6.1.4.1.45724.1.1.4", false, derOctetString(enc.hexToBytes(String(aaguid).replace(/-/g, ""))));
}

/**
 * Critical subjectAltName with a directoryName that holds the TPM model, manufacturer and version attributes
 * (a single multi-valued RDN):
 *   DirName:/2.23.133.2.3=id:1+2.23.133.2.2=<tpmModel>+2.23.133.2.1=id:<tpmManufacturerId>
 */
function extTPMSubjectAltName(tpmModel, tpmManufacturerId) {
    const attr = function (oid, value) { return derSequence(derOID(oid), tlv(0x0c, enc.utf8ToBytes(value))); };
    const rdn = derSet(
        attr("2.23.133.2.3", "id:1"),
        attr("2.23.133.2.2", tpmModel),
        attr("2.23.133.2.1", "id:" + tpmManufacturerId));
    return derExtension("2.5.29.17", true, derSequence(tlv(0xa4, derSequence(rdn))));
}

const SIGNATURE_ALGORITHM_IDENTIFIERS = {
    "-7": function () { return derSequence(derOID("1.2.840.10045.4.3.2")); },                        // ecdsa-with-SHA256, parameters absent
    "-257": function () { return derSequence(derOID("1.2.840.113549.1.1.11"), tlv(0x05)); }          // sha256WithRSAEncryption, NULL parameters
};

/**
 * Creates an X.509v3 certificate and returns a Promise of the DER bytes (use enc.bytesToPem(der, "CERTIFICATE") for PEM).
 *
 * @param options.subjectDN / options.issuerDN openssl style DN strings ("" is an empty DN)
 * @param options.spki subject public key as SubjectPublicKeyInfo DER bytes
 * @param options.extensions array of DER encoded extensions (see derExtension and the ext* helpers); may be empty
 * @param options.algId COSE algorithm of the issuer key: -7 (ecdsa-with-SHA256) or -257 (sha256WithRSAEncryption)
 * @param options.signer the issuer private key as a CryptoKey (signed with mykeyutil.signBytesWithPrivateKey), or a
 *        function (tbsBytes) => bytes | Promise of bytes that returns the signature (DER for ECDSA, raw for RSA)
 * @param options.serial optional serial number bytes (default: 16 random bytes with the top bit cleared)
 * @param options.notBefore / options.notAfter optional Dates (default: now, and now + 9999 days)
 */
function buildCertificate(options) {
    return Promise.resolve().then(function () {
        const sigAlgBuilder = SIGNATURE_ALGORITHM_IDENTIFIERS[String(options.algId)];
        if (!sigAlgBuilder) {
            throw new Error("Unsupported certificate signing algorithm: " + options.algId + ". Supported: -7 (ES256), -257 (RS256).");
        }
        if (options.signer == null) {
            throw new Error("A signer (CryptoKey or function) is required.");
        }
        const sigAlg = sigAlgBuilder();

        let serial = options.serial ? enc.concatBytes(options.serial) : enc.randomBytes(16);
        if (!options.serial) {
            serial[0] &= 0x7f; // positive
        }

        const notBefore = options.notBefore || new Date();
        let notAfter = options.notAfter;
        if (!notAfter) {
            notAfter = new Date(notBefore.getTime());
            notAfter.setUTCDate(notAfter.getUTCDate() + CERT_DAYS);
        }

        const extensions = options.extensions || [];
        const tbsCertificate = derSequence(
            tlv(0xa0, derInteger([2])), // version v3
            derInteger(serial),
            sigAlg,
            derName(options.issuerDN),
            derSequence(derTime(notBefore), derTime(notAfter)),
            derName(options.subjectDN),
            enc.concatBytes(options.spki),
            extensions.length > 0 ? tlv(0xa3, derSequence.apply(null, extensions)) : []
        );

        const signaturePromise = (typeof options.signer === "function")
            ? Promise.resolve(options.signer(tbsCertificate))
            : mykeyutil.signBytesWithPrivateKey(options.algId, options.signer, tbsCertificate);
        return signaturePromise.then(function (signature) {
            return derSequence(tbsCertificate, sigAlg, derBitString(enc.concatBytes(signature)));
        });
    });
}

return {
    derTime: derTime,
    derName: derName,
    derExtension: derExtension,
    extSubjectKeyIdentifier: extSubjectKeyIdentifier,
    extAuthorityKeyIdentifier: extAuthorityKeyIdentifier,
    extBasicConstraints: extBasicConstraints,
    extKeyUsageBits: extKeyUsageBits,
    extFidoAAGUID: extFidoAAGUID,
    extTPMSubjectAltName: extTPMSubjectAltName,
    computeKeyIdentifier: computeKeyIdentifier,
    buildCertificate: buildCertificate,
    parseCertificate: parseCertificate,
    parsePublicKeyBytes: parsePublicKeyBytes,
    certToDERBytes: certToDERBytes,
    certToHex: certToHex,
    getVersion: getVersion,
    getSerialNumberHex: getSerialNumberHex,
    getTBSCertificateBytes: getTBSCertificateBytes,
    getSignatureAlgorithmOID: getSignatureAlgorithmOID,
    getSignatureAlgorithmInfo: getSignatureAlgorithmInfo,
    getSignatureValueBytes: getSignatureValueBytes,
    getPublicKeyInfo: getPublicKeyInfo,
    getSubjectString: getSubjectString,
    getIssuerString: getIssuerString,
    getSubjectHex: getSubjectHex,
    getIssuerHex: getIssuerHex,
    getNotBefore: getNotBefore,
    getNotAfter: getNotAfter,
    certTimeToDate: certTimeToDate,
    getExtensions: getExtensions,
    getExtension: getExtension,
    getAuthorityKeyIdentifier: getAuthorityKeyIdentifier,
    getSubjectKeyIdentifier: getSubjectKeyIdentifier,
    getBasicConstraints: getBasicConstraints,
    formatCertificateText: formatCertificateText
};
});

// mymtcutil.js
//
// Merkle Tree Certificate (MTC) primitives - WebAuthn Level 4 fmt "mtc" - for the browser (fido2viewer).
// Asynchronous, Uint8Array based, using SubtleCrypto SHA-256. This file is intentionally NOT shared with
// fido2-node-clients (which has its own synchronous Node implementation with the same function names).

(function (root, factory) {
    if (typeof module === 'object' && module.exports) {
        module.exports = factory();
    } else {
        root.mymtcutil = factory();
    }
})(typeof globalThis !== 'undefined' ? globalThis : this, function () {

/*
 * ===========================================================================
 * Merkle Tree Certificate (MTC) primitives - WebAuthn Level 4 fmt "mtc"
 * (see MTC_VERIFICATION_PLAN.md). Browser implementation using Uint8Array and the
 * asynchronous SubtleCrypto SHA-256 (crypto.subtle.digest), so the functions that hash return Promises.
 *
 * Binary inputs may be a Uint8Array, ArrayBuffer or an array of byte values.
 * Binary outputs are always Uint8Arrays.
 * ===========================================================================
 */

// 9999-12-31T23:59:59Z - the "never expires" notAfter sentinel
const MTC_NOT_AFTER_NEVER = 253402300799n;

// ASCII "FIDO-MTC-SUBTREE-CHECKPOINT-V1" followed by two 0x00 bytes (32 bytes)
const MTC_CHECKPOINT_DOMAIN_SEPARATOR = (function() {
    const result = new Uint8Array(32);
    const text = "FIDO-MTC-SUBTREE-CHECKPOINT-V1";
    for (let i = 0; i < text.length; i++) {
        result[i] = text.charCodeAt(i);
    }
    return result;
})();

/**
 * SHA-256 of a Uint8Array (SubtleCrypto), returned as a Promise of a Uint8Array (32 bytes).
 */
async function sha256(bytes) {
    return new Uint8Array(await crypto.subtle.digest("SHA-256", bytes));
}

/**
 * Converts a Uint8Array, ArrayBuffer, or array of byte values to a Uint8Array.
 * Throws a TypeError for anything else.
 */
function toBytes(value, name) {
    if (value instanceof Uint8Array) {
        return value;
    } else if (value instanceof ArrayBuffer) {
        return new Uint8Array(value);
    } else if (Array.isArray(value) && value.every((b) => Number.isInteger(b) && b >= 0 && b <= 255)) {
        return new Uint8Array(value);
    }
    throw new TypeError(name + " must be a Uint8Array, ArrayBuffer or array of bytes");
}

function concatBytes(arrays) {
    let total = 0;
    for (const a of arrays) {
        total += a.length;
    }
    const result = new Uint8Array(total);
    let offset = 0;
    for (const a of arrays) {
        result.set(a, offset);
        offset += a.length;
    }
    return result;
}

/**
 * Constant-time comparison of two byte arrays.
 */
function equalBytes(a, b) {
    if (a.length !== b.length) {
        return false;
    }
    let diff = 0;
    for (let i = 0; i < a.length; i++) {
        diff |= a[i] ^ b[i];
    }
    return diff === 0;
}

function bytesToBigInt(bytes) {
    let result = 0n;
    for (let i = 0; i < bytes.length; i++) {
        result = (result << 8n) | BigInt(bytes[i]);
    }
    return result;
}

/**
 * Converts a non-negative integer (number or bigint) to a big-endian Uint8Array of exactly size bytes.
 */
function uintToBE(value, size, name) {
    if (typeof value === "number") {
        if (!Number.isSafeInteger(value)) {
            throw new RangeError(name + " must be a safe integer (use a bigint for larger values)");
        }
        value = BigInt(value);
    } else if (typeof value !== "bigint") {
        throw new TypeError(name + " must be a number or bigint");
    }
    if (value < 0n || value >= (1n << BigInt(size * 8))) {
        throw new RangeError(name + " is out of range for uint" + (size * 8));
    }
    const result = new Uint8Array(size);
    for (let i = size - 1; i >= 0; i--) {
        result[i] = Number(value & 0xffn);
        value >>= 8n;
    }
    return result;
}

function checkedCaId(caId) {
    const caIdBytes = toBytes(caId, "caId");
    if (caIdBytes.length > 0xffff) {
        throw new RangeError("caId is too long");
    }
    return caIdBytes;
}

/**
 * Builds the FidoMtcSubtreeCheckpoint binary preimage (80 + len(caId) bytes) which is signed by the vendor root CA:
 *   "FIDO-MTC-SUBTREE-CHECKPOINT-V1\0\0" (32) || uint16(len(caId)) || caId || uint16(logNumber)
 *   || uint48(start) || uint48(end) || rootHash (32)
 *
 * @returns {Uint8Array}
 */
function buildFidoMtcSubtreeCheckpoint({ caId, logNumber, start, end, rootHash }) {
    const caIdBytes = checkedCaId(caId);
    const rootHashBytes = toBytes(rootHash, "rootHash");
    if (rootHashBytes.length !== 32) {
        throw new RangeError("rootHash must be 32 bytes");
    }
    const startBytes = uintToBE(start, 6, "start");
    const endBytes = uintToBE(end, 6, "end");
    if (bytesToBigInt(endBytes) <= bytesToBigInt(startBytes)) {
        throw new RangeError("end must be greater than start");
    }
    return concatBytes([
        MTC_CHECKPOINT_DOMAIN_SEPARATOR,
        uintToBE(caIdBytes.length, 2, "caId length"),
        caIdBytes,
        uintToBE(logNumber, 2, "logNumber"),
        startBytes,
        endBytes,
        rootHashBytes
    ]);
}

/**
 * Builds the FidoMtcLogEntry binary preimage which is hashed to form a Merkle leaf:
 *   uint16(len(caId)) || caId || uint64(serial) || uint64(notBefore) || uint64(notAfter) || aaguid (16)
 *   || fwBytes (0x00, or 0x01 || uint64(firmwareVersion)) || SHA-256(coseKeyBytes) (32)
 *   || uint16(len(extensions)) || extensions
 *
 * notAfter defaults to 253402300799 (9999-12-31T23:59:59Z), and extensions defaults to empty.
 * coseKeyBytes must be the canonical CBOR encoding of the COSE_Key exactly as it appears in the metadata.
 *
 * @returns {Promise<Uint8Array>}
 */
async function buildFidoMtcLogEntry({ caId, serial, notBefore, notAfter, aaguid, firmwareVersion, coseKeyBytes, extensions }) {
    const caIdBytes = checkedCaId(caId);
    const aaguidBytes = toBytes(aaguid, "aaguid");
    if (aaguidBytes.length !== 16) {
        throw new RangeError("aaguid must be 16 bytes");
    }
    const coseKeyBuf = toBytes(coseKeyBytes, "coseKeyBytes");
    if (coseKeyBuf.length === 0) {
        throw new RangeError("coseKeyBytes must not be empty");
    }
    const extBytes = (extensions == null) ? new Uint8Array(0) : toBytes(extensions, "extensions");
    if (extBytes.length > 0xffff) {
        throw new RangeError("extensions is too long");
    }
    const fwBytes = (firmwareVersion == null)
        ? new Uint8Array([0x00])
        : concatBytes([new Uint8Array([0x01]), uintToBE(firmwareVersion, 8, "firmwareVersion")]);

    return concatBytes([
        uintToBE(caIdBytes.length, 2, "caId length"),
        caIdBytes,
        uintToBE(serial, 8, "serial"),
        uintToBE(notBefore, 8, "notBefore"),
        uintToBE(notAfter == null ? MTC_NOT_AFTER_NEVER : notAfter, 8, "notAfter"),
        aaguidBytes,
        fwBytes,
        await sha256(coseKeyBuf),
        uintToBE(extBytes.length, 2, "extensions length"),
        extBytes
    ]);
}

/**
 * Computes the RFC 9162 §2.1.1 leaf hash: SHA-256(0x00 || logEntryBytes)
 *
 * @returns {Promise<Uint8Array>} 32 byte leaf hash
 */
async function computeFidoMtcLeafHash(logEntryBytes) {
    return sha256(concatBytes([new Uint8Array([0x00]), toBytes(logEntryBytes, "logEntryBytes")]));
}

/**
 * Computes the RFC 9162 §2.1.1 interior node hash: SHA-256(0x01 || left || right)
 *
 * @returns {Promise<Uint8Array>}
 */
async function hashRFC9162Node(left, right) {
    return sha256(concatBytes([new Uint8Array([0x01]), left, right]));
}

/**
 * Verifies an RFC 9162 §2.1.3.2 Merkle inclusion proof for a leaf within the subtree [start, end).
 * The proof is relative to the subtree, so the relative index is leafIndex - start and the tree size is end - start.
 * This is the RFC algorithm (rather than a simple parity climb) so that it is also correct for trees whose size
 * is not a power of two.
 *
 * @param leafHash - 32 byte leaf hash
 * @param proof - array of 32 byte sibling hashes, ordered from the leaf upwards
 * @param leafIndex - absolute leaf index (serial & 0xFFFFFFFFFFFF)
 * @param start - inclusive start index of the subtree (defaults to 0)
 * @param end - exclusive end index of the subtree
 * @param rootHash - expected 32 byte subtree root hash
 * @returns {Promise<boolean>} true only if the proof is well formed and climbs to rootHash
 */
async function verifyRFC9162MerkleProof({ leafHash, proof, leafIndex, start, end, rootHash }) {
    try {
        const leafHashBytes = toBytes(leafHash, "leafHash");
        const rootHashBytes = toBytes(rootHash, "rootHash");
        if (leafHashBytes.length !== 32 || rootHashBytes.length !== 32 || !Array.isArray(proof)) {
            return false;
        }
        const siblings = proof.map((p) => toBytes(p, "proof element"));
        if (siblings.some((p) => p.length !== 32)) {
            return false;
        }

        const idx = BigInt(leafIndex);
        const startIdx = BigInt(start == null ? 0 : start);
        const endIdx = BigInt(end);
        if (startIdx < 0n || idx < startIdx || idx >= endIdx) {
            return false;
        }

        let fn = idx - startIdx;
        let sn = endIdx - startIdx - 1n;
        let r = leafHashBytes;
        for (const p of siblings) {
            if (sn === 0n) {
                return false;
            }
            if ((fn & 1n) === 1n || fn === sn) {
                r = await hashRFC9162Node(p, r);
                if ((fn & 1n) === 0n) {
                    while ((fn & 1n) === 0n && fn !== 0n) {
                        fn >>= 1n;
                        sn >>= 1n;
                    }
                }
            } else {
                r = await hashRFC9162Node(r, p);
            }
            fn >>= 1n;
            sn >>= 1n;
        }
        return sn === 0n && equalBytes(r, rootHashBytes);
    } catch (e) {
        return false;
    }
}

return {
    buildFidoMtcSubtreeCheckpoint: buildFidoMtcSubtreeCheckpoint,
    buildFidoMtcLogEntry: buildFidoMtcLogEntry,
    computeFidoMtcLeafHash: computeFidoMtcLeafHash,
    verifyRFC9162MerkleProof: verifyRFC9162MerkleProof
};
});

(function(global) {

	const enc = (global && global.myencodingutil) || (typeof globalThis !== 'undefined' ? globalThis.myencodingutil : null);

	var GLOBALPOLICY = {
		/*
		 * Allowed attestation types
		 */
		allowedAttestationTypes: [ "Basic", "None", "AttCA", "Self" ],

		/*
		 * Supported attestation formats
		 */
		supportedAttestationFormats: [ "fido-u2f", "packed", "none", "tpm", "android-safetynet", "android-key", "apple", "mtc" ],
		
		/*
		 * Supported packed attestation signature algorithms
		 * See: https://www.iana.org/assignments/cose
		 */
		// -7 ECDSA256
		// -8 ALG_SIGN_ED25519_EDDSA_SHA256_RAW
		// -35 ALG_SIGN_SECP384R1_ECDSA_SHA384_RAW
		// -36 ALG_SIGN_SECP521R1_ECDSA_SHA512_RAW
		// -37 ALG_SIGN_RSASSA_PSS_SHA256_RAW
		// -38 ALG_SIGN_RSASSA_PSS_SHA384_RAW
		// -39 ALG_SIGN_RSASSA_PSS_SHA512_RAW
		// -48 ML-DSA-44
		// -49 ML-DSA-65
		// -50 ML-DSA-87
		// -257 ALG_SIGN_RSASSA_PKCSV15_SHA256_RAW
		// -258 ALG_SIGN_RSASSA_PKCSV15_SHA384_RAW
		// -259 ALG_SIGN_RSASSA_PKCSV15_SHA512_RAW
		// -65535 ALG_SIGN_RSASSA_PKCSV15_SHA1_RAW							
		supportedPackedAttestationAlgorithms: [ -7, -8, -35, -36, -37, -38, -39, -48, -49, -50, -257, -258, -259, -65535 ],
						
		/* Permitted age of android-safetynet attestations in milliseconds. Set to -1 to disable */
		//androidSafetyNetMaxAttestationAgeMS: 60000
		androidSafetyNetMaxAttestationAgeMS: -1
	}


	// this global is all known metadata. Eg entry is a map with "label", "type", and "value".
	// the label is generally the filename, the type is one of the Fido2MetadataService types 
	// (TYPE_YUBICO, TYPE_FIDO2_METADATA or TYPE_PEM_CERT), and the value is dependent on the
	// type.
	var allMetadata = [];
	
	/*
	* Provides a set of utilities for obtaining and using FIDO metadata and PEM CA Certs
	*/

	var Fido2MetadataService = {
			"TYPE_YUBICO": "YUBICO",
			"TYPE_FIDO2_METADATA": "FIDO2_METADATA",
			"TYPE_PEM_CERT": "PEM_CERT",
			
			
			"getAllMetadata" : function() {
				// TODO refactor to IDMappingExtCache
				
				// plainPEMCerts needs duplicate reduction so we maintain a special array for it
				var result = {
					"yubicoMetadata": {},
					"aaguidToMetadata": {},
					"akiToMetadata": {},
					"aaidToMetadata": {},
					"plainPEMCerts": []
				}
				// map of certificate hex strings to PEM cert strings - used for de-duplicating
				var plainPEMCerts = {};
				
								
				// process allMetadata
				for (var i = 0; i < allMetadata.length; i++) {
					if (allMetadata[i].type == Fido2MetadataService.TYPE_PEM_CERT) {
						// read into map - this handles de-duplication and we will add to result later
						plainPEMCerts[mycertutil.certToHex(allMetadata[i].value)] = allMetadata[i].value;
					} else if (allMetadata[i].type == Fido2MetadataService.TYPE_YUBICO) {
						result.yubicoMetadata = allMetadata[i].value;
					} else if (allMetadata[i].type == Fido2MetadataService.TYPE_FIDO2_METADATA) {
						// if the metadata has aaguid, add to that map
						var aaguid = allMetadata[i].value["aaguid"];
						var aaid = allMetadata[i].value["aaid"];
						if (aaguid != null) {
							result.aaguidToMetadata[aaguid.toUpperCase()] = allMetadata[i].value;
						} else if (aaid != null) {
							// if metadata has aaid, add to that map
							result.aaidToMetadata[aaid.toUpperCase()] = allMetadata[i].value;
						} else {
							/*
							 * If metadata has attestationCertificateKeyIdentifiers then add to akiToMetadata
							 */
							var attestationCertificateKeyIdentifiers = allMetadata[i].value["attestationCertificateKeyIdentifiers"];
							if (attestationCertificateKeyIdentifiers != null && attestationCertificateKeyIdentifiers.length > 0) {
								for (var j = 0; j < attestationCertificateKeyIdentifiers.length; j++) {
									result.akiToMetadata[attestationCertificateKeyIdentifiers[j].toUpperCase()] = allMetadata[i].value;
								}
							}
						}
					}						
				}
				
				// get final list of de-duplicated plainPEMCerts into result
				result.plainPEMCerts = [];
				var plainKeysHex = Object.keys(plainPEMCerts);
				for (var i = 0; i < plainKeysHex.length; i++) {
					result.plainPEMCerts.push(plainPEMCerts[plainKeysHex[i]]);	
				}
				
				return result;
			},
			
			/**
			 * Given a FIDO2 metadata object, construct an array of objects for each of the
			 * metadata.attestationRootCertificates. Each object contains the PEM of the
			 * rootCA, and a pointer back to the entire metadata obj with a common type attribute.
			 * 
			 * @param metadataObj
			 * @returns
			 */
			"buildAttestationSignersFromMetadata": function(metadataObj) {
				var result = [];
				if (metadataObj != null
						&& metadataObj["attestationRootCertificates"] != null) {
					for (var i = 0; i < metadataObj["attestationRootCertificates"].length; i++) {
						var entry = {
							"caPEM" : ("-----BEGIN CERTIFICATE-----\n".concat(
								metadataObj["attestationRootCertificates"][i], "\n",
							"-----END CERTIFICATE-----\n")),
							"metadata" : metadataObj };
						entry.metadata["type"] = Fido2MetadataService.TYPE_FIDO2_METADATA;
						// icon already present
						result.push(entry);
					}
						
				}
				
				return result;
			},

			/**
			 * Utility function to check if all bytes in an array are zero
			 */
			"bytesZero": function(ba) {
				var result = false;
				if (Array.isArray(ba)) {
					result = true;
					for (var i = 0; i < ba.length && result; i++) {
						if (ba[i] != 0x00) {
							result = false;
						}
					}
				}
				return result;			
			},

			/**
			 * Utility function to calculate the hex subject key identifier of a PEM certifcate
			 * according to method 1 of https://tools.ietf.org/html/rfc5280#section-4.2.1.2
			 */
			"calculateSKI": async function(pemCert) {
				// SHA-1 of the contents of the subjectPublicKey BIT STRING, excluding the unused-bits count byte
				return enc.bytesToHex(await sha1(mycertutil.getPublicKeyInfo(pemCert).keyBitsBytes));
			},
			
			/**
			 * Builds an array of objects each of which contains a PEM caCert (and where
			 * possible metadata pointer) which are possible root CA's for the x5c found in
			 * attestationValidationResult. Where possible, we use features of the
			 * attestationValidationResult to filter this list to something sensible as
			 * quickly as possible.
			 * 
			 * @param attestationValidationResult
			 * @returns
			 */
			"selectPossibleAttestationSigners": async function(attestationValidationResult) {

				debugLog("selectPossibleAttestationSigners called with attestationValidationResult: "
						+ JSON.stringify(attestationValidationResult));

				var allFido2Metadata = this.getAllMetadata();
				var result = [];

				// does this attestationValidationResult contain an aaguid?
				var finishedLooking = false;
				var aaguid = attestationValidationResult["aaguid"];
				if (aaguid != null && aaguid.length > 0 && !Fido2MetadataService.bytesZero(aaguid)) {
					/*
					 * If aaguid is present, this is the only permitted way to find a certificate
					 */
					finishedLooking = true;
					
					var aaguidStr = aaguidBytesToUUID(aaguid);
					// debugLog("selectPossibleAttestationSigners aaguidStr: " +
					// aaguidStr);

					// do we have a aaguid-indexed metadata file?
					var metadataObj = allFido2Metadata.aaguidToMetadata[aaguidStr];
					if (metadataObj != null) {
						//debugLog("selectPossibleAttestationSigners aaguid: " + aaguidStr + " found metadata: " + JSON.stringify(metadataObj));
						result = this.buildAttestationSignersFromMetadata(metadataObj);
					}
				}

				if (!finishedLooking) {
					/*
					 * Let's get the last cert in the attestationTrustPath and try to match it
					 * to metadata. There are a number of different techniques employed to do this.
					 */
					var x5c = attestationValidationResult["attestationTrustPath"];
					if (x5c != null && x5c.length > 0) {
						var lastCertPEM = certToPEM(x5c[x5c.length - 1]);
						/*
						 * Can we select based on a supplied AuthorityKeyIdentifier in the cert?
						 * some u2f attestations work this way
						 */
						if (!finishedLooking) {
						    var aki = null;
							try {
							    aki = mycertutil.getAuthorityKeyIdentifier(lastCertPEM);
							} catch(e) {
							    aki = null;
							}
							debugLog("selectPossibleAttestationSigners aki: " + aki);
							if (aki != null && aki["kid"] != null && aki["kid"]["hex"] != null) {
								var metadataObj = allFido2Metadata.akiToMetadata[aki.kid.hex.toUpperCase()];
								if (metadataObj != null) {
									finishedLooking = true;
									debugLog("selectPossibleAttestationSigners aki: " + aki + " found metadata: " + JSON.stringify(metadataObj));
									result = this.buildAttestationSignersFromMetadata(metadataObj);
								}						
							}
						}
						
						/*
						 * Can we select based on calculated subject key identifier of the public key
						 * of the last cert in the attestationTrustPath matching some metadata's
						 * attestationCertificateKeyIdentifiers? This is how fido-u2f attestations
						 * typically work.
						 */
						if (!finishedLooking) {
							var ski = await Fido2MetadataService.calculateSKI(lastCertPEM);
							debugLog("selectPossibleAttestationSigners ski: " + ski);
							if (ski != null) {
								var metadataObj = allFido2Metadata.akiToMetadata[ski.toUpperCase()];
								if (metadataObj != null) {
									finishedLooking = true;
									debugLog("selectPossibleAttestationSigners ski: " + ski + " found metadata: " + JSON.stringify(metadataObj));
									result = this.buildAttestationSignersFromMetadata(metadataObj);
								}						
							}
						}

						/*
						 * Or check if it's a yubico attestation?
						 */
						if (!finishedLooking) {
							/*
							 * It is a yubico attestation?
							 */
							var yubicoResult = YubicoMetadata.getYubicoAttestationMetadata(lastCertPEM);
							if (yubicoResult != null) {
								yubicoResult.forEach((y) => {
									result.push({
										"caPEM": y["caPEM"],
										"metadata": y
									});
								})
								finishedLooking = true;
							}
						}
					}
				}

				
				if (!finishedLooking) {
					// let's just give them the plain PEM certs list (no rich metadata available)
					result = [];
					for (var i = 0; i < allFido2Metadata.plainPEMCerts.length; i++) {
						result.push({
							"caPEM" : allFido2Metadata.plainPEMCerts[i],
							"metadata" : {
								"type": this.TYPE_PEM_CERT,
								"icon": null,
								"description": null
							}
						});
					}
					finishedLooking = true;
				}

				// normalize not-found stuff to null
				if (result == undefined) {
					result = null;
				}

				debugLog("selectPossibleAttestationSigners returning: "
						+ (result == null ? "null" : JSON.stringify(result)));
				return result;
			},
			
			/**
			 * Find the metadata associated with the attestation cert of the provided
			 * registration if possible. There are a couple of reasons this might not be
			 * possible. For example the registration might be self or none attestation, or
			 * might be a U2F or other registration where the attestation was validated via
			 * PEM and not a rich metadata document
			 */
			"findMetadataForRegistration": async function(reg) {
				var result = null;
				
				allFido2Metadata = this.getAllMetadata();

				if (reg != null) {
					debugLog("findMetadataForRegistration called with reg: " +
					 JSON.stringify(reg));

					/*
					 * this is very similar to selectPossibleAttestationSigners except it
					 * operates from data in a registration rather than an attestation
					 * validation result
					 */

					// does this registration contain an aaguid?
					var aaguidStr = reg["aaguid"];
					if (aaguidStr != null) {
						// do we have a aaguid-indexed metadata file?
						var fido2Metadata = allFido2Metadata.aaguidToMetadata[aaguidStr];
						if (fido2Metadata != null) {
							result = fido2Metadata;
							result["type"] = Fido2MetadataService.TYPE_FIDO2_METADATA;
							// icon already there
						}
					}

					if (result == null) {
						/*
						 * Let's get the last cert in the attestationTrustPath and try to match it
						 * to metadata. There are a number of different techniques employed to do this.
						 */
						var x5c = reg["attTrustPath"]; // array of string PEM certs

						if (x5c != null && x5c.length > 0) {
							var lastCertPEM = x5c[x5c.length - 1];
							debugLog("lastCertPEM");
							debugLog(lastCertPEM);

							/*
							 * Can we select based on a supplied AuthorityKeyIdentifier in the cert?
							 * some u2f attestations work this way
							 */
							if (!result) {
								var aki = null;
								try {
									aki = mycertutil.getAuthorityKeyIdentifier(lastCertPEM);
								} catch(e) {
									aki = null;
								}
								if (aki != null && aki["kid"] != null && aki["kid"]["hex"] != null) {
									var fido2Metadata = allFido2Metadata.akiToMetadata[aki.kid.hex.toUpperCase()];
									if (fido2Metadata != null) {
										result = fido2Metadata;
										result["type"] = Fido2MetadataService.TYPE_FIDO2_METADATA;
									}						
								}
							}
							
							/*
							 * Can we select based on calculated subject key identifier of the public key
							 * of the last cert in the attestationTrustPath matching some metadata's
							 * attestationCertificateKeyIdentifiers? This is how fido-u2f attestations
							 * typically work.
							 */
							if (!result) {
								var ski = await Fido2MetadataService.calculateSKI(lastCertPEM);
								if (ski != null) {
									var fido2Metadata = allFido2Metadata.akiToMetadata[ski.toUpperCase()];
									if (fido2Metadata != null) {
										result = fido2Metadata;
										result["type"] = Fido2MetadataService.TYPE_FIDO2_METADATA;
									}						
								}
							}

							/*
							 * Can we identify this as a Yubikey registration?
							 */
							if (!result) {
								/*
								 * This is an array so we need to get a bit creative.
								 */
								var yubicoMetadatas = YubicoMetadata.getYubicoAttestationMetadata(lastCertPEM);
								if (yubicoMetadatas != null) {
									// if there's only one, optimise
									if (yubicoMetadatas.length == 1) {
										result = yubicoMetadatas[0];
									} else {
										// since when have they had more than one signer?
										// let's go pick the right one....
										for (var i = 0; i < yubicoMetadatas.length && result == null; i++) {
											if (await verifyCertSigner(lastCertPEM, yubicoMetadatas[i].caPEM)) {
												result = yubicoMetadatas[i];
											}
										}
									}
								}
							}
						}
					}
					
					// at the moment we don't have any other way to index into metadata

					// normalize not-found stuff to null
					if (result == undefined) {
						result = null;
					}

					// debugLog("findMetadataForRegistration returning: " + (result == null
					// ? "null": JSON.stringify(result)));
				}

				return result;
			}
	};

	var YubicoMetadata = {
		/**
		 * Used internally to the YubicoMetadata class for performance reasons
		 * this method finds and returns the list of x509v3 extensions
		 * (see mycertutil.getExtensions) from a certificate, or null if the
		 * certificate is not a v3 certificate.
		 */
		"getX509v3Extensions": function(attestationCertPEM) {
			var result = null;

			// this has to be a v3 cert
			if (mycertutil.getVersion(attestationCertPEM) == 3) {
				result = mycertutil.getExtensions(attestationCertPEM);
			}
			return result;
		},

		/**
		 * Used internally to the YubicoMetadata class.
		 * Assuming that a particular object identifer extension is a simple OCTET_STRING
		 * holding printable text, find and return the x509 v3 extension value for the
		 * provided oid as a string.
		 */
		"getStringExtensionValue": function(extensions, oid) {
			var result = null;

			if (extensions != null) {
				for (var i = 0; i < extensions.length && result == null; i++) {
					var ext = extensions[i];
					if (ext.oid == oid) {
						var bytes = ext.valueTLVBytes;
						var printable = true;
						for (var j = 0; j < bytes.length && printable; j++) {
							printable = (bytes[j] >= 32 && bytes[j] <= 176);
						}
						if (printable) {
							result = String.fromCharCode.apply(null, bytes);
						}
					}
				}
			}
			return result;
		},

		/**
		 * Used internally to the YubicoMetadata class.
		 * Assuming that a particular object identifer extension is an OCTET_STRING
		 * wrapped in an OCTET_STRING (e.g. the way Yubico AAGUIDs are encoded in 
		 * Yubikey 5 attestation certificates), find and return the x509 v3 extension 
		 * value for the provided oid as a hex string.
		 */
		"getHexExtensionValue": function(extensions, oid) {
			var result = null;

			if (extensions != null) {
				for (var i = 0; i < extensions.length && result == null; i++) {
					var ext = extensions[i];
					if (ext.oid == oid) {
						// the extension value is itself an OCTET_STRING
						var oval = myasn1util.berDecode(ext.valueTLVBytes);
						if (myasn1util.berTypeName(oval) == "OCTET_STRING" && !oval.structured) {
							result = enc.bytesToHex(oval.contents);
						}
					}
				}
			}
			return result;
		},

		/**
		 * Used internally to the YubicoMetadata class.
		 * Look up the Yubico-specific device ID oid from x509 v3 extensions.
		 */
		"findYubikeyDeviceId": function(extensions) {
			return this.getStringExtensionValue(extensions, "1.3.6.1.4.1.41482.2");
		},

		/**
		 * Used internally to the YubicoMetadata class.
		 * Return an array of Yubico metadata JSON objects which match the provided
		 * device id.
		 */
		"findYubikeyDevicesFromDeviceId": function(deviceId) {
			var yubico_metadata = Fido2MetadataService.getAllMetadata()["yubicoMetadata"];
			var result = [];
			if (yubico_metadata != null && yubico_metadata["devices"] != null) {
				for (var i = 0; i < yubico_metadata["devices"].length; i++) {
					var device = yubico_metadata["devices"][i];
					if (device["deviceId"] == deviceId) {
						result.push(device);
					}
				}
			}
			return result;
		},

		/**
		 * Used internally to the YubicoMetadata class.
		 * Performs a check of the x509 v3 extensions against a set of Yubico-defined
		 * selectors. Currently only supports the x509Extension selector type. If
		 * all x509Extension selectors match the extensions, returns true, otherwise
		 * returns false. This is used to filter out which type of Yubikey is represented
		 * by the attestation certificate. 
		 */
		"matchesSelectors": function(extensions, selectors) {
			var result = true;

			if (selectors != null && selectors.length > 0) {
				// iterate over all selectors until complete or any fail
				for (var i = 0; i < selectors.length && result == true; i++) {
					var sel = selectors[i];
					if (sel.type != null && sel.type == "x509Extension") {
						var key = sel.parameters.key;
						var value = sel.parameters.value;

						debugLog("checking selector with key: " + key + " value: " + (value != null && typeof(value)=="object" ? JSON.stringify(value) : value));

						if (key != null && value != null) {
							if (typeof(value) == "string") {
								var extval = this.getStringExtensionValue(extensions, key);
								result = (extval != null && value != null && extval == value);
							} else if (typeof(value) == "object") {
								var valuetype = value.type;
								var valuevalue = value.value;
								if (valuetype != null && valuetype == "hex") {
									// result is false unless bytes from extension and parameter value line up
									result = false;

									var valuebytes = null;
									if (valuevalue != null) {
										valuebytes = enc.hexToBytes(valuevalue);
									}

									var extvalbytes = null;
									var extvalstr = this.getHexExtensionValue(extensions, key);
									if (extvalstr != null) {
										extvalbytes = enc.hexToBytes(extvalstr);
									}

									debugLog("valuevalue: " + valuevalue + " extvalstr: " + extvalstr);

									result = (valuebytes != null && extvalbytes != null && baEqual(valuebytes, extvalbytes));
								} else {
									debugLog("Skipping unknown selector value valuetype: " + valuetype);
								}
							} else {
								debugLog("Skipping unknown selector value type: " + typeof(value));
							}
						}

					} else {
						debugLog("Skipping unknown selector type: " + sel.type);
					}
				}
			}

			return result;
		},

		/**
		 * This is the "public" method of the YubicoMetadata class.
		 * 
		 * Determines if an attestation cert is for a Yubikey, and if so returns details
		 * about that device.
		 */
		"getYubicoAttestationMetadata": function(attestationCertPEM) {
			var result = null;
			
			/*
			 * As an optomisation because every Yubikey we've encountered provides an attestation
			 * certificate that contains the deviceId in an X509 Extension with OID 1.3.6.1.4.1.41482.2
			 * we first search for that. If we find that, then we lookup all devices in the
			 * Yubico metadata matching that deviceId and further filter based on any other 
			 * extension selectors that the metadata provides. We have to do this because as of
			 * the Yubikey 5 series, there are multiple device entries with the same deviceId, and
			 * the only differentiator is other selector extensions.
			 */
			var extensions = this.getX509v3Extensions(attestationCertPEM);
			var deviceId = this.findYubikeyDeviceId(extensions);
			//debugLog("Yubico deviceId: " + deviceId);

			var deviceList = this.findYubikeyDevicesFromDeviceId(deviceId);

			if (deviceList != null && deviceList.length > 0) {
				// apply any other selectors to determine first matching device
				for (var i = 0; i < deviceList.length && result == null; i++) {
				var device = deviceList[i];
					if (this.matchesSelectors(extensions, device.selectors)) {
						// push a copy for each yubico trustedCertificate
						result = [];
						var yubicoMetadata = Fido2MetadataService.getAllMetadata().yubicoMetadata;
						for (var i = 0; i < yubicoMetadata.trustedCertificates.length; i++) {
							var entry = device;
							entry["type"] = Fido2MetadataService.TYPE_YUBICO;
							entry["caPEM"] =  yubicoMetadata.trustedCertificates[i];	
							entry["icon"] = device.imageUrl;
							entry["description"] = device.displayName;
							result.push(entry);
						}				
					}
				}
			}

			return result;
		}
	};	
			
	/**
	* debug loggining within these tools
	*/
	function debugLog(str) {
		console.log(str);
	}

	/**
	 * Compares two byte arrays, return true if they contain the same bytes
	 */
	function baEqual(ba1, ba2) {
		var result = false;
		if (Array.isArray(ba1) && Array.isArray(ba2)) {
			if (ba1.length == ba2.length) {
				var result = true;
				for (var i = 0; i < ba1.length && result; i++) {
					result = (ba1[i] == ba2[i]);
				}
			}
		}
		return result;
	}

	/**
	 * Utility function to check if all bytes in an array are zero
	 */
	function bytesZero(ba) {
		var result = false;
		if (Array.isArray(ba)) {
			result = true;
			for (var i = 0; i < ba.length && result; i++) {
				if (ba[i] != 0x00) {
					result = false;
				}
			}
		}
		return result;			
	}
	
	/**
	 * Extracts the bytes from an array beginning at index start, and continuing until 
	 * index end-1 or the end of the array is reached. Pass -1 for end if you want to 
	 * parse till the end of the array.
	 */
	function bytesFromArray(o, start, end) {
		// o may be a normal array of bytes, or it could be a JSON encoded Uint8Array
		var len = o.length;
		if (len == null) {
			len = Object.keys(o).length;
		}
		
		var result = [];
		for (var i = start; (end == -1 || i < end) && (i < len); i++) {
			result.push(o[i]);
		}
		return result;
	}
	
	/**
	 * Convert a 4-byte array to a uint assuming big-endian encoding
	 * 
	 * @param buf
	 */
	function bytesToUInt32BE(buf) {
		var result = 0;
		if (buf != null && buf.length == 4) {
			result = ((buf[0] & 0xFF) << 24) | ((buf[1] & 0xFF) << 16) | ((buf[2] & 0xFF) << 8) | (buf[3] & 0xFF);
			return result;
		}
		return result;
	}

	/**
	 * convert a small array of bytes to a number
	 */
	function bytesToNumber(bytes) {
  		const size = bytes.length;
  		let x = 0;
  		for (let i = 0; i < size; i++) {
    		const byte = bytes[i];
    		x *= 0x100;
    		x += byte;
  		}
  		return x;
	}
	
	/**
	 * Uses the ASN1 parser to look for a OID in a PEM x509 cert and return it's value as a hex string
	 */
	function findCertOIDValueHex(certPEM, oid) {
		var result = null;
		
		try {
			var oidInfo = mycertutil.getExtension(certPEM, oid);
			debugLog("The oidInfo is: " + JSON.stringify(oidInfo));
			if (oidInfo != null) {
				result = enc.bytesToHex(oidInfo.valueBytes);
			} else {
				debugLog("Did not find OID: " + oid + " in cert: " + certPEM);
			}
		} catch(e) {
			result = null;
			debugLog("Error parsing cert and looking for oid: " + oid);
			debugLog(e);
		}
		return result;
	}
	
	/**
	 * Returns (as a Promise) the bytes, as a plain Array, of a message digest computed with SubtleCrypto.
	 * data may be a byte array, Uint8Array, ArrayBuffer or a string (which is hashed as its UTF-8 bytes).
	 */
	async function digest(algorithm, data) {
		var input = (typeof data === "string") ? new Uint8Array(enc.utf8ToBytes(data)) : new Uint8Array(data);
		return enc.arrayBufferToBytes(await crypto.subtle.digest(algorithm, input));
	}

	/**
	 * Returns a Promise of the bytes of a sha1 message digest of either a string or byte array
	 * This is used when building the signature base string to verify
	 * registration data.
	 */
	async function sha1(data) {
		return digest("SHA-1", data);
	}
	
	/**
	 * Returns a Promise of the bytes of a sha256 message digest of either a string or byte array
	 * This is used when building the signature base string to verify
	 * registration data.
	 */
	async function sha256(data) {
		return digest("SHA-256", data);
	}
	
	/**
	 * Returns a Promise of the bytes of a sha384 message digest of either a string or byte array
	 * This is used when building the signature base string to verify
	 * registration data.
	 */
	async function sha384(data) {
		return digest("SHA-384", data);
	}
	
	/**
	 * Returns a Promise of the bytes of a sha512 message digest of either a string or byte array
	 * This is used when building the signature base string to verify
	 * registration data.
	 */
	async function sha512(data) {
		return digest("SHA-512", data);
	}
	
	/**
	 * Converts the bytes of an asn1-encoded X509 ceritificate or raw public key
	 * into a PEM-encoded cert string
	 */
	function certToPEM(cert) {
		var keyType = "CERTIFICATE";
		var asn1key = cert;
	
		if (cert != null && cert.length == 65 && cert[0] == 0x04) {
			// this is a raw public key - prefix with ASN1 metadata
			// SEQUENCE {
			// SEQUENCE {
			// OBJECTIDENTIFIER 1.2.840.10045.2.1 (ecPublicKey)
			// OBJECTIDENTIFIER 1.2.840.10045.3.1.7 (P-256)
			// }
			// BITSTRING <raw public key>
			// }
			// We just need to prefix it with constant 26 bytes of metadata
			asn1key = enc.hexToBytes("3059301306072a8648ce3d020106082a8648ce3d030107034200");
			Array.prototype.push.apply(asn1key, cert);
			keyType = "PUBLIC KEY";
		}
		return enc.bytesToPem(asn1key, keyType);
	}

	/**
	 * Converts a COSE key into PEM
	 */
	async function coseKeyToPEM(coseKey) {
		return mykeyutil.getPEMPublicKeyFromCOSE(coseKey);
	}
	
	async function verifyFIDOSignature(sigBase, cert, sig, alg) {
		var result = false;

		// default to ECDSA
		if (alg == null) {
			alg = -7;
		}

		// find out what kind of public key validation material we have
		let pubKey = null;
		if (Array.isArray(cert)) {
			// x509 cert bytes, or EC public key bytes, as typically used by
			// FIDO-U2F
			pubKey = await mykeyutil.getPublicKeyFromCertBytes(cert, alg);
		} else {
			// assume COSE key format
			pubKey = await mykeyutil.getPublicKeyFromCOSE(cert);
		}

		result = await mykeyutil.validateSignature(
			alg, 
			pubKey,
			sigBase,
			sig);

		if (!result) {
			// some extra debugging to try figure this out later
			debugLog("verifyFIDOSignature failed:  var sigBase="
					+ JSON.stringify(sigBase) + "; var cert="
					+ JSON.stringify(cert) + "; var sig=" + JSON.stringify(sig)
					+ "; var alg=" + alg + ";");
		}

		return result;
	}	

	/**
	 * Performs attestation certification verification. Checks that certPEM was
	 * issued by caPEM.
	 * 
	 * @param certPEM -
	 *            certificate from the security token
	 * @param caPEM -
	 *            a trusted CA to check if it issued certPEM
	 * @returns {Boolean} - true if caPEM issued certPEM, false otherwise
	 */
	async function verifyCertSigner(certPEM, caPEM) {
		
		debugLog("verifyCertSigner certPEM:");
		debugLog(certPEM);
		debugLog("verifyCertSigner caPEM:");
		debugLog(caPEM);
		var result = false;
		debugLog("BEFORE: " + result);
		try {
			// the hash comes from the certificate's signature algorithm; the key type and curve come from the CA's
			// public key, so (for example) a P-384 CA key can sign with ECDSA-SHA256
			var sigInfo = mycertutil.getSignatureAlgorithmInfo(mycertutil.getSignatureAlgorithmOID(certPEM));
			if (sigInfo == null || sigInfo.coseAlg == null) {
				throw "Unsupported certificate signature algorithm: " + mycertutil.getSignatureAlgorithmOID(certPEM);
			}
			var caKeyInfo = mycertutil.getPublicKeyInfo(caPEM);
			var importParams = null;
			if (caKeyInfo.type == "RSA") {
				importParams = { name: "RSASSA-PKCS1-v1_5", hash: sigInfo.hash };
			} else if (caKeyInfo.type == "EC" && caKeyInfo.curve != null) {
				importParams = { name: "ECDSA", namedCurve: caKeyInfo.curve };
			} else {
				throw "Unsupported CA public key type: " + caKeyInfo.type + " " + caKeyInfo.curve;
			}
			var caKey = await crypto.subtle.importKey("spki", new Uint8Array(caKeyInfo.spkiBytes).buffer, importParams, false, ["verify"]);
			
			// true if CA signed the certificate
			result = await mykeyutil.validateSignature(sigInfo.coseAlg, caKey,
					mycertutil.getTBSCertificateBytes(certPEM), mycertutil.getSignatureValueBytes(certPEM));
		} catch (e) {
			debugLog("Error during verifyCertSigner: " + e);
			result = false;
		}
		debugLog("AFTER: " + result);
		
		debugLog("verifyCertSigner result: " + result);

		return result;
	}
	
	/**
	 * Checks that a certificate is not expired. If it is, throw a string error.
	 * @param certPEM
	 * @returns
	 */
	function certificateValidityPeriodCheck(certPEM) {
		function pad(num, size) {
		    var s = num+"";
		    while (s.length < size) s = "0" + s;
		    return s;
		}

		// getNotBefore and getNotAfter sometimes return strings like YYMMDDHHNNSS (e.g. 280520143943Z)
		// see https://tools.ietf.org/html/rfc5280#section-4.1.2.5.1 for what happens
		// This is Y(2.5)K nightmare waiting to happen, but I don't see any other option for now
		var notBeforeStr = mycertutil.getNotBefore(certPEM);
		var notAfterStr = mycertutil.getNotAfter(certPEM);
		
		// add century if string is only 13 chars long
		if (notBeforeStr.length == 13) {
			notBeforeStr = ((parseInt(notBeforeStr.substring(0,2)) >= 50) ? "19" : "20") + notBeforeStr;
		}
		if (notAfterStr.length == 13) {
			notAfterStr = ((parseInt(notAfterStr.substring(0,2)) >= 50) ? "19" : "20") + notAfterStr;
		}
			
		var now = new Date();	
		var nowStr = '' + pad(now.getUTCFullYear(),4) + pad(now.getUTCMonth()+1,2) + pad(now.getUTCDate(),2) +
			pad(now.getUTCHours(),2) + pad(now.getUTCMinutes(),2) + pad(now.getUTCSeconds(),2) + "Z";
		
		var valid = (nowStr > notBeforeStr && nowStr <= notAfterStr);
		
		if (!valid) {
			debugLog("Certificate validity period check failed for cert: " + certPEM);
			debugLog("notBeforeStr: " + notBeforeStr + " notAfterStr: " + notAfterStr + " nowStr: " + nowStr);
			throw("Certificate validity period check failed");
		}
	}

	/**
	* Build a human-readable string from the aaguid bytes
	*/
	function aaguidBytesToUUID(b) {
		var result = null;
		if (b != null && b.length == 16) {
			var s = enc.bytesToHex(b).toUpperCase();
			result = s.substring(0,8).concat("-",s.substring(8,12),"-",s.substring(12,16),"-",s.substring(16,20),"-",s.substring(20,s.length));
		}
		return result;
	}

	/**
	 * checks that the cert (chain) represented by attestationTrustPath in the
	 * attestationValidationResult is a path anchored by our metadata service
	 * 
	 * @returns {Object} with { "valid": {boolean} "metadata": {object} } If the
	 *          certificate trust path is anchored by one of the CA's in this
	 *          metadata service, valid will be set to true and (if available)
	 *          metadata will point to the metadata object. Not all successful
	 *          validations will have metadata because of legacy U2F PEM's, etc.
	 */
	async function certificateAttestationFromMetadata(attestationValidationResult) {

		var result = {
			"valid" : false,
			"metadata" : null
		};

		var x5c = attestationValidationResult["attestationTrustPath"];

		try {
			if (x5c != null && Array.isArray(x5c) && x5c.length > 0) {

				// this is used to iterate through the trust chain
				var certIndex = 0;

				// iterate until we fail, or all certs in chain are processed
				result.valid = true;
				while (certIndex < x5c.length && result.valid) {
					// read this cert and check it's expiry
					certPEM = certToPEM(x5c[certIndex]);
					certificateValidityPeriodCheck(certPEM);

					/*
					 * if this is not the last cert in the chain, verify that this
					 * cert is signed by the next, otherwise (it is last) we need to
					 * validate it's signed by a trust root.
					 */
					if ((certIndex + 1) < x5c.length) {
						var signerPEM = certToPEM(x5c[certIndex+1]);
						result.valid = await verifyCertSigner(certPEM, signerPEM);
					} else {
						// leaf - check signed by a trusted root
						var signerCandidates = await Fido2MetadataService.selectPossibleAttestationSigners(attestationValidationResult);
						debugLog("signerCandidates.length: " + signerCandidates.length);
						var foundTrustedRoot = false;
						for (var i = 0; i < signerCandidates.length
								&& !foundTrustedRoot; i++) {
							//debugLog("checking signerCandidates[" + i + "]");
							try {
								//debugLog("certPEM: " + certPEM);
								//debugLog("signerCandidates[i].caPEM: " + signerCandidates[i].caPEM);
								foundTrustedRoot = await verifyCertSigner(certPEM,
										signerCandidates[i].caPEM);
								if (foundTrustedRoot) {
									result.metadata = signerCandidates[i].metadata;
								}
							} catch (err2) {
								debugLog("Error during attestation check: " + err2);
							}
						}
						result.valid = foundTrustedRoot;
					}

					// move to next cert in chain, or terminate
					certIndex++;
				}
			} else {
				throw "Null or empty attestation trust path provided to certificateAttestationFromMetadata";
			}
		} catch (err) {
			debugLog("Error: " + err);
			result.valid = false;
		}

		return result;
	}

	function coseKeyToECDSA256PublicKeyBytes(k) {
		var result = { "error": "unknown error", "keyBytes": null };
	
		if (k != null) {
			// see https://tools.ietf.org/html/rfc8152 for all these magic numbers
			var kty = k["1"];
			var alg = k["3"];
			var crv = k["-1"];
			
			// validate the key type is EC2
			if (kty == 2) {
				// validate the alg is ECDSA256
				if (alg == -7) {
					// validate the curve is P256
					if (crv == 1) {
						
						// obtain x and y coordinates for EC - these should each be 32 bytes long
						var xCoordinateBytes = bytesFromArray(k["-2"], 0, -1);
						var yCoordinateBytes = bytesFromArray(k["-3"], 0, -1);
						
						if (xCoordinateBytes.length == 32 && yCoordinateBytes.length == 32) {
							// seems ok build publicKey
							result["error"] = null;
							result["keyBytes"] = [ 0x04 ].concat(xCoordinateBytes, yCoordinateBytes);
						} else {
							result["error"] = "The size of the x or y co-ordinates is wrong";
						}
					} else {
						result["error"] = "The crv of the credential public key is invalid";
					}
				} else {
					result["error"] = "The alg of the credential public key is invalid";
				}
			} else {
				result["error"] = "The key type of the credential public key is invalid";
			}
		} else {
			result["error"] = "Credential public key is null";
		}
		
		return result;
	}
	
	// see table 6.4 of https://trustedcomputinggroup.org/wp-content/uploads/TCG_TPM2_r1p59_Part2_Structures_pub.pdf
	function tpmECCCurvetoCoseCurve(tpmCurveID) {
		// default is no match
		var result = -1;
		if (tpmCurveID == 3) {
			result = 1;
		} else if (tpmCurveID == 4) {
			result = 2;
		} else if (tpmCurveID == 5) {
			result = 3;
		} else {
			// we don't support it
			result = -1;
		}
		return result;
	}

	async function coseKeyToJWK(k) {
		return await mykeyutil.getJWKPublicKeyFromCOSE(k);
	}
	
	function publicKeyPEMBytesToCOSEKey(pemBytes) {
		let result = null;
		let parsedPublicKey = mycertutil.parsePublicKeyBytes(pemBytes);
		if (parsedPublicKey != null && parsedPublicKey.subjectPublicKey != null && parsedPublicKey.subjectPublicKey.coseKey != null) {
			result = parsedPublicKey.subjectPublicKey.coseKey;
		}

		//
		// now perhaps one final default to set. If the COSE key was an RSA key, then the alg is unknown, and
		// we are going to need to set one so that signature verification with this key can be done. We default
		// to RS256 (-257) as that is the only use of RSA credential public keys that we have seen in the wild.
		//
		if (result["1"] == 3 && result["3"] == null) {
			result["3"] = -257;
		}

		return result;
	}

	function unpackAuthData(authDataBytes) {
		debugLog("unpackAuthData enter");
		var result = { 
			"status": false, 
			"rawBytes": null,
			"rpIdHashBytes": null, 
			"flags": 0, 
			"counter": 0, 
			"attestedCredData": null,
			"extensions": null
		};
		
		result["rawBytes"] = authDataBytes;
		
		if (authDataBytes != null && authDataBytes.length >= 37) {
			result["rpIdHashBytes"] = bytesFromArray(authDataBytes, 0, 32);
			result["flags"] = authDataBytes[32];
			result["counter"] = bytesToUInt32BE(bytesFromArray(authDataBytes, 33, 37));
					
			var nextByteIndex = 37;
			
			// check flags to see if there is attested cred data and/or extensions
			
			// bit 6 of flags - Indicates whether the authenticator added attested credential data.
			if (result["flags"] & 0x40) {
				result["attestedCredData"] = {};
				
				// are there enough bytes to read aaguid?
				if (authDataBytes.length >= (nextByteIndex + 16)) {
					result["attestedCredData"]["aaguid"] = bytesFromArray(authDataBytes, nextByteIndex, (nextByteIndex+16));
					nextByteIndex += 16;
					
					// are there enough bytes for credentialIdLength?
					if (authDataBytes.length >= (nextByteIndex + 2)) {
						var credentialIdLengthBytes = bytesFromArray(authDataBytes, nextByteIndex, (nextByteIndex+2));
						nextByteIndex += 2;
						var credentialIdLength = credentialIdLengthBytes[0] * 256 + credentialIdLengthBytes[1] 
						result["attestedCredData"]["credentialIdLength"] = credentialIdLength;
						
						// are there enough bytes for the credentialId?
						if (authDataBytes.length >= (nextByteIndex + credentialIdLength)) {
							result["attestedCredData"]["credentialId"] = bytesFromArray(authDataBytes, nextByteIndex, (nextByteIndex+credentialIdLength));
							nextByteIndex += credentialIdLength;
							
							var remainingBytes = bytesFromArray(authDataBytes, nextByteIndex, -1);
							//debugLog("remainingBytes: " + JSON.stringify(remainingBytes));
							
							//
							// try CBOR decoding the remaining bytes. 
							// NOTE: There could be both credentialPublicKey and extensions objects
							// so we use this special decodeVariable that Shane wrote to deal with
							// remaining bytes.
							//
							try {
								var decodeResult = CBOR.decodeVariable((new Uint8Array(remainingBytes)).buffer);
								// WebAuthn section 2.4: the credentialPublicKey must be CTAP2 canonical. Check only the bytes
								// it occupies, so trailing extension bytes are not included.
								var cpkLength = decodeResult["offset"] == -1 ? remainingBytes.length : decodeResult["offset"];
								CBOR.checkCanonical(remainingBytes.slice(0, cpkLength));
								result["attestedCredData"]["credentialPublicKey"] = decodeResult["decodedObj"];
								nextByteIndex += cpkLength;
							} catch (e) {
								debugLog("Error CBOR decoding credentialPublicKey: " + e);
								nextByteIndex = -1; // to force error checking
							}
						} else {
							debugLog("unPackAuthData encountered authDataBytes not containing enough bytes for credentialId in attested credential data");
						}					
					} else {
						debugLog("unPackAuthData encountered authDataBytes not containing enough bytes for credentialIdLength in attested credential data");
					}				
				} else {
					debugLog("unPackAuthData encountered authDataBytes not containing enough bytes for aaguid in attested credential data");
				}
			}
			
			// bit 7 of flags - Indicates whether the authenticator has extensions.
			if (nextByteIndex > 0 && result["flags"] & 0x80) {
				try {
					// WebAuthn section 2.4: the extensions map must be CTAP2 canonical
					CBOR.checkCanonical((new Uint8Array(bytesFromArray(authDataBytes, nextByteIndex, -1))).buffer);
					result["extensions"] = CBOR.decode((new Uint8Array(bytesFromArray(authDataBytes, nextByteIndex, -1))).buffer);
					// must have worked
					nextByteIndex = authDataBytes.length;
				} catch (e) {
					debugLog("Error CBOR decoding extensions");
				}
			}
			
			// we should be done - make sure we processed all the bytes
			if (nextByteIndex == authDataBytes.length) {
				result["status"] = true;
			} else {
				debugLog("Remaining bytes in unPackAuthData. nextByteIndex: " + nextByteIndex + " authDataBytes.length: " + authDataBytes.length);
			}
		} else {
			debugLog("unPackAuthData encountered authDataBytes not at least 37 bytes long. Actual length: " + authDataBytes.length);
		}
	
		debugLog("unpackAuthData returning: " + JSON.stringify(result));
	
		return result;
	}
	
	/**
	 * Check that the fmt is one registered by IANA registry of WebAuthn-Registries
	 * 
	 * @param fmt
	 */
	function validateAttestationStatementFormat(fmt) {
		// based on policy (and capabilities)
		return (fmt != null && GLOBALPOLICY["supportedAttestationFormats"]
				.indexOf(fmt) >= 0);
	}
	
	function validateAttestationStatementNone(attestationObject, unpackedAuthData,
			clientDataHashBytes) {
		debugLog("validateAttestationStatementNone enter");
		var result = {
			"success" : false,
			"attestationType" : null,
			"attestationTrustPath" : null,
			"aaguid" : null,
			"error" : "Unknown Error validating Attestation Statement"
		};
	
		if (unpackedAuthData["attestedCredData"] != null) {
			var attestedCredData = unpackedAuthData["attestedCredData"];
			var aaguid = attestedCredData["aaguid"];
			if (aaguid != null) {
				var credentialId = attestedCredData["credentialId"];
				if (credentialId != null) {
					var credentialPublicKey = attestedCredData["credentialPublicKey"];
					if (credentialPublicKey != null) {
						// if all checks ok, fill in result
						result["success"] = true;
						result["attestationType"] = "None";
						result["attestationTrustPath"] = [];
						result["aaguid"] = aaguid;
						result["credentialId"] = credentialId;
						result["credentialPublicKey"] = credentialPublicKey;
						result["format"] = attestationObject["fmt"];
						result["error"] = null;
					} else {
						result["error"] = "attested credential data does not contain credentialPublicKey";
					}
				} else {
					result["error"] = "attested credential data does not contain credentialId";
				}
			} else {
				result["error"] = "attested credential data does not contain aaguid";
			}
		} else {
			result["error"] = "authData does not contain attested credential data";
		}
	
		return result;
	}
	
	// s is a string similar to one of these:
	// "/C=SE/O=Yubico AB/OU=Authenticator Attestation/CN=Yubico U2F EE Serial 1955003842"
	// "/C=KR/ST=Seoul-Si/L=Gangnam-Gu/O=eWBM Co., Ltd./OU=Authenticator Attestation/CN=eWBM FIDO2 Certificate/E=info@e-wbm.com"
	function unpackSubjectDN(s) {
		var result = {};
		if (s != null) {
			var pieces = s.split('/');
			for (var i = 0; i < pieces.length; i++) {
				var nev = pieces[i].split(/=(.*)/);
				if (nev != null && nev.length == 3) {
					// ignore empty string at end of array
					// make sure we have consistent (upper case) keys
					result[nev[0].toUpperCase()] = nev[1];
				}
			} 
		}
		return result;
	}
	
	function verifyPackedAttestationCertificateRequirements(certBytes) {
		var result = true;
		debugLog("verifyPackedAttestationCertificateRequirements enter");
	
		// https://www.w3.org/TR/webauthn/#packed-attestation-cert-requirements
		try {
			// check cert version
			result = (mycertutil.getVersion(certBytes) == 3);
			if (!result) {
				debugLog("cert version was not 3: " + mycertutil.getVersion(certBytes));
			}
	
			// check subject DN
			if (result) {
				var subjectString = mycertutil.getSubjectString(certBytes);
				var subjectPieces = unpackSubjectDN(subjectString);
				if ("C" in subjectPieces && "O" in subjectPieces && "OU" in subjectPieces && "CN" in subjectPieces) {
					debugLog("Subject DN fields found. Country: " + subjectPieces["C"] + " Vendor: "
							+ subjectPieces["O"] + " OU: " + subjectPieces["OU"]
							+ " CN: " + subjectPieces["CN"]);
					
					// really should do further validation of "C" in particular

					// validate OU
					if (result) {
						if (subjectPieces["OU"] != "Authenticator Attestation") {
							debugLog("Attestation certificate subject DN is not the literal string: 'Authenticator Attestation'");
							result = false;
						}
					}
				} else {
					result = false;
				}
				
				if (!result) {
					debugLog("subject DN does not contain required fields: "
							+ subjectString);
				}
			}
	
			// check for aaguid in attestation cert
			if (result) {
				// how should I know this - let's just say "false" until told
				// otherwise. The eWMB attestation cert is such an example.
				var isAttestationRootCertUsedForMultipleModels = false;
	
				var oidInfo = mycertutil.getExtension(certBytes, "1.3.6.1.4.1.45724.1.1.4");
				if (oidInfo != null) {
					var aaguid = enc.bytesToHex(oidInfo.valueBytes);
					// 16 bytes is 32 hex chars
					if (aaguid != null && aaguid.length == 32) {
						if (!oidInfo.critical) {
							// ok so far
							result = true;
						} else {
							debugLog("oid marked critical");
							result = false;
						}
					} else {
						debugLog("aaguid invalid: " + aaguid);
						result = false;
					}
				} else {
					debugLog("oid extension not found - we won't mark this as fatal unless it's required");
					if (isAttestationRootCertUsedForMultipleModels) {
						debugLog("oid extension not found and apparently it was required");
						result = false;
					}
				}
				
				if (!result) {
					debugLog("certificate did not contain valid aaguid OID extenstion");
				}
			}
	
			// check basic constraints
			if (result) {
				var basicConstraints = mycertutil.getBasicConstraints(certBytes);
				debugLog("*************  basicConstraints: " + basicConstraints);
				result = (basicConstraints == null || !(basicConstraints["cA"] == true));
	
				if (!result) {
					debugLog("CA flagged as true in BasicConstraints");
				}
			}
	
			// no further checks since AIA and CRL distribution point are optional
		} catch (e) {
			debugLog("verifyPackedAttestationCertificateRequirements error parsing x509 certificate: "
					+ e);
			result = false;
		}
	
		debugLog("verifyPackedAttestationCertificateRequirements returning: "
						+ result);
		return result;
	}

	
	function getEnterpriseAttestationExtensions(certBytes) {
		var result = null;
		debugLog("getEnterpriseAttestationExtensions enter");
	
		// https://w3c.github.io/webauthn/#sctn-enterprise-packed-attestation-cert-requirements
		try {
			// OID 1.3.6.1.4.1.45724.1.1.2 ( id-fido-gen-ce-sernum )
			var oidInfo = mycertutil.getExtension(certBytes, "1.3.6.1.4.1.45724.1.1.2");
			if (oidInfo != null) {
				if (oidInfo.critical) {
					// this is invalid
					debugLog("Error: enterprise attestation serial number oid is present but incorrectly marked critical");
				}
				let serialNumber = enc.bytesToHex(oidInfo.valueBytes);
				result = {
					serialNumber: serialNumber
				}
			}
		} catch (e) {
			debugLog("getEnterpriseAttestationExtensions error parsing x509 certificate: "
					+ e);
			result = null;
		}
		return result;
	}
	
	function verifyTPMAttestationCertificateRequirements(certBytes) {
		var result = true;
		debugLog("verifyTPMAttestationCertificateRequirements enter");
	
		// https://www.w3.org/TR/webauthn/#tpm-cert-requirements
		try {
			// check cert version
			result = (mycertutil.getVersion(certBytes) == 3);
			if (!result) {
				debugLog("cert version was not 3: " + mycertutil.getVersion(certBytes));
			}
	
			// check subject is empty
			if (result) {
				debugLog("about to call getSubjectHex");
				var subjectHex = mycertutil.getSubjectHex(certBytes);
				if (subjectHex == null || subjectHex != "3000") {
					result = false;
					debugLog("subject DN is not empty: " + subjectString);				
				}
			}
	
			// The Subject Alternative Name extension MUST be set as defined in [TPMv2-EK-Profile] section 3.2.9.
			
			// TODO - finish this
		} catch (e) {
			debugLog("verifyTPMAttestationCertificateRequirements error parsing x509 certificate: "
					+ e);
			result = false;
		}
	
		debugLog("verifyTPMAttestationCertificateRequirements returning: "
						+ result);
		return result;
	}
	
	/*
	 * Given the bytes of an x509 attestation certificate, per step 2, sub-bullet 3
	 * of https://www.w3.org/TR/webauthn/#packed-attestation check if it contains an
	 * OID "1.3.6.1.4.1.45724.1.1.4" and if it does, that it matches the aaguid from
	 * the authentication data
	 */
	function packedAttestationOIDCheck(x5cBytes, unpackedAuthData) {
		var result = false;
		var oidValueHex = findCertOIDValueHex(certToPEM(x5cBytes),
				"1.3.6.1.4.1.45724.1.1.4");
		if (oidValueHex != null) {
			var aaguidHex = null;
			if (unpackedAuthData["attestedCredData"]["aaguid"] != null) {
				aaguidHex = enc.bytesToHex(unpackedAuthData["attestedCredData"]["aaguid"]);
			}
			debugLog("oidValueHex: " + oidValueHex + " aaguidHex: " + aaguidHex);
			result = (aaguidHex != null && aaguidHex == oidValueHex);
		} else {
			debugLog("Warning: Did not find OID 1.3.6.1.4.1.45724.1.1.4 in x5cBytes");
			// this is apparently ok since it only says to check against aaguid if
			// the oid exists
			result = true;
		}
		return result;
	}
	
	function tpmAttestationOIDCheck(x5cBytes, unpackedAuthData) {
		// this is actually the same as the packed attestation oid check
		return packedAttestationOIDCheck(x5cBytes, unpackedAuthData);
	}
	
	async function validateAttestationStatementFIDOU2F(attestationObject,
			unpackedAuthData, clientDataHashBytes) {
		debugLog("validateAttestationStatementFIDOU2F enter");
		var result = {
			"success" : false,
			"attestationType" : null,
			"attestationTrustPath" : null,
			"aaguid" : null,
			"error" : "Unknown Error validating Attestation Statement"
		};
		// see https://www.w3.org/TR/webauthn/#fido-u2f-attestation
		var attStmt = attestationObject["attStmt"];
		if (attStmt != null) {

			// let's validate the attested credential data
			if (unpackedAuthData["attestedCredData"] != null) {
				var attestedCredData = unpackedAuthData["attestedCredData"];
				var aaguid = attestedCredData["aaguid"];
				if (aaguid != null) {
					if (bytesZero(aaguid)) {
						var credentialId = attestedCredData["credentialId"];
						if (credentialId != null) {
							var credentialPublicKey = attestedCredData["credentialPublicKey"];
							if (credentialPublicKey != null) {
								// unpack and validate the cose key
								// (https://tools.ietf.org/html/rfc8152)
								var coseKeyValidationResult = coseKeyToECDSA256PublicKeyBytes(credentialPublicKey);

								if (coseKeyValidationResult["keyBytes"] != null) {
									/* 
									 * obtain the signature bytes and x509 cert array from the attStmt
									 */
									var sig = attestationObject["attStmt"]["sig"];
									if (sig != null) {

										var attStmtSigBytes = bytesFromArray(sig, 0, -1);
										var x5c = attestationObject["attStmt"]["x5c"];
										if (x5c != null && x5c.length > 0) {
											var attStmtx5c = [];
											for (var i = 0; i < x5c.length; i++) {
												attStmtx5c.push(bytesFromArray(x5c[i], 0, -1));
											}

											// verification procedure
			
											/* 
											 * part 1 of verification procedure: is to extract 
											 * attStmt CBOR data - that was done before calling
											 * this method
											 */
			
											/*
											 * part 2 of verification procedure: verify that
											 * attCert public key is EC with P-256 curve
											 */
											var attCert = attStmtx5c[0];
											var attCertPublicKey = mycertutil.getPublicKeyInfo(attCert);
											if (attCertPublicKey.type == "EC"
													&& attCertPublicKey.curve == "P-256") {
			
												/*
												 * part 3 of verification procedure: extract
												 * rpIdHash, credentialId and credential
												 * public key
												 */
												var rpidhashBytes = bytesFromArray(
														attestationObject["authData"], 0,
														32);
												
												/*
												 * credentialId and credential public key
												 * have already been parsed above
												 */
			
												/* 
												 * part 4 of verification procedure: build publicKeyU2F
												 */
												publicKeyU2F = coseKeyValidationResult["keyBytes"];

												/*
												 * part 5 of verification procedure: build verificationData
												 */
												if (clientDataHashBytes != null && clientDataHashBytes.length > 0) {
													var verificationData = [ 0x00 ].concat(
															rpidhashBytes, clientDataHashBytes,
															credentialId, publicKeyU2F);
				
													// finally, let's verify the signature
													result.success = await verifyFIDOSignature(
															verificationData, attCert,
															attStmtSigBytes, null);
				
													if (result.success) {
														result["attestationType"] = "Basic";
														result["attestationTrustPath"] = attStmtx5c;
														result["aaguid"] = aaguid;
														result["credentialId"] = credentialId;
														result["credentialPublicKey"] = credentialPublicKey;
														result["format"] = attestationObject["fmt"];
														result["error"] = null;
													} else {
														result["error"] = "Unable to validate fido-u2f signature";
													}
												} else {
													result["error"] = "Not enough information to perform fido-u2f signature validation";
												}
											} else {
												result["error"] = "Public key algorithm in attestation certificate is invalid";
											}
										} else {
											result["error"] = "attestation statement did not contain valid x5c";
										}
									} else {
										result["error"] = "attestation statement did not contain signature";	
									}
								} else {
									// error must be set
									result["error"] = coseKeyValidationResult["error"];
								}
							} else {
								result["error"] = "attested credential data does not contain credentialPublicKey";
							}
						} else {
							result["error"] = "attested credential data does not contain credentialId";
						}
					} else {
						result["error"] = "aaguid was not zeros";
					}
				} else {
					result["error"] = "attested credential data does not contain aaguid";
				}
			} else {
				result["error"] = "authData does not contain attested credential data";
			}
		} else {
			result["error"] = "attStmt missing from attestationObject";
		}
		debugLog("validateAttestationStatementFIDOU2F exit: " + JSON.stringify(result));
		return result;
	}
	
	async function validateAttestationStatementPacked(attestationObject,
			unpackedAuthData, clientDataHashBytes) {
		debugLog("validateAttestationStatementPacked enter");
		var result = {
			"success" : false,
			"attestationType" : null,
			"attestationTrustPath" : null,
			"aaguid" : null,
			"error" : "Unknown Error validating Attestation Statement"
		};
	
		// see https://www.w3.org/TR/webauthn/#packed-attestation
		var attStmt = attestationObject["attStmt"];
		if (attStmt != null) {
			// get the alg from the packedStmtFormat - complete validation of alg
			// value happens later
			var alg = attStmt["alg"];
			if (alg != null) {
				// get the sig from the packedStmtFormat - complete validation of
				// sig value happens later
				var sig = (attStmt["sig"] != null ? bytesFromArray(attStmt["sig"],
						0, -1) : null);
				if (sig != null) {
					// see if there is x5c or ecdaaKeyId - these are optional in
					// packed attestation format
					var x5c = null;
					if (attStmt["x5c"] != null) {
						x5c = [];
						for (var i = 0; i < attStmt["x5c"].length; i++) {
							x5c.push(bytesFromArray(attStmt["x5c"][i], 0, -1));
						}
					}
	
					var ecdaaKeyId = null;
					if (attStmt["ecdaaKeyId"] != null) {
						ecdaaKeyId = bytesFromArray(attStmt["ecdaaKeyId"], 0, -1);
					}
	
					// verification procedure
	
					// part 1 of verification procedure: is to extract attStmt CBOR
					// data - that was done before calling this method
	
					// part 2 - is x5c present?
					if (x5c != null) {
						// attestation type is not ECDAA - validate sig according to
						// alg
						if (GLOBALPOLICY.supportedPackedAttestationAlgorithms.indexOf(alg) >= 0) {
							// a supported packed attestation algorithm
	
							// validate signature
							if (clientDataHashBytes != null && clientDataHashBytes.length > 0) {
								var verificationData = unpackedAuthData["rawBytes"]
										.concat(clientDataHashBytes);
								debugLog("about to perform packed attestation signature check");
								let sigResult = await verifyFIDOSignature(verificationData, x5c[0], sig, alg);
								if (sigResult) {
									debugLog("packed attestation signature check OK!");
									// verify x5c requirements per
									// https://www.w3.org/TR/webauthn/#packed-attestation-cert-requirements
									if (verifyPackedAttestationCertificateRequirements(x5c[0])) {
										// check cert for extension with OID
										// 1.3.6.1.4.1.45724.1.1.4
										if (packedAttestationOIDCheck(x5c[0],
												unpackedAuthData)) {
											//
											// not sure what to do with
											// credentialPublicKey since there I cannot
											// find any
											// validation rules as to what to do with
											// unpackedAuthData["attestedCredData"]["credentialPublicKey"]
											//
											var credentialPublicKey = unpackedAuthData["attestedCredData"]["credentialPublicKey"];

											// these may or may not be present
											let enterpriseAttestationDetails = getEnterpriseAttestationExtensions(x5c[0]);
											
											// done!
											result["success"] = true;
											result["attestationType"] = "Basic";
											result["attestationTrustPath"] = x5c;
											result["aaguid"] = unpackedAuthData["attestedCredData"]["aaguid"];
											result["credentialId"] = unpackedAuthData["attestedCredData"]["credentialId"];
											result["credentialPublicKey"] = credentialPublicKey;
											result["format"] = attestationObject["fmt"];
											result["error"] = null;

											// optional
											if (enterpriseAttestationDetails != null) {
												result["enterpriseAttestationDetails"] = enterpriseAttestationDetails;
											}
										} else {
											result["error"] = "packed attestation certificate did not oid check";
										}
									} else {
										result["error"] = "packed attestation certificate did not satisfy requirements";
									}
								} else {
									result["error"] = "packed attestation signature validation failed";
								}
							} else {
								result["error"] = "packed attestation not enough information to perform signature validation";
							}
						} else {
							// signature algorithm not supported by this implementation
							result["error"] = "packed attestation signature type: "
									+ alg + " not yet supported";
						}
					} else {
						if (ecdaaKeyId != null) {
							result["error"] = "packed attestation format using ecdaa not yet supported";	
						} else {
							// self attestation
							
							// Perform the verification steps in step 4 of https://www.w3.org/TR/webauthn/#packed-attestation
							
							// Validate that alg matches the algorithm of the credentialPublicKey in authenticatorData
							var credentialPublicKey = unpackedAuthData["attestedCredData"]["credentialPublicKey"];
							if (alg != null && credentialPublicKey["3"] != null && alg == credentialPublicKey["3"]) {
								
								// Verify that sig is a valid signature over the concatenation of authenticatorData and clientDataHash using the credential public key with alg.
								if (GLOBALPOLICY.supportedPackedAttestationAlgorithms.indexOf(alg) >= 0) {
									// validate signature
									if (clientDataHashBytes != null && clientDataHashBytes.length > 0) {
										var verificationData = unpackedAuthData["rawBytes"]
												.concat(clientDataHashBytes);
										let sigResult = await verifyFIDOSignature(verificationData, credentialPublicKey, sig, alg);
										if (sigResult) {

											// all ok
											result["success"] = true;
											result["attestationType"] = "Self";
											result["attestationTrustPath"] = [];
											result["aaguid"] = unpackedAuthData["attestedCredData"]["aaguid"];
											result["credentialId"] = unpackedAuthData["attestedCredData"]["credentialId"];
											result["credentialPublicKey"] = credentialPublicKey;
											result["format"] = attestationObject["fmt"];
											result["error"] = null;
										} else {
											result["error"] = "packed self attestation signature validation failed";
										}
									} else {
										result["error"] = "packed self attestation not enough information to perform signature validation";
									}
								} else {
									// signature algorithm not supported by this implementation
									result["error"] = "packed self attestation signature type: " + alg + " not yet supported";
								}
							} else {
								result["error"] = "packed self attestation alg: " + alg + " did not match credentialPublicKey algorithm: " + credentialPublicKey["3"];
							}
						}
					}
				} else {
					result["error"] = "packed attestation statment does not contain sig";
				}
			} else {
				result["error"] = "packed attestation statment does not contain alg";
			}
		} else {
			result["error"] = "attStmt missing from attestationObject";
		}
	
		debugLog("validateAttestationStatementPacked exit: " + JSON.stringify(result));
		return result;
	}
	
	/*
	 * Unpack the public area bytes from a TPM attestation. Most of the information required
	 * to do this was found here, which is a little sad because the TPM spec is undecipherable:
	 * https://github.com/w3c/webauthn/issues/984
	 * https://medium.com/webauthnworks/verifying-fido-tpm2-0-attestation-fc7243847498
	 */
	function unpackPublicArea(pubAreaBytes) {
		var result = { "valid": true, "error": null };
		
		// use data view to walk over the bytes
		var pubAreaBA = bytesFromArray(pubAreaBytes, 0,-1);
		result["rawBytes"] = pubAreaBA;

		var pubAreaArrayBuffer = (new Uint8Array(pubAreaBA)).buffer;
		
	    var dataview = new DataView(pubAreaArrayBuffer);
	    var index = 0;
	
	    // TPMI_ALG_PUBLIC type (2 bytes)
	    result["type"] = dataview.getUint16(index);
	    index += 2;
	    // presently we only support TPM_ALG_RSA and TPM_ALG_ECC
	    if (result["type"] != 0x0001 /* TPM_ALG_RSA */ && result["type"] != 0x0023) {
	    	result.valid = false;
	    	result.error = "TPM attestation only supports TPM_ALG_RSA and TPM_ALG_ECC, not: " + result["type"]; 
	    }
	
	    // TPMI_ALG_HASH nameAlg (2 bytes)
	    if (result.valid) {
		    result["nameAlg"] = dataview.getUint16(index);
		    index += 2;
	    }
	
	    // TPMA_OBJECT objectAttributes (4 bytes)
	    if (result.valid) {
		    result["objectAttributes"] = dataview.getUint32(index);
		    index += 4;
	    }
	
	    // TPM2B_DIGEST authPolicy
	    if (result.valid) {
		    var szBytes = getSizedBytes(dataview, index);
		    result["authPolicy"] = szBytes["bytes"];
		    index = szBytes["nextIndex"];
	    }
	
	    // TPMU_PUBLIC_PARMS parameters 
	    if (result.valid) {
	    	var parameters = {};
	    	if (result["type"] == 0x0001 /* TPM_ALG_RSA */ ) {
				// (at this point assumes TPMS_RSA_PARMS because type has been validated to TPM_ALG_RSA)
				// see table 12.2.3.5 of https://trustedcomputinggroup.org/wp-content/uploads/TCG_TPM2_r1p59_Part2_Structures_pub.pdf
	    		// read symmetric, scheme, keyBits and exponent
	    		parameters["symmetric"] = dataview.getUint16(index);
	    		index += 2;
	    		parameters["scheme"] = dataview.getUint16(index);
	    		index += 2;
	    		parameters["keyBits"] = dataview.getUint16(index);
	    		index += 2;
	    		parameters["exponent"] = dataview.getUint32(index);
	    		index += 4;
	    		if (parameters["exponent"] == 0) {
	    			parameters["exponent"] = 65537;
	    		}
			} else if (result["type"] == 0x0023 /* TPM_ALG_ECC */ ) {
				// (at this point assumes TPMS_ECC_PARMS because type has been validated to TPM_ALG_ECC)
				// see table 12.2.3.6 of https://trustedcomputinggroup.org/wp-content/uploads/TCG_TPM2_r1p59_Part2_Structures_pub.pdf
	    		// read symmetric, scheme, curveID and kdf
	    		parameters["symmetric"] = dataview.getUint16(index);
	    		index += 2;
	    		parameters["scheme"] = dataview.getUint16(index);
	    		index += 2;
	    		parameters["curveID"] = dataview.getUint16(index);
	    		index += 2;
	    		parameters["kdf"] = dataview.getUint16(index);
	    		index += 2;
	    	} else {
	    		// shouldn't get here
	    		result.valid = false;
	    		result.error = "Unsupported TPM algorithm type: " + result["type"];
	    	}
	    	result["parameters"] = parameters;
	    }
	    
	    // TPMU_PUBLIC_ID unique
		// see table 12.2.3.2 of https://trustedcomputinggroup.org/wp-content/uploads/TCG_TPM2_r1p59_Part2_Structures_pub.pdf
	    if (result.valid) {
			if (result["type"] == 0x0001 /* TPM_ALG_RSA */ ) {
				// TPM2B_PUBLIC_KEY_RSA
				var szBytes = getSizedBytes(dataview, index);
				debugLog("szBytes after reading TPMU_PUBLIC_ID: " + JSON.stringify(szBytes));
				result["unique"] = szBytes["bytes"];
				index = szBytes["nextIndex"];
			} else if (result["type"] == 0x0023 /* TPM_ALG_ECC */) {
				// TPMS_ECC_POINT (x and y coordinates)
				result["unique"] = {};
				var szBytes = getSizedBytes(dataview, index);
				result["unique"]["x"] = szBytes["bytes"];
				index = szBytes["nextIndex"];
				szBytes = getSizedBytes(dataview, index);
				result["unique"]["y"] = szBytes["bytes"];
				index = szBytes["nextIndex"];
			} else {
	    		// shouldn't get here
	    		result.valid = false;
	    		result.error = "Unsupported TPM algorithm type: " + result["type"];
			}
	    }
	    
	    if (result.valid) {
	    	// check we got all the bytes
		    if (index != pubAreaBA.length) {
		    	result.valid = false;
		    	result.error = "Unexpected leftover bytes in public area";
		    }
	    }
	
	    return result;
	}
	
	/*
	 * Unpack the certInfo bytes from a TPM attestation. Most of the information required
	 * to do this was found here, which is a little sad because the TPM spec is undecipherable:
	 * https://github.com/w3c/webauthn/issues/984
	 * https://medium.com/webauthnworks/verifying-fido-tpm2-0-attestation-fc7243847498
	 */
	function unpackCertInfo(certInfoBytes) {
		var result = { "valid": true, "error": null };
		
		// use data view to walk over the bytes
		var certInfoBA = bytesFromArray(certInfoBytes, 0,-1);
		result["rawBytes"] = certInfoBA;
		
		var certInfoArrayBuffer = (new Uint8Array(certInfoBA)).buffer;
		
	    var dataview = new DataView(certInfoArrayBuffer);
	    var index = 0;
	    
	    // TPM_GENERATED magic
	    result["magic"] = dataview.getUint32(index);
	    index += 4;
	    
	    // rest of parsing depends on this magic number being a specific magic number
	    if (result["magic"] != 0xff544347) {
	    	result.valid = false;
	    	result.error = "certInfo contains invalid TPM_GENERATED magic number: " + result["magic"];
	    }
	    
	    // TPMI_ST_ATTEST type
	    if (result.valid) {
	    	result["type"] = dataview.getUint16(index);
	    	index += 2;
	    	
	    	// we only support TPM_ST_ATTEST_CERTIFY
	    	if (result["type"] != 0x8017) {
	        	result.valid = false;
	        	result.error = "certInfo contains invalid TPMI_ST_ATTEST type: " + result["type"];
	    	}    	
	    }
	    
	    // TPM2B_NAME qualifiedSigner
	    if (result.valid) {
	    	var qualifiedSignerResult = parseTPM2BName(dataview, index);
	    	index = qualifiedSignerResult.nextIndex;
	    	result["qualifiedSigner"]  = {
	    		"digest": qualifiedSignerResult.digest,
	    		"handle": qualifiedSignerResult.handle
	    	};
	    }
	    
	    // TPM2B_DATA extraData
	    if (result.valid) {
		    var szBytes = getSizedBytes(dataview, index);
		    result["extraData"] = szBytes["bytes"];
		    index = szBytes["nextIndex"];
	    }
	    
	    // TPMS_CLOCK_INFO clockInfo
	    if (result.valid) {
	    	var clockInfo = {};
	    	// clock UINT64
	    	clockInfo["clock"] = bytesFromArray(new Uint8Array(dataview.buffer.slice(index, index+8)), 0, -1);
	    	index += 8;
	    	
	    	// resetCount UINT32
	    	clockInfo["resetCount"] = dataview.getUint32(index);
	    	index += 4;
	    	
	    	// restartCount UINT32
	    	clockInfo["restartCount"] = dataview.getUint32(index);
	    	index += 4;
	    	
	    	// safe TPMI_YES_NO (boolean)
            clockInfo["safe"] = (dataview.getUint8(index) != 0);
	    	index += 1;
	    	
	    	result["clockInfo"] = clockInfo;
	    }
	    
	    // UINT64 firmwareVersion
	    if (result.valid) {
	    	result["firmwareVersion"] = bytesFromArray(new Uint8Array(dataview.buffer.slice(index, index+8)), 0, -1);
	    	index += 8;
	    }
	    
	    // TPMU_ATTEST attested (depends on type)
	    if (result.valid) {
	    	var attested = {};
		    if (result["type"] == 0x8017) {
		    	// TPMS_CERTIFY_INFO
		    	var certify = {};
		    	// should have name and qualifiedName, both of type TPM2B_NAME
		    	var nameResult = parseTPM2BName(dataview, index);
		    	index = nameResult.nextIndex;
		    	certify["name"]  = {
		    		"digest": nameResult.digest,
		    		"handle": nameResult.handle
		    	};
		    	
		    	var qualifiedNameResult = parseTPM2BName(dataview, index);
		    	index = qualifiedNameResult.nextIndex;
		    	certify["qualifiedName"]  = {
		    		"digest": qualifiedNameResult.digest,
		    		"handle": qualifiedNameResult.handle
		    	};
		    	
		    	attested["certify"] = certify;
		    } else {
				// shouldn't get here
				result.valid = false;
				result.error = "Unsupported TPMI_ST_ATTEST type: " + result["type"];
		    }
		    result["attested"] = attested;
	    }
	    
	    if (result.valid) {
	    	// check we got all the bytes
		    if (index != certInfoBA.length) {
		    	result.valid = false;
		    	result.error = "Unexpected leftover bytes in certInfo";
		    }
	    }
	
		return result;
	}
	
	function getSizedBytes(dataview, index) {
		// first two bytes are the size
	    var sz = dataview.getUint16(index);
	    index += 2;
	    
	    // now get that many bytes from the dataview, if any
	    var bytes = null;
		if (sz > 0) {
			bytes = bytesFromArray(new Uint8Array(dataview.buffer.slice(index, index + sz)), 0, -1);
		}
	    index += sz; // not really needed becase we're done parsing
	    
	    var result = {
	    	"nextIndex": index,
	    	"bytes": bytes
	    };
	    
	    return result;
	}
	
	function parseTPM2BName(dataview,index) {

		var result = {
			"nextIndex": 0,
			"digest": null,
			"handle": null
		};

		var szBytes = getSizedBytes(dataview,index);
		// this gets updated regardless of whether the name is empty
		result.nextIndex = szBytes.nextIndex;

		if (szBytes.bytes != null && szBytes.bytes.length > 0) {
			// now parse those bytes to find the digest and handle
			var nameArrayBuffer = (new Uint8Array(szBytes.bytes)).buffer;
			
			var dataview2 = new DataView(nameArrayBuffer);
			var index2 = 0;
			var digest = dataview2.getUint16(index2);
			index2 += 2;
			var handle = bytesFromArray(new Uint8Array(dataview2.buffer.slice(index2)), 0, -1);
			
			
			result.digest = digest;
			result.handle = handle;
		}
		
		return result;
	}
	
	async function validateAttestationStatementTPM(attestationObject, unpackedAuthData, clientDataHashBytes) {
		debugLog("validateAttestationStatementTPM enter");
		var result = {
			"success" : false,
			"attestationType" : null,
			"attestationTrustPath" : null,
			"aaguid" : null,
			"error" : "Unknown Error validating Attestation Statement"
		};

		// see https://www.w3.org/TR/webauthn/#tpm-attestation
		var valid = true;
		
		// check attestation statement is present
		var attStmt = attestationObject["attStmt"];
		if (attStmt == null) {
			valid = false;
			result["error"] = "attStmt missing from attestationObject";
		}
		
		// check the version is 2.0
		var attStmtVersion = null;
		if (valid) {
			attStmtVersion = attStmt["ver"];
			if (attStmtVersion != "2.0") {
				valid = false;
				result["error"] = "Unrecognized TPM attestation statement version: " + attStmtVersion;	
			}	
		}
		
		// verify there is an alg in attStmt
		var alg = null;
		if (valid) {
			alg = attStmt["alg"];
			debugLog("The TPM attestation statement algorithm is: " + alg);
			if (alg == null) {
				valid = false;
				result["error"] = "Missing alg in attestation statement";	
			}
		}
		
		// verify there is a sig in attStmt
		
		var sig = (attStmt["sig"] != null ? bytesFromArray(attStmt["sig"],
				0, -1) : null);
		if (valid) {
			if (sig == null) {
				valid = false;
				result["error"] = "Missing sig in attestation statement";	
			}
		}
		
		// verify there is certInfo in attStmt
		var certInfo = null;
		if (valid) {
			certInfo = attStmt["certInfo"];
			if (certInfo == null) {
				valid = false;
				result["error"] = "Missing certInfo in attestation statement";	
			}
		}
		
		// verify there is pubArea in attStmt
		var pubArea = null;
		if (valid) {
			pubArea = attStmt["pubArea"];
			if (pubArea == null) {
				valid = false;
				result["error"] = "Missing pubArea in attestation statement";	
			}
		}
		
		// if there is an x5c array, get it
		var x5c = null;
		if (valid) {
			if (attStmt["x5c"] != null) {
				x5c = [];
				for (var i = 0; i < attStmt["x5c"].length; i++) {
					x5c.push(bytesFromArray(attStmt["x5c"][i], 0, -1));
				}
			}
		}
		
		// if there is ecdaaKeyId, get it
		var ecdaaKeyId = null;
		if (valid) {
			ecdaaKeyId = attStmt["ecdaaKeyId"];
		}
		
		// depending on the alg, check for ecdaaKeyId or x5c
		// magic numbers found at: https://www.iana.org/assignments/cose/cose.xhtml
		var validTPMECDAAAlgs = [-260, -261];
		var validTPMRSAAlgs = [ -257, -258, -259, -65535 ];		
		
		if (valid) {
			// if ED256 or ED512, require ecdaaKeyId
			if (validTPMECDAAAlgs.indexOf(alg) >= 0) {
				if (ecdaaKeyId == null) {
					valid = false;
					result["error"] = "Missing ecdaaKeyId in attestation statement for given alg: " + alg;				
				} else {
					// TODO change this when we figure out how to support ED signature validation
					valid = false;
					result["error"] = "No implementation yet to support TPM with given alg: " + alg;				
				}
			} else if (validTPMRSAAlgs.indexOf(alg) >= 0) {
				if (x5c == null || !Array.isArray(x5c) || !(x5c.length > 0)) {
					valid = false;
					result["error"] = "Missing or bad x5c in attestation statement for given alg: " + alg;				
				}
			} else {
				// not sure what to do with this alg
				valid = false;
				result["error"] = "No implementation to support TPM with given alg: " + alg;				
			}
		}
		
		// verify the public key in pubArea is same as credentialPublicKey in the authData
		var unpackedPublicArea = null;
		if (valid) {
			unpackedPublicArea = unpackPublicArea(pubArea);
			debugLog("unpackedPublicArea: " + JSON.stringify(unpackedPublicArea));

			if (unpackedPublicArea.valid) {
				var credentialPublicKey = unpackedAuthData["attestedCredData"]["credentialPublicKey"];
				var credentialPublicKeyJWK = await coseKeyToJWK(credentialPublicKey);
				
				// RSA and ECC are supported
				if (credentialPublicKeyJWK.kty == "RSA") {
					// check that both key types are RSA and the algorithms are the same
					if (valid) {
						if (!(unpackedPublicArea["type"] == 0x01 /* TPM_ALG_RSA */)) {
							valid = false;
							result["error"] = "pubArea key type is not TPM_ALG_RSA";
						}
					}
									
					// check that the exponents match
					if (valid) {
						if (bytesToNumber(enc.b64uToBytes(credentialPublicKeyJWK.e)) != unpackedPublicArea["parameters"]["exponent"]) {
							valid = false;
							result["error"] = "exponent mismatch between pubArea and credentialPublicKey";
						}
					}
					
					// check that 'n' matches. 
					if (valid) {
						var cpkNBytes = bytesFromArray(credentialPublicKey["-1"],0,-1);
						var pubAreaNBytes = bytesFromArray(unpackedPublicArea["unique"],0,-1);
						if (!baEqual(cpkNBytes, pubAreaNBytes)) {
							valid = false;
							result["error"] = "RSA 'n' mismatch between pubArea and credentialPublicKey";
						}
					}

				} else if (credentialPublicKeyJWK.kty == "EC") {
					// check that both key types are ECC and the parameters are the same
					if (valid) {
						if (!(unpackedPublicArea["type"] == 0x23 /* TPM_ALG_ECC */)) {
							valid = false;
							result["error"] = "pubArea key type is not TPM_ALG_ECC";
						}
					}

					if (valid) {
						// check curveID
						var coseCurveID = credentialPublicKey["-1"];
						var pubAreaCurveID = unpackedPublicArea["parameters"]["curveID"];
						if (!(coseCurveID == tpmECCCurvetoCoseCurve(pubAreaCurveID))) {
							valid = false;
							result["error"] = "pubArea curveID does not match attested credential curveID";
						}
					}

					if (valid) {
						// check x and y co-ordinates match
						var cpkxBytes = bytesFromArray(credentialPublicKey["-2"],0,-1);
						var cpkyBytes = bytesFromArray(credentialPublicKey["-3"],0,-1);
						var pubAreaxBytes = unpackedPublicArea["unique"]["x"];
						var pubAreayBytes = unpackedPublicArea["unique"]["y"];
						if (!baEqual(cpkxBytes, pubAreaxBytes)) {
							valid = false;
							result["error"] = "EC 'x' coordinate mismatch between pubArea and credentialPublicKey";
						}
						if (valid) {
							if (!baEqual(cpkyBytes, pubAreayBytes)) {
								valid = false;
								result["error"] = "EC 'y' coordinate mismatch between pubArea and credentialPublicKey";
							}
						}
					}
				} else {
					valid = false;
					result["error"] = "credentialPublicKey in attestedCredData is not an RSA or EC key";
				}
			} else {
				valid = false;
				result["error"] = "Error unpacking pubArea: " + unpackedPublicArea["error"];
			}
		}
		
		// concatenate authenticatorData and clientDataHash to form attToBeSigned
		var attToBeSigned = null;
		if (valid) {
			var attToBeSigned = unpackedAuthData["rawBytes"].concat(clientDataHashBytes);
		}
		
		// validate that certInfo is valid
		if (valid) {
			var unpackedCertInfo = unpackCertInfo(certInfo);
			debugLog("unpackedCertInfo: " + JSON.stringify(unpackedCertInfo));
			if (unpackedCertInfo.valid) {
				// we have already checked during the unpack that:
				// magic is set to TPM_GENERATED_VALUE and
				// type is set to TPM_ST_ATTEST_CERTIFY
				
				// now verify extraData is set to the hash of attToBeSigned using alg
				
				// default to this, but override to sha1 for the old Microsoft alg
				// we can/should add other checks on the hash algorithm too
				var hashFunc = sha256; 
				if (alg == -65535) {
					debugLog("WARNING: using sha1 hash function verifying extraData");
					hashFunc = sha1;
				}
				var computedHash = await hashFunc(attToBeSigned);
				if (!baEqual(computedHash, unpackedCertInfo["extraData"])) {
					valid = false;
					result["error"] = "certInfo extraData hash value invalid";
				}
				
				// Verify that attested contains a TPMS_CERTIFY_INFO structure as specified in 
				// [TPMv2-Part2] section 10.12.3, whose name field contains a valid Name for pubArea, 
				// as computed using the algorithm in the nameAlg field of pubArea using the procedure 
				// specified in [TPMv2-Part1] section 16
				
				var certInfoAttestedNameHandle = unpackedCertInfo["attested"]["certify"]["name"]["handle"];
				var certInfoAttestedNameDigest = unpackedCertInfo["attested"]["certify"]["name"]["digest"];
				
				// figure out what hash to use
				hashFunc = null;
				if (certInfoAttestedNameDigest == 0x04 /* sha1 */) {
					hashFunc = sha1;
				} else if (certInfoAttestedNameDigest == 0x0B /* sha256 */ ) {
					hashFunc = sha256;
				} else if (certInfoAttestedNameDigest == 0x0C /* sha384 */ ) {
					hashFunc = sha384;
				} else if (certInfoAttestedNameDigest == 0x0D /* sha512 */ ) {
					hashFunc = sha512;
				} else {
					valid = false;
					result["error"] = "Unsupported digest algorithm for certInfo attested name: " + certInfoAttestedNameDigest;
				}
				
				if (valid) {
					// hash the raw pubArea bytes with this algorithm
					var pubAreaHashBytes = await hashFunc(unpackedPublicArea["rawBytes"]);
					
					// check that the certInfo name handle matches this hash
					if (!baEqual(pubAreaHashBytes, certInfoAttestedNameHandle)) {
						valid = false;
						result["error"] = "certInfo certified name handle did not match hash of public area bytes";
					}
				}
				
				// Note that the remaining fields in the "Standard Attestation Structure" [TPMv2-Part1] 
				// section 31.2, i.e., qualifiedSigner, clockInfo and firmwareVersion are ignored. These 
				// fields MAY be used as an input to risk engines.			
			} else {
				valid = false;
				result["error"] = "Error unpacking certInfo: " + unpackedCertInfo["error"];
			}
			
			// what happens next depends on x5c, and ecdaaKeyId
			if (x5c != null) {
				// If x5c is present, this indicates that the attestation type is not ECDAA. In this case:
				
				// Verify the sig is a valid signature over certInfo using the attestation public key 
				// in x5c with the algorithm specified in alg
				var attStmtSigBytes = bytesFromArray(sig, 0, -1);
				
				let sigResult = await verifyFIDOSignature(unpackedCertInfo["rawBytes"], x5c[0], attStmtSigBytes, alg);
				if (!sigResult) {
					valid = false;
					result["error"] = "Signature validation of certInfo bytes failed";
				}
				
				if (valid) {
					if (!verifyTPMAttestationCertificateRequirements(x5c[0])) {
						valid = false;
						result["error"] = "TPM attestation certificate did not satisfy requirements";
					}
				}
				
				if (valid) {
					if (!tpmAttestationOIDCheck(x5c[0], unpackedAuthData)) {
						valid = false;
						result["error"] = "TPM attestation certificate OID check failed";
					}
				}
				
				if (valid) {
					// done!
					result["success"] = true;
					result["attestationType"] = "AttCA";
					result["attestationTrustPath"] = x5c;
					result["aaguid"] = unpackedAuthData["attestedCredData"]["aaguid"];
					result["credentialId"] = unpackedAuthData["attestedCredData"]["credentialId"];
					result["credentialPublicKey"] = unpackedAuthData["attestedCredData"]["credentialPublicKey"];
					result["format"] = attestationObject["fmt"];
					result["error"] = null;
				}
			} else if (ecdaaKeyId != null) {
				// not yet supported
				valid = false;
				result["error"] = "Validation of TPM attestation with ecdaaKeyId not yet supported";
			} else {
				// shouldn't get here
				valid = false;
				result["error"] = "Neither x5c or exdaaKeyId was present";
			}
			
		}
		
		debugLog("validateAttestationStatementTPM exit: " + JSON.stringify(result));
		return result;
	}

	async function validateAttestationStatementAndroidSafetyNet(attestationObject, unpackedAuthData, clientDataHashBytes) {
		debugLog("validateAttestationStatementAndroidSafetyNet enter");
		var result = {
			"success" : false,
			"attestationType" : null,
			"attestationTrustPath" : null,
			"aaguid" : null,
			"error" : "Unknown Error validating Attestation Statement"
		};

		// see https://www.w3.org/TR/webauthn/#android-safetynet-attestation
		var valid = true;
		
		// check attestation statement is present
		var attStmt = attestationObject["attStmt"];
		if (attStmt == null) {
			valid = false;
			result["error"] = "attStmt missing from attestationObject";
		}
		
		// get the version
		// The version number of Google Play Services responsible for providing the SafetyNet API.
		var attStmtVersion = null;
		if (valid) {
			attStmtVersion = attStmt["ver"];
			if (attStmtVersion == null || attStmtVersion.length <= 0) {
				valid = false;
				result["error"] = "Missing version in attestation statement";	
			}
			debugLog("Android SafetyNet attestation statement version: " + attStmtVersion);
		}
		
		// get the response in attStmt
		var attStmtResponseBytes = null;
		if (valid) {
			attStmtResponseBytes = bytesFromArray(attStmt["response"], 0, -1);
			if (attStmtResponseBytes == null || attStmtResponseBytes.length <= 0) {
				valid = false;
				result["error"] = "Missing response in attestation statement";	
			}
		}
		
		// verification steps
		
		// Verify that attStmt is valid CBOR conforming to the syntax defined above and perform CBOR decoding on it to extract the contained fields.
		// This is done by way of decoding and checking for non-null values above. Now we just decode the response bytes to a JWS.
		var jws = null;
		var sJWS = null;
		try {
			sJWS = enc.bytesToUtf8(attStmtResponseBytes);
			var jwsParts = sJWS.split(".");
			if (jwsParts.length != 3) {
				throw "JWS must have three parts";
			}
			jws = {
				"headerObj" : JSON.parse(enc.bytesToUtf8(enc.b64uToBytes(jwsParts[0]))),
				"payloadObj" : JSON.parse(enc.bytesToUtf8(enc.b64uToBytes(jwsParts[1]))),
				"signingInput" : jwsParts[0] + "." + jwsParts[1],
				"signatureBytes" : enc.b64uToBytes(jwsParts[2])
			};
			if (jws.headerObj == null || typeof jws.headerObj != "object" || jws.payloadObj == null || typeof jws.payloadObj != "object") {
				throw "JWS header and payload must be JSON objects";
			}
		} catch (e) {
			valid = false;
			result["error"] = "Error parsing response to JWS";
		}
		
		var alg = null;
		var x5c = null;
		if (valid) {
			// check signature of JWS - should be RS256 and first cert in x5c of header should be the signer
			alg = jws.headerObj["alg"];
			if (alg != null && alg == "RS256") {
				
				// make x5c an array of the bytes of the trust chain, like all the other attestation types
				x5c = [];
				if (jws.headerObj["x5c"] != null && Array.isArray(jws.headerObj["x5c"])) {
					for (var i = 0; i < jws.headerObj["x5c"].length; i++) {
						x5c.push(enc.b64ToBytes(jws.headerObj["x5c"][i]));
					}
				}

				if (x5c != null && x5c.length > 0) {
					var isValid = false;
					try {
						// RS256: RSASSA-PKCS1-v1_5 with SHA-256 over the ASCII bytes of base64url(header) + "." + base64url(payload)
						var jwsKey = await mykeyutil.getPublicKeyFromCertBytes(x5c[0], -257);
						isValid = await mykeyutil.validateSignature(-257, jwsKey, enc.utf8ToBytes(jws.signingInput), jws.signatureBytes);
					} catch (e) {
						debugLog("Error verifying SafetyNet JWS: " + e);
						isValid = false;
					}
					
					if (!isValid) {
						valid = false;
						result["error"] = "JWS signature failed to validate";
					}
				} else {
					valid = false;
					result["error"] = "Missing x5c in JWS header";
				}
			} else {
				valid = false;
				result["error"] = "Unexpected alg in JWS header";
			}
		}
		
		
		// Verify that response is a valid SafetyNet response of version ver.
		
		if (valid) {
			// See https://developer.android.com/training/safetynet/attestation
			// an example from early testing: {"nonce":"hbAKuguASiqhi+qkntHtLf9tzaRowFxZi6O80eBEp6k=","timestampMs":1532723403607,"ctsProfileMatch":false,"apkCertificateDigestSha256":[],"basicIntegrity":false,"advice":"RESTORE_TO_FACTORY_ROM,LOCK_BOOTLOADER"}
			debugLog("JWS payload: " + JSON.stringify(jws.payloadObj));
			
			// we'll just check for the presence of the following required keys. If any are missing, we'll fail
			var requiredKeys = [ "nonce", "ctsProfileMatch", "basicIntegrity", "timestampMs" ];
			var payloadKeys = Object.keys(jws.payloadObj);
			for (var i = 0; i < requiredKeys.length && valid; i++) {
				if (payloadKeys.indexOf(requiredKeys[i]) < 0) {
					valid = false;
					result["error"] = "JWS payload missing required key: " + requiredKeys[i];
				}
			}
		}
		
		// Verify that the nonce in the response is identical to the concatenation of authenticatorData and clientDataHash.
		if (valid) {
			var nonce = jws.payloadObj["nonce"];
			var verificationData = unpackedAuthData["rawBytes"].concat(clientDataHashBytes);
			var verificationDataHash = enc.bytesToB64(await sha256(verificationData));
			
			if (nonce == null || nonce.length <= 0 || verificationDataHash == null || !(nonce == verificationDataHash)) {
				valid = false;
				result["error"] = "The nonce in the JWS did not match the hash of the concatenation of authData and clientDataHash";
			}
		}
				
		// Verify that the attestation certificate is issued to the hostname "attest.android.com" (see SafetyNet online documentation).
		if (valid) {
			var subjectPieces = unpackSubjectDN(mycertutil.getSubjectString(certToPEM(x5c[0])));
			if (!("CN" in subjectPieces && subjectPieces["CN"] == "attest.android.com")) {
				valid = false;
				result["error"] = "The attestation certificate was not issued to the hostname attest.android.com";
			}
		}		
		
		// Verify that the ctsProfileMatch attribute in the payload of response is true.
		if (valid) {
			var ctsProfileMatch = jws.payloadObj["ctsProfileMatch"];
			if (ctsProfileMatch == null || !ctsProfileMatch) {
				valid = false;
				result["error"] = "The ctsProfileMatch attribute in the JWS payload was not true";
			}
		}
		
		// this extra check is not in the webauthn spec, but is good practice
		
		// check that timestampMs is no older than one minute, and also not in the future
		if (valid) {
			var now = (new Date()).getTime();
			if (jws.payloadObj["timestampMs"] > now) {
				valid = false;
				result["error"] = "The timestampMs in the JWS payload is in the future";
			}
			
			if (valid) {
				if (GLOBALPOLICY.androidSafetyNetMaxAttestationAgeMS >= 0 && jws.payloadObj["timestampMs"] < (now-GLOBALPOLICY.androidSafetyNetMaxAttestationAgeMS)) {	
					valid = false;
					result["error"] = "The timestampMs in the JWS payload is too old";
				}
			}
		}
		
		// If successful, return attestation type Basic with the attestation trust path set to the above attestation certificate.
		if (valid) {
			// done!
			result["success"] = true;
			result["attestationType"] = "Basic";
			result["attestationTrustPath"] = x5c;
			result["aaguid"] = unpackedAuthData["attestedCredData"]["aaguid"];
			result["credentialId"] = unpackedAuthData["attestedCredData"]["credentialId"];
			result["credentialPublicKey"] = unpackedAuthData["attestedCredData"]["credentialPublicKey"];
			result["format"] = attestationObject["fmt"];
			result["error"] = null;
		}

		debugLog("validateAttestationStatementAndroidSafetyNet exit: " + JSON.stringify(result));
		return result;
	}
	
	function checkType(asn1, type) {
		if (myasn1util.berTypeName(asn1) != type) {
			throw ("ASN1 error. Expected: " + type + " Found: " + myasn1util.berTypeName(asn1));
		}
	}

	function parseInteger(asn1) {
		// check that this is an integer
		checkType(asn1, "INTEGER");
		return parseInt(enc.bytesToHex(asn1.contents), 16);
	}

	function parseSetOfInteger(asn1) {
		// check that this is a set
		checkType(asn1, "SET");
		var result = [];
		if (asn1.sub != null && Array.isArray(asn1.sub)) {
			for (var i = 0; i < asn1.sub.length; i++) {
				result.push(parseInteger(asn1.sub[i]));
			}
		}
		return result;
	}

	function parseBoolean(asn1) {
		// check that this is a BOOLEAN
		checkType(asn1, "BOOLEAN");
		return (parseInt(enc.bytesToHex(asn1.contents), 16) != 0);
	}

	function parseNull(asn1) {
		// check that this is a NULL
		checkType(asn1, "NULL");
		return true;
	}

	function parseOctetString(asn1) {
		// check that this is a OCTET_STRING
		checkType(asn1, "OCTET_STRING");
		return asn1.contents;
	}

	function parseRootOfTrust(asn1) {
		result = {};

		/*
			RootOfTrust ::= SEQUENCE {
			  verifiedBootKey            OCTET_STRING,
			  deviceLocked               BOOLEAN,
			  verifiedBootState          VerifiedBootState,
			}
		*/
		checkType(asn1, "SEQUENCE");
		if (asn1["sub"] != null && asn1["sub"].length == 3) {
			result["verifiedBootKey"] = parseOctetString(asn1.sub[0]);
			result["deviceLocked"] = parseBoolean(asn1.sub[1]);
			result["verifiedBootKey"] = parseVerifiedBootState(asn1.sub[2]);
		} else {
			throw ("ASN1 error parsing RootOfTrust. Expected sequence length 3. Actual: " + asn1["sub"].length);
		}

	}

	function parseVerifiedBootState(asn1) {
		checkType(asn1, "ENUMERATED");
		var enumMap = {
			"0": "Verified",
			"1": "SelfSigned",
			"2": "Unverified",
			"3": "Failed"
		}
		return enumMap[''+parseInt(enc.bytesToHex(asn1.contents), 16)];
	}

	function parseSecurityLevel(asn1) {
		checkType(asn1, "ENUMERATED");
		var enumMap = {
			"0": "Software",
			"1": "TrustedEnvironment"
		}
		return enumMap[''+parseInt(enc.bytesToHex(asn1.contents), 16)];
	}

	function parseAuthorizationList(asn1) {
		result = {};

		/*
			AuthorizationList ::= SEQUENCE {
			  purpose                    [1] EXPLICIT SET OF INTEGER OPTIONAL,
			  algorithm                  [2] EXPLICIT INTEGER OPTIONAL,
			  keySize                    [3] EXPLICIT INTEGER OPTIONAL,
			  digest                     [5] EXPLICIT SET OF INTEGER OPTIONAL,
			  padding                    [6] EXPLICIT SET OF INTEGER OPTIONAL,
			  ecCurve                    [10] EXPLICIT INTEGER OPTIONAL,
			  rsaPublicExponent          [200] EXPLICIT INTEGER OPTIONAL,
			  activeDateTime             [400] EXPLICIT INTEGER OPTIONAL
			  originationExpireDateTime  [401] EXPLICIT INTEGER OPTIONAL
			  usageExpireDateTime        [402] EXPLICIT INTEGER OPTIONAL
			  noAuthRequired             [503] EXPLICIT NULL OPTIONAL,
			  userAuthType               [504] EXPLICIT INTEGER OPTIONAL,
			  authTimeout                [505] EXPLICIT INTEGER OPTIONAL,
			  allowWhileOnBody           [506] EXPLICIT NULL OPTIONAL,
			  allApplications            [600] EXPLICIT NULL OPTIONAL,
			  applicationId              [601] EXPLICIT OCTET_STRING OPTIONAL,
			  creationDateTime           [701] EXPLICIT INTEGER OPTIONAL,
			  origin                     [702] EXPLICIT INTEGER OPTIONAL,
			  rollbackResistant          [703] EXPLICIT NULL OPTIONAL,
			  rootOfTrust                [704] EXPLICIT RootOfTrust OPTIONAL,
			  osVersion                  [705] EXPLICIT INTEGER OPTIONAL,
			  osPatchLevel               [706] EXPLICIT INTEGER OPTIONAL,
			  attestationApplicationId   [709] EXPLICIT OCTET_STRING OPTIONAL, # KM3
			  attestationIdBrand         [710] EXPLICIT OCTET_STRING OPTIONAL, # KM3
			  attestationIdDevice        [711] EXPLICIT OCTET_STRING OPTIONAL, # KM3
			  attestationIdProduct       [712] EXPLICIT OCTET_STRING OPTIONAL, # KM3
			  attestationIdSerial        [713] EXPLICIT OCTET_STRING OPTIONAL, # KM3
			  attestationIdImei          [714] EXPLICIT OCTET_STRING OPTIONAL, # KM3
			  attestationIdMeid          [715] EXPLICIT OCTET_STRING OPTIONAL, # KM3
			  attestationIdManufacturer  [716] EXPLICIT OCTET_STRING OPTIONAL, # KM3
			  attestationIdModel         [717] EXPLICIT OCTET_STRING OPTIONAL, # KM3
			}	
		*/

		var tagMap = {
			"[1]": { "tag": "purpose", "func": parseSetOfInteger },
			"[2]": { "tag": "algorithm", "func": parseInteger },
			"[3]": { "tag": "keySize", "func": parseInteger },
			"[5]": { "tag": "digest", "func": parseSetOfInteger },
			"[6]": { "tag": "padding", "func": parseSetOfInteger },
			"[10]": { "tag": "ecCurve", "func": parseInteger },
			"[200]": { "tag": "rsaPublicExponent", "func": parseInteger },
			"[400]": { "tag": "activeDateTime", "func": parseInteger },
			"[401]": { "tag": "originationExpireDateTime", "func": parseInteger },
			"[402]": { "tag": "usageExpireDateTime", "func": parseInteger },
			"[503]": { "tag": "noAuthRequired", "func": parseNull },
			"[504]": { "tag": "userAuthType", "func": parseInteger },
			"[505]": { "tag": "authTimeout", "func": parseInteger },
			"[506]": { "tag": "allowWhileOnBody", "func": parseNull },
			"[600]": { "tag": "allApplications", "func": parseNull },
			"[601]": { "tag": "applicationId", "func": parseOctetString },
			"[701]": { "tag": "creationDateTime", "func": parseInteger },
			"[702]": { "tag": "origin", "func": parseInteger },
			"[703]": { "tag": "rollbackResistant", "func": parseNull },
			"[704]": { "tag": "rootOfTrust", "func": parseRootOfTrust },
			"[705]": { "tag": "osVersion", "func": parseInteger },
			"[706]": { "tag": "osPatchLevel", "func": parseInteger },
			"[709]": { "tag": "attestationApplicationId", "func": parseOctetString },
			"[710]": { "tag": "attestationIdBrand", "func": parseOctetString },
			"[711]": { "tag": "attestationIdDevice", "func": parseOctetString },
			"[712]": { "tag": "attestationIdProduct", "func": parseOctetString },
			"[713]": { "tag": "attestationIdSerial", "func": parseOctetString },
			"[714]": { "tag": "attestationIdImei", "func": parseOctetString },
			"[715]": { "tag": "attestationIdMeid", "func": parseOctetString },
			"[716]": { "tag": "attestationIdManufacturer", "func": parseOctetString },
			"[717]": { "tag": "attestationIdModel", "func": parseOctetString }
		};

		checkType(asn1, "SEQUENCE");

		for (var i = 0; i < asn1.sub.length; i++) {
			// what explicit type is this?
			var typeName = myasn1util.berTypeName(asn1.sub[i]);
			// call the type-specific parsing function
			debugLog("Processing attribute list explicit type: " + typeName);
			if (tagMap[typeName] != null) {
				result[tagMap[typeName].tag] = tagMap[typeName].func(asn1.sub[i].sub[0]);
			} else {
				throw ("ASN1 error parsing AttributeList. Received unknown explicit type: " + typeName);
			}
		}

		return result;
	}

	/**
	 * Parses the oid extension value to determine attestation extension
	 * @param tlv bytes of the tlv of the extension
	 */
	function parseAndroidKeyAttestation(tlv) {

		var result = {};

		// tlv should be the bytes of the TLV asn1 sequence of KeyDescription
		var asn1 = myasn1util.berDecode(tlv);

		// there should be 8
		/*
		KeyDescription ::= SEQUENCE {
		  attestationVersion         INTEGER, # KM2 value is 1. KM3 value is 2.
		  attestationSecurityLevel   SecurityLevel,
		  keymasterVersion           INTEGER,
		  keymasterSecurityLevel     SecurityLevel,
		  attestationChallenge       OCTET_STRING,
		  uniqueId                   OCTET_STRING,
		  softwareEnforced           AuthorizationList,
		  teeEnforced                AuthorizationList,
		}
		*/

		if (asn1["sub"] != null && asn1["sub"].length == 8) {
			// 1 = KM2, 2 = KM3
			result["attestationVersion"] = parseInteger(asn1.sub[0]);

			// 0 = software, 1 = trusted environment
			result["attestationSecurityLevel"] = parseSecurityLevel(asn1.sub[1]);

			// not sure what this value means
			result["keymasterVersion"] = parseInteger(asn1.sub[2]);

			// 0 = software, 1 = trusted environment
			result["keymasterSecurityLevel"] = parseSecurityLevel(asn1.sub[3]);

			// octet string
			result["attestationChallenge"] = parseOctetString(asn1.sub[4]);

			// octet string
			result["uniqueId"] = parseOctetString(asn1.sub[5]);

			// Authorization List
			result["softwareEnforced"] = parseAuthorizationList(asn1.sub[6]);

			// Authorization List
			result["teeEnforced"] = parseAuthorizationList(asn1.sub[7]);
		}
		return result;
	}
		
	async function validateAttestationStatementAndroidKey(attestationObject, unpackedAuthData, clientDataHashBytes) {
		debugLog("validateAttestationStatementAndroidKey enter");
		var result = {
			"success" : false,
			"attestationType" : null,
			"attestationTrustPath" : null,
			"aaguid" : null,
			"error" : "Unknown Error validating Attestation Statement"
		};
	
		// see https://www.w3.org/TR/webauthn/#android-key-attestation
		var valid = true;
		
		// check attestation statement is present
		var attStmt = attestationObject["attStmt"];
		if (attStmt == null) {
			valid = false;
			result["error"] = "attStmt missing from attestationObject";
		}
		
		// get the alg
		var alg = null;
		if (valid) {
			alg = attStmt["alg"];
			if (alg == null) {
				valid = false;
				result["error"] = "Missing alg in attestation statement";	
			}
			debugLog("Android Key attestation statement alg: " + alg);
		}
		
		var sig = null;
		if (valid) {
			// get sig as byte array
			sig = (attStmt["sig"] != null ? bytesFromArray(attStmt["sig"],
					0, -1) : null);
			if (sig == null) {
				valid = false;
				result["error"] = "Missing sig in attestation statement";
			}
		}
		
		var x5c = [];
		if (valid) {
			// get x5c
			if (attStmt["x5c"] != null && Array.isArray(attStmt["x5c"])) {
				for (var i = 0; i < attStmt["x5c"].length; i++) {
					x5c.push(bytesFromArray(attStmt["x5c"][i], 0, -1));
				}
			}
			
			if (x5c.length <= 0) {
				valid = false;
				result["error"] = "Missing x5c in attestation statement";
			}
		}
		
		// Verify that sig is a valid signature over the concatenation of authenticatorData and clientDataHash using the public key in the first certificate in x5c with the algorithm specified in alg.
		if (valid) {
			if (alg == -7) {
				var verificationData = unpackedAuthData["rawBytes"].concat(clientDataHashBytes);
				let sigResult = await verifyFIDOSignature(verificationData, x5c[0], sig, alg);
				if (sigResult) {
					debugLog("Signature check OK!");
				} else {
					valid = false;
					result["error"] = "Signature validation failed";
				}
			} else {
				// signature algorithm not supported by this implementation
				valid = false;
				result["error"] = "Attestation signature type: " + alg + " not yet supported";
			}
		}

		// Verify that the public key in the first certificate in x5c matches the credentialPublicKey in the attestedCredentialData in authenticatorData.
		var attestationCertPEM = null;
		if (valid) {
			attestationCertPEM = certToPEM(x5c[0]);

			// get hex of public key from x5c[0] - we assume this is ES256
			let x50PublicKeyHex = await mykeyutil.getPublicKeyHex(await mykeyutil.getPublicKeyFromCertBytes(x5c[0], -7));

			// get hex of public key from attestedCredentialData
			let attestedCredDataPublicKeyHex = await mykeyutil.getPublicKeyHex(
				await mykeyutil.getPublicKeyFromCOSE(convertArrayBuffersToByteArrays(unpackedAuthData["attestedCredData"]["credentialPublicKey"])));


			// are these keys the same, and not null?
			if (!(x50PublicKeyHex != null && attestedCredDataPublicKeyHex != null && x50PublicKeyHex == attestedCredDataPublicKeyHex)) {
				valid = false;
				result["error"] = "Public key in the first certificate in x5c does not match the credentialPublicKey in the attestedCredentialData";
			}
		}

		// Verify that in the attestation certificate extension data....
		var androidKeyAttestation = null;
		if (valid) {
			//
			// get and parse the attestation extension represented by oid 1.3.6.1.4.1.11129.2.1.17
			//
			var oidInfo = mycertutil.getExtension(attestationCertPEM, "1.3.6.1.4.1.11129.2.1.17");
			if (oidInfo == null) {
				valid = false;
				result["error"] = "Android-key attestation certificate missing extension 1.3.6.1.4.1.11129.2.1.17";
			}

			if (valid) {
				var tlv = oidInfo.valueTLVBytes;
				
				androidKeyAttestation = parseAndroidKeyAttestation(tlv);
				if (androidKeyAttestation == null) {
					valid = false;
					result["error"] = "Unable to parse android-key attestation certificate extension 1.3.6.1.4.1.11129.2.1.17";
				}
			}
		}
		
		
		// The value of the attestationChallenge field is identical to clientDataHash
		if (valid) {
			debugLog("androidKeyAttestation: " + JSON.stringify(androidKeyAttestation));
			if (androidKeyAttestation["attestationChallenge"] != null && androidKeyAttestation["attestationChallenge"].length > 0) {
				if (!baEqual(androidKeyAttestation["attestationChallenge"] , clientDataHashBytes)) {
					valid = false;
					result["error"] = "androidKeyAttestation attestationChallenge did not match clientDataHash";					
				}
			} else {
				valid = false;
				result["error"] = "Missing attestationChallenge in androidKeyAttestation";
			}
		}

		// The AuthorizationList.allApplications field is not present, since PublicKeyCredential must be bound to the RP ID.
		if (valid) {
			if (androidKeyAttestation["allApplications"] != null) {
				valid = false;
				result["error"] = "AuthorizationList.allApplications found in androidKeyAttestation when it should not be present";
			}
		}
		
		// The value in the AuthorizationList.origin field is equal to KM_ORIGIN_GENERATED.
		// which AuthorizationList? See https://github.com/w3c/webauthn/issues/1022
		// for now I'll go with teeEnforced. It may be that you are supposed to check
		// metadata, similar to rules from UAF:
		// https://fidoalliance.org/specs/fido-uaf-v1.2-rd-20171128/fido-uaf-reg-v1.2-rd-20171128.html
		// 
		if (valid) {
			// Found a definition of KM_ORIGIN_GENERATED at:
			// https://github.com/NuclearAndroidProject1/android_hardware_libhardware/blob/master/include/hardware/keymaster_defs.h
			// There the value is 0
			var authzListOrigin = null;
			if (androidKeyAttestation["teeEnforced"] != null) {
				authzListOrigin = androidKeyAttestation["teeEnforced"]["origin"];
			}
		
			// if still null, fallback to softwareEnforced
			if (authzListOrigin == null && androidKeyAttestation["softwareEnforced"] != null) {
				authzListOrigin = androidKeyAttestation["softwareEnforced"]["origin"];
			}
		
			// assuming KM_ORIGIN_GENERATED == 0
			if (authzListOrigin == null || authzListOrigin != 0) {
				valid = false;
				result["error"] = "AuthorizationList.orgin was not KM_ORIGIN_GENERATED. Value: " + authzListOrigin;
			}
		}
		
		// The value in the AuthorizationList.purpose field is equal to KM_PURPOSE_SIGN.
		if (valid) {
			// found values here https://github.com/NuclearAndroidProject1/android_hardware_libhardware/blob/master/include/hardware/keymaster_defs.h
			var authzListPurpose = null;
			if (androidKeyAttestation["teeEnforced"] != null) {
				authzListPurpose = androidKeyAttestation["teeEnforced"]["purpose"];
			}
		
			// if still null, fallback to softwareEnforced
			if (authzListPurpose == null && androidKeyAttestation["softwareEnforced"] != null) {
				authzListPurpose = androidKeyAttestation["softwareEnforced"]["purpose"];
			}
		
			// KM_PURPOSE_SIGN == 2. Note that it is a set of integer, so will be returned as JSON array
			if (authzListPurpose == null || !Array.isArray(authzListPurpose)) {
				valid = false;
				result["error"] = "AuthorizationList.purpose was not present.";
			} else {
				if (authzListPurpose.indexOf(2) < 0) {
					valid = false;
					result["error"] = "AuthorizationList.purpose did not contain KM_PURPOSE_SIGN. Value: " + JSON.stringify(authzListPurpose);
				}
			}
		}

		// If successful, return attestation type Basic with the attestation trust path set to the above attestation certificate.
		if (valid) {
			// done!
			result["success"] = true;
			result["attestationType"] = "Basic";
			result["attestationTrustPath"] = x5c;
			result["aaguid"] = unpackedAuthData["attestedCredData"]["aaguid"];
			result["credentialId"] = unpackedAuthData["attestedCredData"]["credentialId"];
			result["credentialPublicKey"] = unpackedAuthData["attestedCredData"]["credentialPublicKey"];
			result["format"] = attestationObject["fmt"];
			result["error"] = null;
		}

		debugLog("validateAttestationStatementAndroidKey exit: " + JSON.stringify(result));
		return result;
	}

	function parseAppleOIDExtension(asn1) {
		let result = {};

		/*
		 * OID 1.2.840.113635.100.8.2 ::= SEQUENCE { nonce [1] EXPLICIT OCTET_STRING  }
		 */

		let tagMap = {
			"[1]" : {
				"tag" : "nonce",
				"func" : parseOctetString
			}
		};

		checkType(asn1, "SEQUENCE");

		for (let i = 0; i < asn1.sub.length; i++) {
			// what explicit type is this?
			let typeName = myasn1util.berTypeName(asn1.sub[i]);
			// call the type-specific parsing function
			debugLog("Processing attribute list explicit type: " + typeName);
			if (tagMap[typeName] != null) {
				result[tagMap[typeName].tag] = tagMap[typeName]
						.func(asn1.sub[i].sub[0]);
			} else {
				throw ("ASN1 error in parseAppleOIDExtension. Received unknown explicit type: " + typeName);
			}
		}

		return result;
	}

	async function validateAttestationStatementApple(attestationObject,
			unpackedAuthData, clientDataHashBytes) {
		debugLog("validateAttestationStatementApple enter");
		let result = {
			"success" : false,
			"attestationType" : null,
			"attestationTrustPath" : null,
			"aaguid" : null,
			"error" : "Unknown Error validating Attestation Statement"
		};

		// see https://www.w3.org/TR/webauthn/#TBD
		let valid = true;

		// check attestation statement is present
		let attStmt = attestationObject["attStmt"];
		if (attStmt == null) {
			valid = false;
			result["error"] = "attStmt missing from attestationObject";
		}

		let x5c = [];
		let attestationCertPEM = null;
		if (valid) {
			// get x5c
			if (attStmt["x5c"] != null && Array.isArray(attStmt["x5c"])) {
				for (var i = 0; i < attStmt["x5c"].length; i++) {
					x5c.push(bytesFromArray(attStmt["x5c"][i], 0, -1));
				}
			}

			if (x5c.length <= 0) {
				valid = false;
				result["error"] = "Missing x5c in attestation statement";
			}

			attestationCertPEM = certToPEM(x5c[0]);
		}

		// Verification based on https://github.com/w3c/webauthn/pull/1491

		// build the nonce - which is sha256(authData + clientDataHash)
		let verificationDataHash = await sha256(unpackedAuthData["rawBytes"].concat(clientDataHashBytes));

		// Obtain the value of the credCert extension with OID 1.2.840.113635.100.8.2, which is a DER-encoded ASN.1 sequence. 
		// Decode the sequence and extract the single octet string that it contains. Verify that the string equals nonce.		
		let oidInfo = null;
		if (valid) {
			debugLog("Checking attestation cert OID extension 1.2.840.113635.100.8.2....");
			//
			// get and parse the attestation extension represented by oid
			// 1.2.840.113635.100.8.2
			//
			debugLog("About to call mycertutil.getExtension");
			oidInfo = mycertutil.getExtension(attestationCertPEM, "1.2.840.113635.100.8.2");

			if (oidInfo == null) {
				valid = false;
				result["error"] = "Apple attestation certificate did not contain extension with oid: 1.2.840.113635.100.8.2";
			}
		}
		
		let tlv = null;
		if (valid) {
			tlv = oidInfo.valueTLVBytes;
			if (tlv == null) {
				valid = false;
				result["error"] = "Unable to parse certificate extension with oid: 1.2.840.113635.100.8.2";
			}
		}
		
		let oidResult = null;
		if (valid) {
			// tlv should be a SEQUENCE, with 1 tagged element which is an OCTET-STRING
			debugLog("About to call myasn1util.berDecode on hex tlv: " + enc.bytesToHex(tlv));
			let asn1 = myasn1util.berDecode(tlv);
			
			if (asn1 == null || asn1["sub"] == null || !asn1["sub"].length == 1) {
				valid = false;
				result["error"] = "Invalid asn1 structure of attestation certificate oid: 1.2.840.113635.100.8.2";
			}
			
			if (valid) {
				oidResult = parseAppleOIDExtension(asn1);
				
				if (oidResult == null || oidResult["nonce"] == null) {
					valid = false;
					result["error"] = "Invalid fields in attestation certificate oid: 1.2.840.113635.100.8.2";
				}
			}
		}
			
		if (valid) {
			// compare the oid extension octet string with the verification data hash
			if (!baEqual(oidResult.nonce, verificationDataHash)) {
				valid = false;
				result["error"] = "The octet string in certificate oid: 1.2.840.113635.100.8.2 did not match the verification data hash";
			}
		}

		// Verify that the public key in the first certificate in x5c matches the
		// credentialPublicKey in the attestedCredentialData in authenticatorData.
		if (valid) {
			debugLog("Verify that the public key in the first certificate in x5c matches the credentialPublicKey in the attestedCredentialData in authenticatorData.");
			// get hex of public key from x5c[0] - we assume this is ES256
			let x50PublicKeyHex = await mykeyutil.getPublicKeyHex(await mykeyutil.getPublicKeyFromCertBytes(x5c[0], -7));

			// get hex of public key from attestedCredentialData
			let attestedCredDataPublicKeyHex = await mykeyutil.getPublicKeyHex(
				await mykeyutil.getPublicKeyFromCOSE(convertArrayBuffersToByteArrays(unpackedAuthData["attestedCredData"]["credentialPublicKey"])));


			// are these keys the same, and not null?
			if (!(x50PublicKeyHex != null && attestedCredDataPublicKeyHex != null && x50PublicKeyHex == attestedCredDataPublicKeyHex)) {
				valid = false;
				result["error"] = "Public key in the first certificate in x5c does not match the credentialPublicKey in the attestedCredentialData";
			}
		}

		// If successful, return attestation type Basic with the attestation trust
		// path set to the above attestation certificate.
		if (valid) {
			// done!
			result["success"] = true;
			result["attestationType"] = "Basic";
			result["attestationTrustPath"] = x5c;
			result["aaguid"] = unpackedAuthData["attestedCredData"]["aaguid"];
			result["credentialId"] = unpackedAuthData["attestedCredData"]["credentialId"];
			result["credentialPublicKey"] = unpackedAuthData["attestedCredData"]["credentialPublicKey"];
			result["format"] = attestationObject["fmt"];
			result["error"] = null;
		}

		debugLog("validateAttestationStatementApple exit: "
				+ JSON.stringify(result));
		return result;
	}

	/*
	 * Relying Party verification of Merkle Tree Certificate (MTC) attestation (WebAuthn Level 4 section 8.10).
	 * Helpers and constants; the verifier itself (verifyMTCAttestation) is built on top of these.
	 * Browser only: no Buffer, bytes are Uint8Array, 64-bit values are BigInt.
	 * See MTC_VERIFICATION_PLAN.md.
	 */

	// COSE algorithms an RP accepts for attStmt.alg by default (ML-DSA-44/65/87 and ES256)
	var MTC_DEFAULT_ACCEPTABLE_ALGS = [-48, -49, -50, -7];
	// serial & mask = leaf index, serial >> 48 = log number
	var MTC_LEAF_INDEX_MASK = 0xFFFFFFFFFFFFn;

	/**
	 * Throws an Error describing why MTC verification failed. verifyMTCAttestation catches
	 * these and converts them to a failure result.
	 */
	function mtcFail(reason) {
		throw new Error("MTC attestation verification failed: " + reason);
	}

	/**
	 * Returns o as a plain object (a Map is converted). Anything that is not a CBOR map fails.
	 */
	function mtcAsObject(o, name) {
		if (o instanceof Map) {
			o = Object.fromEntries(o);
		}
		if (o == null || typeof o !== "object" || Array.isArray(o) || ArrayBuffer.isView(o) || o instanceof ArrayBuffer) {
			mtcFail(name + " is not a map");
		}
		return o;
	}

	/**
	 * Byte string (Uint8Array, ArrayBuffer or array of byte values) to Uint8Array.
	 */
	function mtcToBytes(v, name) {
		if (v instanceof Uint8Array) {
			return v;
		} else if (v instanceof ArrayBuffer) {
			return new Uint8Array(v);
		} else if (Array.isArray(v) && v.every(function(b) { return Number.isInteger(b) && b >= 0 && b <= 255; })) {
			return new Uint8Array(v);
		}
		return mtcFail(name + " is not a byte string");
	}

	/**
	 * Like mtcToBytes, but metadata (MDS3 style JSON) carries binary values as base64 strings.
	 * Both standard base64 and base64url (padded or not) are accepted. Hex is not accepted,
	 * because a hex string is also a valid base64 string and cannot be told apart.
	 */
	function mtcMetaBytes(v, name) {
		if (typeof v === "string") {
			if (!/^[A-Za-z0-9+/_-]*={0,2}$/.test(v) || v.replace(/=+$/, "").length % 4 === 1) {
				mtcFail(name + " is not valid base64");
			}
			var b64 = v.replace(/-/g, "+").replace(/_/g, "/").replace(/=+$/, "");
			while (b64.length % 4 !== 0) {
				b64 += "=";
			}
			var bin;
			try {
				bin = atob(b64);
			} catch (e) {
				mtcFail(name + " is not valid base64");
			}
			var out = new Uint8Array(bin.length);
			for (var i = 0; i < bin.length; i++) {
				out[i] = bin.charCodeAt(i);
			}
			return out;
		}
		return mtcToBytes(v, name);
	}

	/**
	 * Unsigned 64-bit integer (safe-integer number, bigint or decimal string) to BigInt.
	 * CBOR.decode returns a Number below 2^53 and a BigInt above, so both must be accepted.
	 */
	function mtcToUint64(v, name) {
		var result = null;
		try {
			if ((typeof v === "number" && Number.isSafeInteger(v)) || typeof v === "bigint" || (typeof v === "string" && /^[0-9]+$/.test(v))) {
				result = BigInt(v);
			}
		} catch (e) {
			result = null;
		}
		if (result === null || result < 0n || result >= (1n << 64n)) {
			mtcFail(name + " is not an unsigned 64-bit integer");
		}
		return result;
	}

	/**
	 * Returns the Merkle inclusion proof of a metadata batch key as one Uint8Array of concatenated 32 byte
	 * sibling hashes (leaf upwards), or null when the batch key has no proof. Two representations are accepted:
	 *   batchKeys[].mtcProof       one base64 string holding the concatenated hashes
	 *   batchKeys[].inclusionPath  array of base64 strings, one 32 byte hash each (an empty array is a valid
	 *                              proof for a single leaf subtree)
	 */
	function mtcBatchKeyProof(batchKey) {
		var path = batchKey["inclusionPath"];
		if (path != null) {
			if (batchKey["mtcProof"] != null) {
				mtcFail("batchKeys[] has both mtcProof and inclusionPath");
			}
			if (!Array.isArray(path)) {
				mtcFail("batchKeys[].inclusionPath is not an array");
			}
			var out = new Uint8Array(path.length * 32);
			for (var i = 0; i < path.length; i++) {
				var h = mtcMetaBytes(path[i], "batchKeys[].inclusionPath[" + i + "]");
				if (h.length !== 32) {
					mtcFail("batchKeys[].inclusionPath[" + i + "] is not 32 bytes");
				}
				out.set(h, i * 32);
			}
			return out;
		}
		return batchKey["mtcProof"] == null ? null : mtcMetaBytes(batchKey["mtcProof"], "batchKeys[].mtcProof");
	}

	/**
	 * Splits concatenated 32 byte hashes into an array of Uint8Array(32). The length must be a multiple of 32.
	 */
	function mtcSplitHashes(bytes) {
		var chunks = [];
		for (var i = 0; i < bytes.length; i += 32) {
			chunks.push(bytes.subarray(i, i + 32));
		}
		return chunks;
	}

	/**
	 * Parses the draft-ietf-plants-merkle-tree-certs MTCProof structure (all integers big endian):
	 *   uint16 len, extensions || uint48 start || uint48 end || uint16 len, inclusion_proof (32 byte hashes)
	 *   || uint24 len, signatures (each: uint8 len, cosigner_id || uint16 len, signature)
	 * The structure must consume the input exactly. Returns { extensions, start, end, proofChunks } or null when
	 * the input is not a well formed MTCProof.
	 */
	function mtcParseMtcProof(b) {
		var o = 0;
		function u(n) {
			var v = 0n;
			for (var i = 0; i < n; i++) {
				v = (v << 8n) | BigInt(b[o + i]);
			}
			o += n;
			return v;
		}
		if (b.length < 2) {
			return null;
		}
		var extLen = Number(u(2));
		if (o + extLen + 14 > b.length) {
			return null;
		}
		var extensions = b.subarray(o, o + extLen);
		o += extLen;
		var start = u(6);
		var end = u(6);
		var ipLen = Number(u(2));
		if (ipLen % 32 !== 0 || o + ipLen + 3 > b.length) {
			return null;
		}
		var proofChunks = mtcSplitHashes(b.subarray(o, o + ipLen));
		o += ipLen;
		var sigLen = Number(u(3));
		if (o + sigLen !== b.length) {
			return null;
		}
		var sigEnd = o + sigLen;
		while (o < sigEnd) {
			// Cosignature: TrustAnchorID cosigner_id<1..2^8-1>; opaque signature<0..2^16-1>
			var idLen = b[o];
			o += 1;
			if (idLen === 0 || o + idLen + 2 > sigEnd) {
				return null;
			}
			o += idLen;
			var sLen = Number(u(2));
			o += sLen;
			if (o > sigEnd) {
				return null;
			}
		}
		return { extensions: extensions, start: start, end: end, proofChunks: proofChunks };
	}

	/**
	 * The in-band mtc-debug mtcProof has two known encodings: the MTCProof structure above, or the plain
	 * concatenation of 32 byte hashes. The two cannot always be told apart, so every encoding that parses is
	 * returned and the caller accepts the one that verifies. Each candidate is
	 * { kind: "MTCProof"|"raw", proofChunks, extensions, start, end } (start, end, extensions are null for "raw").
	 */
	function mtcInBandProofCandidates(bytes) {
		var candidates = [];
		var parsed = mtcParseMtcProof(bytes);
		if (parsed != null) {
			candidates.push({ kind: "MTCProof", proofChunks: parsed.proofChunks, extensions: parsed.extensions,
				start: parsed.start, end: parsed.end });
		}
		if (bytes.length % 32 === 0) {
			candidates.push({ kind: "raw", proofChunks: mtcSplitHashes(bytes), extensions: null, start: null, end: null });
		}
		return candidates;
	}


	/**
	 * Verifies the Merkle inclusion proof of the leaf against a subtree root hash and, when
	 * mustVerifyCheckpoint is true, the checkpoint signature over the subtree with a vendor root certificate.
	 *
	 * @param subtree metadata subtree {logNumber, start, end, rootHash, alg, signature}
	 * @param caId Uint8Array
	 * @param logNumber BigInt
	 * @param leafIndex BigInt (serial & MTC_LEAF_INDEX_MASK)
	 * @param leafHash Uint8Array(32)
	 * @param proofChunks array of Uint8Array(32)
	 * @param rootCertsDER array of DER certificates (Uint8Array)
	 * @param mustVerifyCheckpoint boolean
	 * @returns null on success, otherwise a reason string
	 */
	async function mtcCheckSubtree(subtree, caId, logNumber, leafIndex, leafHash, proofChunks, rootCertsDER, mustVerifyCheckpoint) {
		var start = mtcToUint64(subtree.start, "subtrees[].start");
		var end = mtcToUint64(subtree.end, "subtrees[].end");
		if (start >= end) {
			return "subtree start (" + start + ") is not less than end (" + end + ")";
		}
		if (leafIndex < start || leafIndex >= end) {
			return "leaf index " + leafIndex + " is outside the subtree range [" + start + ", " + end + ")";
		}
		if (subtree.logNumber != null && mtcToUint64(subtree.logNumber, "subtrees[].logNumber") !== logNumber) {
			return "subtree log number does not match the serial";
		}
		var rootHash = mtcMetaBytes(subtree.rootHash, "subtrees[].rootHash");
		if (rootHash.length !== 32) {
			return "subtree rootHash is not 32 bytes";
		}
		if (!await mymtcutil.verifyRFC9162MerkleProof({
			leafHash: leafHash,
			proof: proofChunks,
			leafIndex: leafIndex,
			start: start,
			end: end,
			rootHash: rootHash
		})) {
			return "Merkle inclusion proof does not climb to the subtree root hash";
		}
		if (!mustVerifyCheckpoint) {
			return null;
		}

		var checkpoint = mymtcutil.buildFidoMtcSubtreeCheckpoint({
			caId: caId,
			logNumber: logNumber,
			start: start,
			end: end,
			rootHash: rootHash
		});
		var signature = mtcMetaBytes(subtree.signature, "subtrees[].signature");
		if (rootCertsDER.length === 0) {
			return "no attestation root certificate is available to verify the subtree checkpoint signature";
		}
		for (var i = 0; i < rootCertsDER.length; i++) {
			try {
				var rootKey = await mykeyutil.getPublicKeyFromCertBytes(Array.from(rootCertsDER[i]), subtree.alg);
				if (await mykeyutil.validateSignature(subtree.alg, rootKey, checkpoint, signature)) {
					return null;
				}
			} catch (e) {
				// root certificate with a different key type: try the next one
			}
		}
		return "subtree checkpoint signature is not valid for any attestation root certificate";
	}

	/**
	 * MTC attestation verification procedure steps 1-3: checks the attStmt syntax, checks that attStmt.alg is
	 * acceptable to the RP, and builds verificationData = authData || clientDataHash (raw concatenation, not hashed again).
	 * Throws (via mtcFail) when a check fails.
	 *
	 * @param attStmt decoded attestation statement (map): { alg, sig, mtcCert: { caId, serial } }
	 * @param authDataBytes raw authenticator data (Uint8Array or byte array)
	 * @param clientDataHashBytes SHA-256 hash of clientDataJSON (Uint8Array or byte array)
	 * @param acceptableAlgs optional array of acceptable COSE algorithms (defaults to MTC_DEFAULT_ACCEPTABLE_ALGS)
	 * @returns { alg: Number, sig: Uint8Array, caId: Uint8Array, serial: BigInt, verificationData: Uint8Array }
	 */
	function mtcParseStatement(attStmt, authDataBytes, clientDataHashBytes, acceptableAlgs) {
		acceptableAlgs = acceptableAlgs || MTC_DEFAULT_ACCEPTABLE_ALGS;

		// Step 1: attStmt must match mtcStmtFormat = { alg: COSEAlgorithmIdentifier, sig: bytes, mtcCert: { caId: bytes, serial: uint } }
		var stmt = mtcAsObject(attStmt, "attStmt");
		if (Object.keys(stmt).sort().join() !== "alg,mtcCert,sig") {
			mtcFail("attStmt must contain exactly alg, sig and mtcCert");
		}
		var alg = stmt.alg;
		if (!Number.isInteger(alg)) {
			mtcFail("attStmt.alg is not an integer");
		}
		var sig = mtcToBytes(stmt.sig, "attStmt.sig");
		if (sig.length === 0) {
			mtcFail("attStmt.sig is empty");
		}
		var mtcCert = mtcAsObject(stmt.mtcCert, "attStmt.mtcCert");
		if (Object.keys(mtcCert).sort().join() !== "caId,serial") {
			mtcFail("attStmt.mtcCert must contain exactly caId and serial");
		}
		var caId = mtcToBytes(mtcCert.caId, "attStmt.mtcCert.caId");
		if (caId.length === 0 || caId.length > 0xFFFF) {
			mtcFail("attStmt.mtcCert.caId has an invalid length");
		}
		var serial = mtcToUint64(mtcCert.serial, "attStmt.mtcCert.serial");

		// Step 2: alg must be acceptable to the RP
		if (acceptableAlgs.indexOf(alg) < 0) {
			mtcFail("alg " + alg + " is not acceptable");
		}

		// Step 3: verificationData = authData || clientDataHash
		var authData = mtcToBytes(authDataBytes, "authData");
		if (authData.length === 0) {
			mtcFail("authData is empty");
		}
		var clientDataHash = mtcToBytes(clientDataHashBytes, "clientDataHash");
		if (clientDataHash.length !== 32) {
			mtcFail("clientDataHash must be 32 bytes");
		}
		var verificationData = new Uint8Array(authData.length + clientDataHash.length);
		verificationData.set(authData, 0);
		verificationData.set(clientDataHash, authData.length);

		return {
			alg: alg,
			sig: sig,
			caId: caId,
			serial: serial,
			verificationData: verificationData
		};
	}

	function mtcBytesEqual(a, b) {
		if (a.length !== b.length) {
			return false;
		}
		for (var i = 0; i < a.length; i++) {
			if (a[i] !== b[i]) {
				return false;
			}
		}
		return true;
	}

	/**
	 * MTC attestation verification procedure step 4: resolve the attestation key entry for (caId, serial).
	 *
	 * Normal source is the metadata statement of the authenticator (looked up by the aaguid in authData):
	 * mtcTrustAnchors[] where caId matches, then batchKeys[] where serial matches. This source is trusted
	 * (keySource "mds"). Only when options.allowMtcDebug is true and the metadata has no such entry, the
	 * untrusted in-band extension authData.extensions["mtc-debug"] is used (keySource "mtc-debug",
	 * trusted false): it is authenticator-supplied, so it proves nothing about the authenticator's origin.
	 * Throws (via mtcFail) when no entry can be resolved.
	 *
	 * @param caId Uint8Array from attStmt.mtcCert.caId
	 * @param serial BigInt from attStmt.mtcCert.serial
	 * @param unpackedAuthData result of unpackAuthData (attestedCredData.aaguid and extensions are used)
	 * @param options optional { allowMtcDebug: boolean (default false) }
	 * @returns {
	 *   keySource: "mds"|"mtc-debug", trusted: boolean, aaguid: byte array, aaguidStr: string,
	 *   metadata: metadata statement or null, anchor: mtcTrustAnchors[] entry or null (revokedSerialRanges, subtrees),
	 *   entry: { coseKeyBytes, notBefore: BigInt, notAfter: BigInt, firmwareVersion: BigInt|null, extensions: Uint8Array|null,
	 *            proof: Uint8Array|null, rootHash: Uint8Array|null (mtc-debug only) },
	 *   deviceSerial: string|null (mtc-debug only) }
	 */
	function mtcResolveKeyEntry(caId, serial, unpackedAuthData, options) {
		options = options || {};

		var attestedCredData = unpackedAuthData != null ? unpackedAuthData["attestedCredData"] : null;
		var aaguid = attestedCredData != null ? attestedCredData["aaguid"] : null;
		if (aaguid == null || aaguid.length !== 16) {
			mtcFail("authenticatorData has no attested credential data with an aaguid");
		}
		var aaguidStr = aaguidBytesToUUID(aaguid);

		var debugExt = null;
		var extensions = unpackedAuthData["extensions"];
		if (extensions != null && typeof extensions === "object" && extensions["mtc-debug"] != null) {
			debugExt = mtcAsObject(extensions["mtc-debug"], "authenticatorData.extensions[mtc-debug]");
		}

		// look in the metadata first: unknown aaguid, caId and serial are each a distinct reason
		var notFound = null;
		var metadata = Fido2MetadataService.getAllMetadata().aaguidToMetadata[aaguidStr];
		var anchor = null;
		var batchKey = null;
		if (metadata == null) {
			notFound = "no metadata statement for aaguid " + aaguidStr;
		} else {
			var anchors = metadata["mtcTrustAnchors"] || [];
			for (var i = 0; i < anchors.length && anchor == null; i++) {
				if (mtcBytesEqual(mtcMetaBytes(anchors[i]["caId"], "mtcTrustAnchors[].caId"), caId)) {
					anchor = anchors[i];
				}
			}
			if (anchor != null && anchor["hashAlg"] != null && String(anchor["hashAlg"]).toLowerCase() !== "sha-256") {
				mtcFail("mtcTrustAnchors[].hashAlg " + anchor["hashAlg"] + " is not supported (only sha-256)");
			}
			if (anchor == null) {
				notFound = "caId " + enc.bytesToHex(Array.from(caId)) + " is not an MTC trust anchor in the metadata statement for aaguid " + aaguidStr;
			} else {
				var batchKeys = anchor["batchKeys"] || [];
				for (var j = 0; j < batchKeys.length && batchKey == null; j++) {
					if (mtcToUint64(batchKeys[j]["serial"], "batchKeys[].serial") === serial) {
						batchKey = batchKeys[j];
					}
				}
				if (batchKey == null) {
					notFound = "serial " + serial + " is not a batch key of caId " + enc.bytesToHex(Array.from(caId)) + " in the metadata statement for aaguid " + aaguidStr;
				}
			}
		}

		if (batchKey != null) {
			var result = {
				keySource: "mds",
				trusted: true,
				aaguid: aaguid,
				aaguidStr: aaguidStr,
				metadata: metadata,
				anchor: anchor,
				entry: {
					coseKeyBytes: mtcMetaBytes(batchKey["coseKey"], "batchKeys[].coseKey"),
					notBefore: mtcToUint64(batchKey["notBefore"], "batchKeys[].notBefore"),
					notAfter: mtcToUint64(batchKey["notAfter"], "batchKeys[].notAfter"),
					firmwareVersion: batchKey["firmwareVersion"] == null ? null : mtcToUint64(batchKey["firmwareVersion"], "batchKeys[].firmwareVersion"),
					extensions: batchKey["extensions"] == null ? null : mtcMetaBytes(batchKey["extensions"], "batchKeys[].extensions"),
					proof: mtcBatchKeyProof(batchKey),
					rootHash: null
				},
				deviceSerial: null
			};
			// the in-band key is never used here, but it must not contradict the metadata
			if (debugExt != null && debugExt["pubKey"] != null
					&& !mtcBytesEqual(mtcToBytes(debugExt["pubKey"], "mtc-debug.pubKey"), result.entry.coseKeyBytes)) {
				mtcFail("mtc-debug pubKey differs from the batch key in the metadata statement");
			}
			return result;
		}

		// not in the metadata: only the untrusted in-band extension remains, and only when explicitly allowed
		if (debugExt == null) {
			mtcFail(notFound);
		}
		if (options.allowMtcDebug !== true) {
			mtcFail(notFound + "; the in-band mtc-debug extension is present but its use is not enabled");
		}
		if (debugExt["pubKey"] == null || debugExt["notBefore"] == null || debugExt["notAfter"] == null
				|| debugExt["mtcProof"] == null || debugExt["rootHash"] == null) {
			mtcFail("mtc-debug extension must contain pubKey, notBefore, notAfter, mtcProof and rootHash");
		}
		var rootHash = mtcToBytes(debugExt["rootHash"], "mtc-debug.rootHash");
		if (rootHash.length !== 32) {
			mtcFail("mtc-debug.rootHash is not 32 bytes");
		}
		return {
			keySource: "mtc-debug",
			trusted: false,
			aaguid: aaguid,
			aaguidStr: aaguidStr,
			metadata: metadata,
			anchor: null,
			entry: {
				coseKeyBytes: mtcToBytes(debugExt["pubKey"], "mtc-debug.pubKey"),
				notBefore: mtcToUint64(debugExt["notBefore"], "mtc-debug.notBefore"),
				notAfter: mtcToUint64(debugExt["notAfter"], "mtc-debug.notAfter"),
				firmwareVersion: debugExt["firmwareVersion"] == null ? null : mtcToUint64(debugExt["firmwareVersion"], "mtc-debug.firmwareVersion"),
				extensions: null,
				proof: mtcToBytes(debugExt["mtcProof"], "mtc-debug.mtcProof"),
				rootHash: rootHash
			},
			deviceSerial: debugExt["deviceSerial"] != null ? String(debugExt["deviceSerial"]) : null
		};
	}

	/**
	 * MTC attestation verification procedure step 5: the batch key's COSE_Key alg must equal attStmt.alg, and
	 * attStmt.sig must be a valid signature over verificationData with the batch key.
	 *
	 * The stored key bytes must be CTAP2 canonical CBOR (WebAuthn section 2.4) and consist of exactly one item. They
	 * are used as stored and never re-encoded: the key is hashed as these bytes in the log entry (step 8).
	 * Throws (via mtcFail) when the stored key is malformed.
	 *
	 * @param coseKeyBytes Uint8Array, the batch key entry's canonical COSE_Key bytes
	 * @param alg Number, attStmt.alg
	 * @param sig Uint8Array, attStmt.sig
	 * @param verificationData Uint8Array, authData || clientDataHash
	 * @returns null on success, otherwise a reason string
	 */
	async function mtcCheckCoseKey(coseKeyBytes, alg, sig, verificationData) {
		var keyBuffer = new Uint8Array(coseKeyBytes).buffer;
		var keyEnd;
		try {
			keyEnd = CBOR.checkCanonical(keyBuffer);
		} catch (e) {
			mtcFail("batch key is not canonical CBOR: " + e.message);
		}
		if (keyEnd !== coseKeyBytes.length) {
			mtcFail("batch key has trailing bytes after its COSE_Key");
		}
		var coseKey = CBOR.decode(keyBuffer);
		if (coseKey["3"] !== alg) {
			return "COSE_Key alg " + coseKey["3"] + " does not match attStmt.alg " + alg;
		}
		var publicKey;
		try {
			publicKey = await mykeyutil.getPublicKeyFromCOSE(convertUint8ArraysToByteArrays(coseKey));
		} catch (e) {
			mtcFail("batch key cannot be imported: " + e.message);
		}
		if (await mykeyutil.validateSignature(alg, publicKey, verificationData, sig)) {
			return null;
		}
		return "attStmt.sig is not a valid signature over authData || clientDataHash with the batch key";
	}

	/**
	 * Formats epoch seconds as an ISO-8601 string, or as a decimal string if out of range.
	 */
	function mtcFormatEpoch(secBigInt) {
		try {
			var ms = Number(secBigInt) * 1000;
			if (Number.isFinite(ms)) {
				return new Date(ms).toISOString();
			}
		} catch (e) {
		}
		return String(secBigInt);
	}

	/**
	 * Normalises an optional now parameter (Number, BigInt, Date or decimal string) to BigInt epoch seconds.
	 * Defaults to Math.floor(Date.now() / 1000). Throws (via mtcFail) for invalid values.
	 */
	function mtcParseNow(nowOpt) {
		if (nowOpt == null) {
			return BigInt(Math.floor(Date.now() / 1000));
		}
		if (typeof nowOpt === "number") {
			if (!Number.isFinite(nowOpt) || nowOpt < 0) {
				mtcFail("options.now is not a valid timestamp");
			}
			return BigInt(Math.floor(nowOpt));
		}
		if (typeof nowOpt === "bigint") {
			if (nowOpt < 0n) {
				mtcFail("options.now is not a valid timestamp");
			}
			return nowOpt;
		}
		if (nowOpt instanceof Date) {
			var t = nowOpt.getTime();
			if (!Number.isFinite(t) || t < 0) {
				mtcFail("options.now is not a valid timestamp");
			}
			return BigInt(Math.floor(t / 1000));
		}
		if (typeof nowOpt === "string") {
			return mtcToUint64(nowOpt, "options.now");
		}
		mtcFail("options.now is not a valid timestamp");
	}

	/**
	 * MTC attestation verification procedure step 6: checks that notBefore <= now <= notAfter.
	 *
	 * @param notBefore Number, BigInt or string
	 * @param notAfter Number, BigInt or string
	 * @param nowOpt optional current time (Number, BigInt, Date or string; defaults to Date.now() / 1000)
	 * @returns null on success, otherwise a reason string
	 */
	function mtcCheckValidity(notBefore, notAfter, nowOpt) {
		var nb = mtcToUint64(notBefore, "notBefore");
		var na = mtcToUint64(notAfter, "notAfter");
		if (nb > na) {
			mtcFail("notBefore (" + nb + ") is greater than notAfter (" + na + ")");
		}
		var now = mtcParseNow(nowOpt);
		if (now < nb) {
			return "the batch key is not yet valid: notBefore is " + mtcFormatEpoch(nb) + " (" + nb + "), current time is " + mtcFormatEpoch(now) + " (" + now + ")";
		}
		if (now > na) {
			return "the batch key has expired: notAfter is " + mtcFormatEpoch(na) + " (" + na + "), current time is " + mtcFormatEpoch(now) + " (" + now + ")";
		}
		return null;
	}

	/**
	 * MTC attestation verification procedure step 7: checks that the serial is not revoked by the trust anchor.
	 * Two metadata members are read, and neither is ever silently ignored when present:
	 *   revokedSerialRanges  array of { start, end } (inclusive)
	 *   revokedSerials       array whose elements are a single serial, or a { start, end } range (inclusive)
	 *
	 * @param anchor metadata mtcTrustAnchors[] entry (may be null, e.g. for mtc-debug)
	 * @param serial BigInt, Number or string
	 * @returns null on success, otherwise a reason string
	 */
	function mtcCheckRevocation(anchor, serial) {
		var ser = mtcToUint64(serial, "serial");
		if (anchor == null) {
			return null;
		}
		var names = ["revokedSerialRanges", "revokedSerials"];
		for (var n = 0; n < names.length; n++) {
			var name = names[n];
			if (anchor[name] == null) {
				continue;
			}
			var entries = anchor[name];
			if (!Array.isArray(entries)) {
				mtcFail("mtcTrustAnchors[]." + name + " is not an array");
			}
			for (var i = 0; i < entries.length; i++) {
				var e = entries[i];
				var label = name + "[" + i + "]";
				var start;
				var end;
				if (name === "revokedSerials" && e != null && typeof e !== "object") {
					start = mtcToUint64(e, label);
					end = start;
				} else {
					var r = mtcAsObject(e, label);
					start = mtcToUint64(r["start"], label + ".start");
					end = mtcToUint64(r["end"], label + ".end");
				}
				if (start > end) {
					mtcFail(label + ".start (" + start + ") is greater than end (" + end + ")");
				}
				if (ser >= start && ser <= end) {
					return "serial " + ser + " is revoked by trust anchor (revoked range [" + start + ", " + end + "])";
				}
			}
		}
		return null;
	}

	/**
	 * MTC attestation verification procedure step 8: verifies the Merkle inclusion proof of the
	 * batch key leaf against a subtree root hash and (in "mds" mode) verifies the checkpoint signature
	 * over that subtree with an attestation root certificate from the metadata statement.
	 *
	 * @param resolved object from mtcResolveKeyEntry ({ keySource, aaguid, metadata, anchor, entry })
	 * @param caId Uint8Array from attStmt.mtcCert.caId
	 * @param serial BigInt from attStmt.mtcCert.serial
	 * @returns null on success (and populates resolved.merkle), otherwise a reason string
	 */
	async function mtcCheckMerkle(resolved, caId, serial) {
		var entry = resolved != null ? resolved.entry : null;
		if (entry == null) {
			mtcFail("resolved key entry is missing");
		}
		if (entry.proof == null) {
			mtcFail("mtcProof is required: the Merkle commitment of the batch key cannot be checked");
		}
		var proofBytes = mtcToBytes(entry.proof, "mtcProof");
		// the metadata proof is always the plain concatenation of 32 byte hashes; the in-band proof may also
		// be an MTCProof structure (checked below), which is not a multiple of 32 bytes in general
		if (resolved.keySource !== "mtc-debug" && proofBytes.length % 32 !== 0) {
			mtcFail("mtcProof is not a multiple of 32 bytes");
		}
		var proofChunks = resolved.keySource === "mtc-debug" ? null : mtcSplitHashes(proofBytes);

		var ser = mtcToUint64(serial, "serial");
		var leafIndex = ser & MTC_LEAF_INDEX_MASK;
		var logNumber = ser >> 48n;

		// the leaf hash depends on the log entry extensions, which for an in-band MTCProof come from the proof
		async function computeLeafHash(extensions) {
			var logEntry = await mymtcutil.buildFidoMtcLogEntry({
				caId: caId,
				serial: ser,
				notBefore: entry.notBefore,
				notAfter: entry.notAfter,
				aaguid: resolved.aaguid,
				firmwareVersion: entry.firmwareVersion,
				coseKeyBytes: entry.coseKeyBytes,
				extensions: extensions
			});
			return mymtcutil.computeFidoMtcLeafHash(logEntry);
		}
		var leafHash = resolved.keySource === "mtc-debug" ? null : await computeLeafHash(entry.extensions);

		var matchedSubtree = null;
		if (resolved.keySource === "mds") {
			var rootCertsDER = (resolved.metadata && resolved.metadata.attestationRootCertificates ? resolved.metadata.attestationRootCertificates : []).map(function(c) {
				return mtcMetaBytes(c, "attestationRootCertificates[]");
			});
			var subtrees = resolved.anchor && resolved.anchor.subtrees ? resolved.anchor.subtrees : [];
			var candidates = [];
			for (var j = 0; j < subtrees.length; j++) {
				var s = subtrees[j];
				var sLogNumber = s.logNumber != null ? mtcToUint64(s.logNumber, "subtrees[].logNumber") : null;
				var sStart = mtcToUint64(s.start, "subtrees[].start");
				var sEnd = mtcToUint64(s.end, "subtrees[].end");
				if ((sLogNumber == null || sLogNumber === logNumber) && sStart <= leafIndex && leafIndex < sEnd) {
					candidates.push(s);
				}
			}
			if (candidates.length === 0) {
				return "no subtree in the metadata covers serial " + ser;
			}
			var lastReason = null;
			for (var k = 0; k < candidates.length; k++) {
				lastReason = await mtcCheckSubtree(candidates[k], caId, logNumber, leafIndex, leafHash, proofChunks, rootCertsDER, true);
				if (lastReason == null) {
					matchedSubtree = candidates[k];
					break;
				}
			}
			if (matchedSubtree == null) {
				return lastReason;
			}
		} else if (resolved.keySource === "mtc-debug") {
			if (entry.rootHash == null) {
				mtcFail("mtc-debug rootHash is missing");
			}
			var inBand = mtcInBandProofCandidates(proofBytes);
			if (inBand.length === 0) {
				mtcFail("mtc-debug mtcProof is neither an MTCProof structure nor a multiple of 32 bytes");
			}
			var inBandReason = null;
			for (var m = 0; m < inBand.length && matchedSubtree == null; m++) {
				var cand = inBand[m];
				if (cand.proofChunks.length > 48) {
					mtcFail("mtcProof is too long");
				}
				var subtree;
				if (cand.kind === "MTCProof") {
					// the subtree bounds are carried in the proof itself
					subtree = { start: cand.start, end: cand.end, rootHash: entry.rootHash };
				} else {
					// raw hashes carry no bounds: assume an aligned perfect tree of proofChunks.length levels
					var size = 1n << BigInt(cand.proofChunks.length);
					var start = leafIndex - (leafIndex % size);
					subtree = { start: start, end: start + size, rootHash: entry.rootHash };
				}
				var candLeafHash = await computeLeafHash(cand.extensions != null && cand.extensions.length > 0 ? cand.extensions : entry.extensions);
				inBandReason = await mtcCheckSubtree(subtree, caId, logNumber, leafIndex, candLeafHash, cand.proofChunks, [], false);
				if (inBandReason == null) {
					matchedSubtree = subtree;
					proofChunks = cand.proofChunks;
					leafHash = candLeafHash;
				}
			}
			if (matchedSubtree == null) {
				return inBandReason;
			}
		} else {
			mtcFail("unknown keySource " + resolved.keySource);
		}

		resolved.merkle = {
			subtree: matchedSubtree,
			leafHash: leafHash,
			leafIndex: leafIndex,
			logNumber: logNumber,
			proofChunks: proofChunks
		};
		return null;
	}


	/**
	 * Verifies a WebAuthn "mtc" (Merkle Tree Certificate) attestation statement (spec section 8.10, steps 1-8).
	 * Composes mtcParseStatement, mtcResolveKeyEntry, mtcCheckCoseKey, mtcCheckValidity, mtcCheckRevocation
	 * and mtcCheckMerkle. Never throws: any failure (including malformed input or metadata) is returned as
	 * { success: false, error }. Enterprise mode (step 9) is not supported.
	 *
	 * @param attestationObject decoded attestation object (fmt, attStmt, authData)
	 * @param unpackedAuthData result of unpackAuthData
	 * @param clientDataHashBytes SHA-256 of clientDataJSON
	 * @param options optional { now, acceptableAlgs, allowMtcDebug }; now defaults to the current time,
	 *        acceptableAlgs to MTC_DEFAULT_ACCEPTABLE_ALGS, allowMtcDebug to false
	 * @returns standard result object; on success also result.mtc with the verification details
	 */
	async function verifyMTCAttestation(attestationObject, unpackedAuthData, clientDataHashBytes, options) {
		options = options || {};
		var result = {
			"success" : false,
			"attestationType" : null,
			"attestationTrustPath" : null,
			"aaguid" : null,
			"error" : "Unknown Error validating Attestation Statement"
		};

		try {
			// steps 1-3: syntax, algorithm, verificationData
			var st = mtcParseStatement(attestationObject["attStmt"], unpackedAuthData["rawBytes"], clientDataHashBytes,
					options.acceptableAlgs || MTC_DEFAULT_ACCEPTABLE_ALGS);

			// step 4: locate the batch key (metadata, or untrusted in-band mtc-debug when allowed)
			var resolved = mtcResolveKeyEntry(st.caId, st.serial, unpackedAuthData, { allowMtcDebug: options.allowMtcDebug === true });

			// step 5: COSE key alg and attStmt.sig
			var reason = await mtcCheckCoseKey(resolved.entry.coseKeyBytes, st.alg, st.sig, st.verificationData);
			if (reason == null) {
				// steps 6-7: validity window and revocation
				reason = mtcCheckValidity(resolved.entry.notBefore, resolved.entry.notAfter, options.now);
			}
			if (reason == null) {
				reason = mtcCheckRevocation(resolved.anchor, st.serial);
			}
			if (reason == null) {
				// step 8: Merkle inclusion proof and checkpoint signature
				reason = await mtcCheckMerkle(resolved, st.caId, st.serial);
			}
			if (reason != null) {
				result["error"] = "MTC attestation verification failed: " + reason;
				return result;
			}

			var attestedCredData = unpackedAuthData["attestedCredData"];
			var credentialId = attestedCredData["credentialId"];
			var credentialPublicKey = attestedCredData["credentialPublicKey"];
			if (credentialId == null) {
				mtcFail("attested credential data does not contain credentialId");
			}
			if (credentialPublicKey == null) {
				mtcFail("attested credential data does not contain credentialPublicKey");
			}

			var merkle = resolved.merkle;
			result["success"] = true;
			result["attestationType"] = "Basic";
			result["attestationTrustPath"] = [];
			result["aaguid"] = resolved.aaguid;
			result["credentialId"] = credentialId;
			result["credentialPublicKey"] = credentialPublicKey;
			result["format"] = "mtc";
			result["error"] = null;
			result["mtc"] = {
				"caId" : enc.bytesToHex(Array.from(st.caId)),
				"serial" : st.serial.toString(),
				"alg" : st.alg,
				"logNumber" : merkle.logNumber.toString(),
				"leafIndex" : merkle.leafIndex.toString(),
				"leafHash" : enc.bytesToHex(Array.from(merkle.leafHash)),
				"subtree" : {
					"start" : mtcToUint64(merkle.subtree.start, "subtree.start").toString(),
					"end" : mtcToUint64(merkle.subtree.end, "subtree.end").toString(),
					"rootHash" : enc.bytesToHex(Array.from(mtcMetaBytes(merkle.subtree.rootHash, "subtree.rootHash")))
				},
				"notBefore" : mtcFormatEpoch(resolved.entry.notBefore),
				"notAfter" : mtcFormatEpoch(resolved.entry.notAfter),
				"keySource" : resolved.keySource,
				"trusted" : resolved.trusted
			};
		} catch (e) {
			// never throw to the caller
			debugLog("verifyMTCAttestation error: " + e);
			result["success"] = false;
			result["error"] = (e != null && e.message) ? e.message : String(e);
		}

		return result;
	}

	/**
	 * RP rule from WebAuthn Level 4 section 10.2.1: the registration ceremony MUST fail if
	 * authenticatorData.extensions contains "mtc-debug" (or clientExtensionResults.mtcDebug is present)
	 * when fmt is not "mtc". Applies to every attestation statement format.
	 *
	 * @param fmt attestation statement format identifier
	 * @param unpackedAuthData result of unpackAuthData (extensions is the CBOR-decoded map, or absent)
	 * @param clientExtensionResults optional parsed clientExtensionResults object
	 * @returns true when the rule is satisfied; throws (via mtcFail) when it is violated
	 */
	function assertNoMTCDebugUnlessMTC(fmt, unpackedAuthData, clientExtensionResults) {
		var extensions = unpackedAuthData != null ? unpackedAuthData["extensions"] : null;
		var present = (extensions != null && typeof extensions === "object" && extensions["mtc-debug"] !== undefined)
				|| (clientExtensionResults != null && typeof clientExtensionResults === "object"
						&& clientExtensionResults["mtcDebug"] !== undefined);
		if (present && fmt !== "mtc") {
			mtcFail("the mtc-debug extension output is only allowed with attestation format \"mtc\", not \"" + fmt + "\"");
		}
		return true;
	}

	/**
		* Validates the attestation statement
	 *
	 * @param attestationObject
	 */
	async function validateAttestationStatement(attestationObject, unpackedAuthData,
			clientDataHashBytes) {
		debugLog("validateAttestationStatement enter");
		var result = {
			"success" : false,
			"attestationType" : null,
			"attestationTrustPath" : null,
			"aaguid" : null,
			"error" : "Unknown Error validating Attestation Statement"
		};
		try {
			assertNoMTCDebugUnlessMTC(attestationObject["fmt"], unpackedAuthData);
		} catch (e) {
			result["error"] = e.message;
			return result;
		}
		if (attestationObject["fmt"] == "fido-u2f") {
			result = await validateAttestationStatementFIDOU2F(attestationObject,
					unpackedAuthData, clientDataHashBytes);
		} else if (attestationObject["fmt"] == "packed") {
			result = await validateAttestationStatementPacked(attestationObject,
					unpackedAuthData, clientDataHashBytes);
		} else if (attestationObject["fmt"] == "none") {
			result = validateAttestationStatementNone(attestationObject,
					unpackedAuthData, clientDataHashBytes);
		} else if (attestationObject["fmt"] == "tpm") {
			result = await validateAttestationStatementTPM(attestationObject,
					unpackedAuthData, clientDataHashBytes);
		} else if (attestationObject["fmt"] == "android-safetynet") {
			result = await validateAttestationStatementAndroidSafetyNet(attestationObject,
					unpackedAuthData, clientDataHashBytes);
		} else if (attestationObject["fmt"] == "android-key") {
			result = await validateAttestationStatementAndroidKey(attestationObject,
					unpackedAuthData, clientDataHashBytes);
		} else if (attestationObject["fmt"] == "apple") {
			result = await validateAttestationStatementApple(attestationObject,
					unpackedAuthData, clientDataHashBytes);
		} else if (attestationObject["fmt"] == "mtc") {
			result = await verifyMTCAttestation(attestationObject,
					unpackedAuthData, clientDataHashBytes, { allowMtcDebug: true });
		} else {
			result["error"] = "No implementation yet for validation of attestation format: "
					+ attestationObject["fmt"];
		}
		debugLog("validateAttestationStatement exit: " + JSON.stringify(result));
		return result;
	}


	/**
	 * Verifies the registration response data of a WebAuthn registration. It will
	 * compare the returned challenge against the one that was sent, and perform
	 * signature validation on the registration data. *
	 * 
	 * @returns result.valid is true and attributes populated if registration data
	 *          is valid and signature verifies, otherwise result.valid is false and
	 *          result.error has error text.
	 */
	async function inspectRegisterResponse(registerResponse) {
		var result = {
			"valid" : true,
			"error" : ""
		};
	
		try {
			if (registerResponse) {
				
				if (registerResponse.clientDataJSONB64u == null || registerResponse.clientDataJSONB64u.length == 0) {
					throw "ClientDataJSON not supplied";
				}
	
				/*
				 * Inspect using verification steps per:
				 * https://www.w3.org/TR/webauthn/#registering-a-new-credential
				 * section 7.1
				 */
	
				// steps 1 and 2 - unpack clientDataJSON
				var clientDataObj = JSON
						.parse(enc.b64uToUtf8(registerResponse.clientDataJSONB64u));
	
				debugLog("clientDataObj: " + JSON.stringify(clientDataObj));
	
				/*
				 * clientDataObj is JSON, and looks similar to:
				 * {"challenge":"QgpTxDjWnM5m53EAFDdJm2FukmioYGyksGoDxgpzNP0",
				 * "clientExtensions":{}, "hashAlgorithm":"SHA-256",
				 * "origin":"https://www.myidp.ibm.com", "type":"webauthn.create"}
				 */
	
				// step 3 - verify C.type is webauthn.create
				if (clientDataObj["type"] == null
						|| !(clientDataObj["type"] == "webauthn.create")) {
					result.valid = false;
					result.error = "Failed to validate C.type";
				}
	
				// step 4 - verify C.challenge matches what we sent in the session (skip this for inspect)
				if (false /* result.valid*/) {
					if (clientDataObj["challenge"] == null
							|| !(('' + challenge) == (clientDataObj["challenge"]))) {
						result.valid = false;
						result.error = "Failed to validate C.challenge";
					}
				}
	
				// step 5 - verify C.origin (skip this for inspect)
				if (false /* result.valid */) {
					if (!validateOrigin(clientDataObj["origin"],
							EXPECTED_CLIENT_ORIGIN)) {
						result.valid = false;
						result.error = "Failed to validate C.origin";
					}
				}
	
				// step 6 - verify C.tokenBinding.status
				if (result.valid) {
					if (clientDataObj["tokenBinding"] != null) {
						// TODO find out how to validate tokenBinding
					} else {
						// tokenBinding not present - this is ok
						debugLog("Not validating C.tokenBinding as it is not present");
					}
				}
	
				// step 7 - compute SHA256 hash bytes of response.clientDataJSON
				// (used later in step 14)
				if (result.valid) {
					var clientDataHash = await sha256(enc.b64uToBytes(registerResponse.clientDataJSONB64u));
				}
	
				// step 8 - perform CBOR decoding on attestation object - unpack the
				// authData as well, which will provide some validation of fields
				if (result.valid) {
					var attestationObjectBytes = enc.b64uToBytes(registerResponse.attestationObjectCBORB64u);
					try {
						// WebAuthn section 2.4: decoders SHOULD reject CBOR that is not CTAP2 canonical
						CBOR.checkCanonical((new Uint8Array(attestationObjectBytes)).buffer);
						var decodedAttestationObject = CBOR.decode((new Uint8Array(attestationObjectBytes)).buffer);
						debugLog("decodedAttestationObject: " + JSON.stringify(decodedAttestationObject));
	
						var unpackedAuthData = unpackAuthData(bytesFromArray(decodedAttestationObject.authData, 0, -1));
						if (!unpackedAuthData["status"]) {
							result.valid = false;
							result.error = "Unable to unpack authData from attestation object";
						}
					} catch (e) {
						var errStr = "";
						if ((typeof e) == "object") {
							errStr = JSON.stringify(e);
						} else {
							errStr = ''+e;
						}
						debugLog("CBOR decode of attestation object bytes failed: " + errStr);
						result.valid = false;
						result.error = "CBOR decode of attestation object bytes failed";
					}
				}
	
				// step 9 - verify RP ID hash in authData
				if (result.valid) {
					var skipRPDHashCheck = true; // turn this on during testing of other RP's responses
					if (!skipRPDHashCheck) {
						// RPID needs to be defined in a global somewhere if checking
						var computedrpidHashStr = enc.bytesToB64(await sha256(RPID));
						var rpidhashStr = enc.bytesToB64(unpackedAuthData["rpIdHashBytes"]);
						debugLog("computedrpidHashStr: " + computedrpidHashStr + " rpidhashStr: " + rpidhashStr);
						if (computedrpidHashStr == null
								|| computedrpidHashStr.length == 0
								|| rpidhashStr == null || rpidhashStr.length == 0
								|| !(computedrpidHashStr == rpidhashStr)) {
							result.valid = false;
							result.error = "Failed to validate RP ID hash";
						}
					}
				}
	
				// step 10, 11 - validation based on user verification requirement
				if (result.valid) {
					var authDataFlags = unpackedAuthData["flags"];
					debugLog("The authDataFlags is: " + authDataFlags);
					var requireUserVerification = false;
					
					// we don't perform this check for a simple inspect
					if (requireUserVerification) {
						// bit 2 is the user verified bit
						if (!(authDataFlags & 0x04)) {
							result.valid = false;
							result.error = "Failed to validate user verified in authData";
						}
					} else {
						// google has a bug that they only set user verified and not user present
						if (GLOBALPOLICY.tempGoogleWorkarounds) {
							// check that either uv or up is set for google workaround
							if (!(authDataFlags & 0x04 || authDataFlags & 0x01)) {
								result.valid = false;
								result.error = "Failed to validate user present OR user verified in authData";								
							}
						} else {
							// bit 0 is the user present bit
							if (!(authDataFlags & 0x01)) {
								result.valid = false;
								result.error = "Failed to validate user present in authData";
							}
						}
					}
				}
	
				// step 12 - verify client extension outputs
				var clientExtensionResultsObj = null;
				if (result.valid) {
					debugLog("starting step 12");
					// TODO - this should really be checked against what was sent in the register request to see that
					// we got back what we expected (if anything). This can be null from the conformance tool.
					if (registerResponse["clientExtensionResultsB64u"] != null) {
						clientExtensionResultsObj = JSON
								.parse(enc.b64uToUtf8(registerResponse.clientExtensionResultsB64u));
						// For now just trace - they will also be added to the registration data
						if (Object.keys(clientExtensionResultsObj) != null && Object.keys(clientExtensionResultsObj).length > 0) {
							debugLog("There were client extension results: " + JSON.stringify(clientExtensionResultsObj));
						}
					}
				}
	
				// step 13 - determine and validate attestation statement format
				if (result.valid) {
					if (!validateAttestationStatementFormat(decodedAttestationObject["fmt"])) {
						debugLog("Unable to process attestation statement format: " + decodedAttestationObject["fmt"]);
						result.valid = false;
						result.error = "Failed to validate or recognise attestation statement format";
					}
				}
	
				// step 14 - verify attStmt
				if (result.valid) {
					// validate the attestation statement, including the signature
					var attestationValidationResult = await validateAttestationStatement(
							decodedAttestationObject, unpackedAuthData,
							clientDataHash);
					if (!attestationValidationResult.success) {
						result.valid = false;
						result.error = "Failed to validate attestation statement: " + attestationValidationResult.error;
					}
				}
	
				// step 15, 16 - obtain a list of acceptable trust anchors and assess attestation trustworthiness
				// this is based on policy (and capability)
				if (result.valid) {
					if (GLOBALPOLICY["allowedAttestationTypes"].indexOf(
						attestationValidationResult["attestationType"]) >= 0) {
						if (attestationValidationResult["format"] == "mtc") {
							// MTC attestation has no x5c trust path. Trust was established in step 14
							// by the Merkle inclusion proof and the checkpoint signature, anchored at
							// the metadata. Only accept it if the verifier resolved the key from the
							// metadata (an untrusted in-band mtc-debug key is never acceptable here).
							var mtcResult = attestationValidationResult["mtc"];
							if (attestationValidationResult["attestationType"] != "Basic"
									|| mtcResult == null || mtcResult["trusted"] !== true) {
								result.valid = false;
								result.error = "MTC attestation is not anchored in trusted metadata";
							}
						} else if (attestationValidationResult["attestationType"] == "Basic" || attestationValidationResult["attestationType"] == "AttCA") {
							trustPath = attestationValidationResult["attestationTrustPath"];
							if (trustPath != null && trustPath.length > 0) {
								var certificateAttestationResult = await certificateAttestationFromMetadata(attestationValidationResult);
								result.valid = certificateAttestationResult.valid;
																
								if (!result.valid) {
									result.error = "Attestation trust path validation failed";
								}
							} else {
								result.valid = false;
								result.error = "Attestation trust path invalid: "
										+ attestationValidationResult["attestationTrustPath"];
							}
						} else if (attestationValidationResult["attestationType"] == "None") {
							// no attestation to be performed
						} else if (attestationValidationResult["attestationType"] == "Self") {
							// nothing to do because we already checked that Self attestation is part of GLOBAL_POLICY
						} else {
							result.valid = false;
							result.error = "Unsupported attestation type: "
									+ attestationValidationResult["attestationType"];
						}
					} else {
						result.valid = false;
						result.error = "Attestation type not permitted by policy: "
								+ attestationValidationResult["attestationType"];
					}
				}
				
				// more step 16 - check trustworthiness by further interrogation of metadata
				// this is not an exhaustive list of checks, but does include those required
				// for the MDS conformance tests. Some of this should be driven by policy
				var reg = null;
				if (result.valid) {
					// first we prepare the registration record that we'd want to store
					// we do this first so we can lookup and do extra validation on associated metadata
					var uid = "UID";
					var cid = enc.bytesToB64u(attestationValidationResult["credentialId"]);
					var cpk = attestationValidationResult["credentialPublicKey"];
					var aaguidUUID = aaguidBytesToUUID(attestationValidationResult["aaguid"]);
					// we store the trust path as an array of PEM's
					var attTrustPath = null;
					if (Array
							.isArray(attestationValidationResult["attestationTrustPath"])) {
						attTrustPath = [];
						for (var i = 0; i < attestationValidationResult["attestationTrustPath"].length; i++) {
							attTrustPath
									.push(certToPEM(attestationValidationResult["attestationTrustPath"][i]));
						}
					}
					var format = attestationValidationResult["format"];
					var attType = attestationValidationResult["attestationType"];
					
					// Note we also store the attestationOptions - this is what was asked 
					// for during registration. This might be useful for reporting or business 
					// decisions later on
					reg = {};
					// make sure these are all js strings
					reg["uid"] = "UID";
					reg["cid"] = (cid == null ? null : ''+cid);
					reg["cpk"] = cpk; // this is a JSON object, not a string
					reg["aaguid"] = (aaguidUUID == null ? null : ''+aaguidUUID);
					reg["attTrustPath"] = attTrustPath; // this is a JSON object, not a string
					reg["format"] = (format == null ? null : ''+format);
					reg["attType"] = (attType == null ? null : ''+attType);
					reg["friendlyName"] = "FRIENDLY_NAME";
					reg["source"] = "webauthn";
					reg["counter"] = 0;

					// lookup the metadata associated with this pending registration if we have any
					var regMetadata = await Fido2MetadataService.findMetadataForRegistration(reg);
					if (regMetadata != null) {
						// perform a series of checks on the metadata
						
						// iterate over any statusReports in the tocEntry (if we have one), looking for bad stuff
						var tocEntry = regMetadata["tocEntry"];
						if (tocEntry != null) {
							var unacceptableStatusReportStatuses = [
								"USER_VERIFICATION_BYPASS",
								"ATTESTATION_KEY_COMPROMISE",
								"USER_KEY_REMOTE_COMPROMISE",
								"USER_KEY_PHYSICAL_COMPROMISE",
								"REVOKED"
							];
							var statusReports = tocEntry["statusReports"];
							if (statusReports != null && statusReports.length > 0) {
								// iterate over all status reports until we find a bad thing, or done
								for (var i = 0; i < statusReports.length && result.valid; i++) {
									var statusReport = statusReports[i];
									if (unacceptableStatusReportStatuses.indexOf(statusReport.status) >= 0) {
										result.valid = false;
										result.error = "Metadata includes a statusReport with a status that indicates we should not accept this registration: " + statusReport.status;
									}
								}
							}
							
							// TODO: check the rougeList (including validation of rougeListHash)
						}
						// TODO: any more?
					} else {
						debugLog("No metadata found for this registration to perform detailed validity checks");
					}
				}				
	
				// step 17 - check if the credential is already registered to
				// someone else (skip for inspect)
				if (false /* result.valid */) {
				}
	
				// step 18 - register credential for user
	
				if (result.valid) {
					var cid = enc.bytesToB64u(attestationValidationResult["credentialId"]);
					var cpk = attestationValidationResult["credentialPublicKey"];
					var aaguidUUID = aaguidBytesToUUID(attestationValidationResult["aaguid"]);
					// we store the trust path as an array of PEM's
					var attTrustPath = null;
					if (Array.isArray(attestationValidationResult["attestationTrustPath"])) {
						attTrustPath = [];
						for (var i = 0; i < attestationValidationResult["attestationTrustPath"].length; i++) {
							attTrustPath.push(certToPEM(attestationValidationResult["attestationTrustPath"][i]));
						}
					}
					
					var format = attestationValidationResult["format"];
					var attType = attestationValidationResult["attestationType"];
					
					var regObj = {};
					// make sure these are all js strings
					regObj["uid"] = "UID";
					regObj["cid"] = (cid == null ? null : ''+cid);
					regObj["cpk"] = cpk; // this is a JSON object, not a string
					regObj["aaguid"] = (aaguidUUID == null ? null : ''+aaguidUUID);
					regObj["attTrustPath"] = attTrustPath; // this is a JSON object, not a string
					regObj["format"] = (format == null ? null : ''+format);
					regObj["attType"] = (attType == null ? null : ''+attType);
					regObj["friendlyName"] = "FRIENDLY_NAME";
					regObj["source"] = "webauthn";
					regObj["counter"] = 0;
	
					
	
					debugLog("This is what we would register for the user.....");
					debugLog(JSON.stringify(regObj));
					
					result.registration = regObj;
					
				} else {
					// step 19 - fail the registration, this is done automatically
					// as part of step 16's validation
				}
			} else {
				result.valid = false;
				if (challenge == null) {
					result.error = "Invalid session challenge";
				} else {
					result.error = "Invalid registration data";
				}
			}
		} catch (err) {
			result.valid = false;
			result.error = '' + err;
			debugLog("Error: " + result.error);
		}
		return result;
	}
	
	async function inspectConformanceToolAttestationResult(ctResult) {

		// just massage into our own fields
		var registerResponse = {};
		
		registerResponse["id"] = ctResult.id;
		registerResponse["clientDataJSONB64u"] = ctResult.response.clientDataJSON;
		registerResponse["attestationObjectCBORB64u"] = ctResult.response.attestationObject;
		registerResponse["clientExtensionResultsB64u"] = null;
		return inspectRegisterResponse(registerResponse);
	}

	function convertUint8ArraysToByteArrays(o) {
    	return Object.fromEntries(Object.entries(o).map(([k, v]) => [k, ((v instanceof Uint8Array) ? Array.from(v) : v)]));
	}
	
	// ISV returns the public key as the base64 encoded CBOR encoded value of the COSE key
	// this helper function converts that back into a JSON COSE key
	function convertISVPublicKeyStringToCOSEKey(s) {
		return convertUint8ArraysToByteArrays(CBOR.decode(new Uint8Array(enc.b64ToBytes(s)).buffer));
	}

	// export our functions in a container object
	global.fidotools = {
		allMetadata: allMetadata,
		Fido2MetadataService: Fido2MetadataService,
		sha256: sha256,
		bytesFromArray: bytesFromArray,
		bytesToUInt32BE: bytesToUInt32BE,
		unpackAuthData: unpackAuthData,
		validateAttestationStatement: validateAttestationStatement,
		aaguidBytesToUUID: aaguidBytesToUUID,
		coseKeyToJWK: coseKeyToJWK,
		publicKeyPEMBytesToCOSEKey: publicKeyPEMBytesToCOSEKey,
		certToPEM: certToPEM,
		coseKeyToPEM: coseKeyToPEM,
		verifyFIDOSignature: verifyFIDOSignature,
		convertISVPublicKeyStringToCOSEKey: convertISVPublicKeyStringToCOSEKey,
		inspectConformanceToolAttestationResult: inspectConformanceToolAttestationResult,
		verifyMTCAttestation: verifyMTCAttestation,
		assertNoMTCDebugUnlessMTC: assertNoMTCDebugUnlessMTC
	}
})(this);
