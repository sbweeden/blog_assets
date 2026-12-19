The passkeyhelpers_unminified.js contains a set of helper JS functions that are used to work with WebAuthn data payloads. On its own it was too large to upload to as an ISV JS file, so I created a minified version of it.

Upload (or refresh) the passkeyhelpers.js with this utility:

../../../isv_api_demos/general/javascript_helper.sh -t passkeyrefresh passkeyhelpers.js

If updating passkeyhelpers_unminified.js, re-minify it as follows:

./minify.sh

This runs [terser](https://github.com/terser/terser) (compression only, no name mangling) on passkeyhelpers_unminified.js and writes the result to passkeyhelpers.js. It requires Node.js (`npx`), and fails without overwriting passkeyhelpers.js if the result is larger than the 300 KB (307200 bytes) limit. Then upload the refreshed passkeyhelpers.js with the `javascript_helper.sh` command above.
