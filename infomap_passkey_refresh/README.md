# Passkey Refresh

## Acknowledgements

This Infomap is inspired by the passkey upgrade pattern documented at: [https://github.com/timcappalli/passkey-refresh-demo](https://github.com/timcappalli/passkey-refresh-demo)

## Main Idea

This directory and its assets demonstrate how to implement an Infomap-based AAC authentication mechanism for IBM Verify Identity Access (IVIA) for solicited passkey refresh. The main idea is that if a user has authenticated using a FIDO credential that uses an algorithm considered in the `toBeUpgradedAlgorithmIds` list, and the AAGUID of the credential is in the `upgradeableAAGUIDs` list, then solicitation for a passkey refresh will occur. Such a refresh is a call to `navigator.credentials.create` without including an `excludeCredentials` list (allowing overwrite at the authenticator of the existing credential), and with a `pubKeyCredParams` list that does not include any of the algorithms in the `toBeUpgradedAlgorithmIds` list (it only includes algorithms in the `upgradeCredentialAlgorithmsIds` list).

The Infomap is designed to be invoked following initial authentication using a passkey, where that initial authentication has populated the user credential with an attribute called `ff_fido2_id` containing the `credentialId` of the FIDO credential used for first factor authentication. It might be configured as a mechanism in an existing authentication policy, or as a standalone step-up authentication policy, depending on your existing authentication configuration in IVIA.

Populating the credential with the `ff_fido2_id` attribute is the responsibility of a previous authentication mechanism, and is best achieved by modification of the mediator mapping rule during passkey authentication. Also including the authenticator attachment from that login allows targeted refresh options for a credential refresh. A snippet such as this added to the `mediate_assertion_result()` function will do it:

```javascript
credentialData.put("ff_fido2_id", context.requestData.registration.credentialId);
if (context.requestData.authenticatorAttachment != null) {
	credentialData.put("ff_fido2_attachment", context.requestData.authenticatorAttachment);
}
```

If this attribute is not in the credential, the Infomap will do nothing and just return a success result. As suggested above, the Infomap also skips solicited passkey refresh if the AAGUID of the authenticator that the user logged in with is not in `upgradeableAAGUIDs`, or if the algorithm of the passkey is not in `toBeUpgradedAlgorithmIds`.

## Configuration

1. First ensure that your existing passkey authentication process populates the `ff_fido2_id` attribute into the credential by way of the mediator update suggested above.

2. Load all the template pages and mapping rules into IVIA. Template pages go into the relative paths on IVIA matching their structure in the [template_pages](./template_pages) directory of this folder.

3. Edit the [PasskeyRefresh.js](./mapping_rules/PasskeyRefresh.js) mapping rule and confirm settings near the top. Ideally you should:
   - Define the `RPID` constant (if left set to `null` an attempt will be made to derive it from the hostname portion of the origin HTTP header)
   - Confirm settings for these variables:

     | Variable | Default value | Notes |
     | :--- | :--- | :--- |
     | `RPID` | `null` | As described above, should be the RPID of your FIDO relying party definition. If left as null, the hostname from the origin HTTP header will be used. |
     | `upgradeCredentialAlgorithmsIds` | `[-50, -49, -48, -36, -35]` | The set of COSE algorithm identifiers you are prepared to upgrade **TO**. |
     | `toBeUpgradedAlgorithmIds` | `[-7]` | The set of COSE algorithm identifiers you are trying to move away from. |
     | `upgradeableAAGUIDs` | `[ "AAGUID1", "AAGUID2", ...]` | The list of authenticator AAGUIDs that you wish to apply the refresh logic to. You should populate this with AAGUIDs of authenticators that you know support at least something in the `upgradeCredentialAlgorithmsIds` list. |

4. Mapping rules need to be loaded with specific mapping rule names as follows (since some include others by this name):

| Filename | Mapping Rule Name | Notes |
| :--- | :--- | :--- |
| `cbor.js` | `CBOR` | Provides CBOR encoder/decoder |
| `mytextencoder.js` | `MyTextEncoder` | Polyfill for `TextEncoder`, used by `MyEncodingUtils` |
| `myencodingutil.js` | `MyEncodingUtils` | Variety of data encoding tools for base64, etc. |
| `PasskeyRefresh.js` | `PasskeyRefresh` | The main Infomap-based authentication mechanism code |

5. Create a new Infomap AAC Authentication Mechanism called `PasskeyRefresh`, and set the Mapping Rule property to point at the `PasskeyRefresh` mapping rule. There is no need to set an explicit page template as the Infomap code selects the page programmatically.

6. Next, at some point either within an existing authentication policy that currently facilitates passkey authentication (after passkey login), or within a separate policy that is triggered via step-up authentication, include the `PasskeyRefresh` authentication mechanism.

## Try It Out

1. Create a passkey with an authenticator that uses the -7 (ES256) algorithm. This might happen already in your self-care page, but if you want to force it to happen, modify the JavaScript code near the WebAuthn call to `navigator.credentials.create` (or use the browser debugger to alter the value at runtime) to set `pubKeyCredParams` to only allow the -7 algorithm:

```javascript
// Existing code that prepares credentialCreationOptions
let credCreateOptions = { "publicKey": serverOptions };

// ******** Temporary new code to restrict creating a credential to -7 only *********
credCreateOptions.publicKey.pubKeyCredParams = [ { "alg": -7, "type": "public-key" } ];
// ******** End temporary new code *********

console.log("Calling navigator.credentials.create with: " + JSON.stringify(credCreateOptions));

// Call the WebAuthn API
navigator.credentials.create(credCreateOptions).then( ... );
```

2. Be sure to use an authenticator whose AAGUID is in the `upgradeableAAGUIDs` list in [PasskeyRefresh.js](./mapping_rules/PasskeyRefresh.js), or add your authenticator's AAGUID to that list. You should also be using an authenticator that you know supports one of the algorithms in `upgradeCredentialAlgorithmsIds`.
3. Logout, and then log back in using this passkey. When the `PasskeyRefresh` mechanism fires, you should be presented with a dialog asking you to refresh the passkey, with options to refresh or skip.
4. Refreshing the passkey will result in a new call to `navigator.credentials.create` without an `excludeCredentials` list and with `pubKeyCredParams` populated from the `upgradeCredentialAlgorithmsIds` list.
5. Provided you refresh and use the same authenticator for the creation, your old passkey should be deleted in IVIA, and the new one created. A dialog shows you the outcome, and you can press continue to complete the mechanism and proceed!

