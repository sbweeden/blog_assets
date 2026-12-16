*Passkey Refresh*

**Acknowledgements**

This infomap is inspired by the passkey upgrade pattern documented at: https://github.com/timcappalli/passkey-refresh-demo

**Main Idea**

This directory and its assets demonstrate how to implement an Infomap-based AAC authentication policy for IBM Verify Identity Access (IVIA) for solicited passkey refresh. The main idea is that if a user has authenticated using a FIDO credential that uses an alogirthm considered in the _refresh\_algorithms_ list, and either the infomap is configured to _always\_solicit\_refresh_ or the AAGUID of the credential is  in the _refresh\_aaguids_ list, then solicitation for a passkey refresh will occur. Such a refresh is a call to navigator.credentials.create without including the credentialID of the credential just used for login in the excludeCredentials list, with a pubkeyCredParams list that does not include any of the algorithms in the _refresh algorithms_ list (it only includes algorithms in the _strong\_algorithms_ list).

** Configuration **

The Infomap is designed to be invoked following initial authentication using a passkey, where that initial authentication has populated the user credential with an attribute called _ff\_fido2\_id_ containing the credentialID of the FIDO credential used for first factor authentication. It might be configured as a mechanism in an existing authentication policy, or as a standalone step-up authentication policy, depending on your existing authentication configuration in IVIA.

Populating the credential with the _ff\_fido2\_id_ attribute is the responsibility of a previous authentication mechanism, and is best achieved by modification of the mediator mapping rule during passkey authentication. A snippet such as this added to the `mediate_assertion_result()` function will do it:

```
    credentialData.put("ff_fido2_id", context.requestData.registration.credentialId);
```

If this attribute is not in the credential, the infomap will do nothing and just return a success result.

