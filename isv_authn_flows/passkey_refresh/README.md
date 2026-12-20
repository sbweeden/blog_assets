# Passkey refresh workflow

## Overview / purpose

This IBM Security Verify (ISV) workflow detects when a user has logged in with a passkey that was created using a weak (or legacy) signature algorithm, and invites them to replace it with a new passkey that uses a stronger algorithm. The old passkey is deleted once the new one has been registered.

### Why refresh passkeys?

Passkeys are bound to a public key algorithm at the time they are created, and the algorithm cannot be changed afterwards. Many tenants (and many passkey providers) started out supporting only `-7` (ES256) and `-257` (RS256), which are the algorithms a tenant is typically configured with by default. As the industry moves to stronger algorithms (and, in future, post-quantum algorithms such as the ML-DSA family), existing passkeys that were created with older algorithms need to be replaced by creating a new passkey with a better algorithm.

The industry description of this approach (creating a new credential with a preferred algorithm after the user has authenticated with the old one, then retiring the old one) is documented at [passkeys.dev - Algorithm migration](https://passkeys.dev/docs/advanced/alg-migration/). This workflow is an implementation of that approach on ISV.

Whether a refresh can succeed depends on the passkey provider the user is using. A list of passkey providers and the algorithms they are known to support is maintained at [passkeys.dev - Credential manager algorithm support](https://passkeys.dev/docs/reference/credential-managers/alg-support/). Be advised that this list may get out of date quickly as the industry rapidly moves to support newer algorithms, so check it (and test with the providers your users actually use) before deciding which providers to include in the `upgradeableAAGUIDs` list described below.

### How it works

The workflow (`workflow/passkeyrefresh.json`) is simple:

1. `discoverLoginProperties` determines whether the user logged in with a passkey, by checking for the `ff_fido2_id` attribute in the session credential. This attribute holds the ID of the passkey registration used to log in. It also works out where to send the user afterwards: the `Target` workflow context value if one is present, otherwise `https://<tenant>/usc`.
2. If the user did **not** log in with a passkey (this includes unauthenticated access), the workflow skips straight to the redirect.
3. Otherwise `FIDO Reg Properties` passes the user's name and passkey registration ID to the page template `custom_page1.html` (`RefreshPage`).
4. The page obtains an access token (OIDC authorization code flow with PKCE and `prompt=none`, using the session the user already has), retrieves the passkey registration, and decides what to do:
   - The passkey's AAGUID is not in `upgradeableAAGUIDs` - the page skips the refresh automatically.
   - The passkey's algorithm is not in `toBeUpgradedAlgorithmIds` - the page tells the user their passkey is ok, and continues automatically after 5 seconds.
   - Otherwise the user is shown their current passkey and can press **Refresh passkey** (or **Skip for now**). On refresh, the page requests attestation options from ISV, restricts the offered algorithms to `upgradeCredentialAlgorithmsIds`, calls `navigator.credentials.create()`, registers the new passkey with ISV, deletes the old registration, and signals the updated list of accepted credentials to the passkey provider where the browser supports `signalAllAcceptedCredentials`.
5. The workflow redirects the user to the target URL.

### Directory contents

| Path | Description |
| ---- | ----------- |
| `workflow/passkeyrefresh.json` | The ISV workflow, for import into the Flow Designer. |
| `pages/templates/workflow/custom_page1.html` | The page template used by the workflow's `RefreshPage` task. |
| `scripts/passkeyhelpers_unminified.js` | Source of the JavaScript helper library used by the page. |
| `scripts/passkeyhelpers.js` | Minified version of the helper library, which is what gets uploaded to ISV. |
| `scripts/minify.sh` | Script that generates `passkeyhelpers.js`. |

## Configuration

Suggested order of configuration:

1. Update the tenant's accepted algorithms (if required)
2. Create the `passkeyrefresh` branding theme
3. Upload `passkeyhelpers.js`
4. Create the `passkeyrefresh` OIDC application
5. Update the client ID in the theme's `custom_page1.html`
6. Import and publish the workflow

### Prerequisites

- An ISV tenant with passkey (FIDO2) authentication enabled for end users, so users can log in with a passkey.
- Administrator API client credentials for the command-line scripts used below. Both scripts read `API_CLIENT_ID`, `API_CLIENT_SECRET` and `ISV_TENANT` (hostname only, no `https://`) from a `.env` file in the same directory as the script (`isv_api_demos/general`). See `isv_api_demos/general/.env.example`. Do not commit your `.env` file. The entitlements required are:
  - `manageMFAMethods` for `isv_fido_rp_update_pubkeycredparams.sh`
  - `manageTemplates` for `javascript_helper.sh`
- `bash`, `curl` and `jq` for the scripts above. Node.js (`npx`) is additionally required if you need to re-minify `passkeyhelpers_unminified.js`.

### 1. Configure the algorithms accepted by your tenant

For a passkey to be created with a stronger algorithm, the tenant's FIDO2 relying party definition must offer that algorithm in its `pubKeyCredParams` list. By default most tenants are configured with `-7, -257` (ES256, RS256), as this is what a tenant starts with. If the relying party does not offer a stronger algorithm, a refreshed passkey would just end up with the same weak algorithm.

The script [`isv_api_demos/general/isv_fido_rp_update_pubkeycredparams.sh`](../../isv_api_demos/general/isv_fido_rp_update_pubkeycredparams.sh) updates this setting for you. It:

1. Obtains an access token using the `client_credentials` grant.
2. Finds the FIDO2 relying party whose `rpId` matches your tenant hostname.
3. Displays the algorithms currently enabled, in order of preference.
4. If these differ from the list defined by the `DESIRED_ALGS` variable at the top of the script, displays the desired list and asks you to confirm before updating **only** `pubKeyCredParams` (all other relying party properties are sent back unchanged).
5. Reads the relying party back to confirm the change.

Usage:

```bash
cd isv_api_demos/general
cp .env.example .env     # then edit .env to set API_CLIENT_ID, API_CLIENT_SECRET and ISV_TENANT
./isv_fido_rp_update_pubkeycredparams.sh
```

The current recommended list, in order of preference, is:

| Order | Identifier | Algorithm |
| ----- | ---------- | --------- |
| 1 | `-36` | ES512 |
| 2 | `-35` | ES384 |
| 3 | `-257` | RS256 |
| 4 | `-8` | EdDSA |
| 5 | `-7` | ES256 |

This is the default value of `DESIRED_ALGS` in the script (`DESIRED_ALGS=(-36 -35 -257 -8 -7)`). This recommendation might change in future as ISV is updated to support additional algorithms, such as the ML-DSA algorithms. To use a different list, edit `DESIRED_ALGS` in the script before running it. A commented-out `DESIRED_ALGS=(-7 -257)` line is included, which is the list you use to restore the original tenant defaults (and which is used in the [testing](#testing) section below).

The script also contains a mapping of the COSE algorithm identifiers to friendly names, and prints these alongside the identifiers.

> **Note:** keeping `-7` and `-257` in the list means users with existing passkeys, and passkey providers that don't support the stronger algorithms, can continue to register and use passkeys. The refresh workflow itself restricts which algorithms are requested for a *refreshed* passkey (see `upgradeCredentialAlgorithmsIds` below).

### 2. Review custom_page1.html

[`pages/templates/workflow/custom_page1.html`](pages/templates/workflow/custom_page1.html) is the page presented by the workflow. It contains a few JavaScript variables near the top of its main `<script>` block that control its behavior.

#### Variable that you must change

| Variable | Description |
| -------- | ----------- |
| `OIDC_CLIENT_ID` | The client ID of the `passkeyrefresh` OIDC application you create below. The page uses this application to obtain an access token (authorization code flow with PKCE, `prompt=none`) which it uses to call the ISV passkey enrollment APIs on behalf of the logged-in user. The value in the repository is only an example, and **will not work on your tenant**. You have to update it once your OIDC application exists. |

#### Variables that you should evaluate and possibly change

| Variable | Default | Description |
| -------- | ------- | ----------- |
| `upgradeCredentialAlgorithmsIds` | `-36, -35` | The algorithms the refreshed passkey may be created with, as COSE algorithm identifiers (ES512 and ES384). When refreshing, the page filters the `pubKeyCredParams` offered by your relying party down to just these before calling `navigator.credentials.create()`. This means these algorithms must be enabled on the relying party (see step 1). It also means that algorithms that you don't want to see in a refreshed passkey (such as `-7` and `-257`) are never requested. The commented-out ML-DSA identifiers (`-57, -56, -50, -49, -48`) show where you might add post-quantum algorithms in future, once ISV and the passkey providers you care about support them. `-8` (EdDSA) really shouldn't be in this list, but adding it allows testing with a YubiKey. |
| `toBeUpgradedAlgorithmIds` | `-7` | Algorithms that are considered sub-par, and should be refreshed if possible (ES256). A user whose passkey uses an algorithm that is **not** in this list is shown "Your passkey is ok" and automatically continues. Add other algorithms (for example `-257`) if your policy considers them to need refreshing. Be careful about creating a refresh loop: a refreshed passkey must end up with an algorithm that is not in this list. |
| `upgradeableAAGUIDs` | FIDONT virtual authenticator, Dashlane, 1Password | An allow list of the AAGUIDs (authenticator identifiers, lower-case, matching the keys of `aaguidLookupTable`; the page converts the registration's AAGUID with `.toLowerCase()` before comparing, so entries you add must be lower-case) of passkey providers that are known to support creating passkeys with one of the `upgradeCredentialAlgorithmsIds`. If the user logs in with a passkey from a provider that is **not** in this list, the refresh is skipped silently, to avoid a poor user experience in which the user is asked to refresh a passkey but their provider can only create another weak one. Use the [passkeys.dev algorithm support list](https://passkeys.dev/docs/reference/credential-managers/alg-support/) and your own testing to decide which providers to add, and remember that this support changes over time. The YubiKey 5 Series entry is included but commented out, as it should only be enabled if `-8` is in `upgradeCredentialAlgorithmsIds`. Add the AAGUID of any provider with a trailing `// comment` naming it. |

The remaining variables you will probably not need to change:

| Variable | Description |
| -------- | ----------- |
| `coseAlgorithmNames` | Maps COSE algorithm identifiers to friendly names (such as `-7` to `ES256`) that are displayed on the page. Add an entry here if you introduce an algorithm that is not already included. |
| `aaguidLookupTable` | See below. |

The page also has a list of attestation formats (`attestationFormats`) and requests resident keys with user verification `preferred` when creating the refreshed passkey. It also uses the old passkey's transports to choose between platform and security-key (cross-platform) passkey creation. Review `doPasskeyRefresh()` if your requirements differ.

#### The aaguidLookupTable variable

`aaguidLookupTable` is a large JSON object that maps AAGUIDs (lower case) to the provider's name, for example:

```json
"bada5566-a7aa-401f-bd96-45619a55120d": { "name": "1Password" }
```

It is used by the page to:

- show a friendly provider description of the current passkey, and the new passkey, to the user (and for the "you should use your current passkey provider" hint)
- generate a nickname for the new passkey, from the AAGUID in the attestation response (for example `1Password-Sun, 20 Dec 2026 02:31:34 GMT`)

It was generated from the community-maintained [passkey-authenticator-aaguids](https://github.com/passkeydeveloper/passkey-authenticator-aaguids) repository (see the comment in the page - acknowledgement for the idea goes to [passkeynametool.identitystandards.ms](https://passkeynametool.identitystandards.ms/)). The `combined_aaguid.json` file in that repository includes icons, which are removed to keep the page small. To regenerate it:

```bash
curl -s "https://raw.githubusercontent.com/passkeydeveloper/passkey-authenticator-aaguids/main/combined_aaguid.json" | jq -c 'del(.[].icon_light) | del(.[].icon_dark)'
```

Then replace the JSON object on the right-hand side of `const aaguidLookupTable = ` in `custom_page1.html` with the output. You only need to do this if new providers you care about have appeared since it was last generated. A provider that is missing from the table still works (it's shown as `Unknown` and the nickname is `MyPasskey-<date>`), but it will not be refreshed unless it's in `upgradeableAAGUIDs`.

### 3. Create the `passkeyrefresh` branding theme

Create a new branding theme called `passkeyrefresh`, using the master template but replacing the workflow custom page 1 template with [`custom_page1.html`](pages/templates/workflow/custom_page1.html) from this repository. The process is the same as described for the `passkeyreg` theme in the [passkey registration workflow readme](../passkey_registration/readme.md#custom-branding-theme):

1. In the ISV admin console, go to **Configuration** -> **Branding**, and download the master theme template.
2. Unzip it, and replace the workflow custom page 1 template (`custom_page1.html`) with the version from this repository. The path used for this page in the `passkey_registration` readme is `workflow/pages/default/custom_page1.html`. Use the equivalent location in the template you downloaded.
3. Zip the template up again.
4. Create a new theme called `passkeyrefresh` and upload the zip file.

Don't update `OIDC_CLIENT_ID` yet, as the application doesn't exist. You will do this in step 5 below.

### 4. Build and upload passkeyhelpers.js

The page template loads the helper library from the tenant with:

```html
<script type="text/javascript" src="/template/v1.0/static/js/passkeyhelpers.js?themeId=@THEME_ID@"></script>
```

#### What passkeyhelpers_unminified.js is

[`scripts/passkeyhelpers_unminified.js`](scripts/passkeyhelpers_unminified.js) is a bundle of helper JavaScript functions used to work with WebAuthn data payloads in the browser. The page uses these helpers (for example `myencodingutil`, `CBOR` and `fidotools`) to base64url encode/decode WebAuthn data, CBOR-decode the credential public key and attestation object (to determine the algorithm and AAGUID), and to parse authenticator data.

On its own it is too large to upload as an ISV custom JavaScript file, because ISV limits these files to 300 KB (307,200 bytes), and the unminified source is about 339 KB.

#### minify.sh

[`scripts/minify.sh`](scripts/minify.sh) generates `passkeyhelpers.js` from `passkeyhelpers_unminified.js`. It runs [terser](https://github.com/terser/terser) (at a pinned version) with compression only and no name mangling, which strips comments and whitespace and applies safe code simplifications. The output is currently about 166 KB. It requires Node.js (`npx`). The script writes to a temporary file first, and fails without overwriting `passkeyhelpers.js` if the result is still larger than the 300 KB limit.

The repository already includes a generated `passkeyhelpers.js`, so you only need to run this if you modify `passkeyhelpers_unminified.js`:

```bash
cd isv_authn_flows/passkey_refresh/scripts
./minify.sh
```

#### Uploading passkeyhelpers.js

Use [`isv_api_demos/general/javascript_helper.sh`](../../isv_api_demos/general/javascript_helper.sh) to upload `passkeyhelpers.js`. The script registers the file as a custom static JavaScript template with the tenant, and (if a file with the same name is already registered) replaces it. Custom static templates are registered per tenant, not per branding theme, so there is no theme to specify. The `themeId` query parameter in the page's `<script>` tag (`@THEME_ID@`) is substituted by ISV when the page is rendered.

```bash
cd isv_authn_flows/passkey_refresh/scripts
../../../isv_api_demos/general/javascript_helper.sh passkeyhelpers.js
```

Run the same command again to refresh the file after you re-minify it. The script also supports `-o replace` and `-o delete` operations; run it with `--help` for details. It uses the same `.env` file as the other script.

### 5. Create the `passkeyrefresh` OIDC application

The page needs an OIDC application in order to obtain an access token for the logged-in user, so that it can use the passkey enrollment APIs. In the ISV admin console, go to **Applications** and add a new application, using the **OpenID Connect** template, with the name `passkeyrefresh`. Configure it as follows.

**General tab**

| Setting | Value |
| ------- | ----- |
| Name | `passkeyrefresh` |
| Enabled | Checked |
| Show on launchpad | Unchecked |
| Company Name | Something, anything really |
| Theme | `passkeyrefresh` |

**Sign-on tab**

| Setting | Value |
| ------- | ----- |
| Application URL | Your tenant URL, `https://<tenant>` |
| Grant types | Authorization code |
| Response types | `none` and `code` |
| Response mode | `query` |
| Public client | Checked |
| Redirect URIs | Your tenant URL, `https://<tenant>` |
| Proof Key for Code Exchange (PKCE) verification | Checked |
| Consent | Do not ask for consent |

**API access within the Sign-on settings**

- Turn on **Restrict API access**.
- Allow only the **Manage own second-factor authentication enrollment** permission.

This permission is what lets the token be used by the logged-in user to read their passkey registration, create a new one, and delete the old one - and nothing else.

Save the application. Make sure the users who will use the workflow are entitled to the application, if your tenant requires application entitlement. Typically you would select `All users are entitled to this application` on the **Entitlements** tab.

### 6. Update the client ID in custom_page1.html

After the application is created, copy its **client ID** from the **Sign-on** tab. Then, in the ISV admin console, edit the `passkeyrefresh` branding theme's pages, open the workflow `custom_page1.html` page, and update the value of `OIDC_CLIENT_ID`:

```javascript
// Your OIDC client id
const OIDC_CLIENT_ID = "<your client id>";
```

Save the changes to the theme's page. If you maintain a copy of the page under source control, update it there too, and apply the same change to the page in the theme if you re-upload the theme zip.

While you are in this file, review `upgradeCredentialAlgorithmsIds`, `toBeUpgradedAlgorithmIds` and `upgradeableAAGUIDs` as described [above](#variables-that-you-should-evaluate-and-possibly-change).

### 7. Import and publish the workflow

1. In the ISV admin console, go to **Flow designer** and import [`workflow/passkeyrefresh.json`](workflow/passkeyrefresh.json). The workflow's reference (the name used in its launch URL) is `passkeyrefresh`.
2. Themes for page tasks are not exported in workflows. Edit the `RefreshPage` page task and set the page theme to `passkeyrefresh`. The task uses the `custom_page1` template.
3. Save, and then **publish** the workflow. It must be published before it can be accessed from a browser.

After publishing, the workflow can be launched from the browser using:

```
https://<tenant>/flows/passkeyrefresh
```

The launch link is also available on the **General** tab of the flow designer. As used by the access policy example in the [passkey registration readme](../passkey_registration/readme.md#create-an-access-policy-to-trigger-the-workflow), a `/flows/?reference=passkeyrefresh&themeId=<your_theme_id>` URL form can also be used.

### Integrating the workflow into authentication flows

Manually browsing to the workflow URL is useful for testing, but real users need to be sent to the workflow as part of normal interaction with your site. The workflow redirects to the `Target` context value when present (or `/usc` otherwise), which means it can be dropped in as an additional step after login, and the user then returns to where they were going. The same integration techniques described in the [passkey registration workflow readme](../passkey_registration/readme.md#options-for-launching-the-workflow) apply here:

| Integration technique | Comments |
| --------------------- | -------- |
| Access policy | The recommended technique for post-authentication integration. Attach an access policy to the user portal home page access and/or to application single sign-on configuration, with a rule that uses the `Redirect to get additional context` action to redirect to `/flows/passkeyrefresh`. Because the user is redirected after authenticating, the session already identifies the passkey they used (`ff_fido2_id`). |
| Redirect from the login page | Customize the login page to redirect to the workflow after login. Simple to implement, but can be bypassed. Suitable for an optional refresh. |

## Testing

These tests show a complete refresh of a passkey from `ES256` to a stronger algorithm. You need a passkey provider whose AAGUID is in `upgradeableAAGUIDs` and which supports at least one of the `upgradeCredentialAlgorithmsIds` (by default the 1Password or Dashlane browser extension, or the FIDONT virtual authenticator). The algorithm friendly names used below are those in `coseAlgorithmNames` in `custom_page1.html`.

Because a passkey's algorithm is chosen when it is created, to test a refresh you need to start with a weak passkey. The tests therefore temporarily restrict the tenant to the original default algorithms.

1. **Restrict the tenant to the original algorithms.** Edit `DESIRED_ALGS` in `isv_api_demos/general/isv_fido_rp_update_pubkeycredparams.sh` to be `(-7 -257)` and run it, answering `y` when prompted. The tenant now accepts only `-7` (ES256) and `-257` (RS256).

2. **Create an initially weak passkey.** Log in to the tenant as a test user (for example with a password), and register a passkey using a passkey provider from the `upgradeableAAGUIDs` list. As the tenant only accepts `-7` (ES256) and `-257` (RS256), the provider will create the passkey using `-7` (ES256), the weak algorithm that is to be refreshed. Log out.

3. **Restore the recommended algorithms.** Edit `DESIRED_ALGS` back to `(-36 -35 -257 -8 -7)` (ES512, ES384, RS256, EdDSA, ES256) and run the script again, answering `y` when prompted. Passkeys can now be created using the stronger algorithms `-36` (ES512) and `-35` (ES384).

4. **Log in with the weak passkey.** Use the passkey created in step 2 at `-7` (ES256) to log in to the tenant. This makes the registration ID of the passkey available in the session credential (as `ff_fido2_id`), and this is how the workflow knows which passkey was used. You can inspect the credential after login by visiting `https://<tenant>/ivcreds` and looking for the `ff_fido2_id` attribute.

5. **Visit the workflow.** In the same browser session, go to:

   ```
   https://<tenant>/flows/passkeyrefresh
   ```

   After a brief "Checking your passkey" message, you should see the **Passkey Refresh** page showing the current passkey details, with an `ES256` algorithm tile (yellow), a hint to use your current passkey provider, and **Refresh passkey** and **Skip for now** buttons.

6. **Perform the upgrade.** Press **Refresh passkey** and follow the prompts from your passkey provider to create a new passkey. You should see a success page showing the old passkey (deleted on the server), and the new passkey with an algorithm of `ES512` (`-36`) or `ES384` (`-35`) (green tile), depending on what your provider supports. Press **Continue**.

7. **Log out, and log in again with the upgraded passkey.** This step is required so that the session credential gets a new `ff_fido2_id` attribute, populated for the new passkey. Until you do this, the session still refers to the old, now deleted, passkey.

8. **Re-visit the workflow URL**, `https://<tenant>/flows/passkeyrefresh`. You should see the message **Your passkey is ok**, with the new passkey and its algorithm displayed. The page continues automatically after a 5 second countdown (or sooner if you press **Continue**), as no upgrade is needed.

### Other tests

- **Passkey provider that is not in the `upgradeableAAGUIDs` list.** Register a passkey using a provider whose AAGUID is not in the list (for example a platform authenticator, such as Touch ID or Windows Hello, or a hardware security key), log in with it, and visit the workflow URL. The refresh should be skipped: you should see only a brief "Skipping passkey refresh" message and be redirected to the target (the user portal, `/usc`) without being asked to do anything.
- **Unauthenticated, or authenticated without a passkey.** Visit the workflow URL without being logged in, and also after logging in with just a password (or other non-passkey method). The workflow detects there's no `ff_fido2_id` in the session, skips the page entirely, and redirects.

If something doesn't behave as you expect, open the browser developer tools console while the page is loading. The page logs its decisions (for example `AAGUID not in upgrade list: ...`), the registration it retrieved, and the options sent to `navigator.credentials.create()`. If any unexpected error occurs while the page is checking the passkey, for example the OIDC client ID is wrong, the page skips the refresh and continues, rather than blocking the user - check the console for the error.
