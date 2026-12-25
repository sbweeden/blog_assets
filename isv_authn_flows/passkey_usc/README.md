# Passkey user self care (USC) workflow

## Overview / purpose

This IBM Security Verify (ISV) workflow presents a self-service page on which a logged-in user can see and manage their own passkeys. From the page, users can:

- view all of their registered passkeys (name, provider, provider icon, creation time, algorithm, enabled and synced state)
- add a new passkey
- test a passkey (a full WebAuthn assertion that is validated by ISV)
- enable or disable a passkey
- rename (modify) a passkey
- remove a passkey
- refresh a passkey that was created with a weak (or legacy) signature algorithm, replacing it with a new passkey that uses a stronger algorithm. The old passkey is deleted once the new one has been registered.

The page is a custom ISV workflow page that calls the ISV passkey enrollment APIs (`/v2.0/factors/fido2/...`) directly from the browser, using an access token obtained on behalf of the logged-in user.

### Relationship to the passkey_refresh workflow

The refresh of a weak passkey is the same approach as described in [`passkey_refresh`](../passkey_refresh/README.md), including the reasoning about why passkeys need to be refreshed (the algorithm is fixed when the passkey is created), the [passkeys.dev - Algorithm migration](https://passkeys.dev/docs/advanced/alg-migration/) guidance, and the dependency on the passkey provider supporting a stronger algorithm ([passkeys.dev - Credential manager algorithm support](https://passkeys.dev/docs/reference/credential-managers/alg-support/)). The difference is that in `passkey_refresh` the refresh is performed *automatically as a step after login*, for the passkey that was used to log in, whereas here the user chooses when to refresh, and which passkey, from a list of all their passkeys. This workflow therefore does not need to know which passkey was used to log in.

This workflow relies on the `passkeyhelpers.js` library from `passkey_refresh`, and on the tenant FIDO2 relying party being configured with the stronger algorithms. Both are covered in the configuration steps below.

### How it works

The workflow (`workflow/passkeyusc.json`) is simple:

1. `discoverLoginProperties` determines whether the user is authenticated (`idsuser.uid` is present) and works out their username, and the URL of the ISV login page (with the current theme ID, and `workflowLaunched=true`).
2. `IsAuthenticated` checks the result. If the user is **not** authenticated, `RedirectForLogin` redirects the browser to the login page, and once the user has logged in the workflow checks again ("Check logged in again").
3. If the user is authenticated, `USCPage` presents the page template `custom_page1.html`. The workflow supplies the username as `@context.username@`, and the page displays it in the welcome message.
4. The page then does all of its work in the browser, using the helper code in `passkeyusc.js`:
   - It obtains an access token (OIDC authorization code flow with PKCE and `prompt=none`, using the session the user already has).
   - It retrieves the user's FIDO2 registrations (`GET /v2.0/factors/fido2/registrations`), keeps those for the tenant's relying party ID, and decodes each credential public key to determine its algorithm.
   - It renders the registrations in a sortable table with a per-passkey **Operations** menu (`Test`, `Enable`/`Disable`, `Modify`, `Remove`) and a **Refresh** column.
   - **Add a passkey** requests attestation options from ISV, calls `navigator.credentials.create()`, and registers the new passkey with ISV. A nickname is generated from the provider name and the date.
   - **Refresh** is offered for a passkey only if its algorithm is in `toBeUpgradedAlgorithmIds` **and** its AAGUID is in `upgradeableAAGUIDs` (otherwise the column shows `N/A`). Pressing it asks the user to use their current passkey provider, then creates a new passkey with the offered algorithms restricted to `upgradeCredentialAlgorithmsIds`, registers it, deletes the old registration, shows a summary of old and new passkeys, and signals the updated list of accepted credentials to the passkey provider where the browser supports `signalAllAcceptedCredentials`.

The workflow has no end-of-flow redirect: the page is a destination in its own right, and the user simply leaves it when done.

### Directory contents

| Path | Description |
| ---- | ----------- |
| `workflow/passkeyusc.json` | The ISV workflow, for import into the Flow Designer. |
| `pages/templates/workflow/custom_page1.html` | The page template used by the workflow's `USCPage` task. It contains the page markup and styles. |
| `scripts/passkeyusc.js` | The JavaScript used by the page: configuration variables, API calls and page logic. This is uploaded to ISV. See also [`scripts/README.md`](scripts/README.md). |
| `passkeyhelpers.js` | A copy of the minified helper library from `passkey_refresh` (identical to [`../passkey_refresh/scripts/passkeyhelpers.js`](../passkey_refresh/scripts/passkeyhelpers.js)). This is what gets uploaded to ISV. |

## Configuration

Suggested order of configuration:

1. Update the tenant's accepted algorithms (if required)
2. Create the `passkeyusc` branding theme
3. Upload `passkeyhelpers.js`
4. Create the `passkeyusc` OIDC application
5. Update the client ID in `passkeyusc.js`, and upload it
6. Import and publish the workflow

### Prerequisites

- An ISV tenant with passkey (FIDO2) authentication enabled for end users, so users can log in with a passkey.
- Administrator API client credentials for the command-line scripts used below. Both scripts read `API_CLIENT_ID`, `API_CLIENT_SECRET` and `ISV_TENANT` (hostname only, no `https://`) from a `.env` file in the same directory as the script (`isv_api_demos/general`). See `isv_api_demos/general/.env.example`. Do not commit your `.env` file. The entitlements required are:
  - `manageMFAMethods` for `isv_fido_rp_update_pubkeycredparams.sh`
  - `manageTemplates` for `javascript_helper.sh`
- `bash`, `curl` and `jq` for the scripts above.

### 1. Configure the algorithms accepted by your tenant

For a passkey to be created (or refreshed) with a stronger algorithm, the tenant's FIDO2 relying party definition must offer that algorithm in its `pubKeyCredParams` list. By default most tenants are configured with `-7, -257` (ES256, RS256). If the relying party does not offer a stronger algorithm, a refreshed passkey would end up with the same weak algorithm.

This is the same step as in the `passkey_refresh` workflow. Follow [step 1 of the passkey_refresh readme](../passkey_refresh/README.md#1-configure-the-algorithms-accepted-by-your-tenant), which uses [`isv_api_demos/general/isv_fido_rp_update_pubkeycredparams.sh`](../../isv_api_demos/general/isv_fido_rp_update_pubkeycredparams.sh):

```bash
cd isv_api_demos/general
cp .env.example .env     # then edit .env to set API_CLIENT_ID, API_CLIENT_SECRET and ISV_TENANT
./isv_fido_rp_update_pubkeycredparams.sh
```

The default `DESIRED_ALGS=(-36 -35 -257 -8 -7)` (ES512, ES384, RS256, EdDSA, ES256) is suitable here. Keeping `-7` and `-257` in the list means users, and passkey providers that don't support the stronger algorithms, can still add passkeys with the **Add a passkey** button.

### 2. Review passkeyusc.js

[`scripts/passkeyusc.js`](scripts/passkeyusc.js) has a few JavaScript variables near the top that control its behavior. (In the `passkey_refresh` workflow these are in `custom_page1.html`; in this workflow they are in `passkeyusc.js`.)

#### Variable that you must change

| Variable | Description |
| -------- | ----------- |
| `OIDC_CLIENT_ID` | The client ID of the `passkeyusc` OIDC application you create below. The page uses this application to obtain an access token (authorization code flow with PKCE, `prompt=none`) which it uses to call the ISV passkey enrollment APIs on behalf of the logged-in user. The value in the repository is only an example, and **will not work on your tenant**. You have to update it once your OIDC application exists. |

#### Variables that you should evaluate and possibly change

These variables only affect whether a passkey can be refreshed, and what algorithms the refreshed passkey may have. They don't affect adding, testing, enabling, modifying or removing a passkey.

| Variable | Default | Description |
| -------- | ------- | ----------- |
| `upgradeCredentialAlgorithmsIds` | `-36, -35, -7` | The algorithms the refreshed passkey may be created with, as COSE algorithm identifiers (ES512, ES384 and ES256). When refreshing, the page filters the `pubKeyCredParams` offered by your relying party down to just these before calling `navigator.credentials.create()`. This means these algorithms must be enabled on the relying party (see step 1). Note that `-7` is in the default list, so a provider that only supports ES256 can create a "refreshed" passkey that is still ES256 and still eligible for refresh. Remove `-7` if you don't want that. The commented-out ML-DSA identifiers (`-57, -56, -50, -49, -48`) show where you might add post-quantum algorithms in future, once ISV and the passkey providers you care about support them. `-8` (EdDSA) really shouldn't be in this list, but adding it allows testing with a YubiKey. |
| `toBeUpgradedAlgorithmIds` | `-7` | Algorithms that are considered sub-par, and for which a **Refresh** button is offered if possible (ES256). Add other algorithms (for example `-257`) if your policy considers them to need refreshing. A refreshed passkey should end up with an algorithm that is not in this list, otherwise it will still be eligible for refresh. |
| `upgradeableAAGUIDs` | FIDONT virtual authenticator, Dashlane, 1Password, Apple Passwords | An allow list of the AAGUIDs (authenticator identifiers, lower-case, matching the keys of `aaguidLookupTable`; the page converts the registration's AAGUID with `.toLowerCase()` before comparing, so entries you add must be lower-case) of passkey providers that are known to support creating passkeys with one of the `upgradeCredentialAlgorithmsIds`. A passkey from a provider that is **not** in this list shows `N/A` in the **Refresh** column, to avoid a poor user experience in which the user refreshes a passkey but their provider can only create another weak one. Use the [passkeys.dev algorithm support list](https://passkeys.dev/docs/reference/credential-managers/alg-support/) and your own testing to decide which providers to add, and remember that this support changes over time. The Apple Passwords entry is marked "for testing" in the file; review whether you want to keep it. The YubiKey 5 Series entry is included but commented out, as it should only be enabled if `-8` is in `upgradeCredentialAlgorithmsIds`. Add the AAGUID of any provider with a trailing `// comment` naming it. |

The remaining variables you will probably not need to change:

| Variable | Description |
| -------- | ----------- |
| `coseAlgorithmNames` | Maps COSE algorithm identifiers to friendly names (such as `-7` to `ES256`) that are displayed on the page. Add an entry here if you introduce an algorithm that is not already included. |
| `aaguidLookupTable` | See below. |

The page also has a list of attestation formats and requests resident keys with user verification `preferred` when creating a passkey. When refreshing, it also uses the old passkey's transports to choose between platform and security-key (cross-platform) passkey creation. Review `createPasskeyRegistration()` if your requirements differ.

#### The aaguidLookupTable variable

`aaguidLookupTable` is the same lookup table as is used by the `passkey_refresh` workflow, mapping AAGUIDs (lower case) to the provider's name. It is used to show a friendly provider description, and to generate nicknames for new passkeys (for example `1Password-Sun, 20 Dec 2026 02:31:34 GMT`). See [the passkey_refresh readme](../passkey_refresh/README.md#the-aaguidlookuptable-variable) for how it was generated. To regenerate it:

```bash
curl -s "https://raw.githubusercontent.com/passkeydeveloper/passkey-authenticator-aaguids/main/combined_aaguid.json" | jq -c 'del(.[].icon_light) | del(.[].icon_dark)'
```

Then replace the JSON object on the right-hand side of `const aaguidLookupTable = ` in `passkeyusc.js` with the output, and upload the file again (see step 5). A provider that is missing from the table still works (it's shown as `Unknown` and the nickname is `MyPasskey-<date>`), but it will not be refreshable unless it's in `upgradeableAAGUIDs`.

### 3. Create the `passkeyusc` branding theme

Create a new branding theme called `passkeyusc`, using the master template but replacing the workflow custom page 1 template with [`custom_page1.html`](pages/templates/workflow/custom_page1.html) from this repository:

1. In the ISV admin console, go to **Configuration** -> **Branding**, and download the master theme template.
2. Unzip it, and replace the workflow custom page 1 template (`custom_page1.html`) with the version from this repository. The page is typically found at `workflow/pages/default/custom_page1.html`. Use the equivalent location in the template you downloaded.
3. Zip the template up again.
4. Create a new theme called `passkeyusc` and upload the zip file.

Unlike the `passkey_refresh` workflow, there is nothing to change in `custom_page1.html` itself: the OIDC client ID and the other variables are in `passkeyusc.js`.

### 4. Upload passkeyhelpers.js

The page template loads the helper library from the tenant with:

```html
<script type="text/javascript" src="/template/v1.0/static/js/passkeyhelpers.js?themeId=@THEME_ID@"></script>
```

This is the same library as used by `passkey_refresh`. It contains helper functions (`myencodingutil`, `CBOR` and `fidotools`) to base64url encode/decode WebAuthn data, CBOR-decode credential public keys and attestation objects (to determine the algorithm and AAGUID), and parse authenticator data. See [step 4 of the passkey_refresh readme](../passkey_refresh/README.md#4-build-and-upload-passkeyhelpersjs) for more detail, including how it is minified to fit within the ISV 300 KB custom JavaScript file limit.

If you already uploaded it for `passkey_refresh`, you don't need to do so again. Otherwise upload it with [`isv_api_demos/general/javascript_helper.sh`](../../isv_api_demos/general/javascript_helper.sh). Custom static templates are registered per tenant, not per branding theme, so there is no theme to specify:

```bash
cd isv_authn_flows/passkey_usc
../../isv_api_demos/general/javascript_helper.sh passkeyhelpers.js
```

### 5. Create the `passkeyusc` OIDC application

The page needs an OIDC application in order to obtain an access token for the logged-in user, so that it can use the passkey enrollment APIs. In the ISV admin console, go to **Applications** and add a new application, using the **OpenID Connect** template, with the name `passkeyusc`. Configure it as follows.

**General tab**

| Setting | Value |
| ------- | ----- |
| Name | `passkeyusc` |
| Enabled | Checked |
| Show on launchpad | Unchecked |
| Company Name | Something, anything really |
| Theme | `passkeyusc` |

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

This permission is what lets the token be used by the logged-in user to list their passkey registrations, create new ones, test, update (enable, disable, rename) and delete them - and nothing else.

Save the application. Make sure the users who will use the workflow are entitled to the application, if your tenant requires application entitlement. Typically you would select `All users are entitled to this application` on the **Entitlements** tab.

### 6. Update the client ID in passkeyusc.js, and upload it

Copy the application's **client ID** from the **Sign-on** tab, and update the value of `OIDC_CLIENT_ID` near the top of [`scripts/passkeyusc.js`](scripts/passkeyusc.js):

```javascript
// Your OIDC client id
const OIDC_CLIENT_ID = "<your client id>";
```

While you are in this file, review `upgradeCredentialAlgorithmsIds`, `toBeUpgradedAlgorithmIds` and `upgradeableAAGUIDs` as described [above](#variables-that-you-should-evaluate-and-possibly-change).

Then upload `passkeyusc.js` to the tenant. It is about 102 KB, so within the ISV 300 KB limit. The page loads it from `/template/v1.0/static/js/passkeyusc.js`:

```bash
cd isv_authn_flows/passkey_usc/scripts
../../../isv_api_demos/general/javascript_helper.sh passkeyusc.js
```

Run the same command again whenever you change the file. If a file with the same name is already registered, it is replaced. The script also supports `-o replace` and `-o delete` operations; run it with `--help` for details. It uses the same `.env` file as the other script.

### 7. Import and publish the workflow

1. In the ISV admin console, go to **Flow designer** and import [`workflow/passkeyusc.json`](workflow/passkeyusc.json). The workflow's reference (the name used in its launch URL) is `passkeyusc`.
2. Themes for page tasks are not reliably exported in workflows (the exported `themeId` in the repository belongs to another tenant). Edit the `USCPage` page task and set the page theme to `passkeyusc`. The task uses the `custom_page1` template.
3. Save, and then **publish** the workflow. It must be published before it can be accessed from a browser.

After publishing, the workflow can be launched from the browser using:

```
https://<tenant>/flows/passkeyusc
```

The launch link is also available on the **General** tab of the flow designer. A `/flows/?reference=passkeyusc&themeId=<your_theme_id>` URL form can also be used.

### Integrating the workflow into your site

Unlike the passkey refresh workflow, this workflow is not a step to be inserted into the authentication flow. It's a self-service page, which users should be able to navigate to when they want. Because the workflow redirects an unauthenticated user to the login page and then returns to the check, it is safe to link to directly. Options include:

| Integration technique | Comments |
| --------------------- | -------- |
| Link from your own site | Add a link to `https://<tenant>/flows/passkeyusc` in your application's account or security settings page. |
| Link from the user portal | Make the URL available to users, for example as a bookmark application or link on their launchpad, so they can find it from the ISV user portal. |

## Testing

These tests exercise each of the page's functions. You need a test user who can log in to the tenant, and (for the refresh test) a passkey provider whose AAGUID is in `upgradeableAAGUIDs` and which supports at least one of the `upgradeCredentialAlgorithmsIds` other than `-7` (by default the 1Password or Dashlane browser extension, or the FIDONT virtual authenticator). The algorithm friendly names used below are those in `coseAlgorithmNames` in `passkeyusc.js`.

1. **Visit the workflow while unauthenticated.** In a browser session that is not logged in, go to `https://<tenant>/flows/passkeyusc`. You should be redirected to the login page. Log in as the test user (for example with a password). After logging in, you should arrive at the page.

2. **Check the page loads.** After a brief spinner, you should see the **Your passkeys** page with a welcome message showing the test user's name, and either a table of registered passkeys or the message **You have no registered passkeys.**

3. **Add a passkey.** Press **Add a passkey** and follow the prompts from your passkey provider. The new passkey should appear in the table, with a generated name (for example `1Password-Sun, 20 Dec 2026 02:31:34 GMT`), the provider name and icon, its creation time, its algorithm tile, `Enabled` of `Y`, and the **Synced** value indicating whether the provider syncs passkeys. Repeat with a second provider if you can.

4. **Test a passkey.** Open the **Operations** menu (the three-dot button) on the passkey and choose **Test**. Authenticate with your passkey provider. You should see a **Successful authentication** message on the row.

5. **Disable and enable a passkey.** Choose **Disable** from the **Operations** menu. **Enabled** should change to `N`. Log out, and confirm you can no longer log in with that passkey (log back in with another method). Return to the page and choose **Enable** to restore it.

6. **Modify a passkey.** Choose **Modify**, change the name, and press **Save**. The new name should be shown in the table.

7. **Remove a passkey.** Choose **Remove**, and press **Delete** to confirm. The passkey should disappear from the table. If it was your only passkey, you should see **You have no registered passkeys.**

8. **Refresh a weak passkey.** Because a passkey's algorithm is chosen when it is created, to test a refresh you need to start with a weak passkey. Follow steps 1 to 3 of the [passkey_refresh testing](../passkey_refresh/README.md#testing) to temporarily restrict the tenant to the original `(-7 -257)` algorithms using `isv_fido_rp_update_pubkeycredparams.sh`, add a passkey using a provider from the `upgradeableAAGUIDs` list (it should show an `ES256` algorithm tile, yellow), and then restore the recommended algorithms `(-36 -35 -257 -8 -7)`. Reload the page. The **Refresh** column of the `ES256` passkey should have a **Refresh** button. Press it, and you should be prompted to use your current passkey provider. Press **Continue** and follow the prompts to create a new passkey. You should see a **Success** dialog showing the old passkey (deleted on the server), and the new passkey with an algorithm of `ES512` (`-36`) or `ES384` (`-35`) (green tile), depending on what your provider supports. When you close the dialog, the table should show only the new passkey.

### Other tests

- **Passkey provider that is not in the `upgradeableAAGUIDs` list.** Add a passkey using a provider whose AAGUID is not in the list (for example a platform authenticator, such as Touch ID or Windows Hello, or a hardware security key). The **Refresh** column should show `N/A`, even if the algorithm is `ES256`.
- **Passkey that does not need a refresh.** A passkey with an algorithm that is not in `toBeUpgradedAlgorithmIds` (such as `ES512`) should also show `N/A`.
- **Sorting.** Select the **Name**, **Created** and **Algorithm** column headings, and confirm that the table sorts, and that the sort direction toggles.

If something doesn't behave as you expect, open the browser developer tools console while the page is loading. The page logs the API calls it makes, the registrations it retrieved, and the options sent to `navigator.credentials.create()` and `navigator.credentials.get()`. If an error occurs while the page is loading the passkeys, for example the `OIDC_CLIENT_ID` in `passkeyusc.js` is wrong or `passkeyusc.js` has not been uploaded after you updated it, the table is not populated, and the error is only written to the console. Errors from operations the user performs (add, test, enable, modify, remove) are shown in a message on the page.
