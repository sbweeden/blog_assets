// Your OIDC client id
const OIDC_CLIENT_ID = "TO_BE_FILLED_IN";

// couple of global vars for WebAuthn feature discovery - call performWebAuthnFeatureDiscovery (promise-based) to populate
let isUVPAA = false;
let isAutofillAvailable = false;
let signalAllAcceptedCredentialsAvailable = false;

// context from the backend
var username = htmlDecode(document.getElementById('username_page_tag').textContent.trim());
var fidoRegistrations = []; // populated by APIs
var rpUuid = null;
var accessToken = null;

// algorithms that ISV supports that we allow upgrading to
// -8 really shouldn't be in this list but if included it allows testing with a yubikey
const upgradeCredentialAlgorithmsIds = [
    /* -57, -56, -50, -49, -48, */ -36, -35, -7
];

// algorithms in this list are considered sub-par and should be updraded if possible
const toBeUpgradedAlgorithmIds = [
    -7
];

// whitelist of AAGUIDs of authenticators that are known to support something upgradable
const upgradeableAAGUIDs = [
//            "ee882879-721c-4913-9775-3dfcce97072a", // YubiKey 5 Series - only include if -8 in upgradeCredentialAlgorithmsIds
    "deadbeef-0000-0000-0000-deadbeef0000", // FIDONT virtual authenticator
    "531126d6-e717-415c-9320-3d9aa6981239", // Dashlane
    "bada5566-a7aa-401f-bd96-45619a55120d", // 1Password
    "fbfc3007-154e-4ecc-8c0b-6e020557d7bd" // Apple passwords for testing
];

// mapping to human-friendly names of COSE algorithm IDs
const coseAlgorithmNames = {
    "-7": "ES256",
    "-8": "EdDSA",
    "-9": "ESP256",
    "-19": "Ed25519",
    "-35": "ES384",
    "-36": "ES512",
    "-37": "PS256",
    "-38": "PS384",
    "-39": "PS512",
    "-47": "ES256K",
    "-48": "ML-DSA-44",
    "-49": "ML-DSA-65",
    "-50": "ML-DSA-87",
    "-51": "ESP384",
    "-52": "ESP512",
    "-53": "Ed448",
    "-54": "ML-DSA-44-ES256",
    "-55": "ML-DSA-65-ES256",
    "-56": "ML-DSA-65-ES384",
    "-57": "ML-DSA-87-ES384",
    "-58": "ML-DSA-44-Ed25519",
    "-257": "RS256",
    "-258": "RS384",
    "-259": "RS512",
    "-265": "ESB256",
    "-266": "ESB320",
    "-267": "ESB384",
    "-268": "ESB512",
    "-65535": "RS1"
};

// acknowledegement for this idea to: https://passkeynametool.identitystandards.ms/

    //
    // see github repo https://github.com/passkeydeveloper/passkey-authenticator-aaguids
    // this is combined_aaguid.json with all the icon stuff removed to keep it smaller.
    // to do this:
    // curl "https://raw.githubusercontent.com/passkeydeveloper/passkey-authenticator-aaguids/main/combined_aaguid.json" | jq -c 'del(.[].icon_light) | del(.[].icon_dark)'
    //
    const aaguidLookupTable = {"0b4f3699-4016-4fa5-8e32-9948e0dce59c":{"name":"SafeNet IDPrime CL FIDO2.1 - Desfire EV3C Enterprise Extended"},"fcb1bcb4-f370-078c-6993-bc24d0ae3fbe":{"name":"Ledger Nano X FIDO2 Authenticator"},"6e8d1eae-8d40-4c25-bcf8-4633959afc71":{"name":"Veridium iOS SDK"},"e8b7f4a2-c3d5-e6f7-890a-b1c2d3e4f567":{"name":"Sherlocked"},"51787637-8ab8-460c-9302-de0b853d4ffb":{"name":"SpearID FIDO2 Standard"},"9eb7eabc-9db5-49a1-b6c3-555a802093f4":{"name":"YubiKey 5 Series with NFC KVZR57"},"4d41190c-7beb-4a84-8018-adf265a6352d":{"name":"Thales IDPrime FIDO Bio"},"2772ce93-eb4b-4090-8b73-330f48477d73":{"name":"Security Key NFC by Yubico - Enterprise Edition Preview"},"6dae43be-af9c-417b-8b9f-1b611168ec60":{"name":"Dapple Authenticator from Dapple Security Inc."},"5626bed4-e756-430b-a7ff-ca78c8b12738":{"name":"VALMIDO PRO FIDO"},"260e3021-482d-442d-838c-7edfbe153b7e":{"name":"Feitian ePass FIDO2-NFC Plus Authenticator"},"95e4d58c-056e-4a65-866d-f5a69659e880":{"name":"TruU Windows Authenticator"},"90636e1f-ef82-43bf-bdcf-5255f139d12f":{"name":"YubiKey Bio Series - Multi-protocol Edition"},"9c835346-796b-4c27-8898-d6032f515cc5":{"name":"Cryptnox FIDO2"},"c3f47802-de73-4dfc-ba22-671fe3304f90":{"name":"eToken Fusion NFC PIV Enterprise"},"0d9b2e56-566b-c393-2940-f821b7f15d6d":{"name":"Excelsecu eSecu FIDO2 Pro Security Key"},"2bff89f2-323a-48fc-b7c8-9ff7fe87c07e":{"name":"Feitian BioPass FIDO2 Pro (Enterprise Profile)"},"c5ef55ff-ad9a-4b9f-b580-adebafe026d0":{"name":"YubiKey 5 Series with Lightning"},"2194b428-9397-4046-8f39-007a1605a482":{"name":"IDPrime 931 Fido"},"39a5647e-1853-446c-a1f6-a79bae9f5bc7":{"name":"IDmelon"},"664d9f67-84a2-412a-9ff7-b4f7d8ee6d05":{"name":"OpenSK authenticator"},"3789da91-f943-46bc-95c3-50ea2012f03a":{"name":"NEOWAVE Winkeo FIDO2"},"fa2b99dc-9e39-4257-8f92-4a30d23c4118":{"name":"YubiKey 5 Series with NFC"},"341e4da9-3c2e-8103-5a9f-aad887135200":{"name":"Ledger Nano S FIDO2 Authenticator"},"69700f79-d1fb-472e-bd9b-a3a3b9a9eda0":{"name":"OFFPAD+"},"8da0e4dc-164b-454e-972e-88f362b23d59":{"name":"CardOS FIDO2 Token"},"89b19028-256b-4025-8872-255358d950e4":{"name":"Sentry Enterprises CTAP2 Authenticator"},"4e768f2c-5fab-48b3-b300-220eb487752b":{"name":"Hideez Key 4 FIDO2 SDK"},"47ab2fb4-66ac-4184-9ae1-86be814012d5":{"name":"Security Key NFC by Yubico - Enterprise Edition"},"931327dd-c89b-406c-a81e-ed7058ef36c6":{"name":"Swissbit iShield Key FIDO2"},"f8d5c4e9-e539-4c06-8662-ec2a4155a555":{"name":"StarSign Key Fob"},"b7d3f68e-88a6-471e-9ecf-2df26d041ede":{"name":"Security Key NFC by Yubico"},"8d1b1fcb-3c76-49a9-9129-5515b346aa02":{"name":"IDEMIA ID-ONE Card"},"30b5035e-d297-4ff7-020b-addc96ba6a98":{"name":"OneSpan DIGIPASS FX7"},"454e5346-4944-4ffd-6c93-8e9267193e9a":{"name":"Ensurity ThinC"},"e1a96183-5016-4f24-b55b-e3ae23614cc6":{"name":"ATKey.Pro CTAP2.0"},"9ff4cc65-6154-4fff-ba09-9e2af7882ad2":{"name":"Security Key NFC by Yubico - Enterprise Edition (Enterprise Profile)"},"4599062e-6926-4fe7-9566-9e8fb1aedaa0":{"name":"YubiKey 5 Series (Enterprise Profile)"},"9d3df6ba-282f-11ed-a261-0242ac120002":{"name":"Arculus FIDO2/U2F Key Card"},"fbefdf68-fe86-0106-213e-4d5fa24cbe2e":{"name":"Excelsecu eSecu FIDO2 NFC Security Key"},"62e54e98-c209-4df3-b692-de71bb6a8528":{"name":"YubiKey 5 FIPS Series with NFC Preview"},"ab32f0c6-2239-afbb-c470-d2ef4e254db7":{"name":"TOKEN2 FIDO2 Security Key"},"ce6bf97f-9f69-4ba7-9032-97adc6ca5cf1":{"name":"YubiKey 5 FIPS Series with NFC (RC Preview)"},"ad08c78a-4e41-49b9-86a2-ac15b06899e2":{"name":"YubiKey Bio Series - FIDO Edition (Enterprise Profile)"},"930b0c03-ef46-4ac4-935c-538dccd1fcdb":{"name":"Chipwon Clife Key"},"7787a482-13e8-4784-8a06-c7ed49a7aaf4":{"name":"Swissbit iShield Key 2"},"72c6b72d-8512-4c66-8359-9d3d10d9222f":{"name":"Security Key NFC by Yubico - Enterprise Edition (Enterprise Profile)"},"fdb141b2-5d84-443e-8a35-4698c205a502":{"name":"KeePassXC"},"99ed6c29-4573-4847-816d-78ad8f1c75ef":{"name":"Keyek FIDO2 Authenticator"},"973446ca-e21c-9a9b-99f5-9b985a67af0f":{"name":"ACS FIDO Authenticator Card"},"238ab2f5-b57f-4917-b3c6-3d3c6c0c350f":{"name":"FEITIAN FT-JCOS BioCard"},"74820b05-a6c9-40f9-8fb0-9f86aca93998":{"name":"SafeNet eToken Fusion"},"eb47c8d0-bd15-4227-b469-8ff90d433045":{"name":"PassHulk"},"1105e4ed-af1d-02ff-ffff-ffffffffffff":{"name":"Egomet FIDO2 Authenticator for Android"},"08987058-cadc-4b81-b6e1-30de50dcbe96":{"name":"Windows Hello"},"a4e9fc6d-4cbe-4758-b8ba-37598bb5bbaa":{"name":"Security Key NFC by Yubico"},"8caf7e7b-6c8b-46a9-b36b-5d04740d7463":{"name":"cryptovision ePasslet Suite FIDO Authenticator"},"0acf3011-bc60-f375-fb53-6f05f43154e0":{"name":"Nymi FIDO2 Authenticator"},"d91c5288-0ef0-49b7-b8ae-21ca0aa6b3f3":{"name":"KEY-ID FIDO2 Authenticator"},"8eec9bf9-486c-46da-9a67-1fbb4f66b9ed":{"name":"HID Crescendo 4000 FIPS"},"4c50ff10-1057-4fc6-b8ed-43a529530c3c":{"name":"ImproveID Authenticator"},"c611b55c-77b2-4527-8082-590e931b2f08":{"name":"GoTrust Idem Key "},"8159a550-8be4-45f7-af80-2e5944f9cb6d":{"name":"GoTrust Idem Key mini"},"ee041bce-25e5-4cdb-8f86-897fd6418464":{"name":"Feitian ePass FIDO2-NFC Authenticator"},"2588ae83-5a3b-4536-b8de-5e540200d191":{"name":"Dapple Authenticator from Dapple Security Inc."},"4b89f401-464e-4745-a520-486ddfc5d80e":{"name":"IIST FIDO2 Authenticator"},"2cd2f727-f6ca-44da-8f48-5c2e5da000a2":{"name":"Nitrokey 3 AM"},"10c70715-2a9a-4de1-b0aa-3cff6d496d39":{"name":"eToken Fusion NFC FIPS"},"efb96b10-a9ee-4b6c-a4a9-d32125ccd4a4":{"name":"Safenet eToken FIDO"},"24083bcb-3034-4867-99de-a3b52e1d426a":{"name":"Enterprise Security Key Series with NFC (Consumer Profile)"},"4b3f8944-d4f2-4d21-bb19-764a986ec160":{"name":"KeyXentic FIDO2 Secp256R1 FIDO2 CTAP2 Authenticator"},"d2717a32-9851-48a8-9961-b264c97a411a":{"name":"Fenko Vault"},"4c0cf95d-2f40-43b5-ba42-4c83a11c04ba":{"name":"Feitian BioPass FIDO2 Pro Authenticator"},"5343502d-5343-5343-6172-644649444f32":{"name":"ESS Smart Card Inc. Authenticator"},"69e7c36f-f2f6-9e0d-07a6-bcc243262e6b":{"name":"OneKey FIDO2 Authenticator"},"524de2de-982f-49b4-a769-2b5e3b73ad79":{"name":"YubiKey 5 Series (Enterprise Profile)"},"09591fc6-9811-48f7-8f57-b9f23df6413f":{"name":"Pone Biometrics OFFPAD Authenticator"},"912435d9-4a88-42f3-972d-1244b0d51420":{"name":"SI0X FIDO CL WRIST v1.0"},"7e3f3d30-3557-4442-bdae-139312178b39":{"name":"RSA DS100"},"73bb0cd4-e502-49b8-9c6f-b59445bf720b":{"name":"YubiKey 5 FIPS Series"},"39589099-9a75-49fc-afaa-801ca211c62a":{"name":"Feitian ePass FIDO-NFC (Enterprise Profile) (CTAP2.1, CTAP2.0, U2F)"},"dc5e949d-f939-43b3-9877-a85c7186b753":{"name":"YubiKey Bio Multi-protocol Edition (Enterprise Profile)"},"149a2021-8ef6-4133-96b8-81f8d5b7f1f5":{"name":"Security Key by Yubico with NFC"},"5df66f62-5b47-43d3-aa1d-a6e31c8dbeb5":{"name":"Securitag Assembly Group FIDO Authenticator NFC"},"9a272558-5cfa-4424-be37-65509677b77d":{"name":"SECORA ID Key S USB by Infineon Consumer Edition"},"09619fbf-d75e-4a62-be1d-fe4d240864ae":{"name":"VeriMark(TM) Guard 2.1 Fingerprint Security Key"},"55fd881f-40ba-4eaf-8435-42c5fed08b76":{"name":"SECORA ID V2 by Infineon Consumer Edition"},"50cbf15a-238c-4457-8f16-812c43bf3c49":{"name":"Ensurity AUTH TouchPro"},"ee7fa1e0-9539-432f-bd43-9c2fc6d4f311":{"name":"VeriMark NFC+ USB-C Security Key"},"b90e7dc1-316e-4fee-a25a-56a666a670fe":{"name":"YubiKey 5 Series with Lightning (Enterprise Profile)"},"6d4aa745-dad5-40c4-b9b4-6a252fcee70f":{"name":"GoTrust Cyber Key"},"9152406a-de8e-46dd-8685-3875c067e486":{"name":"SafeNet eToken Fusion NFC 930C FIDO2.1"},"175cd298-83d2-4a26-b637-313c07a6434e":{"name":"Chunghwa Telecom FIDO2 Smart Card Authenticator"},"34744913-4f57-4e6e-a527-e9ec3c4b94e6":{"name":"YubiKey Bio Series - Multi-protocol Edition"},"5ea308b2-7ac7-48b9-ac09-7e2da9015f8c":{"name":"Veridium Android SDK"},"3b1adb99-0dfe-46fd-90b8-7f7614a4de2a":{"name":"GoTrust Idem Key"},"46544d5d-8f5d-4db4-89ac-ea8977073fff":{"name":"Foongtone FIDO Authenticator"},"0a357157-9b18-4c8a-920e-d156e972b2f8":{"name":"YubiKey 5 Series (Consumer Profile)"},"998f358b-2dd2-4cbe-a43a-e8107438dfb3":{"name":"OnlyKey Secp256R1 FIDO2 CTAP2 Authenticator"},"30b5035e-d297-4ff2-010b-addc96ba6a98":{"name":"OneSpan DIGIPASS FX2-A"},"817cdab8-0d51-4de1-a821-e25b88519cf3":{"name":"Swissbit iShield Key 2 FIPS"},"61250591-b2bc-4456-b719-0b17be90bb30":{"name":"eWBM eFPA FIDO2 Authenticator"},"8c39ee86-7f9a-4a95-9ba3-f6b097e5c2ee":{"name":"YubiKey Bio Series - FIDO Edition (Enterprise Profile)"},"f8a011f3-8c0a-4d15-8006-17111f9edc7d":{"name":"Security Key by Yubico"},"8976631b-d4a0-427f-5773-0ec71c9e0279":{"name":"Solo Tap Secp256R1 FIDO2 CTAP2 Authenticator"},"7dab85a5-d16d-4eaf-a7ef-4c1385b151c5":{"name":"YubiKey 5 Series with NFC (Consumer Profile) KVZR57-2"},"516d3969-5a57-5651-5958-4e7a49434167":{"name":"SmartDisplayer BobeePass FIDO2 Authenticator"},"8681a073-5f50-4d52-bce4-e21658d207b3":{"name":"RSA Authenticator 4 for iOS"},"30b5035e-d297-4ff7-030b-addc96ba6a98":{"name":"OneSpan DIGIPASS FX7-C"},"e41b42a3-60ac-4afb-8757-a98f2d7f6c9f":{"name":"Deepnet SafeKey/Classic (FP)"},"c89e6a38-6c00-5426-5aa5-c9cbf48f0382":{"name":"ACS FIDO Authenticator NFC"},"11544c3c-3693-40ba-9dbb-3b8d2b977988":{"name":"Thales PAY GFCX20.1 authenticator"},"eb7ef748-cbe0-4b40-b8f6-07bd2d592d35":{"name":"YubiKey 5 CCN Series with NFC (Consumer Profile)"},"a02167b9-ae71-4ac7-9a07-06432ebb6f1c":{"name":"YubiKey 5 Series with Lightning"},"82b0a720-127a-4788-b56d-d1d4b2d82eac":{"name":"ID-One Key"},"6169eb16-f87a-42d8-978d-e1ac0c3f319f":{"name":"IDEMIA Access FIDO Smart Card"},"efa165bc-fa36-4b4d-90e8-f8caeb88602c":{"name":"PalmFaith Scout FIDO2 Authenticator"},"2c0df832-92de-4be1-8412-88a8f074df4a":{"name":"Feitian FIDO Smart Card"},"59f85fe7-faa5-4c92-9f52-697b9d4d5473":{"name":"RSA Authenticator 4 for Android"},"22682ee5-4f0e-4c19-be3e-797d5770ebfe":{"name":"Precision InnaIT Key FIDO 2 Level 2 certified"},"0fbb74b5-f1ac-4f14-a0f1-ec39b5edfdae":{"name":"Thales PAY GFCX19 authenticator"},"79f3c8ba-9e35-484b-8f47-53a5a0f5c630":{"name":"YubiKey 5 FIPS Series with NFC (Enterprise Profile)"},"6e34341a-88c7-483d-b777-a425c355be93":{"name":"WebComm OETHenticator"},"7a53c643-9dec-4219-b3a4-f9d24aca4e12":{"name":"G+D StarKey FIDO2-NFC"},"19bca99b-7c09-44fe-a969-8cba45764542":{"name":"HID Crescendo Key V3 FIPS"},"def8ab1a-9f91-44f1-a103-088d8dc7d681":{"name":"IDEMIA SOLVO Fly 80 R3 FIDO Card e"},"9955a1cd-564c-d388-ad68-9878a27be9f1":{"name":"StarSign Chase FIDO Card"},"9dd8d593-2213-438a-97f8-d6b813d51c27":{"name":"YubiKey Bio Fido Edition (Consumer Profile)"},"970c8d9c-19d2-46af-aa32-3f448db49e35":{"name":"WinMagic FIDO Eazy - TPM"},"c5703116-972b-4851-a3e7-ae1259843399":{"name":"NEOWAVE Badgeo FIDO2"},"c80dbd9a-533f-4a17-b941-1a2f1c7cedff":{"name":"HID Crescendo C3000"},"0b8b05a4-ebd4-4b0b-8f5f-33d7b6e606ab":{"name":"HID Crescendo 4000"},"5b0e46ba-db02-44ac-b979-ca9b84f5e335":{"name":"YubiKey 5 FIPS Series with Lightning Preview"},"12755c32-8ad1-46eb-881c-e0b38d848b09":{"name":"Feitian ePass FIDO Authenticator (CTAP2.1, CTAP2.0, U2F)"},"2a55aee6-27cb-42c0-bc6e-04efe999e88a":{"name":"HID Crescendo 4000"},"820d89ed-d65a-409e-85cb-f73f0578f82a":{"name":"IDmelon Authenticator"},"019614a3-2703-7e35-a453-285fd06c5d24":{"name":"ATLKey Authenticator"},"1b9a550e-7c3d-4f21-8a6b-2d91e405c37f":{"name":"1B Pass"},"3124e301-f14e-4e38-876d-fbeeb090e7bf":{"name":"YubiKey 5 Series with Lightning Preview"},"b6ede29c-3772-412c-8a78-539c1f4c62d2":{"name":"Feitian BioPass FIDO2 Plus Authenticator"},"ed042a3a-4b22-4455-bb69-a267b652ae7e":{"name":"Security Key NFC by Yubico - Enterprise Edition"},"b2c1a50b-dad8-4dc7-ba4d-0ce9597904bc":{"name":"YubiKey 5 Series with NFC - Enhanced PIN (Enterprise Profile)"},"85203421-48f9-4355-9bc8-8a53846e5083":{"name":"YubiKey 5 FIPS Series with Lightning"},"f292cc91-22a8-a7fc-a224-fbf6db11c7c4":{"name":"IDEX CTAP2.1 Biometric PD71"},"fcc0118f-cd45-435b-8da1-9782b2da0715":{"name":"YubiKey 5 FIPS Series with NFC"},"d821a7d4-e97c-4cb6-bd82-4237731fd4be":{"name":"Hyper FIDO Bio Security Key"},"9876631b-d4a0-427f-5773-0ec71c9e0279":{"name":"Somu Secp256R1 FIDO2 CTAP2 Authenticator"},"522a3f91-5f5d-480d-be37-6cecfad5a27b":{"name":"Precision InnaIT Key FIDO 2 Level 2 certified"},"f56f58b3-d711-4afc-ba7d-6ac05f88cb19":{"name":"WinMagic FIDO Eazy - Phone"},"6ec5cff2-a0f9-4169-945b-f33b563f7b99":{"name":"YubiKey Bio Series - Multi-protocol Edition (Enterprise Profile)"},"882adaf5-3aa9-4708-8e7d-3957103775b4":{"name":"T-Shield TrustSec FIDO2 Bio and client PIN version"},"49a15c1c-3f63-3f51-23a7-b9e00096edd1":{"name":"IDEX CTAP2.1 Biometrics"},"f4c63eff-d26c-4248-801c-3736c7eaa93a":{"name":"FIDO KeyPass S3"},"d384db22-4d50-ebde-2eac-5765cf1e2a44":{"name":"Excelsecu eSecu FIDO2 Fingerprint Security Key"},"0db01cd6-5618-455b-bb46-1ec203d3213e":{"name":"GoldKey Security Token"},"b93fd961-f2e6-462f-b122-82002247de78":{"name":"Android Authenticator"},"aa79f476-ea00-417e-9628-1e8365123922":{"name":"HID Crescendo 4000 FIDO"},"1e906e14-77af-46bc-ae9f-fe6ef18257e4":{"name":"VeridiumID Passkey iOS SDK"},"2fc0579f-8113-47ea-b116-bb5a8db9202a":{"name":"YubiKey 5 Series with NFC"},"31c3f7ff-bf15-4327-83ec-9336abcbcd34":{"name":"WinMagic FIDO Eazy - Software"},"cb4f796c-a20a-af9e-d639-213c1ec247f3":{"name":"ACS PocketKey+ Bio"},"686de81e-fff2-41c1-bb83-2723aaf3e913":{"name":"IIST SASE USB KEY 1"},"9ddd1817-af5a-4672-a2b9-3e3dd95000a9":{"name":"Windows Hello"},"18852056-063b-4042-9814-7d0d383081f9":{"name":"SECORA ID Key S USB by Infineon Enterprise Edition"},"d8522d9f-575b-4866-88a9-ba99fa02f35b":{"name":"YubiKey Bio Series - FIDO Edition"},"050dd0bc-ff20-4265-8d5d-305c4b215192":{"name":"eToken Fusion FIPS"},"50a45b0c-80e7-f944-bf29-f552bfa2e048":{"name":"ACS FIDO Authenticator"},"f7c558a0-f465-11e8-b568-0800200c9a66":{"name":"KONAI Secp256R1 FIDO2 Conformance Testing CTAP2 Authenticator"},"3f59672f-20aa-4afe-b6f4-7e5e916b6d98":{"name":"Arculus FIDO 2.1 Key Card [P71]"},"42b4fb4a-2866-43b2-9bf7-6c6669c2e5d3":{"name":"Google Titan Security Key v2"},"361a3082-0278-4583-a16f-72a527f973e4":{"name":"eWBM eFA500 FIDO2 Authenticator"},"2ffd6452-01da-471f-821b-ea4bf6c8676a":{"name":"IDPrime 941 Fido"},"9806a2c8-c0da-478e-b4ca-620005d34182":{"name":"YubiKey Bio Multi-protocol Edition (Consumer Profile) 1VDJSN-2"},"03012cb7-4fb2-42e7-9e8d-a81f10e2a5e9":{"name":"YubiKey 5 Series with Lightning (Consumer Profile)"},"30b5035e-d297-4ff7-b00b-addc96ba6a98":{"name":"OneSpan DIGIPASS FX7"},"de503f9c-21a4-4f76-b4b7-558eb55c6f89":{"name":"Devolutions"},"0f083f18-4105-43a8-ad69-24e812e38141":{"name":"Security Key Series with NFC (Consumer Profile)"},"5eaff75a-dd43-451f-af9f-87c9eeae293e":{"name":"Swissbit iShield Key 2 FIPS Enterprise"},"b415094c-49d3-4c8b-b3fe-7d0ad28a6bc4":{"name":"ZTPass SmartAuth"},"692db549-7ae5-44d5-a1e5-dd20a493b723":{"name":"HID Crescendo Key"},"0ebd9f2c-f685-441c-8c3e-a02a234a840a":{"name":"YubiKey 5 Series with NFC Enhanced PIN (Consumer Profile)"},"23315ad0-6aca-4ba1-952e-f044f1e36976":{"name":"Clife Key 2 NFC"},"1d1b4e33-76a1-47fb-97a0-14b10d0933f1":{"name":"Cryptnox FIDO2.1"},"bbf4b6a7-679d-f6fc-c4f2-8ac0ddf9015a":{"name":"Excelsecu eSecu FIDO2 PRO Security Key"},"3e22415d-7fdf-4ea4-8a0c-dd60c4249b9d":{"name":"Feitian iePass FIDO Authenticator"},"ab7d1767-3fa0-4388-b6c4-feef7a844809":{"name":"Enterprise Security Key Series with NFC (Enterprise Profile)"},"dc76bf7a-aecb-4a62-8079-13ae0a1e51e0":{"name":"BlindPass end-to-end encrypted vault for passwords, passkeys and developer secrets; passkeys sync through the vault in the BlindPass browser extension for Chrome and Firefox"},"f4ce5fc0-57d3-46f5-a736-efb7d5bc63b5":{"name":"YubiKey 5 Series with NFC (Consumer Profile)"},"23786452-f02d-4344-87ed-aaf703726881":{"name":"SafeNet eToken Fusion CC"},"5e264d9d-28ef-4d34-95b4-5941e7a4faa8":{"name":"Ideem ZSM FIDO2 Authenticator"},"d2fbd093-ee62-488d-9dad-1e36389f8826":{"name":"YubiKey 5 FIPS Series (RC Preview)"},"234cd403-35a2-4cc2-8015-77ea280c77f5":{"name":"Feitian ePass FIDO2-NFC Series (CTAP2.1, CTAP2.0, U2F)"},"0ea242b4-43c4-4a1b-8b17-dd6d0b6baec6":{"name":"Keeper"},"6999180d-630c-442d-b8f7-424b90a43fae":{"name":"Hyper FIDO Pro (CTAP2.1, CTAP2.0, U2F)"},"662ef48a-95e2-4aaa-a6c1-5b9c40375824":{"name":"YubiKey 5 Series with NFC - Enhanced PIN"},"aeb6569c-f8fb-4950-ac60-24ca2bbe2e52":{"name":"HID Crescendo C2300"},"87dbc5a1-4c94-4dc8-8a47-97d800fd1f3c":{"name":"eWBM eFA320 FIDO2 Authenticator"},"58276709-bb4b-4bb3-baf1-60eea99282a7":{"name":"YubiKey Bio Series - Multi-protocol Edition 1VDJSN"},"7d2afadd-bf6b-44a2-a66b-e831fceb8eff":{"name":"Taglio CTAP2.1 EP"},"30b5035e-d297-4ff1-020b-addc96ba6a98":{"name":"OneSpan DIGIPASS FX1-C"},"04a8fcf2-19c1-457b-911e-69219f17583f":{"name":"Thales PAY GFCX13 authenticator"},"20ac7a17-c814-4833-93fe-539f0d5e3389":{"name":"YubiKey 5 Series (Enterprise Profile)"},"9012593f-43e4-4461-a97a-d92777b55d74":{"name":"VinCSS FIDO2 Fingerprint"},"d7781e5d-e353-46aa-afe2-3ca49f13332a":{"name":"YubiKey 5 Series with NFC"},"9f0d8150-baa5-4c00-9299-ad62c8bb4e87":{"name":"GoTrust Idem Card"},"244eb29e-e090-4e49-81fe-1f20f8d3b8f4":{"name":"CanoKey Canary"},"12ded745-4bed-47d4-abaa-e713f51d6393":{"name":"Feitian AllinOne FIDO2 Authenticator"},"88bbd2f0-342a-42e7-9729-dd158be5407a":{"name":"Precision InnaIT Key FIDO 2 Level 2 certified"},"1d8cac46-47a1-3386-af50-e88ae46fe802":{"name":"Ledger Flex FIDO2 Authenticator"},"f3809540-7f14-49c1-a8b3-8f813b225541":{"name":"Enpass"},"dd86a2da-86a0-4cbe-b462-4bd31f57bc6f":{"name":"YubiKey Bio Series - FIDO Edition"},"d53e7a41-8c2f-4b6e-9a07-3c51e2946b1f":{"name":"DeepVault Password Manager"},"773c30d9-5919-4e96-a4f5-db65e95cf890":{"name":"GSTAG OAK FIDO2 Authenticator"},"7a6110ff-b100-9d71-b547-3d2ff1b0ae73":{"name":"Taglio CTAP2.1 Enterprise Smartcard Bio PD71"},"23485084-2d0d-49e1-9b7d-b1a63cd8c891":{"name":"IDEMIA Cosmo FIDO R2 USB-C FIPS E"},"d350af52-0351-4ba2-acd3-dfeeadc3f764":{"name":"pwSafe"},"34f5766d-1536-4a24-9033-0e294e510fb0":{"name":"YubiKey 5 Series with NFC Preview"},"83c47309-aabb-4108-8470-8be838b573cb":{"name":"YubiKey Bio Series - FIDO Edition (Enterprise Profile)"},"c1288a5c-d66b-495c-a68f-4e81f9ec5b53":{"name":"Deepnet SafeKey/Classic (FP) XF"},"a3b129e7-c506-4636-93af-f263c305f1dd":{"name":"KeltKey for Android, passkeys bound to the phone, with every key kept in its StrongBox security chip or trusted execution environment"},"4e2ddbc2-2687-4709-8551-cb66c9776bfe":{"name":"SECORA ID V2 FIDO2.1 L1"},"be727034-574a-f799-5c76-0929e0430973":{"name":"Crayonic KeyVault K1 (USB-NFC-BLE FIDO2 Authenticator)"},"092277e5-8437-46b5-b911-ea64b294acb7":{"name":"Taglio CTAP2.1 CS"},"ca87cb70-4c1b-4579-a8e8-4efdd7c007e0":{"name":"FIDO Alliance TruU Sample FIDO2 Authenticator"},"4b8f3c21-9d6e-4a75-b1f2-8c05e7a94d63":{"name":"Idira Identity provider"},"23195a52-62d9-40fa-8ee5-23b173f4fb52":{"name":"Hyper FIDO Pro NFC"},"c6d7e8f9-a0b1-4c2d-8e3f-4a5b6c7d8e9f":{"name":"GoTrust Idem Card"},"ba0a9266-40d8-4048-9786-d710b5474752":{"name":"YubiKey Bio Multi-protocol Edition (Consumer Profile)"},"3e9db280-256a-4e17-b08e-19d79e9be166":{"name":"SECORA ID V2 by Infineon Pay Edition"},"a7fc3f84-86a3-4da4-a3d7-eb6485a066d8":{"name":"NEOWAVE Badgeo FIDO2 (CTAP 2.1)"},"8791f7dc-418b-4510-bbf5-3baf30715324":{"name":"Virtual FIDO2 authenticator for Linux-based systems"},"1f8e43df-71ff-e11d-bea3-c4ee7003b232":{"name":"Thetis Pro FIDO2 Key"},"3ec9c8d3-a5a7-415b-a7b5-f1d606368d3f":{"name":"YubiKey 5 CCN Series with NFC (Enterprise Profile)"},"9e66c661-e428-452a-a8fb-51f7ed088acf":{"name":"YubiKey 5 FIPS Series with Lightning (RC Preview)"},"58b44d0b-0a7c-f33a-fd48-f7153c871352":{"name":"Ledger Nano S Plus FIDO2 Authenticator"},"9a3f2abd-a73d-439c-9ee7-1b53a857eaa7":{"name":"YubiKey 5 Series with NFC Enhanced PIN (Enterprise Profile)"},"454e5346-4944-4ffd-6c93-8e9267193e9b":{"name":"Ensurity AUTH BioPro"},"41e39911-c669-4811-b860-c6ad0b411b96":{"name":"YubiKey 5 Series with NFC (Enterprise Profile)"},"146e77ef-11eb-4423-b847-ce77864e9411":{"name":"eToken Fusion NFC PIV"},"c1bee13f-f347-4f53-9cd4-e8a2f98ee008":{"name":"ZTPass SmartAuth FIPS"},"13ac47cf-1d78-4fd5-9060-aedaabacf826":{"name":"HID Crescendo Key V3 - Enterprise Edition"},"e77e3c64-05e3-428b-8824-0cbeb04b829d":{"name":"Security Key NFC by Yubico"},"33d6d7d0-279f-4ef3-96b3-2d3282f4bde6":{"name":"Thales eToken Fusion BIO Enterprise"},"8d4378b0-725d-4432-b3c2-01fcdaf46286":{"name":"VeridiumID Passkey Android SDK"},"7409272d-1ff9-4e10-9fc9-ac0019c124fd":{"name":"YubiKey Bio Series - FIDO Edition"},"bb66c294-de08-47e4-b7aa-d12c2cd3fb20":{"name":"Mettlesemi Vishwaas Hawk Authenticator using FIDO2"},"c4ddaf11-3032-4e77-b3b9-3a340369b9ad":{"name":"HID Crescendo Fusion"},"add92433-0d69-4026-8166-29b25bce64e9":{"name":"YubiKey Bio Fido Edition (Enterprise Profile)"},"7d1351a6-e097-4852-b8bf-c9ac5c9ce4a3":{"name":"YubiKey Bio Series - Multi-protocol Edition"},"07a9f89c-6407-4594-9d56-621d5f1e358b":{"name":"NXP Semiconductros FIDO2 Conformance Testing CTAP2 Authenticator"},"d61d3b87-3e7c-4aea-9c50-441c371903ad":{"name":"KeyVault Secp256R1 FIDO2 CTAP2 Authenticator"},"c62100de-759b-4bf8-b22b-63b3e3a80401":{"name":"Token Ring 3 FIDO2 Authenticator"},"5ca1ab1e-1337-fa57-f1d0-a117e71ca702":{"name":"Allthenticator iOS App: roaming BLE FIDO2 Allthenticator for Windows, Mac, Linux, and Allthenticate door readers"},"b92c3f9a-c014-4056-887f-140a2501163b":{"name":"Security Key by Yubico"},"54d9fee8-e621-4291-8b18-7157b99c5bec":{"name":"HID Crescendo Enabled"},"72a2b5b1-95a5-4df9-a881-4192aff4f72e":{"name":"GoTrust Idem Key mini"},"a25342c0-3cdc-4414-8e46-f4807fca511c":{"name":"YubiKey 5 Series with NFC"},"3a662962-c6d4-4023-bebb-98ae92e78e20":{"name":"YubiKey 5 FIPS Series with Lightning (Enterprise Profile)"},"20f0be98-9af9-986a-4b42-8eca4acb28e4":{"name":"Excelsecu eSecu FIDO2 Fingerprint Security Key"},"ca4cff1b-5a81-4404-8194-59aabcf1660b":{"name":"IDPrime 3930 FIDO"},"ab32f0c6-2239-afbb-c470-d2ef4e254db6":{"name":"Legacy devices (Not in production)"},"760eda36-00aa-4d29-855b-4012a182cdeb":{"name":"Security Key NFC by Yubico Preview"},"6028b017-b1d4-4c02-b4b3-afcdafc96bb2":{"name":"Windows Hello"},"b12eac35-586c-4809-a4b1-d81af6c305cf":{"name":"Deepnet SafeKey/Classic (NFC)"},"30b5035e-d297-4fc1-b00b-addc96ba6a97":{"name":"OneSpan FIDO Touch"},"560a780c-b6ae-4f03-b110-082f856425b4":{"name":"KQC QuKey Bio FIDO2 Authenticator"},"1ac71f64-468d-4fe0-bef1-0e5f2f551f18":{"name":"YubiKey 5 Series with NFC (Enterprise Profile)"},"8576631b-d4a0-427f-5773-0ec71c9e0279":{"name":"Access FIDO"},"6d44ba9b-f6ec-2e49-b930-0c8fe920cb73":{"name":"Security Key by Yubico with NFC"},"b68c4b8d-65cb-42ae-b4f6-8606dfba3c22":{"name":"IDEMIA SOLVO Fly 80 R3 FIDO Card for j"},"6832d205-75f2-44c7-a864-e868c796d06e":{"name":"Precision InnaIT Key FIDO 2 Level 2 certified"},"69840def-9dcf-4632-bf87-6ac2e451b4f5":{"name":"Keyholm"},"5a76e4b2-7c1f-4d3e-9b9a-8e2f5c1d6a30":{"name":"Password Bunny password manager with synced passkeys, passwords, and authenticator codes on iOS, macOS, Android, and a Chromium browser extension"},"9eb85bb6-9625-4a72-815d-0487830ccab2":{"name":"Ensurity AUTH BioPro Desktop"},"30b5035e-d297-4ff7-010b-addc96ba6a98":{"name":"OneSpan DIGIPASS FX7-B"},"5ca1ab1e-fa57-1337-f1d0-a117371ca702":{"name":"Allthenticator Android App: roaming BLE FIDO2 Allthenticator for Windows, Mac, Linux, and Allthenticate door readers"},"eabb46cc-e241-80bf-ae9e-96fa6d2975cf":{"name":"TOKEN2 PIN Plus Security Key Series "},"53414d53-554e-4700-0000-000000000000":{"name":"Samsung Pass"},"b2647539-a130-4aee-8c34-9e4b52339123":{"name":"ZTPass SmartAuth"},"e416201b-afeb-41ca-a03d-2281c28322aa":{"name":"ATKey.Pro CTAP2.1"},"905b4cb4-ed6f-4da9-92fc-45e0d4e9b5c7":{"name":"YubiKey 5 FIPS Series (Enterprise Profile)"},"dee49ee1-11cb-47b6-bed0-8e995e67a0fb":{"name":"SECORA Connect SLS21 D1 FIDO 2.1 v1.0 by Infineon - Consumer Edition"},"cfcb13a2-244f-4b36-9077-82b79d6a7de7":{"name":"USB/NFC Passcode Authenticator"},"c6249300-12f3-6298-36c6-b7398671e3b7":{"name":"StarSign FIDO Card 2.3"},"76692dc1-c56a-48d9-8e7d-31b5ced430ac":{"name":"VeriMark NFC+ USB-A Security Key"},"91ad6b93-264b-4987-8737-3a690cad6917":{"name":"Token Ring FIDO2 Authenticator"},"a02140b7-0cbd-42e1-a9b5-a39da2545114":{"name":"Feitian BioPass FIDO2 Plus (Enterprise Profile)"},"5753362b-4e6b-6345-7b2f-255438404c75":{"name":"WiSECURE Blentity FIDO2 Authenticator"},"9f77e279-a6e2-4d58-b700-31e5943c6a98":{"name":"Hyper FIDO Pro"},"b9f6b7b6-f929-4189-bca9-dd951240c132":{"name":"Deepnet SafeKey/Classic (USB)"},"cc45f64e-52a2-451b-831a-4edd8022a202":{"name":"ToothPic Passkey Provider"},"0bb43545-fd2c-4185-87dd-feb0b2916ace":{"name":"Security Key NFC by Yubico - Enterprise Edition"},"73402251-f2a8-4f03-873e-3cb6db604b03":{"name":"uTrust FIDO2 Security Key"},"9f8a3b2c-1d4e-4f6a-8b0c-2e1d3c4b5a69":{"name":"U2 Secured"},"c1f9a0bc-1dd2-404a-b27f-8e29047a43fd":{"name":"YubiKey 5 FIPS Series with NFC"},"70e7c36f-f2f6-9e0d-07a6-bcc243262e6b":{"name":"OneKey FIDO2 Bluetooth Authenticator"},"4fc84f16-2545-4e53-b8fc-7bf4d7282a10":{"name":"YubiKey 5 CCN Series with NFC (Enterprise Profile)"},"6ab56fad-881f-4a43-acb2-0be065924522":{"name":"YubiKey 5 Series with NFC (Enterprise Profile)"},"504d7149-4e4c-3841-4555-55445a677357":{"name":"WiSECURE AuthTron USB FIDO2 Authenticator"},"2c2aeed8-8174-4159-814b-486e92a261d0":{"name":"NEOWAVE WINKEO V2.0"},"f2145e86-211e-4931-b874-e22bba7d01cc":{"name":"ID-One Key"},"93fea28e-9b08-41d0-b663-20c36b008e70":{"name":"Share Credentials"},"53334693-4b3f-4198-8857-53772de2ab65":{"name":"Precision InnaIT Key FIDO 2 Level 2 certified"},"a3975549-b191-fd67-b8fb-017e2917fdb3":{"name":"Excelsecu eSecu FIDO2 NFC Security Key"},"19083c3d-8383-4b18-bc03-8f1c9ab2fd1b":{"name":"YubiKey 5 Series"},"da1fa263-8b25-42b6-a820-c0036f21ba7f":{"name":"ATKey.Card NFC"},"6002f033-3c07-ce3e-d0f7-0ffe5ed42543":{"name":"Excelsecu eSecu FIDO2 Fingerprint Key"},"5fdb81b8-53f0-4967-a881-f5ec26fe4d18":{"name":"VinCSS FIDO2 Authenticator"},"78ba3993-d784-4f44-8d6e-cc0a8ad5230e":{"name":"Feitian ePass FIDO-NFC(CTAP2.1, CTAP2.0, U2F)"},"57f7de54-c807-4eab-b1c6-1c9be7984e92":{"name":"YubiKey 5 FIPS Series"},"bb405265-40cf-4115-93e5-a332c1968d8c":{"name":"ID-One Card"},"2d3bec26-15ee-4f5d-88b2-53622490270b":{"name":"HID Crescendo Key V2"},"489ff376-b48d-6640-bb69-782a860ca795":{"name":"Mettlesemi Vishwaas Eagle Authenticator using FIDO2"},"3b24bf49-1d45-4484-a917-13175df0867b":{"name":"YubiKey 5 Series with Lightning (Enterprise Profile)"},"30b5035e-d297-4ff1-010b-addc96ba6a98":{"name":"OneSpan DIGIPASS FX1a"},"cb69481e-8ff7-4039-93ec-0a2729a154a8":{"name":"YubiKey 5 Series"},"f1d0badc-0def-4f1d-8bad-c0def1d0badc":{"name":"fidont"},"0076631b-d4a0-427f-5773-0ec71c9e0279":{"name":"HYPR FIDO2 Authenticator"},"9addb28c-b46f-4402-808f-019651441ff3":{"name":"KeePassPasskey"},"d716019a-9f4e-4041-9750-17c78f8ae81a":{"name":"eToken Fusion BIO"},"57235694-51a5-4a4d-a81a-f42185df6502":{"name":"SHALO AUTH"},"24673149-6c86-42e7-98d9-433fb5b73296":{"name":"YubiKey 5 Series with Lightning"},"bdf4ac2c-13a2-4a08-bc3b-8a511c99ac96":{"name":"SafeNet IDPrime CL FIDO2.1 - Desfire EV3C"},"357f2718-434f-4124-8a58-7e28c5e4a2fc":{"name":"Deepnet SafeKey/Classic (NFC)"},"42df17de-06ba-4177-a2bb-6701be1380d6":{"name":"Feitian BioPass FIDO2 Plus Authenticator"},"d7a423ad-3e19-4492-9200-78137dccc136":{"name":"VivoKey Apex FIDO2"},"b3315166-f36c-b05f-fea8-66a3dfdad171":{"name":"Ledger Nano Gen5 FIDO2 Authenticator"},"ba76a271-6eb6-4171-874d-b6428dbe3437":{"name":"ATKey.ProS"},"45e3057e-b2f9-48ed-912f-9b901e153b16":{"name":"Uniqkey"},"97e6a830-c952-4740-95fc-7c78dc97ce47":{"name":"YubiKey Bio Series - Multi-protocol Edition (Enterprise Profile)"},"f573f209-b7fb-b261-671a-d7cf624cc812":{"name":"Excelsecu eSecu FIDO2 PRO+ Security Key"},"005b20e1-f146-4b87-8f3a-36848ff60ea6":{"name":"SECORA ID V2 by Infineon Pay Edition M"},"d548826e-79b4-db40-a3d8-11116f7e8349":{"name":"Bitwarden"},"6e24d385-004a-16a0-7bfe-efd963845b34":{"name":"Ledger Stax FIDO2 Authenticator"},"ee882879-721c-4913-9775-3dfcce97072a":{"name":"YubiKey 5 Series"},"8876631b-d4a0-427f-5773-0ec71c9e0279":{"name":"Solo Secp256R1 FIDO2 CTAP2 Authenticator"},"fec067a1-f1d0-4c5e-b4c0-cc3237475461":{"name":"KX701 SmartToken FIDO"},"30b5035e-d297-4ff1-b00b-addc96ba6a98":{"name":"OneSpan DIGIPASS FX1 BIO"},"b267239b-954f-4041-a01b-ee4f33c145b6":{"name":"authenton1 - CTAP2.1"},"b50d5e0a-7f81-4959-9b12-f45407407503":{"name":"IDPrime 3940 FIDO"},"8c97a730-3f7b-41a6-87d6-1e9b62bda6f0":{"name":"FT-JCOS FIDO Fingerprint Card"},"99bf4610-ec26-4252-b31f-7380ccd59db5":{"name":"ZTPass SmartAuth"},"a1f52be5-dfab-4364-b51c-2bd496b14a56":{"name":"OCTATCO EzFinger2 FIDO2 AUTHENTICATOR"},"c3479970-e58a-4f70-836f-853bf42fb063":{"name":"YubiKey 5 Series with Lightning (Enterprise Profile)"},"0f00cc22-4640-41e7-9585-384ec73ffe9b":{"name":"Taglio CTAP2.1 BIO"},"ff4dac45-ede8-4ec2-aced-cf66103f4335":{"name":"YubiKey 5 Series"},"ba86dc56-635f-4141-aef6-00227b1b9af6":{"name":"TruU Windows Authenticator"},"3e078ffd-4c54-4586-8baa-a77da113aec5":{"name":"Hideez Key 3 FIDO2"},"fc5ca237-69a0-4f3c-afe4-1ebc66def6df":{"name":"Clife Key 2"},"ec31b4cc-2acc-4b8e-9c01-bade00ccbe26":{"name":"KeyXentic FIDO2 Secp256R1 FIDO2 CTAP2 Authenticator"},"531126d6-e717-415c-9320-3d9aa6981239":{"name":"Dashlane"},"c4ed941c-86d3-4532-a6a9-bc42b80d5c38":{"name":"Authn8"},"5d629218-d3a5-11ed-afa1-0242ac120002":{"name":"Swissbit iShield Key Pro"},"bb878d7b-cf54-4784-b390-357030497043":{"name":"TruU FIDO2 Authenticator"},"6f706c75-7366-6964-6f2d-70732d303031":{"name":"OPPO FIDO2 Authenticator"},"d41f5a69-b817-4144-a13c-9ebd6d9254d6":{"name":"ATKey.Card CTAP2.0"},"a63ac290-c20f-4048-8e84-f1565222be28":{"name":"Codebook Password Manager FIDO2 passkey authenticator. https://www.zetetic.net/codebook/ User verification is performed by Codebook; P-256/ES256 WebAuthn operations."},"891494da-2c90-4d31-a9cd-4eab0aed1309":{"name":"Sésame"},"e86addcd-7711-47e5-b42a-c18257b0bf61":{"name":"IDCore 3121 Fido"},"39502df1-646d-4e31-81a1-2ef68b324678":{"name":"USB GoldKey Security Token"},"8108bdcd-8483-46b3-b3ce-359f8190325e":{"name":"SECORA ID V2 by Infineon Enterprise Edition"},"b113a455-cfb6-4c17-8cba-cd952feb7d48":{"name":"eToken FIDO NFC"},"e50e32f3-02ec-4afb-bdac-7205d12629df":{"name":"IDEMIA FIDO Card"},"95442b2e-f15e-4def-b270-efb106facb4e":{"name":"eWBM eFA310 FIDO2 Authenticator"},"dda9aa35-aaf1-4d3c-b6db-7902fd7dbbbf":{"name":"IDEMIA SOLVO Fly 80 R3 FIDO Card c"},"92d6c4cf-32de-4a16-840d-32b6d151140e":{"name":"EasyFire Vault"},"cdbdaea2-c415-5073-50f7-c04e968640b6":{"name":"Excelsecu eSecu FIDO2 Security Key"},"3aa78eb1-ddd8-46a8-a821-8f8ec57a7bd5":{"name":"YubiKey 5 CCN Series with NFC"},"bc2fe499-0d8e-4ffe-96f3-94a82840cf8c":{"name":"OCTATCO EzQuant FIDO2 AUTHENTICATOR"},"eb3b131e-59dc-536a-d176-cb7306da10f5":{"name":"ellipticSecure MIRkey USB Authenticator"},"259d813c-53b2-412d-b159-2d95afd343ec":{"name":"MARX TOKEY 3 FIDO Security Key - FIDO2 Certified Authenticator"},"3fd410dc-8ab7-4b86-a1cb-c7174620b2dc":{"name":"IDEMIA SOLVO Fly 80 R1 FIDO Card Draft"},"c09b3399-4a3d-306c-7bdc-967fef47241f":{"name":"Giesecke+Devrient StarSign FIDO Card 2.1"},"a6c5f5d8-2ad0-48b6-8257-e502c8970931":{"name":"eToken FIDO NFC Enterprise"},"e400ef8c-711d-4692-af46-7f2cf7da23ad":{"name":"Swissbit iShield Key 2 Enterprise"},"87c13177-85d6-40ac-8c61-fe7ab3de9dfb":{"name":"HID Crescendo Key V3"},"1c086528-58d5-f211-823c-356786e36140":{"name":"Atos CardOS FIDO2"},"77010bd7-212a-4fc9-b236-d2ca5e9d4084":{"name":"Feitian BioPass FIDO2 Authenticator"},"3b3faa7b-2c56-4489-bcd3-53b83ee75768":{"name":"SECORA Connect SLS21 D1 FIDO 2.1 v1.0 by Infineon - Enterprise Edition"},"d94a29d9-52dd-4247-9c2d-8b818b610389":{"name":"VeriMark Guard Fingerprint Key"},"7b96457d-e3cd-432b-9ceb-c9fdd7ef7432":{"name":"YubiKey 5 FIPS Series with Lightning"},"7991798a-a7f3-487f-98c0-3faf7a458a04":{"name":"HID Crescendo Key V3"},"833b721a-ff5f-4d00-bb2e-bdda3ec01e29":{"name":"Feitian ePass FIDO2 Authenticator"},"c89674e3-a765-4b07-888a-7c086fbdf04b":{"name":"StarSign FIDO Card"},"7c30bcef-f035-4e21-9175-5c985b4b239c":{"name":"TeamPass"},"6d6f6e69-6361-4d33-a001-706173736b79":{"name":"Monica Pass"},"a11a5faa-9f32-4b8c-8c5d-2f7d13e8c942":{"name":"AliasVault"},"ea9b8d66-4d01-1d21-3ce4-b6b48cb575d4":{"name":"Google Password Manager"},"adce0002-35bc-c60a-648b-0b25f1f05503":{"name":"Chrome on Mac"},"dd4ec289-e01d-41c9-bb89-70fa845d4bf2":{"name":"iCloud Keychain (Managed)"},"bada5566-a7aa-401f-bd96-45619a55120d":{"name":"1Password"},"b84e4048-15dc-4dd0-8640-f4f60813c8af":{"name":"NordPass"},"b5397666-4885-aa6b-cebf-e52262a439a2":{"name":"Chromium Browser"},"771b48fd-d3d4-4f74-9232-fc157ab0507a":{"name":"Edge on Mac"},"fbfc3007-154e-4ecc-8c0b-6e020557d7bd":{"name":"Apple Passwords"},"66a0ccb3-bd6a-191f-ee06-e375c50b9846":{"name":"Thales Bio iOS SDK"},"8836336a-f590-0921-301d-46427531eee6":{"name":"Thales Bio Android SDK"},"cd69adb5-3c7a-deb9-3177-6800ea6cb72a":{"name":"Thales PIN Android SDK"},"17290f1e-c212-34d0-1423-365d729f09d9":{"name":"Thales PIN iOS SDK"},"50726f74-6f6e-5061-7373-50726f746f6e":{"name":"Proton Pass"},"eaecdef2-1c31-5634-8639-f1cbd9c00a08":{"name":"KeePassDX"},"bfc748bb-3429-4faa-b9f9-7cfa9f3b76d0":{"name":"iPasswords"},"b35a26b2-8f6e-4697-ab1d-d44db4da28c6":{"name":"Zoho Vault"},"b78a0a55-6ef8-d246-a042-ba0f6d55050c":{"name":"LastPass"},"22248c4c-7a12-46e2-9a41-44291b373a4d":{"name":"LogMeOnce"},"a10c6dd9-465e-4226-8198-c7c44b91c555":{"name":"Kaspersky Password Manager"},"d3452668-01fd-4c12-926c-83a4204853aa":{"name":"Microsoft Password Manager"},"6d212b28-a2c1-4638-b375-5932070f62e9":{"name":"initial"},"d49b2120-b865-4191-8cea-be84a52b0485":{"name":"Heimlane Vault"},"d9be9d39-e6a6-4c28-a581-32b044d986e4":{"name":"Sticky Password Manager"},"70617373-7761-6c6c-6669-646f32303236":{"name":"Passwall"},"c9cadfc9-89a9-489e-a25a-c7e86a4d5f15":{"name":"Burp Suite Navigation Recorder"},"fa37f553-f9b6-4adb-ac53-8bbb57ebdf0d":{"name":"Norton Password Manager"},"a4a2d88e-9796-4356-9164-e2a5a8bd019c":{"name":"Avast Password Manager"},"e7db2bd3-f2fe-4d71-ad78-7e7aa166cfd1":{"name":"Avira Password Manager"},"6bb49926-160a-4306-a100-4eb39ba6ac45":{"name":"AVG Password Manager"},"da583154-ce16-4cdf-9fe6-1dba788c0998":{"name":"Hey Be Safe"},"65c97700-f5ef-4d5c-8a42-f30e45ac94b7":{"name":"Royal Vault"},"5ca471bb-a56d-46ad-a496-67e70e9ed9fb":{"name":"Parcel"},"87f5ec51-f721-4feb-9fe4-be18c4971894":{"name":"PassCard"},"477b05cd-7f78-4fe7-b629-27247f296138":{"name":"WALLIX Vault"},"53e7a7a5-e75f-4d3d-9483-12fc779cdf23":{"name":"Password Depot"},"cb6f6666-38ea-4873-9161-ff456a82d316":{"name":"iPass Secure Auth"},"9c1f2b6e-4d3a-4f7c-8b21-5e6a7d8c9f01":{"name":"Idira"},"35d5ea15-ab24-4416-bdd1-f204c9bce1b6":{"name":"CyberFOX Password Manager"},"441f5bad-a8ec-4572-8094-ee73a1c7cec7":{"name":"Fobb Security"},"16a5a15d-7244-4563-856d-a5167d8b9783":{"name":"Pleasant Password Server"},"7c596f1a-3e42-4b8d-9a0f-5d2ce1b84493":{"name":"Cyclop Passkey"}};

function generatePasskeyNickname(attestationResponse) {
    let fidoNickname = "";

    // perform a dirty client-side read (before server-side validation) of the registration data
    // to extract the AAGUID and see if we can derive some authenticator provider information
    // from our known list of AAGUIDS.
    let aaguid = null;
    let flags = 0;
    try {
        let attestationObjectBytes =  myencodingutil.b64uToBytes(attestationResponse.response.attestationObject);
        let decodedAttestationObject = CBOR.decode(myencodingutil.bytesToArrayBuffer(attestationObjectBytes));
        console.log("decodedAttestationObject: " + JSON.stringify(decodedAttestationObject));
        let unpackedAuthData = fidotools.unpackAuthData(fidotools.bytesFromArray(decodedAttestationObject.authData, 0, -1));
        if (unpackedAuthData["status"]) {
            aaguid = fidotools.aaguidBytesToUUID(unpackedAuthData.attestedCredData.aaguid).toLowerCase();
            flags = unpackedAuthData.flags;
            console.log("The aaguid is: " + aaguid);
        }
    } catch (e) {
        console.log("Error unpacking attestationObject: " + e);
    }

    if (aaguid != null) {
        let candidate = aaguidLookupTable[aaguid];
        if (candidate != null && candidate.name != null) {
            fidoNickname = candidate.name + "-" + (new Date()).toUTCString();
        }
    } 

    if (fidoNickname == "") {
        fidoNickname = "MyPasskey-" + (new Date()).toUTCString();
    }

    // also check if it is claimed to be a synced passkey and add this to the name if it is
    if (flags & 0x10) {
    fidoNickname += '  (synced)';
    }

    return fidoNickname;
}

function webAuthnAvailable() {
    return !(typeof(PublicKeyCredential) == undefined);
}

function performWebAuthnFeatureDiscovery() {
    let allPromises = [];
    if (webAuthnAvailable()) {
        isUVPAA = false;
        isAutofillAvailable = false;
        signalAllAcceptedCredentialsAvailable = false;
        allPromises.push(
            PublicKeyCredential.isUserVerifyingPlatformAuthenticatorAvailable()
                .then((x) => { isUVPAA = x; })
                .catch((e) => { console.log("Error calling PublicKeyCredential.isUserVerifyingPlatformAuthenticatorAvailable: " + e); })
        );
        if (PublicKeyCredential.isConditionalMediationAvailable != null) {
            allPromises.push(
                PublicKeyCredential.isConditionalMediationAvailable()
                    .then((x) => { isAutofillAvailable = x; })
                    .catch((e) => { console.log("Error calling PublicKeyCredential.isConditionalMediationAvailable: " + e); })
            );
        }
        if (typeof PublicKeyCredential.getClientCapabilities === 'function') {
            allPromises.push(
                PublicKeyCredential.getClientCapabilities()
                .then((c) => {
                    // if signalAllAcceptedCredentials is advertised, use it
                    if (c.signalAllAcceptedCredentials) {
                        signalAllAcceptedCredentialsAvailable = true;
                    } else {
                        console.log("signalCurrentCredentials: signalAllAcceptedCredentials capability not supported");
                    }
                })
            );
        }
    }
    // now return all the promises
    return Promise.all(allPromises);
}

function getBaseURL() {
    var locationHostPort = location.hostname+(location.port ? ':'+location.port: ''); 
    var baseURL = location.protocol+'//'+locationHostPort;

    return baseURL;
}

function showDiv(id) {
    document.getElementById(id).style.display = "block";
}

function hideDiv(id) {
    document.getElementById(id).style.display = "none";
}

var rowToastTimer = null
var rowToastRemoveTimer = null

function displayError(errStr) {
    document.getElementById("errordiv").textContent = errStr;
    showDiv("errordiv");
}

function clearRowToast() {
    if (rowToastTimer != null) {
        clearTimeout(rowToastTimer);
        rowToastTimer = null;
    }
    if (rowToastRemoveTimer != null) {
        clearTimeout(rowToastRemoveTimer);
        rowToastRemoveTimer = null;
    }
    const existing = document.querySelector("#passkeystablecontainer .row-toast");
    if (existing != null) {
        existing.remove();
    }
}

function displayRowSuccess(reg, msgStr, durationMs = 3500) {
    clearRowToast();
    const container = document.getElementById("passkeystablecontainer");
    const tr = document.querySelector('#passkeystablebody tr[data-reg-id="' + CSS.escape(reg.id) + '"]');
    if (container == null || tr == null) {
        return;
    }

    const containerRect = container.getBoundingClientRect();
    const rowRect = tr.getBoundingClientRect();

    const toast = document.createElement("div");
    toast.className = "row-toast";
    toast.setAttribute("role", "status");
    toast.textContent = msgStr;
    toast.style.top = (rowRect.top - containerRect.top) + "px";
    toast.style.height = rowRect.height + "px";
    container.appendChild(toast);

    requestAnimationFrame(() => {
        requestAnimationFrame(() => {
            toast.classList.add("visible");
        });
    });

    rowToastTimer = setTimeout(() => {
        rowToastTimer = null;
        toast.classList.remove("visible");
        rowToastRemoveTimer = setTimeout(() => {
            rowToastRemoveTimer = null;
            toast.remove();
        }, 350);
    }, durationMs);
}

// the context variables are html encoded, so decode before setting as text
function htmlDecode(s) {
    const txt = document.createElement('textarea');
    txt.innerHTML = s;
    return txt.value;
}

function populateUsername() {
    document.getElementById("usernamediv").textContent = username;
}

function lookupFIDODescription(aaguid) {
    let result = "Unknown";
    if (aaguid != null) {
        foundMetadata = aaguidLookupTable[aaguid.toLowerCase()];
        if (foundMetadata) {
            result = foundMetadata.name;
        }
    }
    return result;
}

// Colour an algorithm tile green only if the algorithm is one we offered as an upgrade
// and is not one of the algorithms we consider to be in need of upgrade; otherwise yellow
function setAlgTileColor(algDiv, alg) {
    if (upgradeCredentialAlgorithmsIds.indexOf(alg) >= 0 && toBeUpgradedAlgorithmIds.indexOf(alg) < 0) {
        algDiv.classList.add("alg-tile-green");
    } else {
        algDiv.classList.remove("alg-tile-green");
    }
}

// Populate the "Current passkey" card from the fidoRegistration object.
// Must only be called after pageWork() has populated fidoRegistration.
function populateCurrentPasskey() {
    if (fidoRegistration == null) {
        return;
    }
    const attrs = fidoRegistration.attributes != null ? fidoRegistration.attributes : {};
    document.getElementById("namevaluediv").textContent =
        attrs.nickname != null ? attrs.nickname : "Unknown";
    const description = attrs.discription != null ? attrs.discription : lookupFIDODescription(attrs.aaGuid);
    let algstr = coseAlgorithmNames[''+attrs.credentialPublicKeyAlgorithm];
    if (algstr == null) {
        algstr = "Unknown";
    }

    document.getElementById("descriptionvaluediv").textContent = description;
    document.getElementById("providerhintvaluediv").textContent = description;
    const algDiv = document.getElementById("algvaluediv");
    algDiv.textContent = algstr;
    setAlgTileColor(algDiv, attrs.credentialPublicKeyAlgorithm);
    showDiv("currentpasskeydiv");
}

// Switch the card to the "refresh succeeded" view.
// Must only be called after newFIDORegistration has been populated.
function showRefreshSuccess() {
    document.getElementById("titlediv").textContent = "Success";
    document.getElementById("introtextdiv").textContent = "Your passkey has been successfully refreshed!";
    document.getElementById("currentpasskeytitle").textContent = "Old passkey (deleted on server)";

    // show the new passkey details
    if (newFIDORegistration != null) {
        const newAttrs = newFIDORegistration.attributes != null ? newFIDORegistration.attributes : {};
        document.getElementById("newnamevaluediv").textContent =
            newAttrs.nickname != null ? newAttrs.nickname : "Unknown";
        document.getElementById("newdescriptionvaluediv").textContent =
            newAttrs.discription != null ? newAttrs.discription : lookupFIDODescription(newAttrs.aaGuid);

        // as for the current passkey, the algorithm is derived client-side from the COSE key
        let newAlg = newAttrs.credentialPublicKeyAlgorithm;
        if (newAlg == null && newAttrs.credentialPublicKey != null) {
            try {
                const COSEkey = CBOR.decode(myencodingutil.bytesToArrayBuffer(myencodingutil.b64ToBytes(newAttrs.credentialPublicKey)));
                newAlg = COSEkey["3"];
            } catch (e) {
                console.log("Error decoding new credentialPublicKey: " + e);
            }
        }
        const newAlgName = coseAlgorithmNames['' + newAlg];
        const newAlgDiv = document.getElementById("newalgvaluediv");
        newAlgDiv.textContent = newAlgName != null ? newAlgName : "Unknown";
        setAlgTileColor(newAlgDiv, newAlg);
        showDiv("newpasskeydiv");
    }

    // replace the provider hint with a thank you message
    document.getElementById("providerhintdiv").textContent = "Thank you for refreshing your passkey. Your old passkey has been deleted on the server. Please use your new passkey to login next time.";
    showDiv("providerhintdiv");

    // replace the buttons with a single continue button
    hideDiv("refreshbuttonsdiv");
    showDiv("continuebuttondiv");
}

function updateAttestationOptionsAttachmentHints(attestationOptions, attachment, transports) {
    let finalOptions = {
        attachment: null,
        hints: []
    }

    // attachment: the authenticatorAttachment of the sign-in assertion, if the browser reported one.
    // transports: the old passkey's transports, stored at registration.
    if (attachment === "platform") {
        finalOptions.attachment = "platform";
        finalOptions.hints = ["client-device"];
    } else {
        if (transports != null) {
            for (let i = 0; i < transports.length; i++) {
                let hint = null;
                let t = transports[i];
                if (t === "internal") {
                    // Skip if the user signed in from another device or a security key.
                    if (attachment !== "cross-platform") {
                        hint = "client-device";
                    }
                } else if (t === "hybrid") {
                    hint = "hybrid";
                } else if (["usb", "nfc", "ble", "smart-card"].indexOf(t) >= 0) {
                    hint = "security-key";
                }

                if (hint != null && finalOptions.hints.indexOf(hint) < 0) {
                    finalOptions.hints.push(hint);
                }
            }
        }
        // Security keys are cross-platform authenticators.
        if (attachment === "cross-platform" || finalOptions.hints.indexOf("security-key") >= 0) {
                finalOptions.attachment = "cross-platform";
        }
    }

    // update attestationOptions based on finalOptions
    if (finalOptions.attachment != null) {
        if (!attestationOptions.authenticatorSelection) {
            attestationOptions.authenticatorSelection = {};
        }
        attestationOptions.authenticatorSelection.authenticatorAttachment = finalOptions.attachment;
    }
    if (finalOptions.hints.length > 0) {
        attestationOptions.hints = finalOptions.hints;
    }
}        

function getAccessToken() {
    return new Promise((resolve, reject) => {
        const discoveryURL = getBaseURL() + '/oauth2/.well-known/openid-configuration';
        const redirect_uri = getBaseURL();
        let tokenEndpoint = null;
        let codeVerifier = null;

        // if we already have one, return it
        if (accessToken != null) {
            resolve(accessToken);
        } else {
            // 1. Fetch OIDC discovery configuration
            fetch(discoveryURL)
            .then((rsp) => {
                if (!rsp.ok) {
                    throw new Error("Failed to fetch OIDC discovery configuration: " + rsp.status);
                }
                return rsp.json();
            })
            .then((discoveryData) => {
                const authorizationEndpoint = discoveryData.authorization_endpoint;
                tokenEndpoint = discoveryData.token_endpoint;
                if (!authorizationEndpoint || !tokenEndpoint) {
                    throw new Error("OIDC discovery metadata missing authorization_endpoint or token_endpoint");
                }

                // 2. Generate PKCE code_verifier and code_challenge (S256)
                const randomBytes = new Uint8Array(32);
                crypto.getRandomValues(randomBytes);
                codeVerifier = myencodingutil.bytesToB64u(Array.from(randomBytes));

                const verifierBytes = new TextEncoder().encode(codeVerifier);
                return crypto.subtle.digest("SHA-256", verifierBytes).then((digest) => {
                    const codeChallenge = myencodingutil.bytesToB64u(new Uint8Array(digest));
                    const authUrl = new URL(authorizationEndpoint);
                    authUrl.searchParams.set("response_type", "code");
                    authUrl.searchParams.set("client_id", OIDC_CLIENT_ID);
                    authUrl.searchParams.set("prompt", "none");
                    authUrl.searchParams.set("scope", "openid");
                    authUrl.searchParams.set("redirect_uri", redirect_uri);
                    authUrl.searchParams.set("code_challenge", codeChallenge);
                    authUrl.searchParams.set("code_challenge_method", "S256");
                    return authUrl.toString();
                });
            }).then((authUrlStr) => {
                // 3. Perform authorization request with PKCE and prompt=none
                return fetch(authUrlStr, {
                    method: "GET",
                    credentials: "include"
                });
            }).then((authResponse) => {
                // 4. Extract authorization code from the redirected response URL
                if (!authResponse.url) {
                    throw new Error("No URL found in authorization response (status: " + authResponse.status + ")");
                }

                const redirectUrl = new URL(authResponse.url);
                const authError = redirectUrl.searchParams.get("error");
                const authErrorDescription = redirectUrl.searchParams.get("error_description");
                if (authError) {
                    throw new Error("Authorization error: " + authError + (authErrorDescription ? " - " + authErrorDescription : ""));
                }

                const authCode = redirectUrl.searchParams.get("code");
                if (!authCode) {
                    throw new Error("Authorization code not found in response URL: " + authResponse.url);
                }

                // 5. Perform token exchange at token_endpoint
                const tokenParams = new URLSearchParams();
                tokenParams.set("grant_type", "authorization_code");
                tokenParams.set("client_id", OIDC_CLIENT_ID);
                tokenParams.set("redirect_uri", redirect_uri);
                tokenParams.set("code", authCode);
                tokenParams.set("code_verifier", codeVerifier);

                return fetch(tokenEndpoint, {
                    method: "POST",
                    headers: {
                        "Content-Type": "application/x-www-form-urlencoded",
                        "Accept": "application/json"
                    },
                    body: tokenParams.toString()
                });
            }).then((tokenResponse) => {
                if (!tokenResponse.ok) {
                    return tokenResponse.text().then((errorText) => {
                        throw new Error("Token exchange failed with status " + tokenResponse.status + ": " + errorText);
                    });
                }
                return tokenResponse.json();
            })
            .then((tokenData) => {
                if (!tokenData.access_token) {
                    throw new Error("Token response missing access_token");
                }
                accessToken = tokenData.access_token
                resolve(accessToken);
            })
            .catch((err) => {
                reject(err);
            });
        }
    });
}

// button click handlers - to be implemented
function doPasskeyRefresh() {
    // disable the refresh button to prevent double-click style race conditions
    hideDiv('errordiv');
    document.getElementById("passkeyRefreshButton").disabled = true;

    // fetch options
    let errorResponse = false;
    let rspStatus = null;
    let candidateNickname = null;
    let signalOptions = {};

    getAccessToken()
    .then((at) => {
        // global accessToken is already set now

        return fetch(
            getBaseURL() + '/v2.0/factors/fido2/relyingparties/'+rpUuid+'/attestation/options',
            {
                method: "POST",
                headers: {
                    "Content-type": "application/json",
                    "Accept": "application/json",
                    "Authorization": "Bearer " + accessToken
                },
                body: JSON.stringify({})
            }
        );
    }).then((rsp) => {
        errorResponse = !rsp.ok;
        rspStatus = rsp.status;
        return rsp.json();
    }).then((jsonRsp) => {
        if (errorResponse) {
            throw new Error("Unexpected HTTP response code fetching attestation options: " + rspStatus + " Body: " + JSON.stringify(jsonRsp));
        }
        return jsonRsp;
    }).then((attestationOptions) => {
        console.log("Received attestation options: " + JSON.stringify(attestationOptions));

        // invoke navigator.credentials.create with these options

        // also start setting up the signal options
        signalOptions.rpId = attestationOptions.rp.id;
        signalOptions.userId = attestationOptions.user.id;
        signalOptions.allAcceptedCredentialIds = [];

        // remove the status and errorMessage keys
        delete attestationOptions["status"];
        delete attestationOptions["errorMessage"];
    
        // massage some of the b64u fields into the required ArrayBuffer types
        attestationOptions.user.id = new Uint8Array(myencodingutil.b64uToBytes(attestationOptions.user.id));
        attestationOptions.challenge = new Uint8Array(myencodingutil.b64uToBytes(attestationOptions.challenge));

        if (attestationOptions["excludeCredentials"] != null && attestationOptions["excludeCredentials"].length > 0) {
            let newExcludeCredentials = [];
            for (let i = 0; i < attestationOptions["excludeCredentials"].length; i++) {
                // don't include the current credential in the excludeCredentials list
                if (attestationOptions.excludeCredentials[i].id != fidoRegistration.attributes.credentialId) {
                    newExcludeCredentials.push({
                        "id": new Uint8Array(myencodingutil.b64uToBytes(attestationOptions.excludeCredentials[i].id)),
                        "type": "public-key"
                    });

                    // we will keep this in the list to signal as well
                    signalOptions.allAcceptedCredentialIds.push(attestationOptions.excludeCredentials[i].id);
                }
            }
            attestationOptions["excludeCredentials"] = newExcludeCredentials;
        }
        
        // filter pubKeyCredParams to those that we want and the server supports
        let newpubKeyCredParams = [];
        for (let i = 0; i < attestationOptions.pubKeyCredParams.length; i++) {
            if (upgradeCredentialAlgorithmsIds.indexOf(attestationOptions.pubKeyCredParams[i].alg) >= 0
                // disabling this check because we may need to support refresh of same->same alg to prevent
                // bad user experience when we though an authenticator could upgrade but it actually couldn't
                // && toBeUpgradedAlgorithmIds.indexOf(attestationOptions.pubKeyCredParams[i].alg) < 0
            ) {
                newpubKeyCredParams.push(attestationOptions.pubKeyCredParams[i]);
            }
        }
        attestationOptions.pubKeyCredParams = newpubKeyCredParams;

        // Set up attestation and initial authenticator requirements
        attestationOptions.attestation = "direct";
        // these are all we intend to support for this flow
        attestationOptions.attestationFormats = ["packed", "tpm", "android-key", "android-safetynet", "apple", "none"];
        attestationOptions.authenticatorSelection = {
            "requireResidentKey": true,
            "userVerification":"preferred"
        }

        // Tweak credential hints and authenticatorAttachment based on transports from the old credential
        var lastLoginAuthenticatorAttachment = null; // if we figure out how to get this in future, populate it.
        updateAttestationOptionsAttachmentHints(attestationOptions, lastLoginAuthenticatorAttachment, fidoRegistration.attributes.transports);

        var credCreateOptions = { "publicKey": attestationOptions };
        console.log("Calling navigator.credentials.create with options: " + JSON.stringify(credCreateOptions));

        // call the webauthn API
        return navigator.credentials.create(credCreateOptions);
    }).then((attestationResponse) => {
        // marshall the important parts of the response into an object which we'll later send to the server for validation
        let clientDataJSONB64u = myencodingutil.bytesToB64u(myencodingutil.arrayBufferToBytes(attestationResponse.response.clientDataJSON));
        let attestationObjectCBORB64u = myencodingutil.bytesToB64u(myencodingutil.arrayBufferToBytes(attestationResponse.response.attestationObject));
        let clientExtensionResults = attestationResponse.getClientExtensionResults();
        
        let attestationResponseObject = {};
        attestationResponseObject["id"] = attestationResponse.id;
        attestationResponseObject["rawId"] = attestationResponse.id;
        attestationResponseObject["type"] = "public-key";
        attestationResponseObject["response"] = {
                "clientDataJSON": clientDataJSONB64u,
                "attestationObject": attestationObjectCBORB64u
        };
        
        // if there are extensions results, include those
        if (clientExtensionResults != null) {
            attestationResponseObject["getClientExtensionResults"] = clientExtensionResults;
        }
        
        // if transports are available, include them in the response
        if (attestationResponse.response.getTransports !== undefined) {
            attestationResponseObject["getTransports"] = attestationResponse.response.getTransports();
        }
        
        // if authenticatorAttachment is available, include it in the response
        if (attestationResponse.authenticatorAttachment !== null) {
            attestationResponseObject["authenticatorAttachment"] = attestationResponse.authenticatorAttachment;
        }

        // generate a new nickname for this because it may well be with a different provider
        // as we don't know what the user actually did
        attestationResponseObject["nickname"] = generatePasskeyNickname(attestationResponseObject);

        // enable it automatically
        attestationResponseObject["enabled"] = true;

        return attestationResponseObject;
    }).then((attestationResponseObject) => {
        console.log("Final attestationResponseObject: " + JSON.stringify(attestationResponseObject));

        return fetch(
            getBaseURL() + '/v2.0/factors/fido2/relyingparties/'+rpUuid+'/attestation/result',
            {
                method: "POST",
                headers: {
                    "Content-type": "application/json",
                    "Accept": "application/json",
                    "Authorization": "Bearer " + accessToken
                },
                body: JSON.stringify(attestationResponseObject)
            }
        );
    }).then((rsp) => {
        errorResponse = !rsp.ok;
        rspStatus = rsp.status;
        return rsp.json();
    }).then((jsonRsp) => {
        if (errorResponse) {
            throw new Error("Unexpected HTTP response code posting attestation result: " + rspStatus + " Body: " + JSON.stringify(jsonRsp));
        }

        newFIDORegistration = jsonRsp;

        // the new registration should be in the signal list
        signalOptions.allAcceptedCredentialIds.push(newFIDORegistration.attributes.credentialId);

    }).then(() => {
        // delete the old registration
        // I did consider disabling it, but it shouldn't be used again
        console.log("Deleting old passkey registration: " + fidoRegistration.id);
        return fetch(
            getBaseURL() + '/v2.0/factors/fido2/registrations/' + fidoRegistration.id,
            {
                method: "DELETE",
                headers: {
                    "Accept": "application/json",
                    "Authorization": "Bearer " + accessToken
                }
            }
        );                
    }).then((rsp) => {
        console.log("old passkey delete attempt completed");
        errorResponse = !rsp.ok;
        rspStatus = rsp.status;
        if (errorResponse) {
            return rsp.json();
        } else {
            return null;
        }
    }).then((jsonRsp) => {
        if (errorResponse) {
            throw new Error("Unexpected HTTP response code deleting old registration: " + rspStatus + " Body: " + jsonRsp ? JSON.stringify(jsonRsp): "null");
        }                

        showRefreshSuccess();

        // if the signal API is available then call signalAllAcceptedCredentialsOptions 
        // with the list consisting of those sent in the excludeCredentials list, plus
        // this new one
        if (signalAllAcceptedCredentialsAvailable) {
            return signalCurrentCredentials(signalOptions);
        }
    }).catch((err) => {
        console.log("Error: " + err);
        displayError(err);

        // re-enable the passkey refresh button
        document.getElementById("passkeyRefreshButton").disabled = false;
    });  
}

function signalCurrentCredentials(signalOptions) {
    if (signalAllAcceptedCredentialsAvailable) {
        console.log("Calling signalAllAcceptedCredentials with: " + JSON.stringify(signalOptions));
        return PublicKeyCredential.signalAllAcceptedCredentials(signalOptions)
        .then(() => {
            console.log("PublicKeyCredential.signalAllAcceptedCredentials completed");
        }).catch((error) => {
            console.log(error);
        });		
    }
    return null;
}

function doSkipRefresh() {
    let f = document.getElementById("passkeyRefreshForm");
    f["operation"].value = "done";
    document.getElementById("checkingdiv").textContent = "Skipping passkey refresh";
    f.submit();
}

// timer used to automatically continue when the current passkey needs no upgrade
var autoContinueTimer = null;

// show a countdown on the Continue button and continue automatically when it reaches zero
function startAutoContinueCountdown(seconds) {
    const button = document.getElementById("continueButton");
    let remaining = seconds;
    button.value = "Continue ... " + remaining;
    autoContinueTimer = setInterval(() => {
        remaining--;
        if (remaining <= 0) {
            doContinue();
        } else {
            button.value = "Continue ... " + remaining;
        }
    }, 1000);
}

function doContinue() {
    if (autoContinueTimer != null) {
        clearInterval(autoContinueTimer);
        autoContinueTimer = null;
    }
    let f = document.getElementById("passkeyRefreshForm");
    f["operation"].value = "done";
    document.getElementById("checkingdiv").textContent = "Passkey refresh complete";
    f.submit();
}

// Build a text-only table cell
function makeTextCell(text) {
    const td = document.createElement("td");
    td.textContent = text;
    return td;
}

// The single popup menu of operations is shared by all rows; it is fixed-position
// so that it is not clipped by the scrolling table wrapper
var openMenuButton = null;

function closeOperationsMenu(returnFocus) {
    document.getElementById("opsmenu").style.display = "none";
    if (openMenuButton != null) {
        openMenuButton.setAttribute("aria-expanded", "false");
        if (returnFocus) {
            openMenuButton.focus();
        }
        openMenuButton = null;
    }
}

function openOperationsMenu(button, reg) {
    closeOperationsMenu();
    const menu = document.getElementById("opsmenu");
    menu.replaceChildren();

    const operations = [
        ["Test", testPasskey],
        [reg.enabled ? "Disable" : "Enable", reg.enabled ? disablePasskey : enablePasskey],
        ["Modify", modifyPasskey],
        ["Remove", removePasskey]
    ];
    operations.forEach(([label, fn]) => {
        const item = document.createElement("button");
        item.type = "button";
        item.className = "ops-menu-item";
        item.setAttribute("role", "menuitem");
        item.textContent = label;
        item.addEventListener("click", (event) => {
            event.stopPropagation();
            closeOperationsMenu();
            fn(reg);
        });
        menu.appendChild(item);
    });

    // position below the button, right-aligned with it
    const rect = button.getBoundingClientRect();
    menu.style.top = rect.bottom + "px";
    menu.style.right = (document.documentElement.clientWidth - rect.right) + "px";
    menu.style.display = "block";
    button.setAttribute("aria-expanded", "true");
    openMenuButton = button;
    menu.firstChild.focus();
}

document.addEventListener("click", (event) => {
    if (openMenuButton != null && !document.getElementById("opsmenu").contains(event.target)) {
        closeOperationsMenu();
    }
    if (removeReg != null && !document.getElementById("removedialog").contains(event.target)) {
        closeRemoveDialog();
    }
});
document.addEventListener("keydown", (event) => {
    if (event.key === "Escape") {
        if (openMenuButton != null) {
            closeOperationsMenu(true);
        }
        if (removeReg != null) {
            closeRemoveDialog(true);
        }
    }
});
window.addEventListener("resize", () => {
    closeOperationsMenu();
    closeRemoveDialog();
});
window.addEventListener("scroll", () => {
    closeOperationsMenu();
    closeRemoveDialog();
}, true);

// current sort of the table - initially most recently created first
var sortKey = "created";
var sortDirection = "desc";
var registrationsLoaded = false;

function getSortValue(reg, key) {
    const attrs = reg.attributes != null ? reg.attributes : {};
    if (key === "name") {
        return (attrs.nickname != null ? attrs.nickname : "").toLowerCase();
    }
    if (key === "algorithm") {
        const algName = coseAlgorithmNames['' + attrs.credentialPublicKeyAlgorithm];
        return algName != null ? algName.toLowerCase() : "";
    }
    return Date.parse(reg.created) || 0;
}

function compareRegistrations(a, b) {
    const va = getSortValue(a, sortKey);
    const vb = getSortValue(b, sortKey);
    const result = typeof va === "string" ? va.localeCompare(vb) : va - vb;
    return sortDirection === "asc" ? result : -result;
}

// reflect the current sort in the column headers
function updateSortIndicators() {
    document.querySelectorAll("th[data-sort-key]").forEach((th) => {
        const active = th.dataset.sortKey === sortKey;
        th.setAttribute("aria-sort", active ? (sortDirection === "asc" ? "ascending" : "descending") : "none");
        th.querySelector(".sort-indicator").textContent = active ? (sortDirection === "asc" ? "\u25B2" : "\u25BC") : "\u2195";
    });
}

// sort by the given column; selecting the current column again reverses the direction
function setSort(key) {
    if (sortKey === key) {
        sortDirection = sortDirection === "asc" ? "desc" : "asc";
    } else {
        sortKey = key;
        sortDirection = key === "created" ? "desc" : "asc";
    }
    updateSortIndicators();
    if (registrationsLoaded) {
        renderFIDORegistrationsTable();
    }
}

// Render the fidoRegistrations array into the passkeys table
function renderFIDORegistrationsTable() {
    registrationsLoaded = true;
    closeOperationsMenu();
    closeRemoveDialog();
    clearRowToast();
    const tbody = document.getElementById("passkeystablebody");
    tbody.replaceChildren();

    [...fidoRegistrations].sort(compareRegistrations).forEach((reg) => {
        const attrs = reg.attributes != null ? reg.attributes : {};
        const tr = document.createElement("tr");
        tr.dataset.regId = reg.id;

        // Name
        tr.appendChild(makeTextCell(attrs.nickname != null ? attrs.nickname : "Unknown"));

        // Vendor description
        tr.appendChild(makeTextCell(attrs.description != null ? attrs.description : "unknown"));

        // Vendor icon - only render data: image URIs; otherwise leave blank
        const iconTd = document.createElement("td");
        if (typeof attrs.icon === "string" && attrs.icon.startsWith("data:image/")) {
            const img = document.createElement("img");
            img.className = "vendor-icon";
            img.src = attrs.icon;
            img.alt = "";
            iconTd.appendChild(img);
        }
        tr.appendChild(iconTd);

        // Created - converted to local time, including the timezone
        const createdDate = new Date(reg.created);
        tr.appendChild(makeTextCell(isNaN(createdDate) ? "Unknown" :
            createdDate.toLocaleString(undefined, { dateStyle: "medium", timeStyle: "long" })));

        // Algorithm (human-friendly name)
        const algName = coseAlgorithmNames['' + attrs.credentialPublicKeyAlgorithm];
        const algTd = document.createElement("td");
        const algSpan = document.createElement("span");
        algSpan.className = "alg-tile";
        algSpan.textContent = algName != null ? algName : "Unknown";
        setAlgTileColor(algSpan, attrs.credentialPublicKeyAlgorithm);
        algTd.appendChild(algSpan);
        tr.appendChild(algTd);

        // Enabled
        tr.appendChild(makeTextCell(reg.enabled ? "Y" : "N"));

        // Synced
        const synced = attrs.backupEligibility === true && attrs.backupState === true;
        const syncedTd = document.createElement("td");
        const syncedSpan = document.createElement("span");
        syncedSpan.textContent = synced ? "Y" : "N";
        syncedSpan.setAttribute("aria-label", synced ? "Synced" : "Not synced");
        syncedTd.appendChild(syncedSpan);
        tr.appendChild(syncedTd);

        // Operations - three-dots button which pops up the menu of operations
        const opsTd = document.createElement("td");
        opsTd.className = "operations";
        const menuBtn = document.createElement("button");
        menuBtn.type = "button";
        menuBtn.className = "kebab-btn";
        menuBtn.textContent = "\u22EE";
        menuBtn.setAttribute("aria-haspopup", "menu");
        menuBtn.setAttribute("aria-expanded", "false");
        menuBtn.setAttribute("aria-label", "Operations for " + (attrs.nickname != null ? attrs.nickname : "passkey"));
        menuBtn.addEventListener("click", (event) => {
            event.stopPropagation();
            if (openMenuButton === menuBtn) {
                closeOperationsMenu();
            } else {
                openOperationsMenu(menuBtn, reg);
            }
        });
        opsTd.appendChild(menuBtn);
        tr.appendChild(opsTd);

        // Refresh - a button if refresh is available, otherwise N/A
        const aaguid = attrs.aaGuid != null ? ('' + attrs.aaGuid).toLowerCase() : null;
        const refreshAvailable = toBeUpgradedAlgorithmIds.indexOf(attrs.credentialPublicKeyAlgorithm) >= 0 &&
            aaguid != null && upgradeableAAGUIDs.indexOf(aaguid) >= 0;
        if (refreshAvailable) {
            const refreshTd = document.createElement("td");
            const refreshBtn = document.createElement("button");
            refreshBtn.type = "button";
            refreshBtn.className = "btn btn-blue btn-small";
            refreshBtn.textContent = "Refresh";
            refreshBtn.addEventListener("click", () => refreshPasskey(reg));
            refreshTd.appendChild(refreshBtn);
            tr.appendChild(refreshTd);
        } else {
            tr.appendChild(makeTextCell("N/A"));
        }

        tbody.appendChild(tr);
    });

    const hasRegistrations = fidoRegistrations.length > 0;
    document.getElementById("passkeystable").style.display = hasRegistrations ? "table" : "none";
    document.getElementById("nopasskeysdiv").style.display = hasRegistrations ? "none" : "block";

}

// test the passkey
function testPasskey(reg) {
    console.log("testPasskey called for " + reg.id);
    hideDiv("errordiv");
    clearRowToast();
    getAccessToken()
    .then((at) => {
        return fetch(
                getBaseURL() + '/v2.0/factors/fido2/relyingparties/'+encodeURIComponent(reg.references.rpUuid)+'/assertion/options',
                {
                    method: "POST",
                    headers: {
                        "Content-type": "application/json",
                        "Accept": "application/json",
                        "Authorization": "Bearer " + accessToken
                    },
                    body: JSON.stringify({})
                }
            );
    }).then((rsp) => {
        errorResponse = !rsp.ok;
        rspStatus = rsp.status;
        return rsp.json();
    }).then((jsonRsp) => {
        if (errorResponse) {
            throw new Error("Unexpected HTTP response code fetching assertion options: " + rspStatus + " Body: " + JSON.stringify(jsonRsp));
        }
        return jsonRsp;
    }).then((assertionOptions) => {
        console.log("Received assertion options: " + JSON.stringify(assertionOptions));

        // invoke navigator.credentials.get with these options

        // remove the status and errorMessage keys
        delete assertionOptions["status"];
        delete assertionOptions["errorMessage"];
    
        // massage some of the b64u fields into the required ArrayBuffer types
        assertionOptions.challenge = new Uint8Array(myencodingutil.b64uToBytes(assertionOptions.challenge));

        // set allowCredentials to only the current registration
        assertionOptions.allowCredentials = [{
            "id": new Uint8Array(myencodingutil.b64uToBytes(reg.attributes.credentialId)),
            "type": "public-key"
        }];
        // it may have transports available also
        if (reg.attributes.transports) {
            assertionOptions.allowCredentials[0].transports = reg.attributes.transports;
        }
        
        assertionOptions.userVerification = "preferred";

        var credGetOptions = { "publicKey": assertionOptions };
        console.log("Calling navigator.credentials.get with options: " + JSON.stringify(credGetOptions));

        // call the webauthn API
        return navigator.credentials.get(credGetOptions);
    }).then((assertionResponse) => {
        // marshall the important parts of the response into an object which we'll later send to the server for validation
        let clientDataJSONB64u = myencodingutil.bytesToB64u(myencodingutil.arrayBufferToBytes(assertionResponse.response.clientDataJSON));
        let authenticatorDataCBORB64u = myencodingutil.bytesToB64u(myencodingutil.arrayBufferToBytes(assertionResponse.response.authenticatorData));
        let signatureB64u = myencodingutil.bytesToB64u(myencodingutil.arrayBufferToBytes(assertionResponse.response.signature));
        let userHandleB64u = myencodingutil.bytesToB64u(myencodingutil.arrayBufferToBytes(assertionResponse.response.userHandle));
        let clientExtensionResults = assertionResponse.getClientExtensionResults();
        let authenticatorAttachment = assertionResponse.authenticatorAttachment;
        
        assertionResponseObject = {};
        assertionResponseObject["id"] = assertionResponse.id;
        assertionResponseObject["rawId"] = assertionResponse.id;
        assertionResponseObject["type"] = "public-key";
        assertionResponseObject["response"] = {
                "clientDataJSON": clientDataJSONB64u,
                "authenticatorData": authenticatorDataCBORB64u,
                "signature": signatureB64u,
                "userHandle": userHandleB64u,
        };
        
        // if the new attestation object (WebAuthn L3) exists, include it
        if (assertionResponse.response["attestationObject"] != null) {
            let attestationObjectCBORB64u = myencodingutil.bytesToB64u(myencodingutil.arrayBufferToBytes(assertionResponse.response.attestationObject));
            assertionResponseObject.response["attestationObject"] = attestationObjectCBORB64u;
        }
        
        // if there are extensions results, include those
        if (clientExtensionResults != null) {
            assertionResponseObject["getClientExtensionResults"] = clientExtensionResults;
        }
        
        if (authenticatorAttachment != null) {
            assertionResponseObject["authenticatorAttachment"] = authenticatorAttachment;
        }

        return assertionResponseObject;        
    }).then((assertionResponseObject) => {
        console.log("Final assertionResponseObject: " + JSON.stringify(assertionResponseObject));

        return fetch(
            getBaseURL() + '/v2.0/factors/fido2/relyingparties/'+encodeURIComponent(reg.references.rpUuid)+'/assertion/result',
            {
                method: "POST",
                headers: {
                    "Content-type": "application/json",
                    "Accept": "application/json",
                    "Authorization": "Bearer " + accessToken
                },
                body: JSON.stringify(assertionResponseObject)
            }
        );
    }).then((rsp) => {
        errorResponse = !rsp.ok;
        rspStatus = rsp.status;
        return rsp.json();
    }).then((jsonRsp) => {
        if (errorResponse) {
            throw new Error("Unexpected HTTP response code posting assertion result: " + rspStatus + " Body: " + JSON.stringify(jsonRsp));
        }

        displayRowSuccess(reg, "Successful authentication");

    }).catch((err) => {
        console.log("Error: " + err);
        displayError(err);
    });
}

// Common helper to update a registration via the API (PUT /v2.0/factors/fido2/registrations/{id}).
// applyChange(r) makes the change to the registration object it is given; it is applied to a copy
// to build the request body, and to reg itself once the server accepts the update, after which
// the table is re-rendered. errorMessage is displayed if the update fails.
function updateRegistration(reg, applyChange, errorMessage) {
    hideDiv("errordiv");

    // PUT the full registration. credentialPublicKeyAlgorithm is a client-side addition which
    // is not part of the API schema, so leave it out.
    const updatedReg = JSON.parse(JSON.stringify(reg));
    applyChange(updatedReg);
    delete updatedReg.attributes.credentialPublicKeyAlgorithm;

    return getAccessToken()
    .then((at) => {
        return fetch(
            getBaseURL() + '/v2.0/factors/fido2/registrations/' + encodeURIComponent(reg.id),
            {
                method: "PUT",
                headers: {
                    "Accept": "application/json",
                    "Content-Type": "application/json",
                    "Authorization": "Bearer " + accessToken
                },
                body: JSON.stringify(updatedReg)
            }
        );
    }).then((rsp) => {
        console.log("registration update attempt completed");
        if (rsp.ok) {
            // success is 204 No Content - there is no body to parse
            return;
        }
        return rsp.text().then((body) => {
            throw new Error("Unexpected HTTP response code updating registration: " + rsp.status + " Body: " + body);
        });
    }).then(() => {
        // the server accepted the change so reflect it in the table
        applyChange(reg);
        renderFIDORegistrationsTable();
    }).catch((err) => {
        console.error(err);
        displayError(errorMessage);
    });
}

// enable the passkey
function enablePasskey(reg) {
    console.log("enablePasskey called for " + reg.id);
    updateRegistration(reg, (r) => { r.enabled = true; },
        "Unable to update the enabled state of the registration. Please try again later.");
}

// disable the passkey
function disablePasskey(reg) {
    console.log("disablePasskey called for " + reg.id);
    updateRegistration(reg, (r) => { r.enabled = false; },
        "Unable to update the enabled state of the registration. Please try again later.");
}

// open the dialog allowing the user to change the name of the passkey
var modifyReg = null;
function modifyPasskey(reg) {
    modifyReg = reg;
    const input = document.getElementById("modifynameinput");
    input.value = reg.attributes != null && reg.attributes.nickname != null ? reg.attributes.nickname : "";
    document.getElementById("modifydialog").showModal();
    input.select();
}

// called when the user confirms the modify dialog
function submitModifyPasskey() {
    const newName = document.getElementById("modifynameinput").value.trim();
    if (newName === "" || modifyReg == null) {
        return;
    }
    const reg = modifyReg;
    modifyReg = null;
    document.getElementById("modifydialog").close();
    updatePasskeyName(reg, newName);
}

// call the API to update the name (nickname) of the passkey; on success the table is re-rendered
function updatePasskeyName(reg, newName) {
    updateRegistration(reg, (r) => { r.attributes.nickname = newName; },
        "Unable to update the passkey name. Please try again later.");
}

var removeReg = null;
var removeReturnFocusEl = null;

function closeRemoveDialog(returnFocus) {
    const dialog = document.getElementById("removedialog");
    if (dialog != null) {
        dialog.style.display = "none";
    }
    if (returnFocus && removeReturnFocusEl != null) {
        removeReturnFocusEl.focus();
    }
    removeReg = null;
    removeReturnFocusEl = null;
}

// open a small confirmation popover over the operations cell for the registration being removed
function removePasskey(reg) {
    closeRemoveDialog();
    removeReg = reg;
    const row = document.querySelector('#passkeystablebody tr[data-reg-id="' + CSS.escape(reg.id) + '"]');
    const opsCell = row != null ? row.querySelector("td.operations") : null;
    removeReturnFocusEl = opsCell != null ? opsCell.querySelector(".kebab-btn") : null;

    const name = reg.attributes != null && reg.attributes.nickname != null ? reg.attributes.nickname : reg.id;
    document.getElementById("removedialogmsg").textContent = 'Delete passkey "' + name + '"?';

    const dialog = document.getElementById("removedialog");
    if (opsCell != null) {
        const rect = opsCell.getBoundingClientRect();
        dialog.style.top = Math.max(8, rect.top) + "px";
        dialog.style.right = Math.max(8, document.documentElement.clientWidth - rect.right) + "px";
    }
    dialog.style.display = "block";
    document.getElementById("removecancelbutton").focus();
}

function confirmRemovePasskey() {
    if (removeReg == null) {
        return;
    }
    const reg = removeReg;
    closeRemoveDialog();
    deletePasskey(reg);
}

// delete the passkey via DELETE /v2.0/factors/fido2/registrations/{id}
function deletePasskey(reg) {
    console.log("deletePasskey called for " + reg.id);
    hideDiv("errordiv");

    return getAccessToken()
    .then((at) => {
        return fetch(
            getBaseURL() + '/v2.0/factors/fido2/registrations/' + encodeURIComponent(reg.id),
            {
                method: "DELETE",
                headers: {
                    "Accept": "application/json",
                    "Authorization": "Bearer " + accessToken
                }
            }
        );
    }).then((rsp) => {
        console.log("registration delete attempt completed");
        if (rsp.ok) {
            // success is 204 No Content - there is no body to parse
            return;
        }
        return rsp.text().then((body) => {
            throw new Error("Unexpected HTTP response code deleting registration: " + rsp.status + " Body: " + body);
        });
    }).then(() => {
        fidoRegistrations = fidoRegistrations.filter((r) => r.id !== reg.id);
        renderFIDORegistrationsTable();
    }).catch((err) => {
        console.error(err);
        displayError("Unable to remove the passkey. Please try again later.");
    });
}

function resolveRpUuid(reg) {
    if (reg != null && reg.references != null && reg.references.rpUuid != null) {
        return Promise.resolve(reg.references.rpUuid);
    }
    if (rpUuid != null) {
        return Promise.resolve(rpUuid);
    }
    if (fidoRegistrations.length > 0 && fidoRegistrations[0].references != null && fidoRegistrations[0].references.rpUuid != null) {
        rpUuid = fidoRegistrations[0].references.rpUuid;
        return Promise.resolve(rpUuid);
    }

    let errorResponse = false;
    let rspStatus = null;
    return fetch(
        getBaseURL() + '/v2.0/factors/fido2/relyingparties',
        {
            method: "POST",
            headers: {
                "Content-Type": "application/json",
                "Accept": "application/json",
                "Authorization": "Bearer " + accessToken
            },
            body: JSON.stringify({ "origin": location.origin })
        }
    ).then((rsp) => {
        errorResponse = !rsp.ok;
        rspStatus = rsp.status;
        return rsp.json();
    }).then((jsonRsp) => {
        if (errorResponse || !jsonRsp.fido2 || jsonRsp.fido2.length === 0) {
            throw new Error("Unable to determine FIDO2 relying party UUID: " + rspStatus + " Body: " + JSON.stringify(jsonRsp));
        }
        rpUuid = jsonRsp.fido2[0].id;
        return rpUuid;
    });
}

function createPasskeyRegistration({ reg = null, isRefresh = false } = {}) {
    hideDiv("errordiv");
    const addBtn = document.getElementById("addpasskeybutton");
    if (addBtn != null) {
        addBtn.disabled = true;
    }

    let errorResponse = false;
    let rspStatus = null;
    let resolvedRpUuid = null;
    let signalOptions = {};

    return getAccessToken()
    .then(() => resolveRpUuid(reg))
    .then((id) => {
        resolvedRpUuid = id;
        return fetch(
            getBaseURL() + '/v2.0/factors/fido2/relyingparties/' + encodeURIComponent(resolvedRpUuid) + '/attestation/options',
            {
                method: "POST",
                headers: {
                    "Content-type": "application/json",
                    "Accept": "application/json",
                    "Authorization": "Bearer " + accessToken
                },
                body: JSON.stringify({})
            }
        );
    }).then((rsp) => {
        errorResponse = !rsp.ok;
        rspStatus = rsp.status;
        return rsp.json();
    }).then((jsonRsp) => {
        if (errorResponse) {
            throw new Error("Unexpected HTTP response code fetching attestation options: " + rspStatus + " Body: " + JSON.stringify(jsonRsp));
        }
        return jsonRsp;
    }).then((attestationOptions) => {
        console.log("Received attestation options: " + JSON.stringify(attestationOptions));

        signalOptions.rpId = attestationOptions.rp.id;
        signalOptions.userId = attestationOptions.user.id;
        signalOptions.allAcceptedCredentialIds = [];

        delete attestationOptions["status"];
        delete attestationOptions["errorMessage"];

        attestationOptions.user.id = new Uint8Array(myencodingutil.b64uToBytes(attestationOptions.user.id));
        attestationOptions.challenge = new Uint8Array(myencodingutil.b64uToBytes(attestationOptions.challenge));

        if (attestationOptions["excludeCredentials"] != null && attestationOptions["excludeCredentials"].length > 0) {
            let newExcludeCredentials = [];
            const oldCredId = isRefresh && reg != null && reg.attributes != null ? reg.attributes.credentialId : null;
            for (let i = 0; i < attestationOptions["excludeCredentials"].length; i++) {
                const cred = attestationOptions.excludeCredentials[i];
                if (isRefresh && cred.id === oldCredId) {
                    continue;
                }
                newExcludeCredentials.push({
                    "id": new Uint8Array(myencodingutil.b64uToBytes(cred.id)),
                    "type": "public-key"
                });
                signalOptions.allAcceptedCredentialIds.push(cred.id);
            }
            attestationOptions["excludeCredentials"] = newExcludeCredentials;
        }

        if (isRefresh && attestationOptions.pubKeyCredParams != null) {
            let newPubKeyCredParams = [];
            for (let i = 0; i < attestationOptions.pubKeyCredParams.length; i++) {
                if (upgradeCredentialAlgorithmsIds.indexOf(attestationOptions.pubKeyCredParams[i].alg) >= 0) {
                    newPubKeyCredParams.push(attestationOptions.pubKeyCredParams[i]);
                }
            }
            attestationOptions.pubKeyCredParams = newPubKeyCredParams;
        }

        attestationOptions.attestation = "direct";
        attestationOptions.attestationFormats = ["packed", "tpm", "android-key", "android-safetynet", "apple", "none"];
        attestationOptions.authenticatorSelection = {
            "requireResidentKey": true,
            "userVerification": "preferred"
        };

        if (isRefresh && reg != null) {
            const transports = reg.attributes != null ? reg.attributes.transports : null;
            updateAttestationOptionsAttachmentHints(attestationOptions, null, transports);
        }

        const credCreateOptions = { "publicKey": attestationOptions };
        console.log("Calling navigator.credentials.create with options: " + JSON.stringify(credCreateOptions));

        return navigator.credentials.create(credCreateOptions);
    }).then((attestationResponse) => {
        const clientDataJSONB64u = myencodingutil.bytesToB64u(myencodingutil.arrayBufferToBytes(attestationResponse.response.clientDataJSON));
        const attestationObjectCBORB64u = myencodingutil.bytesToB64u(myencodingutil.arrayBufferToBytes(attestationResponse.response.attestationObject));
        const clientExtensionResults = attestationResponse.getClientExtensionResults();

        const attestationResponseObject = {
            "id": attestationResponse.id,
            "rawId": attestationResponse.id,
            "type": "public-key",
            "response": {
                "clientDataJSON": clientDataJSONB64u,
                "attestationObject": attestationObjectCBORB64u
            }
        };

        if (clientExtensionResults != null) {
            attestationResponseObject["getClientExtensionResults"] = clientExtensionResults;
        }
        if (attestationResponse.response.getTransports !== undefined) {
            attestationResponseObject["getTransports"] = attestationResponse.response.getTransports();
        }
        if (attestationResponse.authenticatorAttachment !== null) {
            attestationResponseObject["authenticatorAttachment"] = attestationResponse.authenticatorAttachment;
        }

        attestationResponseObject["nickname"] = generatePasskeyNickname(attestationResponseObject);
        attestationResponseObject["enabled"] = true;

        return attestationResponseObject;
    }).then((attestationResponseObject) => {
        console.log("Final attestationResponseObject: " + JSON.stringify(attestationResponseObject));

        return fetch(
            getBaseURL() + '/v2.0/factors/fido2/relyingparties/' + encodeURIComponent(resolvedRpUuid) + '/attestation/result',
            {
                method: "POST",
                headers: {
                    "Content-type": "application/json",
                    "Accept": "application/json",
                    "Authorization": "Bearer " + accessToken
                },
                body: JSON.stringify(attestationResponseObject)
            }
        );
    }).then((rsp) => {
        errorResponse = !rsp.ok;
        rspStatus = rsp.status;
        return rsp.json();
    }).then((jsonRsp) => {
        if (errorResponse) {
            throw new Error("Unexpected HTTP response code posting attestation result: " + rspStatus + " Body: " + JSON.stringify(jsonRsp));
        }

        const newReg = jsonRsp;
        if (newReg.attributes != null && newReg.attributes.credentialPublicKey != null) {
            try {
                const COSEkey = CBOR.decode(myencodingutil.bytesToArrayBuffer(myencodingutil.b64ToBytes(newReg.attributes.credentialPublicKey)));
                newReg.attributes.credentialPublicKeyAlgorithm = COSEkey["3"];
            } catch (e) {
                console.log("Error decoding new credentialPublicKey: " + e);
            }
        }
        fidoRegistrations.push(newReg);

        if (newReg.attributes != null && newReg.attributes.credentialId != null) {
            signalOptions.allAcceptedCredentialIds.push(newReg.attributes.credentialId);
        }

        if (!isRefresh || reg == null) {
            return null;
        }

        console.log("Deleting old passkey registration: " + reg.id);
        return fetch(
            getBaseURL() + '/v2.0/factors/fido2/registrations/' + encodeURIComponent(reg.id),
            {
                method: "DELETE",
                headers: {
                    "Accept": "application/json",
                    "Authorization": "Bearer " + accessToken
                }
            }
        ).then((rsp) => {
            console.log("old passkey delete attempt completed");
            if (rsp.ok) {
                fidoRegistrations = fidoRegistrations.filter((r) => r.id !== reg.id);
                return;
            }
            return rsp.text().then((body) => {
                throw new Error("Unexpected HTTP response code deleting old registration: " + rsp.status + " Body: " + body);
            });
        });
    }).then(() => {
        renderFIDORegistrationsTable();
        if (isRefresh && reg != null) {
            showRefreshSuccessDialog(reg, fidoRegistrations[fidoRegistrations.length - 1]);
        }
        if (signalAllAcceptedCredentialsAvailable) {
            return signalCurrentCredentials(signalOptions);
        }
    }).catch((err) => {
        console.error(err);
        displayError(err);
    }).finally(() => {
        if (addBtn != null) {
            addBtn.disabled = false;
        }
    });
}

// add a new passkey
function addPasskey() {
    console.log("addPasskey called");
    createPasskeyRegistration({ isRefresh: false });
}

var pendingRefreshReg = null;

function populateRefreshPasskeyBox(prefix, reg) {
    const attrs = reg != null && reg.attributes != null ? reg.attributes : {};
    document.getElementById(prefix + "name").textContent =
        attrs.nickname != null ? attrs.nickname : "Unknown";
    const description = attrs.description != null
        ? attrs.description
        : lookupFIDODescription(attrs.aaGuid);
    document.getElementById(prefix + "description").textContent = description;

    let alg = attrs.credentialPublicKeyAlgorithm;
    if (alg == null && attrs.credentialPublicKey != null) {
        try {
            const COSEkey = CBOR.decode(myencodingutil.bytesToArrayBuffer(myencodingutil.b64ToBytes(attrs.credentialPublicKey)));
            alg = COSEkey["3"];
        } catch (e) {
            console.log("Error decoding credentialPublicKey: " + e);
        }
    }
    const algName = coseAlgorithmNames['' + alg];
    const algDiv = document.getElementById(prefix + "alg");
    algDiv.textContent = algName != null ? algName : "Unknown";
    setAlgTileColor(algDiv, alg);
}

// open a dialog suggesting the user use the same passkey provider before refreshing
function refreshPasskey(reg) {
    console.log("refreshPasskey called for " + reg.id);
    pendingRefreshReg = reg;
    const attrs = reg.attributes != null ? reg.attributes : {};
    const providerName = attrs.description != null
        ? attrs.description
        : lookupFIDODescription(attrs.aaGuid);
    document.getElementById("refreshprovidername").textContent = providerName;
    document.getElementById("refreshdialog").showModal();
}

function showRefreshSuccessDialog(oldReg, newReg) {
    populateRefreshPasskeyBox("refreshold", oldReg);

    if (newReg != null) {
        populateRefreshPasskeyBox("refreshnew", newReg);
        showDiv("refreshnewpasskeydiv");
    } else {
        hideDiv("refreshnewpasskeydiv");
    }

    document.getElementById("refreshsuccessdialog").showModal();
}

function confirmRefreshPasskey() {
    if (pendingRefreshReg == null) {
        return;
    }
    const reg = pendingRefreshReg;
    pendingRefreshReg = null;
    document.getElementById("refreshdialog").close();
    createPasskeyRegistration({ reg, isRefresh: true });
}

function pageWork() {
    console.log("pageWork called");

    // get an access token and go fetch all the FIDO registrations
    getAccessToken()
    .then((at) => {
        // global accessToken is already set now
        // get the registration
        return fetch(
            getBaseURL() + '/v2.0/factors/fido2/registrations',
            {
                method: "GET",
                headers: {
                    "Accept": "application/json",
                    "Authorization": "Bearer " + accessToken
                }
            }
        );                
    }).then((rsp) => {
        console.log("registrations retrieval attempt completed");
        errorResponse = !rsp.ok;
        rspStatus = rsp.status;
        return rsp.json();
    }).then((jsonRsp) => {
        if (errorResponse) {
            throw new Error("Unexpected HTTP response code retrieving registrations: " + rspStatus + " Body: " + JSON.stringify(jsonRsp));
        }

        if (jsonRsp.total > 0) {
            jsonRsp
            .fido2.filter((x) => x.attributes.rpId == location.hostname)
            .forEach((reg) => {
                // because this cannot be easily done at the server yet, we do it here
                const COSEkey = CBOR.decode(myencodingutil.bytesToArrayBuffer(myencodingutil.b64ToBytes(reg.attributes.credentialPublicKey)));
                reg.attributes.credentialPublicKeyAlgorithm = COSEkey["3"];

                fidoRegistrations.push(reg);
            })
        }

        // render the fidoRegistrations into a table
        // Here's the format of a sample registration
        /*
{
"id": "eee3db0d-b3c2-409e-96bc-a5f27c845c3f",
"userId": "50BCRQVNC0",
"type": "fido2",
"created": "2026-12-22T23:29:41.750Z",
"updated": "2026-12-22T23:29:41.750Z",
"enabled": true,
"validated": true,
"attributes": {
"attestationType": "None",
"attestationFormat": "none",
"nickname": "1Password-Tue, 22 Dec 2026 23:29:41 GMT  (synced)",
"userVerified": true,
"userPresent": true,
"credentialId": "O8oqjEfJeZiu6hm4R4h0W4r8m6YLDQs7Aar4nhTvKr1CepR4Fu47y35oOeDS",
"credentialPublicKey": "v2EzYy0zNmItMQNiLTJYQgD7twVyrpabvkLQ7X7JrGuW56FXMzJvVXu+vCkeThAmwQK3GLygwycylpvZT0QP/V3LC96pjF9n9fUWm0MxiSqiv2ExAmEzOCNiLTNYQgBbW5kGdEoLXIi8CmB18zOphbEAUhdyuZ2JhFPqk769HqnDIBzVCi/9X6yelE14svs851TOVpDVINs4Byax6KudxP8=",
"rpId": "myidp.ice.ibmcloud.com",
"counter": 0,
"aaGuid": "BADA5566-A7AA-401F-BD96-45619A55120D",
"icon": "data:image/svg+xml;base64,PHN2Zy...",
"description": "1Password",
"transports": [
    "internal",
    "hybrid"
],
"backupEligibility": true,
"backupState": true
},
"references": {
"rpUuid": "117b66c2-7e5b-41fa-a0ee-d321f1f5e6ce"
}
}               
        */

        renderFIDORegistrationsTable();


    }).catch((err) => {
        // an error at this point? 
        // best to just skip the refresh flow completely
        console.error(err);
        return;
    });
}


performWebAuthnFeatureDiscovery()
    .then((x) => {
        pageWork();
    });