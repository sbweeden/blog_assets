importClass(Packages.com.tivoli.am.fim.trustserver.sts.utilities.IDMappingExtUtils);
importClass(Packages.com.tivoli.am.fim.fido.mediation.FIDO2RegistrationHelper);
importMappingRule("MyTextEncoder");
importMappingRule("MyEncodingUtils");
importMappingRule("CBOR");

/****************************************************
 * Configuration
 ****************************************************/

// the RPID of the relying party - you can explicitly define this, or let it be derived from the origin header
//let RPID = "www.myidp.com";
let RPID = null;

// these are the credential algorithm ids we are willing to refresh to
// only the subset of those that the server is able and configured to 
// support will be sent back to the client during a passkey refresh

// -8 really shouldn't be in this list, but including it so I can use
// a yubikey for demonstration
let upgradeCredentialAlgorithmsIds = [
    /* -57, -56, */ -50, -49, -48, -36, -35
];

// algorithms in this list are considered sub-par and should be updraded if possible
let toBeUpgradedAlgorithmIds = [
    -7
];

// whitelist of AAGUIDs of authenticators that are known to support something upgradable
let upgradeableAAGUIDs = [
    "DEADBEEF-0000-0000-0000-DEADBEEF0000", // FIDONT virtual authenticator
    "EE882879-721C-4913-9775-3DFCCE97072A", // YubiKey 5 Series
    "531126D6-E717-415C-9320-3D9AA6981239", // Dashlane
    "BADA5566-A7AA-401F-BD96-45619A55120D" // 1Password
];

// mapping of COSE algorithm identifiers to their text description
// see https://www.iana.org/assignments/cose/cose.xhtml#algorithms
// and https://datatracker.ietf.org/doc/draft-ietf-jose-pq-composite-sigs/
let coseAlgorithmNames = {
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

/****************************************************
 * Globals
 ****************************************************/
let frh = new FIDO2RegistrationHelper();
let lfc = fido2ClientManager.getClient(getRPID());

/****************************************************
 * Utility functions
 ****************************************************/

function debugLog(str) {
    IDMappingExtUtils.traceString(str);
}

function dumpHeaders() {
    let headers = {};

    let headerNames = context.get(Scope.REQUEST,
			"urn:ibm:security:asf:request", "headers");
    if (headerNames != null) {
        for (let i = headerNames.iterator(); i.hasNext(); ) {
            let hName = i.next();
            /*
            let hVal = context.get(Scope.REQUEST,
			    "urn:ibm:security:asf:request:header", hName);
            */
            let hVals = context.get(Scope.REQUEST,
			    "urn:ibm:security:asf:request:headers", hName);
            headers[''+hName] = javaArrayToJSArray(hVals);
            //debugLog("hName: " + hName + " hVal: " + hVal + " hVals: " + hVals);
        }
    }
    debugLog("headers: " + JSON.stringify(headers));
}

function getRPID() {
    // if one is not explicitly defined, try to derive from the origin header sent from WebSEAL
    if (RPID != null) {
        return RPID;
    }

    let originVals = context.get(Scope.REQUEST, "urn:ibm:security:asf:request:headers", "origin");
    if (originVals != null && originVals.length > 0) {
        let origin = ''+originVals[0];
        try {
            RPID = new URL(String(origin).trim()).hostname;
            return RPID;
        } catch (e) {
            return null; // not a valid absolute URL
        }
    }

    return null;
}

function coseAlgToString(alg) {
    if (alg == null) {
        return "Unknown";
    }
    let key = '' + alg;
    return coseAlgorithmNames.hasOwnProperty(key) ? coseAlgorithmNames[key] : "Unknown (" + key + ")";
}

function javaArrayToJSArray(javaArray) {
    var jsArray = null;
    if (javaArray != null) {
		jsArray = [];
	    for (let i = 0; i < javaArray.length; i++) {
	            jsArray.push(''+javaArray[i]);
	    }
	}
    return jsArray;
}

function javaListToJSArray(javaList) {
    var jsArray = null;
    if (javaList != null) {
		jsArray = [];
	    for (let i = javaList.iterator(); i.hasNext(); ) {
            let nextStr = i.next();
	        jsArray.push(''+nextStr);
	    }
	}
    return jsArray;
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
        attestationOptions.authenticatorSelection.authenticatorAttachment = finalOptions.attachment;
    }
    if (finalOptions.hints.length > 0) {
        attestationOptions.hints = finalOptions.hints;
    }
}

function getInfomapUsername() {
	// get username from already authenticated user
	let result = context.get(Scope.REQUEST,
			"urn:ibm:security:asf:request:token:attribute", "username");

    // if not authenticated yet, we might be in an authentication policy where a 
    // previous mechanism setup who the user is, but the policy isn't complete so
    // check session context
    if (result == null) {
        result = context.get(Scope.SESSION, 
            "urn:ibm:security:asf:response:token:attributes", "username");
    }

	if (result != null) {
		// make it a javascript string - this prevents stringify issues later
		result = '' + result;
	}
	return result;
}

function getInfomapDisplayName() {
	// look for credential attribute displayName and use it if present
    // otherwise fallback to username
	let result = context.get(Scope.REQUEST,
			"urn:ibm:security:asf:request:token:attribute", "displayName");

    // it might be in the credential being built in a policy - check there next
    if (result == null) {
        result = context.get(Scope.SESSION, 
            "urn:ibm:security:asf:response:token:attributes", "displayName");

    }

    // fallback to username
    if (result == null) {
        result = getInfomapUsername();
    }

	if (result != null) {
		// make it a javascript string - this prevents stringify issues later
		result = '' + result;
	}
	return result;
}

// build the details we wish to use for display of a credential
function getCredentialPublicKeyAttributes(reg) {
    // get AAGUID of reg
    let aaguid = ''+reg.getAAGUID();

    // authenticator description derived from the AAGUID via the metadata, or Unknown if not found
    let description = reg.getMetadataDescription();
    description = (description != null && ('' + description).length > 0) ? '' + description : "Unknown";

    let pubKeyStr = ''+reg.getCredentialPublicKey();
    debugLog("getCredentialPublicKeyAttributes.pubKeyStr: " + pubKeyStr);
    var decodeResult = CBOR.decodeVariable((new Uint8Array(myencodingutil.b64uToBytes(pubKeyStr))).buffer);
    return {
        "aaguid": aaguid,
        "description": description,
        "alg": decodeResult["decodedObj"]["3"],
        "algName": coseAlgToString(decodeResult["decodedObj"]["3"]),
        "nickname": ''+reg.getFriendlyName()
    };
}

function shouldRefresh(reg, pageJSON) {
    pageJSON.credentialPublicKeyAttributes = getCredentialPublicKeyAttributes(reg);

    // if the credential algorithm of the current credential is in the "to-be-upgraded algorithms"
    // and the AAGUID of the registration is in a list of AAGUIDs known to support an acceptable
    // new algorithm, then we should upgrade
    let result = false;
    if (toBeUpgradedAlgorithmIds.indexOf(pageJSON.credentialPublicKeyAttributes.alg) >= 0) {
        if (upgradeableAAGUIDs.indexOf(pageJSON.credentialPublicKeyAttributes.aaguid.toUpperCase()) >= 0) {
            result = true;
        } else {
            debugLog("Current credential aaguid {"+pageJSON.credentialPublicKeyAttributes.aaguid+"} not in upgradeableAAGUIDs");    
        }
    } else {
        debugLog("Current credential algorithm {"+pageJSON.credentialPublicKeyAttributes.alg+"} not in toBeUpgradedAlgorithmIds");
    }

    return result;
}

function processAttestationOptions(pageJSON) {
    debugLog("Processing attestation options");
    let attestationOptionsStr = lfc.attestationOptions(JSON.stringify({
        username: getInfomapUsername(),
        displayName: getInfomapDisplayName(),
        authenticatorSelection: {
            residentKey: "required",
            userVerification: "required"
        },
        attestation: "direct"
    }));
    pageJSON.attestationOptions = JSON.parse(''+attestationOptionsStr);

    // also remember the user.id in session context for later use
    context.set(Scope.SESSION, "urn:myns", "user.id", pageJSON.attestationOptions.user.id);


    if (pageJSON.attestationOptions.status == "ok") {

        // setup client hints and authenticator attachment based on the previous
        // authentication ceremony if available and existing credentials transports 
        let attachment = getFFFIDO2Attachment();
        let jsTransports = [];
        let ff_fido2_id = getFFFIDO2ID();
        if (ff_fido2_id != null) {
            let reg = frh.getRegistrationByCredId(ff_fido2_id);
            if (reg != null) {
                let transportList = reg.getTransports();
                if (transportList != null && transportList.size() > 0) {
                    jsTransports = javaListToJSArray(transportList);
                }
            }
        }
        updateAttestationOptionsAttachmentHints(pageJSON.attestationOptions, attachment, jsTransports);

        // remove only the "current" passkey credential ID from excludeCredentials since we do 
        // want passkey overwrite at the authenticator in this case, but only on that authenticator
        if (pageJSON.attestationOptions["excludeCredentials"] != null && pageJSON.attestationOptions["excludeCredentials"].length > 0) {
            let newExcludeCredentials = [];
            for (let i = 0; i < pageJSON.attestationOptions["excludeCredentials"].length; i++) {
                // don't include the current credential in the excludeCredentials list
                if (pageJSON.attestationOptions.excludeCredentials[i].id != ff_fido2_id) {
                    newExcludeCredentials.push({
                        "id": pageJSON.attestationOptions.excludeCredentials[i].id,
                        "type": "public-key"
                    });
                }
            }
            pageJSON.attestationOptions["excludeCredentials"] = newExcludeCredentials;
        }

        delete pageJSON.attestationOptions.excludeCredentials;

        // replace pubkeyCredParams with the list of algorithms we desire to upgrade to, so long as the server will actually accept them
        let supportedAlgs = [];
        for (let i = 0; i < pageJSON.attestationOptions.pubKeyCredParams.length; i++) {
            supportedAlgs.push(pageJSON.attestationOptions.pubKeyCredParams[i].alg);
        }
        let requestedAlgs = [];
        for (let i = 0; i < upgradeCredentialAlgorithmsIds.length; i++) {
            if (supportedAlgs.indexOf(upgradeCredentialAlgorithmsIds[i]) >= 0) {
                requestedAlgs.push({
                    "alg": upgradeCredentialAlgorithmsIds[i],
                    "type": 'public-key'
                });
            }
        }
        pageJSON.attestationOptions.pubKeyCredParams = requestedAlgs;

        // let the client know which algorithms are considered sub-par so it can decide how to present the result
        pageJSON.toBeUpgradedAlgorithmIds = toBeUpgradedAlgorithmIds;

        // this is a temporary control until IVIA supports mtc attestation format
        pageJSON.attestationOptions.attestationFormats = [
            /* mtc, */
            "packed",
            "tmp",
            "android-key",
            "android-safetynet",
            /* fido-u2f, */
            "apple",
            "none"
        ];
    } else {
        // the error will make its way back to the client to deal with
    }

    debugLog("Final attestation options: " + JSON.stringify(pageJSON.attestationOptions));
}

function processAttestationResult(pageJSON) {
    debugLog("Processing attestation result");

    let attestationResponseObjectStr = context.get(Scope.REQUEST, "urn:ibm:security:asf:request:parameter", "attestationResponseObject");
    if (attestationResponseObjectStr != null) {
        let attestationResponseObject = JSON.parse(''+attestationResponseObjectStr);

        debugLog("Received attestationResponseObject: " + JSON.stringify(attestationResponseObject));

        let registrationResultStr = lfc.attestationResult(attestationResponseObjectStr);
        pageJSON.attestationResultResponse = JSON.parse(''+registrationResultStr);

        // filter out the attributes portion before sending to client
        delete pageJSON.attestationResultResponse.attributes;

        // on success, delete the old passkey, return display details of the newly registered passkey
        // and return the list of all current credential id's so the signal API can be used at 
        // the client to attempt cleanup
        if (pageJSON.attestationResultResponse.status == "ok") {
            // delete the old credential - we still have the id in 
            let ff_fido2_id = getFFFIDO2ID();
            if (ff_fido2_id != null) {
                frh.removeRegistration(ff_fido2_id);
            } else {
                debugLog("Could not find id of old credential to delete");
            }

            // now get attributes of the new credential
            let newReg = frh.getRegistrationByCredId(''+attestationResponseObject.id);
            if (newReg != null) {
                pageJSON.newPasskeyAttributes = getCredentialPublicKeyAttributes(newReg);
            } else {
                debugLog("Could not look up newly registered passkey: " + attestationResponseObject.id);
            }

            // now get options for signalAllAcceptedCredentials
            let userId = context.get(Scope.SESSION, "urn:myns", "user.id");
            if (userId != null) {
                let signalOptions = {
                    "rpId": getRPID(),
                    "userId": ''+userId,
                    "allAcceptedCredentialIds" : []
                };

                let listFIDORegistrations = frh.getRegistrationsByUid(getRPID(), userId);
                if (listFIDORegistrations != null) {
                    for (let i = listFIDORegistrations.iterator(); i.hasNext(); ) {
                        let reg = i.next();
                        signalOptions.allAcceptedCredentialIds.push(''+reg.getCredentialId());
                    }
                }
                pageJSON.signalAllAcceptedCredentialsOptions = signalOptions;
            } else {
                debugLog("Unable to determine user.id from previous attestation options request");
            }

        }

        debugLog("Final attestation result response: " + JSON.stringify(pageJSON.attestationResultResponse));

    } else {
        debugLog("Unable to find attestationResponseObject in request");
    }
}

function getFFFIDO2ID() {
    // check current credential first
    let result = context.get(Scope.REQUEST, "urn:ibm:security:asf:request:token:attribute", "ff_fido2_id");

    // we might be in an authentication policy with the credential not yet built
    if (result == null) {
        result = context.get(Scope.SESSION, "urn:ibm:security:asf:response:token:attributes", "ff_fido2_id");
    }

    // turn into a javascript string
    if (result != null) {
        result = ''+result;
    }
    debugLog("getFFFIDO2ID returning: " + result);
    return result;
}

/****************************************************
 * Main entry point starts here
 ****************************************************/

let pageJSON = {};
let completeLogin = false;

let username = getInfomapUsername();
let displayName = getInfomapDisplayName();
if (username != null && username != "unauthenticated") {
    pageJSON.username = username;
    pageJSON.displayName = displayName;

    // check for any current request action
    let action = context.get(Scope.REQUEST, "urn:ibm:security:asf:request:parameter", "action");

    if (action != null && action.equals("attestationResult")) {
        // This a passkey upgrade attestation response
        processAttestationResult(pageJSON);

    } else if (action != null && action.equals("attestationOptions")) {
        // This a passkey upgrade attestation options request
        processAttestationOptions(pageJSON);



    } else if (action != null && action.equals("finalize")) {
        // we are done
        debugLog("finalize action called in infomap")
        completeLogin = true;
    } else {
        // this is initial page load, check for presence of ff_fido2_id in credential attributes either currently 
        // or in the credential being built as part of an aac authentication policy
        let ff_fido2_id = getFFFIDO2ID();
        if (ff_fido2_id != null) {
            let reg = frh.getRegistrationByCredId(ff_fido2_id);
            if (reg != null) {
                if (shouldRefresh(reg, pageJSON)) {
                } else {
                    debugLog("Credential: {" + ff_fido2_id + "}  not elegible for refresh - skipping infomap.")
                    completeLogin = true;
                }
            } else {
                debugLog("Could not look up ff_fido2_id: {" + ff_fido2_id + "}  - skipping infomap.")
                completeLogin = true;
            }
        } else {
            // no FIDO2 login credential, do nothing
            debugLog("No ff_fido2_id in credential - skipping infomap.")
            completeLogin = true;
        }
    }
} else {
    // error - user was not authenticated
    pageJSON.error = "User not authenticated";
}

macros.put("@ESCAPED_PAGE_JSON@", JSON.stringify(pageJSON));
page.setValue("/authsvc/authenticator/infomap_passkey_refresh/passkeyrefresh.html");

if (completeLogin) {
    // redirect to the home page
    //context.set(Scope.SESSION,  "urn:ibm:security:asf:response:token:attributes", "itfim_override_targeturl_attr", "/");
}

success.setValue(completeLogin);
