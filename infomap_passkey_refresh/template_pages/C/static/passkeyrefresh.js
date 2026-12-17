// passkeyrefresh.js

window.addEventListener("load", passkeyrefreshStartup);


// these will be populated in the load function
let pageJSON = null;
let formActionURL = null;
let stateID = null;
let credentialPublicKeyAttributes = null;
// COSE algorithm ids requested in the most recent call to navigator.credentials.create
let requestedAlgorithms = [];
// COSE algorithm ids considered sub-par, provided by the server with the attestation options
let toBeUpgradedAlgorithmIds = [];

function getStateIdFromActionPath(pathAndQuery) {
    const url = new URL(pathAndQuery, window.location.origin);
    return url.searchParams.get("StateId");
}

function updateStateId(pathAndQuery, newStateId) {
    const url = new URL(pathAndQuery, window.location.origin);
    url.searchParams.set("StateId", newStateId);
    return url.pathname + url.search + url.hash;
}

// Returns the first segment of the URL path of the current page, e.g.
// https://host:30443/mgaauth/sps/authsvc/policy/passkeyrefresh -> "/mgaauth"
// Returns an empty string if the path has no segments.
function getJunction() {
    const firstSegment = window.location.pathname.split('/')[1];
    return firstSegment ? '/' + firstSegment : '';
}

function getAPIAuthSvcURL() {
    const url = new URL(formActionURL.replace('/sps/authsvc/','/sps/apiauthsvc/'), window.location.origin);
    url.searchParams.deleteStateId;
    return url.toString();
}

function htmlEncode(value){
    if (value) {
        return value.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');
    } else {
        return '';
    }
}

function htmlDecode(s) {
    if (s) {        
            return s.replace(/&quot;/g, '"').replace(/&gt;/g, '>').replace(/&lt;/g, '<').replace(/&amp;/g, '&');

    } else {
            return '';
    }               
}

function showDiv(id) {
    document.getElementById(id).style.display = "block";
}

function hideDiv(id) {
    document.getElementById(id).style.display = "none";
}

function addHidden(theForm, key, value) {
	// Create a hidden input element, and append it to a form
	let input = document.createElement('input');
	input.type = 'hidden';
	input.name = key;
	input.value = value;
	theForm.appendChild(input);
}


function displayError(errStr) {
    if (document.getElementById("errordiv") != null) {
        document.getElementById("errordiv").textContent = errStr;
        showDiv("errordiv");
    }
}

function populateUsername() {
    if (document.getElementById("usernamediv") != null) {
        document.getElementById("usernamediv").textContent = pageJSON.displayName;
    }
}

function populateCurrentPasskey() {
    if (credentialPublicKeyAttributes != null && document.getElementById("currentpasskeydiv") != null) {
        let description = credentialPublicKeyAttributes.description != null ? credentialPublicKeyAttributes.description : "Unknown";
        document.getElementById("namevaluediv").textContent =
            credentialPublicKeyAttributes.nickname != null ? credentialPublicKeyAttributes.nickname : "Unknown";
        document.getElementById("descriptionvaluediv").textContent = description;
        document.getElementById("providerhintvaluediv").textContent = description;
        showDiv("providerhintdiv");
        document.getElementById("algvaluediv").textContent =
            credentialPublicKeyAttributes.algName != null ? credentialPublicKeyAttributes.algName : "Unknown";
        showDiv("currentpasskeydiv");
    }
}

function showRefreshSuccess() {
    document.getElementById("titlediv").textContent = "Success";
    document.getElementById("introtextdiv").textContent = "Your passkey has been successfully refreshed!";
    document.getElementById("currentpasskeytitle").textContent = "Old passkey (deleted on server)";

    // show the new passkey details if the server provided them
    let newAttrs = pageJSON.newPasskeyAttributes;
    if (newAttrs != null) {
        document.getElementById("newnamevaluediv").textContent =
            newAttrs.nickname != null ? newAttrs.nickname : "Unknown";
        document.getElementById("newdescriptionvaluediv").textContent =
            newAttrs.description != null ? newAttrs.description : "Unknown";
        let newAlgDiv = document.getElementById("newalgvaluediv");
        newAlgDiv.textContent = newAttrs.algName != null ? newAttrs.algName : "Unknown";
        // only show green if the algorithm was one of those requested in the create call
        // and is not one of the algorithms we consider to be in need of upgrade
        if (requestedAlgorithms.indexOf(newAttrs.alg) >= 0 && toBeUpgradedAlgorithmIds.indexOf(newAttrs.alg) < 0) {
            newAlgDiv.classList.add("alg-tile-green");
        } else {
            newAlgDiv.classList.remove("alg-tile-green");
        }
        showDiv("newpasskeydiv");
    }

    // replace the provider hint with a thank you message
    document.getElementById("providerhintdiv").textContent = "Thank you for refreshing your passkey. Your old passkey has been deleted on the server. Please use your new passkey to login next time.";
    showDiv("providerhintdiv");

    // replace the buttons with a single continue button
    hideDiv("refreshbuttonsdiv");
    showDiv("continuebuttondiv");
}

function signalCurrentCredentials(signalOptions) {
	// feature detection first
	if (typeof PublicKeyCredential !== 'undefined' && typeof PublicKeyCredential.getClientCapabilities === 'function') {
		return PublicKeyCredential.getClientCapabilities()
		.then((c) => {
			// if signalAllAcceptedCredentials is advertised, use it
			if (c.signalAllAcceptedCredentials) {
                console.log("calling PublicKeyCredential.signalAllAcceptedCredentials with: " + JSON.stringify(signalOptions));
                return PublicKeyCredential.signalAllAcceptedCredentials(signalOptions)
				.then(() => {
					console.log("PublicKeyCredential.signalAllAcceptedCredentials completed");
				}).catch((error) => {
					console.log(error);
				});		
			} else {
				console.log("signalCurrentCredentials: signalAllAcceptedCredentials capability not supported");
			}
		});
	} else {
		console.log("signalCurrentCredentials: getClientCapabilities not supported");
		return Promise.resolve();
	}
}

function doPasskeyRefresh() {

    // disable the refresh button to prevent double-click style race conditions
    hideDiv('errordiv');
    document.getElementById("passkeyRefreshButton").disabled = true;

    // fetch options
    let bodyObj = {
        "StateId": stateID,
        "operation": "verify",
        "action": "attestationOptions"
    };
    let errorResponse = false;
    let rspStatus = null;
    let candidateNickname = null;

    fetch(
        getAPIAuthSvcURL(),
        {
            //method: "PUT",
            method: "POST",
            headers: {
                "Content-type": "application/json",
                "Accept": "application/json"
            },
            body: JSON.stringify(bodyObj)
        }
    ).then((rsp) => {
        errorResponse = !rsp.ok;
        rspStatus = rsp.status;
        return rsp.json();
    }).then((jsonRsp) => {
        if (errorResponse) {
            throw new Error("Unexpected HTTP response code fetching attestation options: " + rspStatus + " Body: " + JSON.stringify(jsonRsp));
        }
        processAllPageJSON(jsonRsp);

        return pageJSON.attestationOptions;
    }).then((attestationOptions) => {
        console.log("Received attestation options: " + JSON.stringify(attestationOptions));

        // handle any errors in the attestation options process here
        if (attestationOptions.status != "ok") {
            // show the error
            throw new Error("Error in obtaining registration options: " + 
                ((attestationOptions.errorMessage != null && attestationOptions.errorMessage.length > 0)
                ? attestationOptions.errorMessage : "Unknown error"));
        }

        // invoke navigator.credentials.create with these options

        // remove the status and errorMessage keys
    	delete attestationOptions["status"];
	    delete attestationOptions["errorMessage"];
	
        // massage some of the b64u fields into the required ArrayBuffer types
        attestationOptions.user.id = new Uint8Array(myencodingutil.b64uToBytes(attestationOptions.user.id));
        attestationOptions.challenge = new Uint8Array(myencodingutil.b64uToBytes(attestationOptions.challenge));

        if (attestationOptions["excludeCredentials"] != null && attestationOptions["excludeCredentials"].length > 0) {
            for (let i = 0; i < attestationOptions["excludeCredentials"].length; i++) {
                attestationOptions.excludeCredentials[i].id= new Uint8Array(myencodingutil.b64uToBytes(attestationOptions.excludeCredentials[i].id));
            }
        }
        
        requestedAlgorithms = (attestationOptions.pubKeyCredParams || []).map((p) => p.alg);
        toBeUpgradedAlgorithmIds = pageJSON.toBeUpgradedAlgorithmIds || [];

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
        // this function call from fido_common.js
        attestationResponseObject["nickname"] = generatePasskeyNickname(attestationResponse);

        return attestationResponseObject;
    }).then((attestationResponseObject) => {
        console.log("Final attestationResponseObject: " + JSON.stringify(attestationResponseObject));

        bodyObj = {
            "StateId": stateID,
            "operation": "verify",
            "action": "attestationResult",
            "attestationResponseObject": attestationResponseObject
        };

        return fetch(
            getAPIAuthSvcURL(),
            {
                method: "POST",
                headers: {
                    "Content-type": "application/json",
                    "Accept": "application/json"
                },
                body: JSON.stringify(bodyObj)
            });
    }).then((rsp) => {
        errorResponse = !rsp.ok;
        rspStatus = rsp.status;
        return rsp.json();
    }).then((jsonRsp) => {
        if (errorResponse) {
            throw new Error("Unexpected HTTP response code posting attestation result: " + rspStatus + " Body: " + JSON.stringify(jsonRsp));
        }
        processAllPageJSON(jsonRsp);

        let attestationResultResponse = pageJSON.attestationResultResponse;

        // errors in the registration process are found here
        if (attestationResultResponse.status != "ok") {
            // throw the error
            throw new Error("Error in registration attempt: " + 
                ((attestationResultResponse.errorMessage != null && attestationResultResponse.errorMessage.length > 0)
                ? attestationResultResponse.errorMessage : "Unknown error"));
        }

        showRefreshSuccess();

        // if the signal API is available and signalAllAcceptedCredentialsOptions is in the response, 
        // use it to fire off a signal API
        if (pageJSON.signalAllAcceptedCredentialsOptions != null) {
            return signalCurrentCredentials(pageJSON.signalAllAcceptedCredentialsOptions);
        }
    }).then(() => {
        console.log("passkey refresh processing complete");
    }).catch((err) => {
        console.log("Error: " + err);
        displayError(err);

        // re-enable the passkey refresh button
        document.getElementById("passkeyRefreshButton").disabled = false;
    });  
}

function processAllPageJSON(allPageJSON) {
    pageJSON = JSON.parse(htmlDecode(allPageJSON.pageJSON));
    let jct = getJunction();
    // fix junction issues here and revert this URL to regular authsvc always
    formActionURL = allPageJSON.action.replace(/.*authsvc\/policy\//, jct + '/sps/authsvc/policy/');
    stateID = getStateIdFromActionPath(formActionURL);

    // update the form action URL
    document.getElementById('passkeyRefreshForm').action = formActionURL;

    if (pageJSON.error != null) {
        displayError(pageJSON.error);
    }
}

function doSkipRefresh() {
    hideDiv('errordiv');
    let theForm = document.getElementById('passkeyRefreshForm');
    addHidden(theForm, 'action', 'finalize');
    theForm.submit();
}

function passkeyrefreshStartup() {
    let allPageJSON = JSON.parse(document.getElementById('page_tags').textContent);
    processAllPageJSON(allPageJSON);
    populateUsername();

    // these are only provided by the server on initial page load
    credentialPublicKeyAttributes = pageJSON.credentialPublicKeyAttributes;
    populateCurrentPasskey();

    document.getElementById("passkeyRefreshButton").onclick = doPasskeyRefresh;
    document.getElementById("skipButton").onclick = doSkipRefresh;
    document.getElementById("continueButton").onclick = doSkipRefresh;
}
