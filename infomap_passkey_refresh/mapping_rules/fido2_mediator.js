importClass(Packages.com.tivoli.am.fim.fido.mediation.FIDO2RegistrationHelper);
importClass(Packages.com.tivoli.am.fim.trustserver.sts.utilities.IDMappingExtUtils);
importClass(Packages.com.tivoli.am.fim.trustserver.sts.utilities.OAuthMappingExtUtils);
importClass(Packages.com.ibm.security.access.user.UserLookupHelper);

importClass(Packages.com.ibm.security.access.httpclient.HttpClientV2);
importClass(Packages.com.ibm.security.access.httpclient.HttpResponse);
importClass(Packages.com.ibm.security.access.httpclient.Headers);
importClass(Packages.com.ibm.security.access.httpclient.Parameters);

importMappingRule("FIDOUtils");
importMappingRule("InfomapUtils");

/* Some mediator demos */

// useful for debugging the context at start and end of mediator mapping rule during development
var trace_context = true;

// Set to true to limit the number of registered devices to 5. Checked on an attestation options call.
var is_limit_authenticators = true;

// Set to true to save an example attribute on an attestation result call.
var save_example_attribute = false;

// Set to true to return an error telling the user they need to register an authenticator if they have none.
var return_needs_register_error = false;

// Set to true to return all additional attributes to the browser on an assertion result call
var return_all_attributes = false;


/*
* Recursively inspect every element of o and if it is an object which is not already 
* an Array and who's keys are only the numbers from 0...x then assume that object is an
* ArrayBuffer and convert to BA.
*/
function convertArrayBuffersToByteArrays(o) {
	if (o != null) {
		Object.keys(o).forEach((k)=> {
			if (typeof o[k] == "object") {
				if (!Array.isArray(o[k]) && integerKeys(o[k])) {
					o[k] = bytesFromArray(o[k], 0, -1);
				} else {
					convertArrayBuffersToByteArrays(o[k]);
				}
			}
		});
	}
	return o;
}


function credentialPublicKeyStringToCOSEKey(s) {
	return convertArrayBuffersToByteArrays(CBOR.decode(new Uint8Array(b64toBA(b64utob64(s))).buffer));
}


/****************** Rule Helpers****************/
/*
 * Log a message to trace.log.
 *
 * Requires the trace component com.tivoli.am.fim.trustserver.sts.utilities.*=ALL to be enabled
 */
function trace(message) {
  IDMappingExtUtils.traceString("FIDO Mediation: " + message);
}

/*
 * Return an error to the FIDO client.
 *
 */
function return_error(status, message) {
  error.put("status", status);
  error.put("message", message);
}

function associate_attribute(attribute_name, attribute_value) {
  if (context.requestType != "attestation_result") {
    trace("Cannot save attributes on request type " + context.requestType);
  } else {
    attributes.put(attribute_name, attribute_value);
  }
}

function get_attribute(attribute_name) {
  if (context.requestType != "attesation_result" && context.requestType != "assertion_result") {
    trace("Cannot retrieve attributes on request type " + context.requestType);
  }
  result = context.requestData.registration.attributes[attribute_name];
  if (result == null) {
    result = attributes.get(attribute_name);
  }
  return result;
}

function getDisplayNameFromSTSUU() {
	let result = stsuu.getAttributeValueByName("displayName");
	if (result == null) {
		result = stsuu.getAttributeValueByName("name");
	}
	
	// for fidointerop we do not want to default back to principal name since
	// if the user is in the middle of the IFA authentication policy and they logged in 
	// with a passkey then the current STSUU will be quite empty and contain only
	// the principal name
	/*
	if (result == null) {
		result = stsuu.getPrincipalName();
	}
	*/
	return result;
}


/****************** Primary methods ****************/


/*
 * Mediate an attestation options call. With this method you can:
 * - return an error if the requested options are not allowed
 *
 * For example, you could return an error if a user is only allowed to register 5 tokens and they are at the limit.
 */
function mediate_attestation_options() {

  if (is_limit_authenticators) {
    var helper = new FIDO2RegistrationHelper();
    var username = stsuu.getPrincipalName();
    var authenticators = helper.getRegistrationsByUsername(username);
    if (authenticators.size() >= 5) {
    	return_error("too_many_devices", "You cannot register that many authenticators.");
    }
  }
  
  // Added by Shane to set display name in attestation options result
  // this ensures something reasonable is seen instead of the federated URL-based username
  let displayName = getDisplayNameFromSTSUU();
  trace("displayName from STSUU: " + displayName);
  if (displayName == null) {
	// this can happen during the IFA policy as the user is in the middle of a policy and
	// not actually fully logged in yet, so look it up from the user registry
	
    let ulh = new UserLookupHelper();
    // use ISAM RTE - requires bind-dn and bind-pwd in ldap.conf
    ulh.init();
    
    IDMappingExtUtils.traceString("mediate_attestation_options lookup user: " + context.requestData.options.user.name);
    let me = ulh.getUser(context.requestData.options.user.name);
    if (me != null) {
      let attrVal = me.getAttribute("displayName");
      if (attrVal != null) {
	    IDMappingExtUtils.traceString("mediate_attestation_options displayname from user lookup: " + attrVal);
	    displayName = attrVal;
      }
    }	
  }
  if (displayName != null) {
	let userOptions = attestation_options.get("user");
	userOptions.put("displayName", displayName);
  }
  
}

function checkAttestationCertificateForOID() {
	// all checks passed == true
	let result = true;
	
	// we only check packed attestation format when x5c is present
	if (context.requestData.attestationObject.fmt == "packed" && 
		context.requestData.attestationObject.attStmt.x5c != null &&
		context.requestData.attestationObject.attStmt.x5c.length > 0) {
		// get the attestation cert
		let x509Cert = new X509();
		let x509CertHex = b64utohex(context.requestData.attestationObject.attStmt.x5c[0]);
		x509Cert.readCertHex(x509CertHex);
		
		// if the cert contains OID extension 1.3.6.1.4.1.45724.1.1.4 then verify its value is the
		// same as the AAGUID in authData
		let oidInfo = x509Cert.getExtInfo("1.3.6.1.4.1.45724.1.1.4");
		if (oidInfo != null) {
			var aaguid = ASN1HEX.getV(x509CertHex, oidInfo.vidx);
			// 16 bytes is 32 hex chars
			if (aaguid != null && aaguid.length == 32) {
				aaguid = aaguid.toLowerCase();
				if (!oidInfo.critical) {
					// ok so far - check against authdata
					let authDataAAGUID = context.requestData.attestationObject.authData.aaGuid;					
					authDataAAGUID = authDataAAGUID.replace(/-/g,'').toLowerCase();
					
					if (authDataAAGUID == aaguid) {
						// sweet, they match, nothing to do
					} else {
						// bad - they didn't match
						IDMappingExtUtils.traceString("AAGUID from authData: " + authDataAAGUID + " did not match AAGUID from packed attestation certificate extension with OID 1.3.6.1.4.1.45724.1.1.4: " + aaguid);
						result = false;	
					}
				} else {
					IDMappingExtUtils.traceString("oid marked critical");
					result = false;
				}
			} else {
				IDMappingExtUtils.traceString("aaguid in OID extension invalid: " + aaguid);
				result = false;
			}
		} else {
			IDMappingExtUtils.traceString("oid extension not found - we won't mark this as fatal");
		}
		
	}
	
	return result;
	
}

/*
 *  Mediate an attestation result call. With this method you can:
 *  - save attributes
 *  - return additional response data
 *  - return an error if this registration should not be successful
 *
 */
function mediate_attestation_result() {
  if (save_example_attribute) {
    associate_attribute("exampleAttribute", "exampleValue");
  }

  /*
   * Demo added by Shane - if the metadata says the authenticator is capable of UV, and this attestation
   * did not contain UV, reject the registration
   */
  if (false) {
	  var isUserVerified = context.requestData.registration.userVerified;
	  var metadataSaysUVCapable = false;
	
	  if (context.requestData["metadata"] != null) {
	    if (context.requestData.metadata["userVerificationDetails"] != null && context.requestData.metadata["userVerificationDetails"].length > 0) {
	      for (var i = 0; i < context.requestData.metadata.userVerificationDetails.length && !metadataSaysUVCapable; i++) {
	        // check each combination, if any contains a userVerification entry > 1, then UV is possible
	        var combinations = context.requestData.metadata.userVerificationDetails[i];
	        for (var j = 0; j < combinations.length && !metadataSaysUVCapable; j++) {
	          if (combinations[j]["userVerification"] != null && combinations[j]["userVerification"] > 1) {
	            IDMappingExtUtils.traceString("Found metadata UV level: " + combinations[j].userVerification, java.util.logging.Level.INFO);
	            metadataSaysUVCapable = true;
	          }
	        }
	      }
	    }
	  }
	
	  if (metadataSaysUVCapable && !isUserVerified) {
	    var errMsg = "Metadata indicates UV possible and registration was not UV - rejecting";
	    IDMappingExtUtils.traceString(errMsg, java.util.logging.Level.WARNING);
	    return_error("registration_unacceptable", errMsg);
	  }      
  }
  
   /*
   * Conformance test added by Shane - if the metadata is v3 and status is one of:
   * USER_VERIFICATION_BYPASS, ATTESTATION_KEY_COMPROMISE, USER_KEY_REMOTE_COMPROMISE, USER_KEY_PHYSICAL_COMPROMISE or REVOKED 
   * then reject the registration
   */
   let badStatusValues = [ "USER_VERIFICATION_BYPASS", "ATTESTATION_KEY_COMPROMISE", "USER_KEY_REMOTE_COMPROMISE", "USER_KEY_PHYSICAL_COMPROMISE", "REVOKED"];
   
   if (context.requestData['metadata'] != null && context.requestData.metadata.schema == 3) {
         let statusOk = true;
         let errMsg = "Unknown error";
         
         if (context.requestData.metadata.statusReports) {
             for (let i = 0; i < context.requestData.metadata.statusReports.length && statusOk; i++) {
                 if (badStatusValues.indexOf(context.requestData.metadata.statusReports[i].status) >= 0) {
                     statusOk = false;
                     errMsg = "MDS status report contained unacceptable value: " + context.requestData.metadata.statusReports[i].status;
                 }
             }
         }
         
         if (!statusOk) {
             IDMappingExtUtils.traceString(errMsg, java.util.logging.Level.WARNING);
             return_error("registration_unacceptable", errMsg);			
         }
   }  
  
  // another demo by Shane - if the client extensions contain "transports" 
  // this has been injected by the javascript from fido2_registrations.js calling
  // response.getTransports() so we save the transports as attributes with the registration
  if (context.requestData["extensions"] != null && context.requestData.extensions["transports"] != null) {
	  associate_attribute("transports", JSON.stringify(context.requestData.extensions["transports"]));
  }


  // another demo by Shane - this is for android native apps demo. If the attestation fmt is android-safetynet, save the
  // discovered properties as an associated attribute
  if (context.requestData["attestationObject"] != null && context.requestData["attestationObject"].fmt == "android-safetynet" && context.requestData["attestationObject"].attStmt.properties != null) {
	associate_attribute("safetynetProperties", JSON.stringify(context.requestData["attestationObject"].attStmt.properties));
  }

  // another demo by Shane - this is for testing credBlob. If the extensions contain "credBlob": true, then
  // associate the original value of the credBlob from options with the registration. At assertion time,
  // we then perform some magic to request the credBlob extension if we believe the cred in an allowCredentials
  // list should have it.
  //
  if (context.requestData["extensions"] != null && context.requestData.extensions["credBlob"] == true) {
	if (context.requestData.options["extensions"] != null && context.requestData.options.extensions["credBlob"] != null) {
		associate_attribute("credBlob", JSON.stringify(context.requestData.options.extensions.credBlob));
	}
  }

  // another demo by Shane - this is for testing minPinLength. If the extensions contain "minPinLength": uint, then
  // associate the value with the registration. It will be visible in registration details.
  //
  if (context.requestData["extensions"] != null && context.requestData.extensions["minPinLength"] != null) {
	associate_attribute("minPinLength", JSON.stringify(context.requestData.extensions.minPinLength));
  }

  // another demo by Shane - used to test registration errors for the Shiny app.
  // If the magic friendly name "shinyreject" is used, reject the registration for no good reason.
  if (context.requestData["registration"] != null && context.requestData["registration"]["friendlyName"] != null && context.requestData["registration"]["friendlyName"] == "shinyreject") {
	return_error("registration_unacceptable", "testing registration failure");
  }
  
  // another demo by Shane - used to test processing of DPK extension if present
  if (context.requestData["extensions"] != null && context.requestData.extensions["devicePubKey"] != null) {
	processDPK();
  }
  
  // another demo by Shane - store the new (from 10.0.6.0) raw data fields as attributes of the registration
  if (context.rawRequestData != null && context.rawRequestData.attestationObject != null && context.rawRequestData.clientDataJSON != null) {
    associate_attribute("attestationObject", context.rawRequestData.attestationObject);
    associate_attribute("clientDataJSON", context.rawRequestData.clientDataJSON);
  }
  
  // another demo by Shane - create a custom audit record for attestation
	let timestamp = getTimestampString();
	
	// create a custom audit log entry too
	//
	// To see this in audit ouput, enable auditing under Monitor->Audit Configuration and ensure component 15 (Runtime/Mapping Rules) is enabled.
	//
	// When one of these is printed out, extract the useful part from the JSON with something like:
	// pbpaste | jq -r .event | xmllint --format - | grep "Custom txAuthSimple" | sed -e 's/[^{]*//' | sed -e 's/<\/values>//' | jq .
	//
	let auditRecordObj = {
		timestamp: timestamp,
		rawRequestData: context.rawRequestData,
		username: context.requestData.options.user.name,
		displayName: context.requestData.options.user.displayName,
		credentialId: context.requestData.registration.credentialId,
		publicKey: credentialPublicKeyStringToCOSEKey(context.requestData.registration.credentialPublicKey)
	};
	//let message = "Custom txAuthSimple audit record: " + JSON.stringify(auditRecordObj);
	//IDMappingExtUtils.logAuditEvent​(context.requestData.registration.username, JSON.stringify(auditRecordObj), true);
	java.lang.System.out.println​("BEGIN_REGISTRATION_AUDIT START_MARKER" + JSON.stringify(auditRecordObj) + "END_MARKER END_REGISTRATION_AUDIT");
  
  
  	//
  	// another check added by Shane - pre ISVA 10.0.8, the packed attestation certificate OID check for OID extension 1.3.6.1.4.1.45724.1.1.4 was not performed
  	// this code implements that
  	//
  	if (!checkAttestationCertificateForOID()) {
		  return_error("registration_unacceptable", "AuthData AAGUID did not match attestation certificate OID extension value");
	}


  /******** End demo added by Shane *********/
}

/*
 * Mediate an assertion options call.
 * With this method you can:
 *  - return an error if this authentication should not be successful
 */
function mediate_assertion_options() {
  if (return_needs_register_error) {
    var helper = new FIDO2RegistrationHelper();
    var username = stsuu.getPrincipalName();
    var authenticators = helper.getRegistrationsByUsername(username);
    if (authenticators.isEmpty()) {
    	return_error("no_registered_devices", "You need to register an authenticator before you can authenticate.");
    }
  }

  // added by Shane for credBlob testing. If any registrations have an associated credBlob attribute,
  // add the special "credBlob": true attribute to the data structure of the allowCredentials entry. This
  // is purely a marker so that if someone is "testing" the assertion flow for that particular credential
  // we will include the credBlob extension in assertion options in the webauthn call
  if (context.requestData.options["allowCredentials"] != null && context.requestData.options.allowCredentials.length > 0) {
	let credBlobCredentialIds = [];
	let helper = new FIDO2RegistrationHelper();
	for (let i = 0; i < context.requestData.options.allowCredentials.length; i++) {
	  let reg = helper.getRegistrationByCredId(context.requestData.options.allowCredentials[i].id);
	  if (reg != null) {
		let attrMap = reg.getAttributes();
		if (attrMap != null && attrMap.containsKey("credBlob")) { 
		  credBlobCredentialIds.push(context.requestData.options.allowCredentials[i].id);
		}
	  }
	}
	if (credBlobCredentialIds.length > 0) {
		// extensions is just a convenient, legal place to stuff "extra data" to return the client in an options response
		// we trust our client JS will interpret this bogus extension and discard it before making a call to webauthn
		existingExtensions = assertion_options.get("extensions");
		existingExtensions.put("credBlobCredentialIds", JSON.stringify(credBlobCredentialIds));
	}
  }
}


function getCurrentAccessToken(username) {
	var result = null;
	
	// check if we have one already for this user
	var foundToken = null;
	var tokens = OAuthMappingExtUtils.getAllTokensForUser(OAUTH_ADMIN_CLIENT_ID);
	if (tokens != null) {
		for (var i = 0; i < tokens.length && foundToken == null; i++) {
			var t  = tokens[i];
			if (!t.isExpired() && t.getType().equals("access_token") && t.getSubType().equals("bearer")) {
				var stateId = t.getStateId();
				var delegatedUser = OAuthMappingExtUtils.getAssociation(stateId, "delegatedUser");
				if (delegatedUser != null && delegatedUser.equalsIgnoreCase(username)) {
					foundToken = t;
				}
			}
		}	
	}
	
	if (!foundToken) {
		// create one
		var tokenEndpoint = POINT_OF_CONTACT + "/mga/sps/oauth/oauth20/token";
		var headers = new Headers();
		var params= new Parameters();
		headers.addHeader("Accept", "application/json");
		params.addParameter("grant_type", "client_credentials");
		params.addParameter("client_id", OAUTH_ADMIN_CLIENT_ID);
		params.addParameter("client_secret", OAUTH_ADMIN_CLIENT_SECRET);
		
		var hr = HttpClientV2.httpPost(tokenEndpoint, headers, params, "pdsrv", null, null, null, null);
		if (hr != null && hr.getCode() == 200) {
			var tokenResponse = JSON.parse(''+hr.getBody());
			foundToken = OAuthMappingExtUtils.getToken(tokenResponse.access_token);
			if (foundToken != null) {
				OAuthMappingExtUtils.associate(foundToken.getStateId(), "delegatedUser", username);
			} else {
				debugLog("getCurrentAccessToken: unable to get access token for user");
			}
		} else {
			debugLog("getCurrentAccessToken: httpPost failed");
		}			
	}
	
	result = foundToken;
	
	return result;
}






/*
 * Mediate an assertion result call.
 * With this method you can:
 *  - access registration attributes
 *  - return additional response data
 *  - return an error if this authentication should not be successful
 */
function mediate_assertion_result() {
  if (return_all_attributes) {
    for (var i in context.requestData.registration.attributes) {
      responseData.put(i, context.requestData.registration.attributes[i])
    }
  }

  IDMappingExtUtils.traceString("Available registration: " + JSON.stringify(context.requestData.registration));

  // Added by Shane for the NIST demo
  // Add information from the registration into the credential for display purposes
  credentialData.put("AUTHENTICATION_LEVEL", "2");
  credentialData.put("fidoLoginDetails", JSON.stringify(context));
  credentialData.put("AUTHENTICATOR_FRIENDLY_NAME", context.requestData.registration.nickname);
  var addedIcon = false;
  if (context.requestData.registration["metadata"] != null) {
	  if (context.requestData.registration.metadata["icon"] != null)  {
		  credentialData.put("AUTHENTICATOR_ICON", context.requestData.registration.metadata.icon);
		  addedIcon = true;
	  }
  }
  if (!addedIcon) {
	  // explicitly remove it in case it's already in the cred from a previous step-up with another authenticator
	  credentialData.put("AUTHENTICATOR_ICON", null);
  }
  
  //
  // Lookup some LDAP attributes to add to the credential, same as what WebSEAL does for regular forms-based login
  //
  var ulh = new UserLookupHelper();
  let displayName = null;
  // use ISAM RTE - requires bind-dn and bind-pwd in ldap.conf
  ulh.init();
  IDMappingExtUtils.traceString("About to lookup user: " + context.requestData.registration.username);
  var me = ulh.getUser(context.requestData.registration.username);
  if (me != null) {
    var attrVal = me.getAttribute("displayName");
    if (attrVal != null) {
	displayName = ''+attrVal;
	  credentialData.put("displayName", displayName);
	  IDMappingExtUtils.traceString("displayName: " + displayName);
    } else {
	    IDMappingExtUtils.traceString("displayName not found for user: " + context.requestData.registration.username);
    }
    attrVal = me.getAttribute("mail");
    if (attrVal != null) {
	    credentialData.put("email", ''+attrVal);
	  IDMappingExtUtils.traceString("email: " + attrVal);
    } else {
	    IDMappingExtUtils.traceString("mail not found for user: " + context.requestData.registration.username);	
	}
  } else {
	IDMappingExtUtils.traceString("Lookup failed for user: " + context.requestData.registration.username);	
  }


	// Added by Shane for the txAuthSimple demo for iOS native FIDO SDK
	if (context.requestData.authData.extensions != null && context.requestData.authData.extensions["txAuthSimple"] != null) {
		let timestamp = getTimestampString();
		storeTransactionForCredential(context.requestData.registration.credentialId, context.requestData.authData.extensions.txAuthSimple, timestamp);
		
		// create a custom audit log entry too
		//
		// To see this in audit ouput, enable auditing under Monitor->Audit Configuration and ensure component 15 (Runtime/Mapping Rules) is enabled.
		//
		// When one of these is printed out, extract the useful part from the JSON with something like:
		// pbpaste | jq -r .event | xmllint --format - | grep "Custom txAuthSimple" | sed -e 's/[^{]*//' | sed -e 's/<\/values>//' | jq .
		//
		let auditRecordObj = {
			timestamp: timestamp,
			rawRequestData: context.rawRequestData,
			signature: context.requestData.signature,
			txn: context.requestData.authData.extensions.txAuthSimple,
			username: context.requestData.registration.username,
			displayName: (displayName != null ? displayName : context.requestData.registration.username),
			credentialId: context.requestData.registration.credentialId,
			publicKey: credentialPublicKeyStringToCOSEKey(context.requestData.registration.publicKey)
		}
		//let message = "Custom txAuthSimple audit record: " + JSON.stringify(auditRecordObj);
		//IDMappingExtUtils.logAuditEvent​(context.requestData.registration.username, JSON.stringify(auditRecordObj), true);
		java.lang.System.out.println​("BEGIN_txAuthSimple_AUDIT START_MARKER" + JSON.stringify(auditRecordObj) + "END_MARKER END_txAuthSimple_AUDIT");
	}
	
    // another demo by Shane - used to test processing of DPK extension if present
    if (context.requestData["extensions"] != null && context.requestData.extensions["devicePubKey"] != null) {
	  processDPK();
    }
}

function getTimestampString() {
	return (new Date()).toISOString();
}

function storeTransactionForCredential(credId, txt, timestamp) {
	// creative use of IDMappingExtCache for temporary storage of recent transactions
	let lookupKey = "txns_" + BAtohex(sha256(b64toBA(utf8tob64(credId))));
	let txnObj = {
		timestamp: timestamp,
		txt: txt
	};
	trace("storeTransactionForCredential: credId: " + credId + " txnObj: " + JSON.stringify(txnObj) + " timestamp: " + timestamp);
	let cache = IDMappingExtUtils.getIDMappingExtCache();
	let existingTxnsStr = cache.get(lookupKey); 
	let existingTxns = [];
	if (existingTxnsStr != null) {
		existingTxns = JSON.parse(''+existingTxnsStr);
	}
	existingTxns.unshift(txnObj);
	if (existingTxns.length > 5) {
		existingTxns = existingTxns.slice(0,5);
	}
	// store for an hour
	cache.put(lookupKey, JSON.stringify(existingTxns), 3600);
}

function traceContext() {
	IDMappingExtUtils.traceString(JSON.stringify(context));
}

function processDPKData(authData, clientDataJSON, clientExtensions) {
	if (clientDataJSON != null) {
		let clientDataHashBytes = sha256(b64toBA(b64utob64(clientDataJSON)));
		let unpackedAuthData = unpackAuthData(authData);
		let dpkClientExtension = clientExtensions["devicePubKey"];
		
		// extract dpk cose key
		let unpackedDPKExtension = CBOR.decode((new Uint8Array(unpackedAuthData.extensions.devicePubKey)).buffer);
		let dpkCoseKey = CBOR.decode((new Uint8Array(bytesFromArray(unpackedDPKExtension.dpk,0,-1))).buffer);
		// this is only done to make pretty-print look nicer
		convertArrayBuffersToByteArrays(unpackedDPKExtension);
		convertArrayBuffersToByteArrays(dpkCoseKey);
		
		IDMappingExtUtils.traceString("DPK COSE Key: " + JSON.stringify(dpkCoseKey));
		
		// check signature
		let sigBytes = b64toBA(b64utob64(dpkClientExtension.signature));
		let sigBase = bytesFromArray(unpackedAuthData.rawBytes,0,-1).concat(clientDataHashBytes);
		let verifyResult = verifyFIDOSignature(sigBase, dpkCoseKey, sigBytes, dpkCoseKey["3"]);
		
		
		IDMappingExtUtils.traceString("DPK verifyResult: " + verifyResult);
	} else {
		IDMappingExtUtils.traceString("clientDataJson not found in request context");
	}
}

function processDPK() {
	IDMappingExtUtils.traceString("DPK extension detected - processing");
	
	if (context.requestType == "attestation_result" && context.rawRequestData.attestationObject != null) {
		let attestationObjectBytes = b64toBA(b64utob64(context.rawRequestData.attestationObject));
		let decodedAttestationObject = CBOR.decode((new Uint8Array(attestationObjectBytes)).buffer);
		let authData = decodedAttestationObject.authData;		
		processDPKData(authData, context.rawRequestData.clientDataJSON, context.requestData.extensions);
	} else if (context.requestType == "assertion_result" && context.rawRequestData.authenticatorData != null) {
		let authData = b64toBA(b64utob64(context.rawRequestData.authenticatorData));
		processDPKData(authData, context.rawRequestData.clientDataJSON, context.requestData.extensions);
	} else {
		// should not happen, ignore
		IDMappingExtUtils.traceString("unable to process DPK extension");
	}
	
}

/*********************
 * Main rule processing.
 *********************/
if (trace_context) {
	// useful for deugging when developing the mediator
	IDMappingExtUtils.traceString("FIDO mediator context start: " + JSON.stringify(context));
	IDMappingExtUtils.traceString("FIDO mediator stsuu start: " + stsuu.toString());
}

if (context.requestType == "attestation_options") {
  mediate_attestation_options();
} else if (context.requestType == "attestation_result") {
  mediate_attestation_result();
} else if (context.requestType == "assertion_options") {
  mediate_assertion_options();
} else if (context.requestType == "assertion_result") {
  mediate_assertion_result();
} else {
  trace("Something has gone wrong.");
}

if (trace_context) {
	// useful for deugging when developing the mediator
	IDMappingExtUtils.traceString("FIDO mediator context end: " + JSON.stringify(context));
}
