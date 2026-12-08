--[[
        A HTTP transformation that is used to exercise the JWTUtils functions

        Activated in Reverse Proxy config with:

        ================
        [http-transformations]
        testjwtutils = testjwtutils.lua

        [http-transformations:testjwtutils]
        request-match = request:GET /testjwtutils *
        =============

        Then in a browser just https://yourwebseal.com/testjwtutils
        
        Returns JSON or HTML output based on Accept header
--]]
local logger = require 'LoggingUtils'
local cryptoLite = require "CryptoLite"
local jwtUtils = require 'JWTUtils'
local cjson = require "cjson"

logger.debugLog("testjwtutils")

-- Initialize test results structure
local testResults = {
    totalTests = 0,
    successTests = 0,
    failedTests = 0,
    details = {}
}

local testId = 0

-- Helper function to add a test result
local function addTestResult(title, content, success)
    testId = testId + 1
    testResults.totalTests = testResults.totalTests + 1
    
    if success then
        testResults.successTests = testResults.successTests + 1
    else
        testResults.failedTests = testResults.failedTests + 1
    end
    
    table.insert(testResults.details, {
        id = testId,
        title = title,
        content = content,
        success = success
    })
end

local function testJWTGenerateValidate(title, jwtGenerateOptions, jwtValidateOptions)

    local txt = ""
    local generatedJWT = nil
    local testSuccess = true
    
    -- attempt generation if requested
    if (jwtGenerateOptions ~= nil) then
        local success, jwt = pcall(jwtUtils.generate, jwtGenerateOptions)

        if (success) then
            txt = "JWT: " .. jwt
            generatedJWT = jwt
        else
            addTestResult(title, "Failed to generate with error: " .. jwt, false)
            return
        end
    end

    -- attempt validation if requested
    if (jwtValidateOptions ~= nil) then
        -- update the validation options with the jwt we just generated if we did generation
        if (generatedJWT ~= nil) then
            jwtValidateOptions.jwt = generatedJWT
        end

        -- attempt validation
        local success, validationResults = pcall(jwtUtils.validate, jwtValidateOptions)
        if success then
            local header = validationResults.jwtHeader
            local claims = validationResults.jwtClaims
            txt = txt .. (#txt > 0 and "" or ("JWT: " .. jwtValidateOptions.jwt)) .. "\nValid: " .. tostring(success) .. "\nHeader: " .. cjson.encode(header) .. "\nClaims: " .. cjson.encode(claims)
            testSuccess = true
        else
            txt = txt .. "\nValidation failed: " .. tostring(success) .. "\nError: " .. validationResults
            testSuccess = false
        end
    end
    
    addTestResult(title, txt, testSuccess)
end

local function testJWTEncryptDecrypt(title, jweGenerateOptions, jweValidateOptions)

    local txt = ""
    local generatedJWE = nil
    local testSuccess = true
    
    -- attempt generation if requested
    if (jweGenerateOptions ~= nil) then
        local success, jwe = pcall(jwtUtils.generateEncrypted, jweGenerateOptions)
        if success then
            txt = "JWE: " .. jwe
            generatedJWE = jwe
        else
            addTestResult(title, "Failed to generate encrypted with error: " .. logger.dumpAsString(jwe), false)
            return
        end
    end

    -- attempt validation if requested
    if (jweValidateOptions ~= nil) then
        -- update the validation options with the jwe we just generated if we did generation
        if (generatedJWE ~= nil) then
            jweValidateOptions.jwe = generatedJWE
        end

        -- attempt validation
        local success, validationResults = pcall(jwtUtils.validateEncrypted, jweValidateOptions)
        if success then
            local jweHeader = validationResults.jweHeader
            local header = validationResults.jwtHeader
            local claims = validationResults.jwtClaims
            txt = txt .. (#txt > 0 and "" or ("JWE: " .. jweValidateOptions.jwe)) .. "\nValid: " .. tostring(success) .. "\nJWE Header: " .. cjson.encode(jweHeader) .. "\nHeader: " .. cjson.encode(header) .. "\nClaims: " .. cjson.encode(claims)
            testSuccess = true
        else
            txt = txt .. "\nValidation failed: " .. tostring(success) .. "\nError: " .. validationResults
            testSuccess = false
        end
    end
    
    addTestResult(title, txt, testSuccess)
end

--
--
-- MAIN ENTRY POINT
--
--

-- test whether the new features are in place
local featureSupport = cryptoLite.checkFeatures()
local aadSupport = featureSupport.hasAADSupport
local ecDeriveSupport = featureSupport.hasECDeriveSupport
local mldsaSupport = featureSupport.hasMLDSASupport
local mldsaErr = featureSupport.mldsaProbeError
local supportText = "hasAADSupport(): " .. tostring(aadSupport) .. "\nhasECDervie(): " .. tostring(ecDeriveSupport) .. "\nhasMLDSASupport(): " .. tostring(mldsaSupport) .. (mldsaErr and ("\nmldsaProbeError: " .. mldsaErr) or "")
-- it is not a failure on older version of luaossl
--addTestResult("Feature support", supportText, aadSupport and ecDeriveSupport)
addTestResult("Feature support", supportText, true)

-- RSA 2048 bit key generation
local rsaPublicKey, rsaPrivateKey = cryptoLite.generateRSAKeyPair(2048)
addTestResult("RSA Keypair (2048 bits)", rsaPrivateKey .. "\n" .. rsaPublicKey, true)

-- EC key generation
local ecPublicKey, ecPrivateKey = cryptoLite.generateECDSAKeyPair("prime256v1")
addTestResult("ECDSA Keypair (prime256v1)", ecPrivateKey .. "\n" .. ecPublicKey, true)

-- basic JWT with no signature
logger.debugLog("Generate/Validate JWT with none")
local jwtClaims = { sub = "testuser" }
local jwtGenerateOptions = {
    header = {alg = "none", typ = "JWT"},
    claims = jwtClaims,
    algorithm = "none"
}
local jwtValidateOptions = {
    algorithm = "none",
    validateExp = false
}
testJWTGenerateValidate("Generate/Validate JWT with none algorithm", jwtGenerateOptions, jwtValidateOptions)

-- JWT with HS256
logger.debugLog("Generate/Validate JWT with HS256")
local secretKey = "not_really_a_secret"
jwtGenerateOptions = {
    header = {alg = "HS256", typ = "JWT"},
    claims = jwtClaims,
    algorithm = "HS256",
    key = secretKey
}
jwtValidateOptions = {
    algorithm = "HS256",
    key = secretKey,
    validateExp = false
}
testJWTGenerateValidate("Generate/Validate JWT with HS256", jwtGenerateOptions, jwtValidateOptions)

-- JWT with RS256
logger.debugLog("Generate/Validate JWT with RS256")
jwtGenerateOptions = {
    header = {alg = "RS256", typ = "JWT"},
    claims = jwtClaims,
    algorithm = "RS256",
    key = rsaPrivateKey
}
jwtValidateOptions = {
    algorithm = "RS256",
    key = rsaPublicKey,
    validateExp = false
}
testJWTGenerateValidate("Generate/Validate JWT with RS256", jwtGenerateOptions, jwtValidateOptions)

-- JWT with ES256
logger.debugLog("Generate/Validate JWT with ES256")
jwtGenerateOptions = {
    header = {alg = "ES256", typ = "JWT"},
    claims = jwtClaims,
    algorithm = "ES256",
    key = ecPrivateKey
}
jwtValidateOptions = {
        algorithm = "ES256",
        key = ecPublicKey,
        validateExp = false
    }
testJWTGenerateValidate("Generate/Validate JWT with ES256", jwtGenerateOptions, jwtValidateOptions)


--
-- Validate a signed JWT where the signature validation key is included in JWK format in the JWT header
-- This example comes from a DBSC Secure-Session-Response http header
--
local title = "Validate signature of JWT from JWK in Header (DBSC example)"
local jwt_SecureSessionResponse = "eyJhbGciOiJFUzI1NiIsImp3ayI6eyJjcnYiOiJQLTI1NiIsImt0eSI6IkVDIiwieCI6InNqanFkTTA3RllVN3RveFlrcWZDQnpOMkw2eFZsRXpsTU91OTNoWWthc2ciLCJ5IjoicWNXSlEzR18ycTRURHhBMmF0Q1JRZXJIQWRhQ1dvYWNZRmVvMV9MZ0F4dyJ9LCJ0eXAiOiJkYnNjK2p3dCJ9.eyJqdGkiOiJleUpyYVdRaU9pSTJSa2t0TmtKZlV6WlBhazExYjFaM1Z6bEZiV1F3T1dvd05WOXdRa1l3WjI1R1pVZEdhMHRTU1dNNElpd2lZV3huSWpvaVVsTXlOVFlpZlEuZXlKemRXSWlPaUkwTXpneU1qaG1OUzAyT1RRM0xUUXlaRE10T0dReU5TMWlOemhrT0RJeFpEbGtORFlpTENKaGRXUWlPaUpvZEhSd2N6b3ZMMlpwWkc5cGJuUmxjbTl3TG5ObFkzVnlhWFI1Y0c5akxtTnZiUzlrWW5OakwzTjBZWEowYzJWemMybHZiaTlqY21Wa0lpd2laWGh3SWpveE56Y3pNVGs0TURVMUxDSnFkR2tpT2lKT1pGaHpUWGx2Ym5CWVVtMWpkMjUwY3pGaGVDSjkuZFloWjR2ZktUX0ZrUlM5SDBNNGppMmtxQjlTejM2UUZDSnFCNWoxd1QyLXc5UUZjVDdyM2FySmdtOEtlU01sOWxUTk1jVHc2aWdzRVcxeV9INUN2dmhOb0Z6SHd4WDBtYThINVlJSWppZUlER0dGaVpMQkdkcTFzMDVWbEVEWHlfWkRZa1drTi1ReWc1YjVodlBpN2NhTElEVkJIY2ZPSHFnYU40NTdrdVBjUGdHQmJEQlR6b2VwRjFvYkxUdWJsR2NBRERmRF9ldFczaTNIVkRHVXZUUzNMZGRVQXluNm1OWWdGX21jYXprQ2ZZcEo3b1NGa3h4cFJOcW14a1BRSEV0MEhabmM3WHVQZUNzeVZMb3o5MkFmSjZLUWMydUQyWUt6T0V3ZnIzbmxUa2V0U1RGR2QxWmpxUFg4N2xpQTg1eEU5a3phWmZucjlKRGFRWjk4SGFBIn0.4AOtXMb6qjWu6cQiqJ13lV4U2Vfb9n8taxUSWhplaQJTleVhBqZLf5-vDgHwt0UHUG9yh8-OETBeq8jQaLnWJw"
local success, decodeResults = pcall(jwtUtils.decode, jwt_SecureSessionResponse)
if success then
    jwtValidateOptions = {
        jwt = jwt_SecureSessionResponse,
        algorithm = decodeResults.jwtHeader.alg,
        key = cryptoLite.jwkToPEM(decodeResults.jwtHeader.jwk),
        validateExp = false
    }
    testJWTGenerateValidate(title, nil, jwtValidateOptions)
else
    addTestResult(title, "Failed to decode JWT: " .. jwt_SecureSessionResponse, false)
end

--
-- Validate a signed JWT that uses ML-DSA-44 where the signature validation key is known
-- This sample was generated using JOSE in Node.js
--
title = "Validate signature of JWT using ML-DSA-44 that was generated with JOSE from Node.js"
local jwt_Node_MLDSA44 = "eyJhbGciOiJNTC1EU0EtNDQifQ.eyJzdWIiOiJ1c2VyLTEyMyIsImlhdCI6MTc5NjA5NzY3OCwiaXNzIjoidXJuOmV4YW1wbGU6aXNzdWVyIiwiZXhwIjoxNzk2MTA0ODc4fQ.GZCEemM6ERiYyrLQOkXjIRVoSTd2anlmsOONHw4axRaxIjVCvUT6rZrwOQ3EUKdjSHM5v_oa0hHQ4R-fWLfTLqoneqDFnaiNhVy8niTU1iE8QShQJunv_TA4P7iouwXq_FqVSfJYF8Y6J56rrVEwpGyg48GmnCBsrjkyzFAQlIsJyXffP7sblkBDoy0y36KcAGDZAQOpk7M8l_fpWf9BBRCUVu3mtQiT8iAN92sIbTf5zZHXvaE3BirkbzRhky_7okuCbhN2iWYCn6B5cPB5wqsqH8PkuQ1Jkp1XhRTEei-fQOuj_Wk8zmW74JxcV8O1WFBg8UNwhtUZ6Zgkf4MwBkFyCUHekll7w7NrXZQyyTzoCy-drTSm-AMPLtFtflNNsX_6dN2NaFhNnpzU2_BWho0_zJIYRNl2_zZoZ9TgPfTV3Q_k-hq9IYwDPErNWEFxx1ov6IjX-lYp0xQoOBVWQ2PaGOVuX90csk775XKP8pcr9Izqw0s5TWFE-2K7BUVj3Ph8NCvfobEG4jy1tmy_7FcB-Svocbtm1qwkWIXQueZD9r5ffr3A-38yHDlifOiv0VpYczqQiZIB4Cbb53DJSMz1nlyhr4g0IuMcbjKACJXF2_DzUiI8WifiXox7VaGKz_twzTY4QkNw5WkbZlOYXeRXG-nuR6D6LSorGu7vDrYwAmE9OU5JBeHQFtMswT2dKWqTZu7c9zgektwrjKXN3XhjtU2gOQQhMNfWTQsWF2WFL6VNyt5bKNf3Nqhp_6HYkAEujpiQZQSQWbbSJHjFuekBF6nF0wso_i69fJtyXE6iF9G6OSHZHdw55anlKIAr2xiUwL8oNcxittwufWWQAddhLnQR4waG7aOMXyUK1BFjjt6pzSSyIgIUax_ZrFgOORQt_Wul8TYm9u1SYRmfl180GsS-V8BhKdnVyo47Frbw8McY5m6tZ02qZR27E17NZ75mD0dgICjlT17Z9kWYyHbNijgCRU-hQmAtGzH0ZKvJPLhtrFJhm1VErHhKH_xeagR3Id6ujfiAqGDAqHCh1Hg4Bk-piFM45rRAhOfH3eG4anDgc1aLIySWFDmhQe9YUdvav92AIFn0NGsh9uDXDSPn3t_g-_909NLhGipB-tPCopDPMsEnzj5qAoEsg1CM4eFbRxbsKhIQ3xZHxswwp71tT00IHo3Us3MGit8UwQ5QadAn5vpklCfAmR9E7xnLricPBbK07Ta6lLfv2FCmU66w4OjmhodklByItpLOj5hmx9Ih5rpFz4BC3JL764Y2gylI0y65pGd_0-oXpuZbJ_6UALknJK3EaM42-rAE-b7Otyn5AL3iMkVp_Rz7lT0Hem9E4tCODtbvLU_Fk8hoC4oE3isdJ_eJ48980sOfADQhigcTFvQ67gr2C1PCfpAwLeGxP_tXLJ79IOaHeRPwBJNFLtEEcrI8MNRMKq5Qv6m2hb4sKGm2oMaguzD8VQeClUIKktYALSZVjX8H86Olt3zz1hPLmhLrWnaf9N35AU_vFi2vUX0O2Wo1dZx4ZcGTMUHTKEAZVcY3OXRVbZHUWmn9hCiLsXnY0dCjHVnMMcbPaMXSVgttfCclJcugpP-09x9NcTq4DopAW-bFU_j4u_3XBr3JteuVaMSyrd7-aNbZoPs3jJiEUl86qL7bYcbrU5F5UHqjNOOYhhdyI6VYN6idycJgzZweJIszuAAJfEo2azQAt2JnTPt22LoLstcbZfIa-61sprExQMitT6ppFVB3ikIA3mVS47NWj9kR_3X9Cm6FlFTOfb7zTYD-M-fc-GigYoEeIt5FuPKrDRQnRuWbCs4O2FNYDp-ZHORUPOonRuxIab_RMsFqqNGSnXUmM7rhyd4EEUe5sNHY2N5d3pbqZGZ4EMy21R7QP246Azv7qPVUCeldrvLir3RvKAZPvravdCKYOttQj0Qnvxu_PBTJN3AtokXGxVyEmpflNNbIPKNOa9T47TnDpmHrplU8Q0tW0yHnXFqxvUGwuhrXbRaX1qIijiur-fYMO97-cz1EFga0g0_vIvcj7XP8-487185XbToqIs5H5sYTLDEprj7DEnbjOPjE5uNbmGlC-6bqTYymF2-ckfsv6IC7LUs8N1dmdw4GQ8JeGl0HMy3t3NRN0FV_N2gpOO680-x7Wn6aHs58oVxqGY1TEji_q-e0lgTIzIch-ssv4j7GnnsbwMLwIKkzBjV-jedUoV0ZIHdHT-1ddVtuvFtYZYUmF_NLRedN9KcZf_cq_ST0bte4UORhLc0l0QKYZvSli6Fc84JKPOg1Vha1JQGi21oHZfPN0bdllH1ji0yKeuRGobvYX7y4IFCbzqDchr9yHuAbsMNhpUbB2kVaRKsO4kUkWnXNromFq63nopD_RM28pQBN3pY3ljvvmIr4-4uXJKMxuVUWEH3uWy8yN8cDbC30pTLBNA_gCNo_PyoUxlGH_F_ldmvv-ni-XEB_LlYY2tfYBm83OqwOuz_3OLqEWqHZESQ-85vMyQhkkA5jaZqzNrwtaFkrE10fcJCa2Qa9tXfB5d9nUCM9KP2LeX5akdt6Lr0_5mKBC81ImSjDN3CE72QRlzNQMGSACWmTg1V_TgnMTul0Bqk9trdHsgT2pGuz5my83s-iAye4AeBe-ptd-qTst8T5eEw9EKRQOSDaokHZVPEXyNyz9kSSWe5QKSYRqZ1MBmacbNLkbAJIPi6KbLW7t08Ilc8UGZ6hgwOqyiayRcbbuL3L2nNu72UEIUEfMixSaMIIbB24VhxwLTKG56z81Fs3ilkFkotZupHu9RiMcN9L48EnOcCnCYyeSIPzlNf1D1ktjUIbmJPCJab5Y38Kzkm47Al_TwCOHhoYOryT-m-WNocJ2t5i36-WJdsa0iGkhxiBXLLGG29nPg8KXorZMC_KjEkiBq9cPB-xHxp1TLiwFhzDoblGHt93aISQ39UrPWa6vFTRwwVs584-ffvJnMXa7qFSSj9PSR6ntho-TfZJvLTF0avNHxqbkHYDWfsavWr5cSP9PM2VYQ4dPrgoxWCN3-YmPJ_O3YSeaRDJ9LNMFbE1ssLe4BJofFI9ARW2YRWk4dc4bMSwyVs_BLKNHn_AHvYmoT30d_QiYX8OsfgMHT5FSUtjbn-IkZO7ytvu-hYlKTw-YG13go7GzAoYJSk3P0xVZ2qjstXZ6-79_hofJio1pLbFzOLqAAAAAAAAAAAAAAAAAAAAAAAAAAAAABEdLzo"
local jwt_Node_MLDSA44_publickey_jwk = cjson.decode([[
{
  "kty": "AKP",
  "alg": "ML-DSA-44",
  "pub": "ZjvN5wEYcW173XT_Pn0T1Te8X9VHSj9yeu0hgbRQbKWWtCrVbujal7tW2NLF8yFeKx5D_A1WUHmXT2mW0dUXim20dOqggrYVJ9pRTrE1ldVAMW6S74c1l1dNFBA5lGRIb00b8aSgNh2ewwkY085cPQUit3QXtGvt1E4UpEcULA2pNbugkGhIuZ7W2o4NFNPLZ0O6ojKmpjoVoym8q-wWgaiMBtiSjPhslD6etdwdRmk9aMVzlJlgH0Zs8JOEg6UlIInENdvBEr84-STjw6Hwgpx7kvf5cDZ65PSFFuvU0PqHljOwiv8nXlA80s1x7jm9oD-tRSLGtW7NBWMkX8k5N1TWJtJBsHpbxJwe00162EMxFHvzyo6Gt6o3HIV9Znr9Zy43Vx5Sm-wlkYCf6YHOCG1-a3Awd1GvpArUaNwhAPrae0NNeo7Lf9HTmYK_5ZzqcSoLn776vJlVls6LzkCV0Cx-x602sIaeJlCGa6CwvdQ5EGrkcZj_VX1-H-3wuwfCpIP1oVx9hSx2NVHb4A6qe5n8-mik0iUA73-0lx8rxqvjgwI4_okdCk5nVJ75qyWNNRejzkRSumzcuKilNi-0FSWMc3nXcAwkDGSPY3EHFyScXRIqCIEAaUjz8ahKDvDgewCmfIMEwCXEtx_jlftTTIZOuLuveeJCI6oFRo6XcgAyUr18XjOA_6UJjoKrOYtvpeofrtfsWkTm7Y17Eii9PA8P02ZJ67lKXDEdQmwAV4tdFpjyPFBKLA0_lvEwccVWCr9mWZF2F0ZjbI04tBBM2zauC5Do_536Vj9Oo_0chCqTYgcqyO6Ha0rKo0PR907cQtXbQYnkCXuEiwKwvN41Olhvn-RIqBNq84UR-24Y8VXpBXcVA3P3ZGqRXd8qokEPtQ-v0HVehVptkRrh3HhH04ESz5rzOikkYZK-QRvhBv_5Tf20u3TIqJaA8npKekdMywRlf7l7QFrThYyLUU_HRJqyswc8VnDQApBemqdUnuSDt1PvorjvHjTp5z6WTWWfSzobif8hNTJWgPXGYbDPZ81w20Ly5ZSQ4xPTGS_ArkG4mJI6mSqMoST7tjMsSlctaJN4Igw3Xt0qy52d63Wz4ezGgU_3Mwq8qv5_MSNFItdl97TkWvOe0JJ2rhY66ZmTIhqjSKCcqAB0nWNlZ7_Iu6TKUgpTQ6yA6F4KCe3aq6-j2dGIfNSVRQx7Ii5AZGVbcd-aZobDZ1S2E8bXK770Vk1NT5eq1MM0hvYTOMw9MY53nPJ83h_Orw2DfSql0t1xCQ3tMoxRavxtumieD9RpuX1PwKS2Yg_PYjlhJqhpU4J6KAeKKsHk2-7Ep9RppIUAq761_Bj7zV19O5BSxVRZ5E3U790lkKrVJTE7i_8kyo5JSq0avvbVEbzlcTBSJ0ZIo8kRDs_lZ321_2MIGI3kfxjZio1VOV8Skyr6qM4cbS_I7dEXPlrEFNuFGcHAwgEvrNwx15oingWR7fuBszcmTCVAH-4etX-7fqfYul1NDmuDes_tTIeYjy-_tVqZ9ME72hxZPzKPExyMRxZ86D3rgjXZx_7d6Jgj2FQnPjl7cjA4gJPafpRBMe2a0B9Pl__gHntFmcDJb6bwgfPotw4hkt2Y0jTM_rU92YYdpT6BylxDa-A1odr1J4GMUbaDZxp0WwUfEPJskHpdzl0J06Hugw8TCSlYRFSswoPiWaCsBEGO3wZVm-1X8ZA-AYbC_sS8KYTlP5NonxvH9Dkx-Eyk1g"
}
]])
local jwt_Node_MLDSA44_privatekey_jwk = cjson.decode([[
{
  "priv": "jvpK2NiTP9wolVOsexXrd6bhS0ZVQF3upTC1524juys",
  "kty": "AKP",
  "alg": "ML-DSA-44",
  "pub": "ZjvN5wEYcW173XT_Pn0T1Te8X9VHSj9yeu0hgbRQbKWWtCrVbujal7tW2NLF8yFeKx5D_A1WUHmXT2mW0dUXim20dOqggrYVJ9pRTrE1ldVAMW6S74c1l1dNFBA5lGRIb00b8aSgNh2ewwkY085cPQUit3QXtGvt1E4UpEcULA2pNbugkGhIuZ7W2o4NFNPLZ0O6ojKmpjoVoym8q-wWgaiMBtiSjPhslD6etdwdRmk9aMVzlJlgH0Zs8JOEg6UlIInENdvBEr84-STjw6Hwgpx7kvf5cDZ65PSFFuvU0PqHljOwiv8nXlA80s1x7jm9oD-tRSLGtW7NBWMkX8k5N1TWJtJBsHpbxJwe00162EMxFHvzyo6Gt6o3HIV9Znr9Zy43Vx5Sm-wlkYCf6YHOCG1-a3Awd1GvpArUaNwhAPrae0NNeo7Lf9HTmYK_5ZzqcSoLn776vJlVls6LzkCV0Cx-x602sIaeJlCGa6CwvdQ5EGrkcZj_VX1-H-3wuwfCpIP1oVx9hSx2NVHb4A6qe5n8-mik0iUA73-0lx8rxqvjgwI4_okdCk5nVJ75qyWNNRejzkRSumzcuKilNi-0FSWMc3nXcAwkDGSPY3EHFyScXRIqCIEAaUjz8ahKDvDgewCmfIMEwCXEtx_jlftTTIZOuLuveeJCI6oFRo6XcgAyUr18XjOA_6UJjoKrOYtvpeofrtfsWkTm7Y17Eii9PA8P02ZJ67lKXDEdQmwAV4tdFpjyPFBKLA0_lvEwccVWCr9mWZF2F0ZjbI04tBBM2zauC5Do_536Vj9Oo_0chCqTYgcqyO6Ha0rKo0PR907cQtXbQYnkCXuEiwKwvN41Olhvn-RIqBNq84UR-24Y8VXpBXcVA3P3ZGqRXd8qokEPtQ-v0HVehVptkRrh3HhH04ESz5rzOikkYZK-QRvhBv_5Tf20u3TIqJaA8npKekdMywRlf7l7QFrThYyLUU_HRJqyswc8VnDQApBemqdUnuSDt1PvorjvHjTp5z6WTWWfSzobif8hNTJWgPXGYbDPZ81w20Ly5ZSQ4xPTGS_ArkG4mJI6mSqMoST7tjMsSlctaJN4Igw3Xt0qy52d63Wz4ezGgU_3Mwq8qv5_MSNFItdl97TkWvOe0JJ2rhY66ZmTIhqjSKCcqAB0nWNlZ7_Iu6TKUgpTQ6yA6F4KCe3aq6-j2dGIfNSVRQx7Ii5AZGVbcd-aZobDZ1S2E8bXK770Vk1NT5eq1MM0hvYTOMw9MY53nPJ83h_Orw2DfSql0t1xCQ3tMoxRavxtumieD9RpuX1PwKS2Yg_PYjlhJqhpU4J6KAeKKsHk2-7Ep9RppIUAq761_Bj7zV19O5BSxVRZ5E3U790lkKrVJTE7i_8kyo5JSq0avvbVEbzlcTBSJ0ZIo8kRDs_lZ321_2MIGI3kfxjZio1VOV8Skyr6qM4cbS_I7dEXPlrEFNuFGcHAwgEvrNwx15oingWR7fuBszcmTCVAH-4etX-7fqfYul1NDmuDes_tTIeYjy-_tVqZ9ME72hxZPzKPExyMRxZ86D3rgjXZx_7d6Jgj2FQnPjl7cjA4gJPafpRBMe2a0B9Pl__gHntFmcDJb6bwgfPotw4hkt2Y0jTM_rU92YYdpT6BylxDa-A1odr1J4GMUbaDZxp0WwUfEPJskHpdzl0J06Hugw8TCSlYRFSswoPiWaCsBEGO3wZVm-1X8ZA-AYbC_sS8KYTlP5NonxvH9Dkx-Eyk1g"
}
]])
-- only perform this test case if ML-DSA support is available
if mldsaSupport then
    local success, decodeResults = pcall(jwtUtils.decode, jwt_Node_MLDSA44)
    if success then
        jwtValidateOptions = {
            jwt = jwt_Node_MLDSA44,
            algorithm = decodeResults.jwtHeader.alg,
            key = cryptoLite.jwkToPEM(jwt_Node_MLDSA44_publickey_jwk),
            validateExp = false
        }
        testJWTGenerateValidate(title, nil, jwtValidateOptions)
    else
        addTestResult(title, "Failed to decode JWT: " .. jwt_Node_MLDSA44, false)
    end
else
    addTestResult(title, "ML-DSA not supported by this luaossl/OpenSSL build; skipped", true)
end

--
-- Generate/Validate JWTs signed with each ML-DSA variant, validating with both a PEM key and a JWKS
--
if mldsaSupport then
    for _, variant in ipairs({ "ML-DSA-44", "ML-DSA-65", "ML-DSA-87" }) do
        local mldsaTitle = "Generate/Validate JWT with " .. variant
        logger.debugLog(mldsaTitle)
        local kpSuccess, mldsaPublicKey, mldsaPrivateKey = pcall(cryptoLite.generateMLDSAKeyPair, variant)
        if kpSuccess then
            -- PEM key validation
            testJWTGenerateValidate(mldsaTitle, {
                header = {alg = variant, typ = "JWT"},
                claims = jwtClaims,
                algorithm = variant,
                key = mldsaPrivateKey
            }, {
                algorithm = variant,
                key = mldsaPublicKey,
                validateExp = false
            })

            -- JWKS validation, selecting the key via kid
            local jwk = cryptoLite.PEMtoJWK(mldsaPublicKey)
            jwk.kid = "mldsa-test-kid"
            testJWTGenerateValidate(mldsaTitle .. " (JWKS)", {
                header = {alg = variant, typ = "JWT", kid = jwk.kid},
                claims = jwtClaims,
                algorithm = variant,
                key = mldsaPrivateKey
            }, {
                algorithm = variant,
                jwks = { keys = { jwk } },
                validateExp = false
            })
        else
            addTestResult(mldsaTitle, "Failed to generate ML-DSA keypair: " .. tostring(mldsaPublicKey), false)
        end
    end
else
    addTestResult("Generate/Validate JWT with ML-DSA keys", "ML-DSA not supported by this luaossl/OpenSSL build; skipped", true)
end

-- Encrypted JWT with RSA
-- only perform this test case if AAD support is available
if aadSupport then
    logger.debugLog("Encrypt/Descrypt JWT with RS256")
    local jweGenerateOptions = {
        claims = jwtClaims,
        signatureAlgorithm = "RS256",
        signatureKey = rsaPrivateKey,
        encryptionAlgorithm = "RSA-OAEP",
        encryptionKey = rsaPublicKey,
        encryptionMethod = "A256GCM",
        kid = "testkid"
    }
    local jweValidateOptions = {
        encryptionAlgorithm = "RSA-OAEP",
        decryptionKey = rsaPrivateKey,
        encryptionMethod = "A256GCM",
        signatureAlgorithm = "RS256",
        signatureKey = rsaPublicKey,
        validateExp = false
    }
    testJWTEncryptDecrypt("Encrypt/Decrypt JWT with RS256, RSA-OAEP, A256GCM", jweGenerateOptions, jweValidateOptions)
end

-- Decrypted JWT with RSA (External example)
local testExternalPrivateKeyPEM = [[
-----BEGIN PRIVATE KEY-----
MIIEvAIBADANBgkqhkiG9w0BAQEFAASCBKYwggSiAgEAAoIBAQC19iSgRR1pujPw
w0ToB/nHu3Su1zqVEt4gI2zE/kSEk4Yw3FDgeao5pK+PXpaOQUpplqNhy804ZhrT
X6+0ify+0I5I23isjkUUwFf7GIBMCBhHzfclHr1r0ChBAREA1QA1UiGgmvAUZUYv
NxTMARp8NJWnNA6kr7cuH7ziCsOPhTEmS1iTPUJ7RA2lEmm/1Sv5uRUGPtgOC8bt
r1w0GV22ax8tsfThW8La+pWHEtjF+N7Rp4aQ89yamvztUFt0XMjsJChOAMD/HVnw
P1S0p5qQ6eTeSBYkYScZYc1UMqhbE/Phjt846Cy+GDBB/KEM45Vl5L9VkLZ7NYA7
T0LaCeU3AgMBAAECggEABSAsA7rc58z6bAdAkxoFhnVfsC58lIccwZs6TND1PyZd
lzk0quqNHx3mKQS6+vuKTBNcybwfZiFs2gZVAUyYce8lX12Vi90KGOhTfM2XGymh
bz4nDOExIXYEMZpaa7U+/Jbc6aLwH0EuLpy/mVY39Dhnblsctu47xmnXkibyW/rn
h5DWTTo+Ra4K7aNPCmnn1U85E9/IQZzk8hmfF3F/3dSl3YU4Igj+UqLMtCM7IE0M
q0RtiTeKJIYOB1BNm4GmatJtUVq+NVc67ISVioSGtJht9ubElqV4Yxw6FvOa1lyU
j5wY17Yn+N+vhZKIsQBt7i4fAE9RpjO18fv3Z0GV2QKBgQDsTFJbZwhFgDfwz98k
CNAEserFM1j6Ml4ILXXg9AhNARXzildkZ8rXwSVbtRjZMLSXdMZeu/RR+YCQx7qG
+GhqqFdUbRwtRmfVH7IkoKeCbe+IgF+df3cJh/TOYjIY4PtVL653goAqQPfj6JJf
ku0IVGzd4/XQYQ7kpAhqqgduRQKBgQDFIge00wNOUEE7NwmbqsdFvh1E5tL9S/r7
291NEG+z+C1iMGZuIGJCn0cqWBhE1C7dur7eqeB13cRa6oMa6J7hkOQujXty6CKN
vWgALTqc43LNfa9o9pksgphrBX05Hv5oGBu5UrvPaGtbMoiWf80hBYE1P5vUN/Ib
x5Ow3esrSwKBgG++Z/PxdWfoiovGwa84u6Z8vJkk/x7SUsVrOiN3Q7Wmncrd0RYa
P0JohFIqAeYzsjMtdeG24IMjijjtOrg5IKfPk/zI3FpMwS14H7ZSguSbOHtEufKx
JInNUWeH6Ej7m99c/RRnElTpBFEy2oV35b/arOEBvG0eePyG1bQbVAhBAoGAXmSW
FhK4UYaCRa1r71sOAiovb6+rNdhs/K5hwCXvptheOtb8JR1ij44fEHqQXFzReCCU
hqAHN8kR3YrPblIWyeGMMXJTu0jGSuJ36yW9HCSY8yaMmJED9VkvTIebV3+syAFL
PSkNfxn71fZTiuT1PyuYm/uyTSLgzkZ5RMZudhMCgYBy8BbGhHkYaxLByrrh5FGv
X+yQy+yqE495IRrQDGhoUbNoNir0xfoz1k/+u27+tF9IipOgFORh6zeARMQk/TSw
251GGUUqIr90YjB42a5E5d9CLGFsrtRFGtLL7NkNARP87l17/QnjKXyuaF9BXEsV
KJCSwb1Q2HeLJJbBJwo5DQ==
-----END PRIVATE KEY-----
]]
local testExternalPubliKeyPEM = [[
-----BEGIN PUBLIC KEY-----
MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAtfYkoEUdaboz8MNE6Af5
x7t0rtc6lRLeICNsxP5EhJOGMNxQ4HmqOaSvj16WjkFKaZajYcvNOGYa01+vtIn8
vtCOSNt4rI5FFMBX+xiATAgYR833JR69a9AoQQERANUANVIhoJrwFGVGLzcUzAEa
fDSVpzQOpK+3Lh+84grDj4UxJktYkz1Ce0QNpRJpv9Ur+bkVBj7YDgvG7a9cNBld
tmsfLbH04VvC2vqVhxLYxfje0aeGkPPcmpr87VBbdFzI7CQoTgDA/x1Z8D9UtKea
kOnk3kgWJGEnGWHNVDKoWxPz4Y7fOOgsvhgwQfyhDOOVZeS/VZC2ezWAO09C2gnl
NwIDAQAB
-----END PUBLIC KEY-----
]]

logger.debugLog("Decrypt JWT with RS256, RSA-OAEP, A256GCM - JWE external example generated at: https://www.authgear.com/tools/jwt-jwe-debugger")
local jweValidateOptions = {
    jwe = "eyJhbGciOiJSU0EtT0FFUCIsImVuYyI6IkEyNTZHQ00ifQ.DQ3v_G3ww1aDd9n2rxeAI1K2Q2KSgYYY9lSFQK1tQHavWPjl9eyV5NrQcTVa7s9apyFhO07nbgeQ8X7rlej5OK0k3nbZvZ_wrlfTj9u8pOLNMUcHU0GeYDAKnWpg-r_o1eZ3pMI6GDyA_Hk4Pe4qVUqrGnCiaSDLoadn1z1XuU3_9D6EvSO2dlfJfqN0bDAAwsZCf_jL2H2gE4GHUjwj4xf24J01oBvWl0GIth4xpuRmBRMC8QW4OtgfBQOzOFq6HySCI9WcNLppL1lkzYwSGE4_yv4OPmWEss3JOEwH2stxxObiFjDroSG9XFWaiX07wubi-MmUWEqpSxUSY2Nw7g.3d4B8IP6GsIgilAr.n0XKmgA27Z-hvrrIMqLo-w7yDBp91leTNUhwp2B-g3nZj6C-YEi50Rqin7yh2NyNJqc9_vXFWlYgyHhketYPDeEQefj5ACYkFzEqvs42U1Z94E9PD53yWGLodp3H_HbtbY2iX0IA6iFCn5vRR01Yt7kaMOKLdOKoe1FzAhDOs2O0d0QIA4zoojxEsCVYoddgGERRmsjbhyDpDRbOHcl_azsD3CWmf97JJ31EZdSwThjdw1UT0q7M7-iii41dCUG5sRFOEY6b0_dWFqJ1grIbC0iCAqnqd2UO9f6eGRbK4KOCZAF1-qJt9j2IpzkhPvHdLmfMYBDnWI1WTZOz2g6EqgoXwOSdwWZ4RBXuGQx4NPZPJKu-ToP1BFGmHfxkpmOoJQSuc2nI7E9-KQ9I99JwJ0Wx7ds2XP3DVCECptl63r3ehPLkurR07H0KmiUgbaWDeqelVdr5P793mP4pM6ICj0UmjX8860jVXxKjrigZL30s_pSjeWZINKDi7msyadD7Q-YlRTmSArTwA9cM4GfeJL5xnFk4ugVf7n0k5WJR0kJc5gh_ygmyjaYS8ihu_Jq6kdQSv6I9otOZYRXPTGc618CsVwQxEBkxUl_9JTuYNJmams6mmcA76siV5A.erCmXNrk8hbhevveF9o-bg",
    encryptionAlgorithm = "RSA-OAEP",
    decryptionKey = testExternalPrivateKeyPEM,
    encryptionMethod = "A256GCM",
    signatureAlgorithm = "RS256",
    signatureKey = testExternalPubliKeyPEM,
    validateExp = false
}
-- only perform this test case if AAD support is available
if aadSupport then
    testJWTEncryptDecrypt("Decrypt JWT with RS256, RSA-OAEP, A256GCM - JWE external example generated at: https://www.authgear.com/tools/jwt-jwe-debugger", nil, jweValidateOptions)
end

-- Decrypt with RSA (WebSEAL remember-session token example)
logger.debugLog("Decrypt JWT with RS256, RSA-OAEP, A256GCM - WebSEAL remember-session example")
local webSEALPrivateKeyPEM = [[
-----BEGIN PRIVATE KEY-----
MIIEvgIBADANBgkqhkiG9w0BAQEFAASCBKgwggSkAgEAAoIBAQDVyDMYON39+2gR
P4xsc21QX2O33RyCUseiE7bo499j44Tbzaf7S0ocxJKGieLUqJUXPT09H5nwH+69
ziEcBl3/6P3odbiYYafdAl+K2b43jpmiW6/IrA0ZcEVmw8gQp2Gpm7yxI3P/L/Fu
gwkIGonITmNzfJGDsXPwMYKnF1+FZoTTc/V8V4JcnV893Hkd2kQ2ezd0gDxMW/Xf
3pRuBr5ZI+SIFzhKoKjlF8Mtx7dTYFfB2Yo0hGxI67A1Buk3cnyiHa9Tyb2G9ey8
aQ5FlQVKd1KhBiy3qYdYRoc8+AuD76yyKnbfEujHvFMqkbHPnIZQrUPAHzpNHodm
E8Q5UrXFAgMBAAECggEAPb0D2H5vyc4Fl1mZZaaODrSFmU8/UPm0EoAMBkTsui22
LD4/wWhUXmt8f2MpwU1wRRZX7aOHMtwd9+2kDTJfiizQywXYShWFw2NQkUphzyyc
/NDqupLJc6vDNzLaP8j/ANrriuKYuL0xRb+M56y2VsUgnnT+lyAzwc2ilDvBR8Y0
83ROhjOyddeOLUtG5uUSfxPxbRmqwX8nBRMnFxXEN7W9H9Z3Xi248uT03AWf3986
NvS9ed6lmkF3rJY0SrL6E111+eujg77Qe32JPcJfeRUZaKkS4irHAmxToG2u9HEm
viTFJi8/1m2J+h2cAKf0lWSUr9JtpHGTQXmZ2+OlfwKBgQDvre0q5SNBb0ivQCJN
Bu1kUxU9bjv93cpAjgoAdQNsSEO/K+0J6cerEtBNtnM3V+YvdLmkO/dtG4A9Sje4
bbT2pfG4aR1vDswXhgQ7XicIoSyfglTDzQoh6AIWithFIGWcFX3gA43tRLyN5LEm
kSeuJJ50zZyhoQtTD9N1BQ0/lwKBgQDkVtUE8tASL/rhm0df1Lq2/0NDGSCZGDM4
3SAqd3S+3pRnDEyaIZzAbpm6NKIwHjlfmZFEecNYO+X7YWFF6r813anQCaxSKCOb
meCcWYGmj+VPEILffS5400sgzsgS6tM0S+BbKvdBs9mWhKnnbUi2a4UICP7d97dd
7cBO6duhAwKBgFAOJgOH2YjHpN10bICR6cTyw0trgHpBFIcPamPQsb3/PTGjeF8x
SNHpTM5IPJ+lqmr7b+5dYT1+TA0stwPREPq5Xs2bvosTxDOvPcaeoicNvpvgqnNk
DxhYKCpjYe1k7st9mjeyuDsiFGDInCsnnLtb29ljvAd4hRHPXW/eqhgtAoGBALw5
E7nTik8ju/QTMv+89Pj6bHC4GtX4S+j45pX7CIJ6KezUB6UaRgOeaBxFXNi7YWH7
zfKbSLrIDWltuWiP/HSjt2JlRuYmbkvKyYs4gRZTEZxeKPOfVhqFWi2+JtDpP5ah
YVzlixJe9eMMkp3RyRmOggfAmo9Qrpe/70Fdpw0PAoGBAKiYv73s7LiQ6rLeq8CH
mID7Eu6UC3FEyaA+LMSsiitXSwK7Yfm+fLAFrmFsP2tiUVU1CoHoTYAACd1H1+28
jWCEpOwDUk3mXKPDDjyQ47F8kpvWJpurDBWMHBpKKKnrHQyQcfbI4QHBs2WjhddP
nsBYUPVNYYqUae+tqDyBHDtP
-----END PRIVATE KEY-----
]]
local webSEALPublicKeyPEM = [[
-----BEGIN PUBLIC KEY-----
MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA1cgzGDjd/ftoET+MbHNt
UF9jt90cglLHohO26OPfY+OE282n+0tKHMSShoni1KiVFz09PR+Z8B/uvc4hHAZd
/+j96HW4mGGn3QJfitm+N46ZoluvyKwNGXBFZsPIEKdhqZu8sSNz/y/xboMJCBqJ
yE5jc3yRg7Fz8DGCpxdfhWaE03P1fFeCXJ1fPdx5HdpENns3dIA8TFv1396Ubga+
WSPkiBc4SqCo5RfDLce3U2BXwdmKNIRsSOuwNQbpN3J8oh2vU8m9hvXsvGkORZUF
SndSoQYst6mHWEaHPPgLg++ssip23xLox7xTKpGxz5yGUK1DwB86TR6HZhPEOVK1
xQIDAQAB
-----END PUBLIC KEY-----
]]
local webSEALJWE = "eyJlbmMiOiAiQTI1NkdDTSIsICJhbGciOiAiUlNBLU9BRVAiLCAia2lkIjogIldlYlNFQUwtVGVzdC1Pbmx5IiwgImN0eSI6ICJKV1QiLCAiemlwIjogIkRFRiJ9.hOKSj_v9KiwKfpn5xhYOM7iyis7GJ5i5ZbMCGDUmuwTHCfQ9Cp6CeUvOZBAKoX3__P1ApaziC1h6_gjwonHDV-oz_Pn13O8w6zKY33x14Jl7Nbwbl9sbmRsCwP1SE4YkLok27YywSGNb_FZ3DRgPt_4C-JwXW1q85juBu74NoVC2OjfJ9pP13J2qAR9EBuaqHnF5Z1N3TuEoGPbGCngk7hP5nXosocH69stMTlvoTfB5bfzROI5-8DiBbMjVnN19rxrk4ikESGLNKpmWdZrmgKfbZtzgz9mHAoN3lcTda2xcyfWQnyn2UFoCRoHLhunfRYtiCg562cXe3UuwgPGACQ.6HWxHR8_mnhVQwny.sa_08TL97jVMU8oEzTHozG_RcgxuqBn9OLb6s9dEGU0RLP_tfJrGKEXWfBVahX6e0FZZOEWTaPvQXWKi9D-mw0fY_-an8e75p7uA7uYb1vxM0273AHAkB9UgLVp-63oF-lEqSy7OCvedEYRspwZSGpfJdlkRf0rwuLlrmMAxhl52BhQizbRT646GVYMs4TbJc8S6wB8C39scR2R1Gk_dDlBlRKEWco4j8gUvkqV2EYqsnVZotaFh-MZm_rzQAjWLcMUP8a_S8jD0yM9adt-XXSQ28kojP7kTNFgPu8JVDZ-BBVjNErIqNS10To8-pjnkA6T9r_Sn4H6vf__6u2sp-p514_vKBNnhz5zIelEwWPJ7dO4UOHQA347GOUWoN5W5plpSt8w07e07iUCTv55fZgyqpVmRKCehHUx3ArJqDk8qtpAHvjs0BYluQM0--Od0_GgjRpkyd63rzeCWH3B3nf3T-6kThWwgUQcURPhJvVGPqPUbq2plQ7UE8-_uI2j2RAmdXD5XxSC2sUrNiM2i-WohTz-Z60lb0P8p2yj0M3JFOz9VpUagMHGZFvinVdKf0OecORRyRc_6QZumTbm8Lx6SI1wsNLV3lf0DzoDjOQMptq-0R0gPTTg5FNvE-vmRhnKiwz2pMu6HxW_cw-4nrrfjOmFxSZbzOZZ94puZ7I5YtaB59yaCG3-aaeGnlwsVChXrpv_nbXtPEqvPzDBcP3zu9waKaI3uat2p6ZISU4787lufWwSy8CwEEcBPXMrDcP58VFeOQQDwtRRa.D-hMpUN1r61XCFRH-R0Ojw"
local jweValidateOptions = {
    jwe = webSEALJWE,
    encryptionAlgorithm = "RSA-OAEP",
    decryptionKey = webSEALPrivateKeyPEM,
    encryptionMethod = "A256GCM",
    signatureAlgorithm = "RS256",
    signatureKey = webSEALPublicKeyPEM,
    validateExp = false
}
-- only perform this test case if AAD support is available
if aadSupport then
    testJWTEncryptDecrypt("Decrypt JWT with RS256, RSA-OAEP, A256GCM - WebSEAL remember-session example", nil, jweValidateOptions)
end


-- Encrypted JWT with ES256, ECDH-ES and A256GCM
logger.debugLog("Encrypted JWT with ECDH-ES")
local jweGenerateOptions = {
    claims = jwtClaims,
    signatureAlgorithm = "ES256",
    signatureKey = ecPrivateKey,
    encryptionAlgorithm = "ECDH-ES",
    encryptionKey = ecPublicKey,
    encryptionMethod = "A256GCM",
    kid = "testkid"
}
local jweValidateOptions = {
    encryptionAlgorithm = "ECDH-ES",
    decryptionKey = ecPrivateKey,
    encryptionMethod = "A256GCM",
    signatureAlgorithm = "ES256",
    signatureKey = ecPublicKey,
    validateExp = false
}
-- only perform this test case if AAD and ECDH support is available
if aadSupport and ecDeriveSupport then
    testJWTEncryptDecrypt("Encrypt/Decrypt JWT with ES256, ECDH-ES, A256GCM", jweGenerateOptions, jweValidateOptions)
end

--
-- Test keys that we had loaded into IBM Verify Identity Access
--
local iviaEC256_privateKeyPEM = [[
-----BEGIN PRIVATE KEY-----
MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQg/lllBMCTzRWOVoxn
q5I5zFieh8esRSsCPBYNcx1ce9ihRANCAAQgaWojlBcZ9mzm2Fxv9SvCUPoV6RP/
04Ihf5CzTTWJUmf8yBaG5uVK5+Uw+WnjoMwojUL4NAoRAwN/Z9dg/lmT
-----END PRIVATE KEY-----
]]
local iviaEC256_publicKeyPEM = [[
-----BEGIN PUBLIC KEY-----
MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEIGlqI5QXGfZs5thcb/UrwlD6FekT
/9OCIX+Qs001iVJn/MgWhublSuflMPlp46DMKI1C+DQKEQMDf2fXYP5Zkw==
-----END PUBLIC KEY-----
]]

local iviaEC384_privateKeyPEM = [[
-----BEGIN PRIVATE KEY-----
MIG2AgEAMBAGByqGSM49AgEGBSuBBAAiBIGeMIGbAgEBBDCT6xgNlkfUxhtzDdFY
4acjt+muuDmw4L2wyfPwAZSLenPe6jXE3BbR50vGFzkNLm2hZANiAAQMlWKgzyyG
6pblmzAQbHeu+c8GzBh7MlHc8sGlsMEQaT6PTEMS9ByI2syi4LR/RKqx7KKWpIBX
zT7AOGqwJLSepPz2SWnmyaVeyO8zT0u2knBFyvGOVOc4h1p64Owp+yw=
-----END PRIVATE KEY-----
]]
local iviaEC384_publicKeyPEM = [[
-----BEGIN PUBLIC KEY-----
MHYwEAYHKoZIzj0CAQYFK4EEACIDYgAEDJVioM8shuqW5ZswEGx3rvnPBswYezJR
3PLBpbDBEGk+j0xDEvQciNrMouC0f0SqseyilqSAV80+wDhqsCS0nqT89klp5sml
XsjvM09LtpJwRcrxjlTnOIdaeuDsKfss
-----END PUBLIC KEY-----
]]

local iviaEC512_privateKeyPEM = [[
-----BEGIN PRIVATE KEY-----
MIHuAgEAMBAGByqGSM49AgEGBSuBBAAjBIHWMIHTAgEBBEIAZY/i1i0pNHefN+nU
RrjUzPUkisHI5FuxWIFfgT/KmPl0auRu2chffHMeE4naAeLyRmzZZEVqt9kBe/O5
2sCNrnehgYkDgYYABAAxBx1yq0HNyS5mOGqivzBUI7ZWjbYSVwKHrG0N6WOoIhfW
glTchbzOnq/27aEriIJMsog1lnWR5kU3uqPcIZ+sawBasVp6jAQqDrpr1tcBErs1
mqWFsUvMwi7kzskAi8g9LpYKROGOFgXKLB5K/HAOWpqzuCsSH8xCHcPD1OhXHws7
uQ==
-----END PRIVATE KEY-----
]]
local iviaEC512_publicKeyPEM = [[
-----BEGIN PUBLIC KEY-----
MIGbMBAGByqGSM49AgEGBSuBBAAjA4GGAAQAMQcdcqtBzckuZjhqor8wVCO2Vo22
ElcCh6xtDeljqCIX1oJU3IW8zp6v9u2hK4iCTLKINZZ1keZFN7qj3CGfrGsAWrFa
eowEKg66a9bXARK7NZqlhbFLzMIu5M7JAIvIPS6WCkThjhYFyiweSvxwDlqas7gr
Eh/MQh3Dw9ToVx8LO7k=
-----END PUBLIC KEY-----
]]


--
-- Decrypt a JWT generated by the TFIM STS using ECDHS-ES and A256GCM
--
logger.debugLog("Decrypt JWT with ES256, ECDH-ES, A256GCM - JWT from IVIA STS")
local jweECDHES_A256GCM_fromTFIMSTS = "eyJhbGciOiJFQ0RILUVTIiwiZW5jIjoiQTI1NkdDTSIsImtpZCI6IndYcjI4aUFuQ2VfVURJdl9vQll0aUpkTjdTU3I0MkJjMWdYV01XQkNCWlEiLCJjdHkiOiJKV1QiLCJlcGsiOnsia3R5IjoiRUMiLCJ4IjoiSlpjaVNkZkM1S3puUm00SnNQajZFTjVUenNNUzZ1NU1Cbi0tNHFBMWducyIsInkiOiJfMHBwWGlwWHpPckVNUExTQ0VwbDZUR0ZZbS1QbmVfbk52QXVqSFdrZ1djIiwiY3J2IjoiUC0yNTYifX0..T-c61_Q-4TSOeORL.jbJ4xUAjaui6Isp9YshJqi0rsUsEnuTuIM8idOfNIHAMQ4nkiSvqhsMbaqsPnTi75fJaK7KDbMMGGUq1VK_tvgmoAGLMAybmIq_tj53y0TOjQYSFUPsBvmewWDnBVgeIjl69GYX-7YKondEK1C8ZQxdi43yFJs9BYTxyiZ24qZSq2kyZMK-ZEqknOy2b4pzXQHwXeNmGMzr3sy_ahOv-BZqDUM6hAA0de85dMXr8MTbtOIzMjIH-gYseHxR0aTTtIYdi3-0no8Lfvu9Ypcz3H8lTnGi1c7xhZp9rDO7Be49UdNb7nbNBYy-K.y-f0ODYVjCpy7zUWRTxHFQ"

local jweValidateOptions = {
    jwe = jweECDHES_A256GCM_fromTFIMSTS,
    encryptionAlgorithm = "ECDH-ES",
    decryptionKey = iviaEC256_privateKeyPEM,
    encryptionMethod = "A256GCM",
    signatureAlgorithm = "ES256",
    signatureKey = iviaEC256_publicKeyPEM,
    validateExp = false
}
-- only perform this test case if AAD and ECDH support is available
if aadSupport and ecDeriveSupport then
    testJWTEncryptDecrypt("Decrypt JWT with ES256, ECDH-ES, A256GCM - JWT from IVIA STS", nil, jweValidateOptions)
end
--
-- Decrypt a JWT generated by the TFIM STS using ECDHS-ES and A128CBC-HS256
--
local title = "Decrypt JWT with ES256, ECDH-ES, A128CBC-HS256 - JWT from IVIA STS"
logger.debugLog(title)
local jweECDHES_A128CBC_HS256_fromTFIMSTS = "eyJhbGciOiJFQ0RILUVTIiwiZW5jIjoiQTEyOENCQy1IUzI1NiIsImtpZCI6IndYcjI4aUFuQ2VfVURJdl9vQll0aUpkTjdTU3I0MkJjMWdYV01XQkNCWlEiLCJjdHkiOiJKV1QiLCJlcGsiOnsia3R5IjoiRUMiLCJ4IjoiYktIREIwY0REQUJxLVY3ZklCNHZ5ZEV3S3FVQ09BMkVrYWVLUDJQa3BWOCIsInkiOiJTRXNjWXh3R0NpNHp0WUZoVkQ3eWRjWHNuZkxGbDZfYU0xOWE1TzhEdkx3IiwiY3J2IjoiUC0yNTYifX0..fdljrlPGkfPDGkCmI_dy2Q.mdV0lM7i38FJqwPZKnqCrLDUA3opzhh31dgN-nntxj8hKRZpYfvISoTSM5tpMN2v_tikoEqOQ2amdmgZ1xBfuLt4OayZkL9__uvoHK42VI473KxVkf85SGS1PPd8AaBLxoP_xsA_7thU18wjUJ0kb5AhPsldTFbEZIS2oF8Wh7CufsSvM0ED1Z3LimPA1sinxnSTFD9ek1EjGGkitgZ4BE9EEnU_AiF0J4090K7f_t_8xm7nhEMAbOddgXzPMNdF1b-23Oj7Vm9ADb07-_MNM3lj-q2qI2-h43o7iJghaoV7vqjWfQiJ1ztGiLCwrS3E.wACIFCHs7OFFHkNa6QSZqA"
-- these are just the deltas from the previous test case
jweValidateOptions.jwe = jweECDHES_A128CBC_HS256_fromTFIMSTS
jweValidateOptions.encryptionMethod = "A128CBC-HS256"
jweValidateOptions.signatureAlgorithm = "ES256"
jweValidateOptions.decryptionKey = iviaEC256_privateKeyPEM
jweValidateOptions.signatureKey = iviaEC256_publicKeyPEM
-- only perform this test case if AAD and ECDH support is available
if aadSupport and ecDeriveSupport then
    testJWTEncryptDecrypt(title, nil, jweValidateOptions)
end

--
-- Decrypt a JWT generated by the TFIM STS using ECDHS-ES and A192CBC-HS384
--
local title = "Decrypt JWT with ES384, ECDH-ES, A192CBC-HS384 - JWT from IVIA STS"
logger.debugLog(title)
local jweECDHES_A192CBC_HS384_fromTFIMSTS = "eyJhbGciOiJFQ0RILUVTIiwiZW5jIjoiQTE5MkNCQy1IUzM4NCIsImtpZCI6IkN4d3F2cGRtbWxSRkNMRF80YTdMa1FFNnJXN1lrU2tMQXc3a2JRVkl3NE0iLCJjdHkiOiJKV1QiLCJlcGsiOnsia3R5IjoiRUMiLCJ4IjoiN3NHZW10OWxybUpENU96blFLcDZjbElCVmVYUy16QjdhSzhpaDlsM090M0VUZFpIWDl5NnFJNnZiNmhQYVlLbCIsInkiOiJIalZHZDJNSlBic2pDWXlNVW5TWGxxc1B3allrbFFUVHpFS2QzbTBIMklwMFIyUnF4dDN0UTdLWWFKdXVsTXZDIiwiY3J2IjoiUC0zODQifX0..4v2kKiwf1VFyxbdDoO5zlw.3FWbO2eRTyGLJ9bcCZsGON5TVDDOZy0C9J8TjcPyXy7qzYqk81s7z0qppFK3X99PZq4qn_mJzRzqOB8MMNTteHnwxXnZZCHsAXmQfynYpDHGTpa6KHS22Tz8rHfzGppEUN1qfRaFSufw1bJ6YG2zONLwS5WQCetB_HhLyiFNqeJGr6u_CcjPUCVg7Yl7B-n-FQFdB0V5Frj0IfepGbLoEznA1VFL4XhDB4J8qEKvpTAnugtKdGmb535QfwjhfxtIs1Yozo8MV7lTazVqibeLMkbD10QNlsGI6GW3rr7lx43kOlpgPAIQh6n_lsNCFyFXdeuSyOgdo36K8bo0Tq8Jzu00TqpOCXN4ebm5S5i3eF1W4dMD0TwQF3fYfQ-gJuxP.7TZp8WrZwvsiNSGcdFkDq04cRYn6I8f2"
-- these are just the deltas from the previous test case
jweValidateOptions.jwe = jweECDHES_A192CBC_HS384_fromTFIMSTS
jweValidateOptions.encryptionMethod = "A192CBC-HS384"
jweValidateOptions.signatureAlgorithm = "ES384"
jweValidateOptions.decryptionKey = iviaEC384_privateKeyPEM
jweValidateOptions.signatureKey = iviaEC384_publicKeyPEM
-- only perform this test case if AAD and ECDH support is available
if aadSupport and ecDeriveSupport then
    testJWTEncryptDecrypt(title, nil, jweValidateOptions)
end

--
-- Decrypt a JWT generated by the TFIM STS using ECDHS-ES and A256CBC-HS512
--
local title = "Decrypt JWT with ES512, ECDH-ES, A256CBC-HS512 - JWT from IVIA STS"
logger.debugLog(title)
local jweECDHES_A256CBC_HS512_fromTFIMSTS = "eyJhbGciOiJFQ0RILUVTIiwiZW5jIjoiQTI1NkNCQy1IUzUxMiIsImtpZCI6ImRxNFFXSkE1VjVHRVplV21uUDlNUFRhVUhwNVRiOXdrb3N1azBGcXdQcnciLCJjdHkiOiJKV1QiLCJlcGsiOnsia3R5IjoiRUMiLCJ4IjoiQUtWdjNDX3NDeGUteXI0WEtMT1hCQXBPa29WanVkWWNRZlpBN0xkMi1QNjRVeVhVRUpoS0lvaG5SZTMxUXEyNGlkN2NlaHI4MlBXOXdLdTFmMUZLY3BBSCIsInkiOiJBS0tFWmppWXZLMkE5V3ZNbGw5YkpCRW4zUlhmd2oyckVIZ0lPZThYMVhiSC1hMTJaMXNTY0Z2R0dnOW9zUURPRWhUMTdFVFRPQm9VNmNEaTV1N2IxV0YwIiwiY3J2IjoiUC01MjEifX0..A_Q_4qqbyapdZ2ojuMjaMQ.OyiSq96XYdsSJopPFCvtfvNjGcozhvMZOW-xlfhJWfpt4bNWJxhR37ndLrttCbUtSMMJgXmbdGkFtLN7iFmPaW_OlWOc_I8JAMZGbYg8vqOM-u2c_tLuwXlYim5aJo8EBw3T_I6BTJWvGoN3Rt4WN6-tzw27Do-HQuk2JcIOp75Au7ay3tdzZ_pXlk1wH53_EUM0a3OqrzGaZrgAStt8TPX0ox9PpUJsq1TNSjO2zt04TZotdEx6ZCLuHLF0FYsGy1CbT7FlZtl1m-zbtX9ivPsNyBCU6_8J81NfDjHpAuooe-yzEuY4povUUM0EgbhiqvEZrhCtPo1BRd4Z8QaTmyC4XJ-pXclNw5klf2wGos6o6pxbia3JP3iqPr8GSFDrhpXyQ-MP_bTSgZ3gZWvQLmuoPZZ_Oe1IvZ1xJeecu3krk3tT9RBmj7B4h3Brgj8_.bzdWMGG98vexkKLgbZlHl-cQRZX3-XH8TgncrLGnvo0"
-- these are just the deltas from the previous test case
jweValidateOptions.jwe = jweECDHES_A256CBC_HS512_fromTFIMSTS
jweValidateOptions.encryptionMethod = "A256CBC-HS512"
jweValidateOptions.signatureAlgorithm = "ES512"
jweValidateOptions.decryptionKey = iviaEC512_privateKeyPEM
jweValidateOptions.signatureKey = iviaEC512_publicKeyPEM
-- only perform this test case if AAD and ECDH support is available
if aadSupport and ecDeriveSupport then
    testJWTEncryptDecrypt(title, nil, jweValidateOptions)
end

-- Check Accept header to determine response format
local acceptHeader = HTTPRequest.getHeader('accept')
local returnJSON = false

if acceptHeader ~= nil and string.find(string.lower(acceptHeader), 'application/json') then
    returnJSON = true
end

if returnJSON then
    -- Generate JSON response
    local jsonResponse = cjson.encode(testResults)
    
    HTTPResponse.setHeader("content-type", "application/json")
    HTTPResponse.setBody(jsonResponse)
else
    -- Generate HTML response
    local htmlBody = '<html><head><meta charset="utf-8"><style>'
    htmlBody = htmlBody .. 'body { font-family: Arial, sans-serif; margin: 20px; }'
    htmlBody = htmlBody .. '.summary { background-color: #f0f0f0; padding: 15px; border-radius: 5px; margin-bottom: 20px; }'
    htmlBody = htmlBody .. '.summary h2 { margin-top: 0; }'
    htmlBody = htmlBody .. '.test-case { border: 1px solid #ddd; padding: 15px; margin: 10px 0; border-radius: 5px; }'
    htmlBody = htmlBody .. '.test-case.success { border-color: #4CAF50; background-color: #f1f8f4; }'
    htmlBody = htmlBody .. '.test-case.failure { border-color: #f44336; background-color: #ffebee; color: #c62828; }'
    htmlBody = htmlBody .. '.test-title { font-weight: bold; font-size: 1.1em; margin-bottom: 10px; }'
    htmlBody = htmlBody .. '.test-content { white-space: pre-wrap; font-family: monospace; background-color: white; padding: 10px; border-radius: 3px; }'
    htmlBody = htmlBody .. '.success-badge { color: #4CAF50; font-weight: bold; }'
    htmlBody = htmlBody .. '.failure-badge { color: #f44336; font-weight: bold; }'
    htmlBody = htmlBody .. '</style></head><body>'
    
    -- Summary section
    htmlBody = htmlBody .. '<div class="summary">'
    htmlBody = htmlBody .. '<h2>JWTUtils Test Results Summary</h2>'
    htmlBody = htmlBody .. '<p><strong>Total Tests:</strong> ' .. testResults.totalTests .. '</p>'
    htmlBody = htmlBody .. '<p><strong>Successful Tests:</strong> <span class="success-badge">' .. testResults.successTests .. '</span></p>'
    htmlBody = htmlBody .. '<p><strong>Failed Tests:</strong> <span class="failure-badge">' .. testResults.failedTests .. '</span></p>'
    htmlBody = htmlBody .. '</div>'
    
    -- Test details section
    htmlBody = htmlBody .. '<h2>Test Details</h2>'
    
    for _, test in ipairs(testResults.details) do
        local cssClass = test.success and "success" or "failure"
        local badge = test.success and "✓ PASS" or "✗ FAIL"
        local badgeClass = test.success and "success-badge" or "failure-badge"
        
        htmlBody = htmlBody .. '<div class="test-case ' .. cssClass .. '">'
        htmlBody = htmlBody .. '<div class="test-title">'
        htmlBody = htmlBody .. '<span class="' .. badgeClass .. '">' .. badge .. '</span> '
        htmlBody = htmlBody .. 'Test #' .. test.id .. ': ' .. test.title
        htmlBody = htmlBody .. '</div>'
        htmlBody = htmlBody .. '<div class="test-content">' .. test.content .. '</div>'
        htmlBody = htmlBody .. '</div>'
    end
    
    htmlBody = htmlBody .. '</body></html>'
    
    HTTPResponse.setHeader("content-type", "text/html")
    HTTPResponse.setBody(htmlBody)
end

HTTPResponse.setStatusCode(200)
HTTPResponse.setStatusMsg("OK")
Control.responseGenerated(true)

-- Made with Bob
