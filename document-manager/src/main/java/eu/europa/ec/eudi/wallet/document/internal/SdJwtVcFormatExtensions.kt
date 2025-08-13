/*
 * Copyright (c) 2024 European Commission
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

package eu.europa.ec.eudi.wallet.document.internal

import com.android.identity.crypto.javaPublicKey
import com.android.identity.document.Document
import com.android.identity.securearea.CreateKeySettings
import com.android.identity.securearea.SecureArea
import com.android.identity.util.Logger
import com.nimbusds.jose.JOSEObjectType
import com.nimbusds.jose.JWSAlgorithm
import com.nimbusds.jose.JWSHeader
import com.nimbusds.jose.crypto.ECDSASigner
import com.nimbusds.jose.jwk.Curve
import com.nimbusds.jose.jwk.ECKey
import com.nimbusds.jose.jwk.JWK
import com.nimbusds.jose.jwk.KeyConverter
import com.nimbusds.jwt.JWTClaimsSet
import com.nimbusds.jwt.SignedJWT
import eu.europa.ec.eudi.sdjwt.DefaultSdJwtOps
import eu.europa.ec.eudi.wallet.document.UnsignedDocument
import eu.europa.ec.eudi.wallet.document.format.SdJwtVcFormat
import io.ktor.client.HttpClient
import kotlinx.coroutines.runBlocking
import kotlinx.datetime.Clock
import kotlinx.datetime.Instant
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.longOrNull
import java.security.interfaces.ECPrivateKey
import java.security.interfaces.ECPublicKey
import kotlin.collections.component1
import kotlin.collections.component2
import kotlin.collections.iterator
import kotlin.time.Duration.Companion.days

@JvmSynthetic
internal fun SdJwtVcFormat.createCredential(
    domain: String,
    identityDocument: Document,
    secureArea: SecureArea,
    createKeySettings: CreateKeySettings,
): SdJwtVcCredential {
    return SdJwtVcCredential(
        document = identityDocument,
        asReplacementFor = null,
        domain = domain,
        secureArea = secureArea,
        createKeySettings = createKeySettings,
        vct = vct
    )
}

@JvmSynthetic
internal fun SdJwtVcFormat.storeIssuedDocument(
    unsignedDocument: UnsignedDocument,
    identityDocument: Document,
    data: ByteArray,
    checkDevicePublicKey: Boolean,
    ktorHttpClientFactory: (() -> HttpClient)? = null
) {
    runBlocking {
        val originalString = data.sdJwtVcString

        val jwtPart = originalString.trimEnd('~').split("~").firstOrNull()
        val iss = jwtPart?.let {
            try {
                val claims = SignedJWT.parse(it).jwtClaimsSet.toJSONObject()
                claims["iss"] as? String
            } catch (_: Exception) { null }
        }

        val isSebIssuer = iss == "https://test-credentials.seb.lv"

        // Repatch JWT only if issued by SEB
        val finalString = if (isSebIssuer) {
            repatchSdJwtVc(
                originalString,
                unsignedDocument,
                issuerPrivateKey as ECPrivateKey
            ).let { if (!it.endsWith("~")) "$it~" else it }
        } else {
            originalString
        }

        if (!isSebIssuer) {
            DefaultSdJwtOps.SdJwtVcVerifier.usingX5cOrIssuerMetadata(
                httpClientFactory = { ktorHttpClientFactory?.invoke() ?: HttpClient() },
                x509CertificateTrust = { certificateChain -> true }
            ).verify(finalString).onFailure {
                Logger.w("SdJwtVcVerifier", "Invalid SD-JWT VC with error: ${it.message}", it)
                // throw IllegalArgumentException("Invalid SD-JWT VC with error: ${it.message}", it)
            }
        }

        val sdJwt = DefaultSdJwtOps.unverifiedIssuanceFrom(finalString).getOrElse {
            throw IllegalArgumentException("Invalid SD-JWT VC", it)
        }

        val (_, claims) = sdJwt.jwt
        claims["cnf"]?.let {
            val jwk = JWK.parse(Json.decodeFromString<JsonObject>(it.toString())["jwk"].toString())
            val sdjwtVcPk = KeyConverter.toJavaKeys(listOf(jwk)).first()
                ?: throw IllegalArgumentException("Invalid SD-JWT VC")
            if (unsignedDocument.keyInfo.publicKey.javaPublicKey != sdjwtVcPk) {
                if (checkDevicePublicKey) {
                    throw IllegalArgumentException("Public key in SD-JWT VC does not match the one in the request")
                }
            }
        }

        // TODO what to do with validFrom and validUntil if they are not present in the SD-JWT VC
        //  in nbf (or iat if no nbf) and exp claims that are optional

        val nbf = claims["nbf"]?.jsonPrimitive?.longOrNull?.let { Instant.fromEpochSeconds(it) }
        val iat = claims["iat"]?.jsonPrimitive?.longOrNull?.let { Instant.fromEpochSeconds(it) }
        val exp = claims["exp"]?.jsonPrimitive?.longOrNull?.let { Instant.fromEpochSeconds(it) }
        val validFrom = nbf ?: iat ?: Clock.System.now()
        val validUntil = exp ?: validFrom.plus(30.days)

        val finalBytes = if (isSebIssuer) finalString.toByteArray(Charsets.UTF_8) else data

        identityDocument.pendingCredentials.forEach { credential ->
            credential.certify(finalBytes, validFrom, validUntil)
        }
    }
}

private fun repatchSdJwtVc(
    originalSdJwt: String,
    unsignedDoc: UnsignedDocument,
    issuerPrivateKey: ECPrivateKey
): String {
    val parts = originalSdJwt.trimEnd('~').split("~")
    val jwtPart = parts[0]
    val disclosures = parts.drop(1)

    val origJwt = SignedJWT.parse(jwtPart)
    val origClaims = origJwt.jwtClaimsSet.toJSONObject()

    val claimsBuilder = JWTClaimsSet.Builder()
    for ((key, value) in origClaims) {
        if (key != "cnf") claimsBuilder.claim(key, value)
    }
    val devicePub = unsignedDoc.keyInfo.publicKey.javaPublicKey as ECPublicKey
    val deviceJwk = ECKey.Builder(Curve.P_256, devicePub)
        .keyID("default")
        .build()
    claimsBuilder.claim("cnf", mapOf("jwk" to deviceJwk.toJSONObject()))

    val newHeader = JWSHeader.Builder(JWSAlgorithm.ES256)
        .type(JOSEObjectType("dc+sd-jwt"))
        .keyID(origJwt.header.keyID)
        .build()

    val newJwt = SignedJWT(newHeader, claimsBuilder.build())
    newJwt.sign(ECDSASigner(issuerPrivateKey))

    return buildString {
        append(newJwt.serialize())
        disclosures.forEach { append("~").append(it) }
    }
}