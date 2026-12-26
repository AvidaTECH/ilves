package demo

import com.azure.security.keyvault.keys.KeyClient
import com.azure.security.keyvault.keys.cryptography.CryptographyClient
import com.azure.security.keyvault.keys.cryptography.models.SignatureAlgorithm
import com.azure.security.keyvault.keys.models.CreateOctKeyOptions
import com.azure.security.keyvault.keys.models.CreateRsaKeyOptions
import com.azure.security.keyvault.keys.models.KeyType

fun keys(client: KeyClient, crypto: CryptographyClient, data: ByteArray) {
    client.createRsaKey(CreateRsaKeyOptions("orders").setKeySize(2048)) // expect: RSA unknown
    client.createKey("tokens", KeyType.EC) // expect: EC unknown
    crypto.signData(SignatureAlgorithm.ES512, data) // expect: ECDSA signature
    client.createOctKey(CreateOctKeyOptions("aes").setKeySize(256))
}
