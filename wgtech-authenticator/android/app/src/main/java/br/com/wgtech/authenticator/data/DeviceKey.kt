package br.com.wgtech.authenticator.data

import android.content.Context
import android.content.pm.PackageManager
import android.os.Build
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.util.Base64
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.PrivateKey
import java.security.Signature
import java.security.spec.ECGenParameterSpec

/**
 * Credencial do aparelho protegida pelo Android Keystore.
 *
 * A chave privada EC P-256 é gerada dentro do Keystore (StrongBox quando disponível)
 * e nunca sai do celular. Só a chave pública é enviada ao servidor na vinculação.
 */
object DeviceKey {
    private const val ALIAS = "wgtech_device_key_v1"

    private fun keyStore(): KeyStore = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }

    fun exists(): Boolean = keyStore().containsAlias(ALIAS)

    /** Cria um novo par de chaves (apaga o anterior) e devolve a chave pública X.509 em Base64. */
    fun create(context: Context): String {
        delete()
        val strongBox = Build.VERSION.SDK_INT >= Build.VERSION_CODES.P &&
            context.packageManager.hasSystemFeature(PackageManager.FEATURE_STRONGBOX_KEYSTORE)
        val pair = try {
            generate(strongBox)
        } catch (e: Exception) {
            if (strongBox) generate(false) else throw e
        }
        return Base64.encodeToString(pair.public.encoded, Base64.NO_WRAP)
    }

    private fun generate(strongBox: Boolean): KeyPair {
        val builder = KeyGenParameterSpec.Builder(ALIAS, KeyProperties.PURPOSE_SIGN)
            .setAlgorithmParameterSpec(ECGenParameterSpec("secp256r1"))
            .setDigests(KeyProperties.DIGEST_SHA256)
        if (strongBox && Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            builder.setIsStrongBoxBacked(true)
        }
        val generator = KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, "AndroidKeyStore")
        generator.initialize(builder.build())
        return generator.generateKeyPair()
    }

    /** Assina com SHA256withECDSA (formato DER), o mesmo verificado pelo servidor PHP. */
    fun sign(data: ByteArray): ByteArray {
        val key = keyStore().getKey(ALIAS, null) as? PrivateKey
            ?: throw IllegalStateException("Chave do aparelho ausente")
        val signature = Signature.getInstance("SHA256withECDSA")
        signature.initSign(key)
        signature.update(data)
        return signature.sign()
    }

    fun delete() {
        val ks = keyStore()
        if (ks.containsAlias(ALIAS)) ks.deleteEntry(ALIAS)
    }
}
