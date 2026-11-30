/*
 * Copyright (C) 2005, The Beangle Software.
 *
 * This program is free software: you can redistribute it and/or modify
 * it under the terms of the GNU Lesser General Public License as published
 * by the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.See the
 * GNU Lesser General Public License for more details.
 *
 * You should have received a copy of the GNU Lesser General Public License
 * along with this program.  If not, see <http://www.gnu.org/licenses/>.
 */

package org.beangle.security.mfa

import java.nio.charset.StandardCharsets
import java.security.{MessageDigest, SecureRandom}
import java.util.Base64
import javax.crypto.Cipher
import javax.crypto.spec.{GCMParameterSpec, SecretKeySpec}

/** AES-GCM encryption for TOTP secrets.
 *
 *  The 32-byte AES key is derived from the configured key with SHA-256. Each
 *  value uses a random 12-byte IV and a 128-bit authentication tag. The stored
 *  format is `v1:base64(iv):base64(ciphertext+tag)`; plaintext must never be
 *  logged.
 */
class MfaSecretCipher(key: String) {

  require(null != key && key.nonEmpty, "MFA encryption key must not be empty")

  private val secretKey = new SecretKeySpec(MfaSecretCipher.derive(key), "AES")
  private val random = new SecureRandom()

  def encrypt(plain: String): String = {
    val iv = new Array[Byte](MfaSecretCipher.IvLength)
    random.nextBytes(iv)
    val cipher = Cipher.getInstance(MfaSecretCipher.Transformation)
    cipher.init(Cipher.ENCRYPT_MODE, secretKey, new GCMParameterSpec(MfaSecretCipher.TagBits, iv))
    val encrypted = cipher.doFinal(plain.getBytes(StandardCharsets.UTF_8))
    val encoder = Base64.getEncoder
    MfaSecretCipher.Version + ":" + encoder.encodeToString(iv) + ":" + encoder.encodeToString(encrypted)
  }

  def decrypt(cipherText: String): String = {
    val parts = if null == cipherText then Array.empty[String] else cipherText.split(":")
    if parts.length != 3 || parts(0) != MfaSecretCipher.Version then {
      throw new IllegalArgumentException("Unsupported MFA secret format")
    }
    val decoder = Base64.getDecoder
    val iv = decoder.decode(parts(1))
    val encrypted = decoder.decode(parts(2))
    val cipher = Cipher.getInstance(MfaSecretCipher.Transformation)
    cipher.init(Cipher.DECRYPT_MODE, secretKey, new GCMParameterSpec(MfaSecretCipher.TagBits, iv))
    new String(cipher.doFinal(encrypted), StandardCharsets.UTF_8)
  }
}

object MfaSecretCipher {
  val Version = "v1"
  val IvLength = 12
  val TagBits = 128
  val Transformation = "AES/GCM/NoPadding"

  /** Derives a 32-byte AES key from the configured key. */
  def derive(key: String): Array[Byte] = {
    MessageDigest.getInstance("SHA-256").digest(key.getBytes(StandardCharsets.UTF_8))
  }
}
