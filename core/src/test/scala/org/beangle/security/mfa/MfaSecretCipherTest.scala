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

import org.scalatest.funsuite.AnyFunSuite
import org.scalatest.matchers.should.Matchers

import java.util.Base64

class MfaSecretCipherTest extends AnyFunSuite, Matchers {

  private val cipher = new MfaSecretCipher("unit-test-cas-key")
  private val secret = "JBSWY3DPEHPK3PXP"

  test("roundtrip and no plaintext leakage") {
    val encrypted = cipher.encrypt(secret)
    encrypted.startsWith("v1:") should be(true)
    encrypted.contains(secret) should be(false)
    cipher.decrypt(encrypted) should be(secret)
  }

  test("same plaintext produces different ciphertext") {
    cipher.encrypt(secret) should not be cipher.encrypt(secret)
  }

  test("wrong key cannot decrypt") {
    val encrypted = cipher.encrypt(secret)
    intercept[Exception] {
      new MfaSecretCipher("another-key").decrypt(encrypted)
    }
  }

  test("tampered iv is rejected") {
    val parts = cipher.encrypt(secret).split(":")
    val iv = Base64.getDecoder.decode(parts(1))
    iv(0) = (iv(0) ^ 0x01).toByte
    val tampered = parts(0) + ":" + Base64.getEncoder.encodeToString(iv) + ":" + parts(2)
    intercept[Exception](cipher.decrypt(tampered))
  }

  test("tampered ciphertext is rejected") {
    val parts = cipher.encrypt(secret).split(":")
    val data = Base64.getDecoder.decode(parts(2))
    data(0) = (data(0) ^ 0x01).toByte
    val tampered = parts(0) + ":" + parts(1) + ":" + Base64.getEncoder.encodeToString(data)
    intercept[Exception](cipher.decrypt(tampered))
  }

  test("tampered tag is rejected") {
    val parts = cipher.encrypt(secret).split(":")
    val data = Base64.getDecoder.decode(parts(2))
    data(data.length - 1) = (data(data.length - 1) ^ 0x01).toByte
    val tampered = parts(0) + ":" + parts(1) + ":" + Base64.getEncoder.encodeToString(data)
    intercept[Exception](cipher.decrypt(tampered))
  }

  test("unknown version and malformed payload are rejected") {
    intercept[IllegalArgumentException](cipher.decrypt("v2:aaaa:bbbb"))
    intercept[IllegalArgumentException](cipher.decrypt("not-a-cipher"))
    intercept[IllegalArgumentException](cipher.decrypt(null))
  }
}
