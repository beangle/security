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

import java.security.SecureRandom

/** Generates shared secrets for Time-based One-Time Password (TOTP) authenticators.
 *
 *  TOTP is defined by RFC 6238 on top of the HMAC-based One-Time Password (HOTP)
 *  algorithm in RFC 4226. The default length is 20 bytes (160 bits), matching the
 *  HMAC-SHA1 keys used by RFC 4226 / RFC 6238 and the common authenticator-app profile.
 */
class TotpSecretGenerator {

  private val random = new SecureRandom()

  def generate(): Array[Byte] = {
    val secret = new Array[Byte](TotpSecretGenerator.DefaultLength)
    random.nextBytes(secret)
    secret
  }
}

object TotpSecretGenerator {
  val DefaultLength = 20
}
