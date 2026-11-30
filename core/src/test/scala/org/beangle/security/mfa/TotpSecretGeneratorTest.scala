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

class TotpSecretGeneratorTest extends AnyFunSuite, Matchers {

  test("generate a 20-byte random secret") {
    val generator = new TotpSecretGenerator
    val a = generator.generate()
    val b = generator.generate()
    a.length should be(TotpSecretGenerator.DefaultLength)
    a should not be b
  }
}
