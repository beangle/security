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

package org.beangle.ids.mfa

import org.scalatest.funsuite.AnyFunSuite
import org.scalatest.matchers.should.Matchers

class MfaMethodTest extends AnyFunSuite, Matchers {

  test("parse ignores blanks and unknown items") {
    MfaMethod.parse("totp,sms") should be(Set(MfaMethod.Totp, MfaMethod.Sms))
    MfaMethod.parse(" sms , TOTP ,unknown") should be(Set(MfaMethod.Totp, MfaMethod.Sms))
    MfaMethod.parse("") should be(Set.empty)
    MfaMethod.parse(null) should be(Set.empty)
    MfaMethod.of("TOTP") should be(Some(MfaMethod.Totp))
    MfaMethod.of("x") should be(None)
  }

  test("join is stable") {
    MfaMethod.join(Set(MfaMethod.Sms, MfaMethod.Totp)) should be("sms,totp")
    MfaMethod.join(Set.empty) should be("")
  }
}
