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

class TotpTest extends AnyFunSuite, Matchers {

  private val rfcSecret = "12345678901234567890".getBytes("US-ASCII")

  private def service(): TotpService = {
    val s = new TotpService
    s.replayCache = TotpService.inMemory()
    s
  }

  test("RFC 6238 SHA1 vector with 6 digits") {
    val s = service()
    val vectors = Seq(
      59L -> "287082",
      1111111109L -> "081804",
      1111111111L -> "050471",
      1234567890L -> "005924",
      2000000000L -> "279037",
      20000000000L -> "353130"
    )
    vectors foreach { case (seconds, expected) =>
      withClue(s"timestamp=$seconds") {
        s.codeAt(rfcSecret, seconds * 1000L) should be(expected)
      }
    }
  }

  test("window accepts neighboring steps only") {
    val s = service()
    val now = 1111111109L
    s.clock = () => now * 1000L
    val previous = s.codeAtStep(rfcSecret, now / 30 - 1)
    val next = s.codeAtStep(rfcSecret, now / 30 + 1)
    val tooOld = s.codeAtStep(rfcSecret, now / 30 - 2)
    s.verify("u1", rfcSecret, previous) should be(TotpVerifyResult.Ok)
    s.verify("u2", rfcSecret, next) should be(TotpVerifyResult.Ok)
    s.verify("u3", rfcSecret, tooOld) should be(TotpVerifyResult.Invalid)
  }

  test("replay in the same time step is rejected") {
    val s = service()
    s.clock = () => 1111111109L * 1000L
    val code = s.code(rfcSecret)
    s.verify("alice", rfcSecret, code) should be(TotpVerifyResult.Ok)
    s.verify("alice", rfcSecret, code) should be(TotpVerifyResult.Replay)
    s.verify("bob", rfcSecret, code) should be(TotpVerifyResult.Ok)
  }

  test("malformed code is invalid") {
    val s = service()
    s.verify("u", rfcSecret, "12345") should be(TotpVerifyResult.Invalid)
    s.verify("u", rfcSecret, "abcdef") should be(TotpVerifyResult.Invalid)
    s.verify("u", rfcSecret, null) should be(TotpVerifyResult.Invalid)
  }

  test("default replay cache is initialized") {
    val s = new TotpService
    s.init()
    s.clock = () => 1111111109L * 1000L
    val code = s.code(rfcSecret)
    s.verify("root", rfcSecret, code) should be(TotpVerifyResult.Ok)
  }
}
