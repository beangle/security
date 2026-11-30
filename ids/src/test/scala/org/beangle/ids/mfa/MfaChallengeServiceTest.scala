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

class MfaChallengeServiceTest extends AnyFunSuite, Matchers {

  private def service(): MfaChallengeService = {
    val s = new MfaChallengeService
    s.cache = MfaCaches.build("test_mfa_challenge", classOf[MfaChallenge], 300, None)
    s.ttlSeconds = 300
    s
  }

  private def challenge(s: MfaChallengeService, methods: Set[MfaMethod] = Set(MfaMethod.Totp)): MfaChallenge = {
    s.create("alice", None, methods, None, None)
  }

  test("create and load a challenge") {
    val s = service()
    val c = challenge(s)
    c.id should not be empty
    s.load(c.id).map(_.username) should be(Right("alice"))
  }

  test("expired challenge cannot be reused") {
    val s = service()
    val now = System.currentTimeMillis()
    s.clock = () => now
    val c = challenge(s)
    s.clock = () => now + 301 * 1000L
    s.load(c.id) should be(Left(MfaChallengeError.Expired))
    s.load(c.id) should be(Left(MfaChallengeError.NotFound))
  }

  test("consumed challenge cannot be reused") {
    val s = service()
    val c = challenge(s)
    s.consume(c)
    s.load(c.id) should be(Left(MfaChallengeError.NotFound))
    s.begin(c, MfaMethod.Totp) should be(Left(MfaChallengeError.NotFound))
  }

  test("illegal method transition is rejected") {
    val s = service()
    val c = challenge(s, Set(MfaMethod.Totp))
    s.begin(c, MfaMethod.Sms) should be(Left(MfaChallengeError.MethodNotAllowed))
    s.begin(c, MfaMethod.Totp).isRight should be(true)
  }

  test("failure counter locks and consumes the challenge") {
    val s = service()
    val c = challenge(s)
    s.recordFailure(c).isRight should be(true)
    s.recordFailure(c).isRight should be(true)
    s.recordFailure(c) should be(Left(MfaChallengeError.Locked))
    s.load(c.id) should be(Left(MfaChallengeError.NotFound))
  }

  test("unknown id is not found") {
    val s = service()
    s.load("missing") should be(Left(MfaChallengeError.NotFound))
    s.load("") should be(Left(MfaChallengeError.NotFound))
    s.load(null) should be(Left(MfaChallengeError.NotFound))
  }
}
