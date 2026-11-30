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

import org.beangle.commons.bean.Initializing
import org.beangle.commons.cache.Cache
import redis.clients.jedis.RedisClient

import java.util.UUID
import scala.compiletime.uninitialized

/** Creates, loads, transitions and consumes the unified challenge.
 *
 *  Expiry, consumption, lockout and disabled methods are all rejected here with typed errors.
 */
class MfaChallengeService extends Initializing {

  var cache: Cache[String, MfaChallenge] = uninitialized
  var redisClient: Option[RedisClient] = None
  var ttlSeconds: Int = 300
  var maxFailures: Int = 3
  var clock: () => Long = () => System.currentTimeMillis()

  override def init(): Unit = {
    if (null == cache) cache = MfaCaches.build("mfa_challenge", classOf[MfaChallenge], ttlSeconds, redisClient)
  }

  def create(username: String, service: Option[String], methods: Set[MfaMethod],
             pendingSecret: Option[String], editMessage: Option[String]): MfaChallenge = {
    val challenge = new MfaChallenge
    challenge.id = UUID.randomUUID().toString.replace("-", "")
    challenge.username = username
    challenge.service = service
    challenge.methods = methods
    challenge.pendingSecret = pendingSecret
    challenge.editMessage = editMessage
    challenge.createdAt = clock()
    save(challenge)
    challenge
  }

  def load(id: String): Either[MfaChallengeError, MfaChallenge] = {
    if null == id || id.isEmpty then return Left(MfaChallengeError.NotFound)
    cache.get(id) match {
      case None => Left(MfaChallengeError.NotFound)
      case Some(challenge) =>
        if challenge.phase == MfaChallengePhase.Consumed then {
          evict(challenge)
          Left(MfaChallengeError.NotFound)
        } else if clock() - challenge.createdAt > ttlSeconds * 1000L then {
          evict(challenge)
          Left(MfaChallengeError.Expired)
        } else if challenge.failures >= maxFailures then {
          evict(challenge)
          Left(MfaChallengeError.Locked)
        } else {
          Right(challenge)
        }
    }
  }

  /** Selects a method; only methods enabled in this challenge are accepted. */
  def begin(challenge: MfaChallenge, method: MfaMethod): Either[MfaChallengeError, MfaChallenge] = {
    if challenge.phase == MfaChallengePhase.Consumed then Left(MfaChallengeError.NotFound)
    else if !challenge.methods.contains(method) then Left(MfaChallengeError.MethodNotAllowed)
    else {
      challenge.phase = MfaChallengePhase.Verifying
      save(challenge)
      Right(challenge)
    }
  }

  /** Records a failure and invalidates the challenge when the limit is reached. */
  def recordFailure(challenge: MfaChallenge): Either[MfaChallengeError, MfaChallenge] = {
    challenge.failures += 1
    if challenge.failures >= maxFailures then {
      evict(challenge)
      Left(MfaChallengeError.Locked)
    } else {
      save(challenge)
      Right(challenge)
    }
  }

  def save(challenge: MfaChallenge): Unit = cache.put(challenge.id, challenge)

  def consume(challenge: MfaChallenge): Unit = {
    challenge.phase = MfaChallengePhase.Consumed
    evict(challenge)
  }

  private def evict(challenge: MfaChallenge): Unit = cache.evict(challenge.id)
}
