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

import org.beangle.security.mfa.TotpService
import redis.clients.jedis.RedisClient

/** TOTP service whose replay cache can be shared across application nodes. */
class MfaTotpService extends TotpService {

  var redisClient: Option[RedisClient] = None

  override def init(): Unit = {
    if (null == replayCache) {
      replayCache = MfaCaches.build("mfa_totp_replay", classOf[String], timeStepSeconds * (window * 2 + 2), redisClient)
    }
    super.init()
  }
}
