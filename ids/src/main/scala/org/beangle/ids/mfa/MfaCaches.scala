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

import org.beangle.cache.caffeine.CaffeineCacheManager
import org.beangle.cache.redis.RedisCacheManager
import org.beangle.commons.cache.Cache
import org.beangle.commons.io.DefaultBinarySerializer
import redis.clients.jedis.RedisClient

/** Builds MFA caches, sharing challenge and replay state through Redis when configured. */
object MfaCaches {

  def build[V <: AnyRef](name: String, valueType: Class[V], ttlSeconds: Int, redisClient: Option[RedisClient]): Cache[String, V] = {
    redisClient match {
      case Some(client) =>
        val manager = new RedisCacheManager(client, new DefaultBinarySerializer, true)
        manager.ttl = ttlSeconds
        manager.getCache(name, classOf[String], valueType)
      case None =>
        val manager = new CaffeineCacheManager(true)
        manager.ttl = ttlSeconds
        manager.tti = ttlSeconds
        manager.getCache(name, classOf[String], valueType)
    }
  }
}
