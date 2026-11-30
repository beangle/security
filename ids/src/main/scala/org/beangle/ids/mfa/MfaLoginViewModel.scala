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

/** View model consumed directly by templates without policy or method inference. */
class MfaLoginViewModel(val challengeId: String, val methods: Seq[MfaMethodView],
                        val error: Option[String], val smsChannelAvailable: Boolean) {

  def withError(message: String): MfaLoginViewModel = {
    new MfaLoginViewModel(challengeId, methods, Some(message), smsChannelAvailable)
  }

  def hasError: Boolean = error.nonEmpty

  def errorMessage: String = error.getOrElse("")
}

class MfaMethodView(val method: MfaMethod, val bound: Boolean, val qrDataUri: Option[String],
                    val maskedMobile: Option[String], val smsSent: Boolean) {

  def text: String = method.text

  def label: String = method.label

  def hasQr: Boolean = qrDataUri.nonEmpty

  def hasMobile: Boolean = maskedMobile.nonEmpty

  def qrSrc: String = qrDataUri.getOrElse("")

  def maskedMobileText: String = maskedMobile.getOrElse("")
}
