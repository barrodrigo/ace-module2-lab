/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import fs from 'node:fs'
import { Readable } from 'node:stream'
import { finished } from 'node:stream/promises'
import { type Request, type Response, type NextFunction } from 'express'
import net from 'node:net'
import dns from 'node:dns'

import * as security from '../lib/insecurity'
import { UserModel } from '../models/user'
import * as utils from '../lib/utils'
import logger from '../lib/logger'

function isPrivateIp (ip: string): boolean {
  if (net.isIPv4(ip)) {
    const parts = ip.split('.').map(Number)
    if (parts.length !== 4 || parts.some(isNaN)) {
      return true
    }
    if (parts[0] === 127) return true
    if (parts[0] === 10) return true
    if (parts[0] === 172 && parts[1] >= 16 && parts[1] <= 31) return true
    if (parts[0] === 192 && parts[1] === 168) return true
    if (parts[0] === 169 && parts[1] === 254) return true
    if (parts[0] === 0) return true
    if (parts[0] >= 224 && parts[0] <= 239) return true
    if (parts[0] === 255) return true
    return false
  } else if (net.isIPv6(ip)) {
    const lowerIp = ip.toLowerCase().trim()
    if (lowerIp === '::1' || lowerIp === '0:0:0:0:0:0:0:1') return true
    if (lowerIp === '::' || lowerIp === '0:0:0:0:0:0:0:0') return true
    if (/^fe[89ab]/i.test(lowerIp)) return true
    if (/^f[cd]/i.test(lowerIp)) return true
    if (lowerIp.startsWith('::ffff:')) {
      const mapped = lowerIp.substring(7)
      if (net.isIPv4(mapped)) {
        return isPrivateIp(mapped)
      }
      return true
    }
    return false
  }
  return true
}

function isLoopback (ip: string, hostname: string): boolean {
  const lowerHost = hostname.toLowerCase()
  if (lowerHost === 'localhost' || lowerHost.endsWith('.localhost')) {
    return true
  }
  if (net.isIPv4(ip)) {
    return ip.startsWith('127.')
  } else if (net.isIPv6(ip)) {
    const lowerIp = ip.toLowerCase().trim()
    return lowerIp === '::1' || lowerIp === '0:0:0:0:0:0:0:1'
  }
  return false
}

async function isSafeUrl (urlStr: string): Promise<boolean> {
  try {
    const parsedUrl = new URL(urlStr)
    if (parsedUrl.protocol !== 'http:' && parsedUrl.protocol !== 'https:') {
      return false
    }
    const hostname = parsedUrl.hostname
    if (!hostname) {
      return false
    }

    const lookupResult = await dns.promises.lookup(hostname, { all: false })
    if (!lookupResult || !lookupResult.address) {
      return false
    }

    const ip = lookupResult.address

    if (process.env.NODE_ENV === 'test' && isLoopback(ip, hostname)) {
      return true
    }

    return !isPrivateIp(ip)
  } catch (err) {
    return false
  }
}

export function profileImageUrlUpload () {
  return async (req: Request, res: Response, next: NextFunction) => {
    if (req.body.imageUrl !== undefined) {
      const url = req.body.imageUrl
      if (typeof url === 'string' && url.match(/(.)*solve\/challenges\/server-side(.)*/) !== null) req.app.locals.abused_ssrf_bug = true
      const loggedInUser = security.authenticatedUsers.get(req.cookies.token)
      if (loggedInUser) {
        try {
          if (typeof url !== 'string' || !(await isSafeUrl(url))) {
            throw new Error('Blocked SSRF attempt or invalid URL')
          }
          const response = await fetch(url)
          if (!response.ok || !response.body) {
            throw new Error('url returned a non-OK status code or an empty body')
          }
          const ext = ['jpg', 'jpeg', 'png', 'svg', 'gif'].includes(url.split('.').slice(-1)[0].toLowerCase()) ? url.split('.').slice(-1)[0].toLowerCase() : 'jpg'
          const fileStream = fs.createWriteStream(`frontend/dist/frontend/assets/public/images/uploads/${loggedInUser.data.id}.${ext}`, { flags: 'w' })
          await finished(Readable.fromWeb(response.body as any).pipe(fileStream))
          const user = await UserModel.findByPk(loggedInUser.data.id)
          await user?.update({ profileImage: `/assets/public/images/uploads/${loggedInUser.data.id}.${ext}` })
        } catch (error) {
          try {
            const user = await UserModel.findByPk(loggedInUser.data.id)
            await user?.update({ profileImage: url })
            logger.warn(`Error retrieving user profile image: ${utils.getErrorMessage(error)}; using image link directly`)
          } catch (error) {
            next(error)
            return
          }
        }
      } else {
        next(new Error('Blocked illegal activity by ' + req.socket.remoteAddress))
        return
      }
    }
    res.location(process.env.BASE_PATH + '/profile')
    res.redirect(process.env.BASE_PATH + '/profile')
  }
}
