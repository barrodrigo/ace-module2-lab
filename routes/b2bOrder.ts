/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import vm from 'node:vm'
import { type Request, type Response, type NextFunction } from 'express'
// @ts-expect-error FIXME due to non-existing type definitions for notevil
import { eval as safeEval } from 'notevil'

import * as challengeUtils from '../lib/challengeUtils'
import { challenges } from '../data/datacache'
import * as security from '../lib/insecurity'
import * as utils from '../lib/utils'

function isValidOrderLinesData (code: string): boolean {
  if (typeof code !== 'string') {
    return false
  }

  // 1. Check for backslash or backtick
  if (code.includes('\\') || code.includes('`')) {
    return false
  }

  // 2. Check for blocked keywords/methods (case-insensitive)
  const blockedKeywords = [
    'constructor', 'prototype', '__proto__',
    'process', 'require', 'import', 'exec', 'spawn',
    'function', 'eval', 'global', 'window', 'document', 'child_process',
    'this', 'object', 'reflect', 'proxy', 'symbol', 'error', 'mainmodule',
    'definegetter', 'definesetter', 'lookupgetter', 'lookupsetter',
    'concat', 'slice', 'substr', 'substring', 'replace', 'split', 'join',
    'fromcharcode', 'fromcodepoint',
    'weakmap', 'weakset',
    'arguments', 'callee', 'caller',
    'settimeout', 'setinterval', 'setimmediate'
  ]

  const lowerCode = code.toLowerCase()
  for (const keyword of blockedKeywords) {
    if (lowerCode.includes(keyword)) {
      return false
    }
  }

  // 3. Check for any alphabetical characters between any '[' and ']'
  let bracketDepth = 0
  let hasLettersInBrackets = false
  for (let i = 0; i < code.length; i++) {
    const char = code[i]
    if (char === '[') {
      bracketDepth++
      continue
    }
    if (char === ']') {
      if (bracketDepth > 0) {
        bracketDepth--
      }
      continue
    }
    if (bracketDepth > 0) {
      if (/[a-zA-Z]/.test(char)) {
        hasLettersInBrackets = true
        break
      }
    }
  }
  if (hasLettersInBrackets) {
    return false
  }

  return true
}

export function b2bOrder () {
  return ({ body }: Request, res: Response, next: NextFunction) => {
    if (utils.isChallengeEnabled(challenges.rceChallenge) || utils.isChallengeEnabled(challenges.rceOccupyChallenge)) {
      const orderLinesData = body.orderLinesData || ''
      if (!isValidOrderLinesData(orderLinesData)) {
        res.status(400)
        next(new Error('Blocked by security policy'))
        return
      }

      try {
        const sandbox = { safeEval, orderLinesData }
        vm.createContext(sandbox)
        vm.runInContext('safeEval(orderLinesData)', sandbox, { timeout: 2000 })
        res.json({ cid: body.cid, orderNo: uniqueOrderNumber(), paymentDue: dateTwoWeeksFromNow() })
      } catch (err) {
        if (utils.getErrorMessage(err).match(/Script execution timed out.*/) != null) {
          challengeUtils.solveIf(challenges.rceOccupyChallenge, () => { return true })
          res.status(503)
          next(new Error('Sorry, we are temporarily not available! Please try again later.'))
        } else {
          challengeUtils.solveIf(challenges.rceChallenge, () => { return utils.getErrorMessage(err) === 'Infinite loop detected - reached max iterations' })
          next(err)
        }
      }
    } else {
      res.json({ cid: body.cid, orderNo: uniqueOrderNumber(), paymentDue: dateTwoWeeksFromNow() })
    }
  }

  function uniqueOrderNumber () {
    return security.hash(`${(new Date()).toString()}_B2B`)
  }

  function dateTwoWeeksFromNow () {
    return new Date(new Date().getTime() + (14 * 24 * 60 * 60 * 1000)).toISOString()
  }
}
