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

function isDangerousScript (script: string): boolean {
  if (
    script.includes('[') ||
    script.includes(']') ||
    script.includes('\\') ||
    script.includes('`') ||
    script.includes('$')
  ) {
    return true
  }

  const forbiddenPatterns = [
    /\bconstructor\b/,
    /\bprototype\b/,
    /\b__proto__\b/,
    /\bprocess\b/,
    /\bglobal\b/,
    /\brequire\b/,
    /\bexec\b/,
    /\bspawn\b/,
    /\bchild_process\b/,
    /\bmainModule\b/,
    /\bReflect\b/,
    /\bProxy\b/,
    /\bgetPrototypeOf\b/,
    /\bsetPrototypeOf\b/,
    /\bdefineProperty\b/,
    /\bdefineProperties\b/,
    /\bgetOwnProperty\b/,
    /\bFunction\b/,
    /\beval\b/
  ]

  for (const pattern of forbiddenPatterns) {
    if (pattern.test(script)) {
      return true
    }
  }

  return false
}

function containsDangerousScript (value: any): boolean {
  if (typeof value === 'string') {
    return isDangerousScript(value)
  }
  if (Array.isArray(value)) {
    return value.some(containsDangerousScript)
  }
  if (typeof value === 'object' && value !== null) {
    return Object.values(value).some(containsDangerousScript)
  }
  return false
}

export function b2bOrder () {
  return ({ body }: Request, res: Response, next: NextFunction) => {
    if (utils.isChallengeEnabled(challenges.rceChallenge) || utils.isChallengeEnabled(challenges.rceOccupyChallenge)) {
      const orderLinesData = body.orderLinesData || ''

      let isSafe = false
      if (typeof orderLinesData === 'object' && orderLinesData !== null) {
        isSafe = true
      } else if (typeof orderLinesData === 'string') {
        try {
          JSON.parse(orderLinesData)
          isSafe = true
        } catch (err) {}
      }

      if (!isSafe && containsDangerousScript(orderLinesData)) {
        next(new Error('Blocked dangerous script execution'))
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
