import { expect, it } from 'vitest'
import * as core from './index.js'
import * as trust from './trust/index.js'
import * as agreement from './agreement/index.js'
import * as transport from './transport/index.js'
import * as timestamp from './timestamp/index.js'
import * as elements from './elements/index.js'
import * as preact from './preact/index.js'
import * as testing from './testing/index.js'

it('loads every planned TypeScript entry point', () => {
  for (const entry of [core, trust, agreement, transport, timestamp, elements, preact, testing]) {
    expect(entry).toBeDefined()
  }
})
