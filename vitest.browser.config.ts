import { defineConfig } from 'vitest/config'
import { playwright } from '@vitest/browser-playwright'

export default defineConfig({
  test: {
    // Shared, browser-safe core suites. Node-only suites keep running via npm test.
    include: ['src/{index,didKey,phase1,vectors,sha256,interop,file-sign,auth-vectors}.test.ts', 'src/agreement/{agreement,vectors}.test.ts',
      'src/timestamp/{chain,crypto}.test.ts'],
    browser: {
      enabled: true,
      headless: true,
      provider: playwright(),
      instances: [
        { browser: 'chromium', name: 'chromium' },
        { browser: 'firefox', name: 'firefox' },
        { browser: 'webkit', name: 'webkit' },
      ],
    },
  },
})
