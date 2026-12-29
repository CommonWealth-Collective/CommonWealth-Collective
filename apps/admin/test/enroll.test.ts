import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { test } from 'node:test'
import { fileURLToPath } from 'node:url'

const script = fileURLToPath(new URL('../enroll.mjs', import.meta.url))

function runEnrollment(config: Record<string, string> = {}) {
  const env = { ...process.env }
  delete env.COGNITO_USER_POOL_ID
  delete env.COGNITO_CLIENT_ID
  delete env.COGNITO_ENROLL_EMAIL
  return spawnSync(process.execPath, [script], {
    env: { ...env, ...config },
    input: '',
    encoding: 'utf8',
    timeout: 3_000,
  })
}

const testConfig = {
  COGNITO_USER_POOL_ID: 'us-west-2_example',
  COGNITO_CLIENT_ID: 'exampleclientid',
  COGNITO_ENROLL_EMAIL: 'example@example.invalid',
}

test('enrollment rejects missing or malformed configuration before prompting', () => {
  for (const config of [{}, { ...testConfig, COGNITO_CLIENT_ID: 'invalid client' }]) {
    const result = runEnrollment(config)
    assert.equal(result.status, 2)
    assert.match(result.stderr, /Set COGNITO_USER_POOL_ID, COGNITO_CLIENT_ID and COGNITO_ENROLL_EMAIL/)
    assert.equal(result.stdout, '')
    assert.doesNotMatch(result.stderr, /invalid client|example@example\.invalid/)
  }
})

test('enrollment rejects piped input with valid public configuration before contacting Cognito', () => {
  const result = runEnrollment(testConfig)
  assert.equal(result.status, 2)
  assert.match(result.stderr, /requires an interactive terminal/)
  assert.equal(result.stdout, '')
})
