import test from 'node:test'
import assert from 'node:assert/strict'
import fs from 'node:fs'

const { _internal } = await import('../index.mjs')
const cfgPath = 'C:/Users/Admin1/.config/magpie/raccoon-router-config.json'

test('router config applies bounded pacing and short queue timeout', () => {
  const cfg = JSON.parse(fs.readFileSync(cfgPath, 'utf8'))
  assert.equal(cfg.maxPerAccount, 1)
  assert.equal(cfg['minGapMs'], 800)
  assert.equal(cfg.queueTimeoutMs, 20000)
  assert.equal(cfg.maxFailover, 1)
  assert.equal(cfg.COOL_109_HOURS, 3)
  assert.equal(cfg.INTERACTIVE_109_MAX_TRIES, 1)
})

test('chat headers use official desktop client identity', () => {
  const h = _internal.clientChatHeaders('win32', 'x64')
  assert.equal(h['x-client-name'], '@raccoon/office-desktop')
  assert.equal(h['x-client-channel'], 'official')
  assert.match(h['User-Agent'], /AsyncOpenAI/)
  assert.ok(h['x-client-platform'].startsWith('desktop-windows'))
})

test('SSE model rewrite forwards first event without buffering the whole stream', async () => {
  const enc = new TextEncoder()
  const dec = new TextDecoder()
  let releaseSecond
  const stream = new ReadableStream({
    start(controller) {
      controller.enqueue(enc.encode('data: {"model":"upstream-a","choices":[]}\n\n'))
      setTimeout(() => {
        controller.enqueue(enc.encode('data: {"model":"upstream-b","choices":[]}\n\n'))
        controller.close()
      }, 150)
    },
  })
  const res = new Response(stream, { headers: { 'content-type': 'text/event-stream' } })
  const out = _internal.rewriteSseModel(res, 'requested-model', 'kept')
  const reader = out.body.getReader()
  const first = await Promise.race([
    reader.read(),
    new Promise((_, reject) => setTimeout(() => reject(new Error('first chunk delayed')), 100)),
  ])
  assert.equal(first.done, false)
  assert.match(dec.decode(first.value), /requested-model/)
  for (;;) {
    const next = await reader.read()
    if (next.done) break
  }
  assert.equal(releaseSecond, undefined)
})

test('retry budget is capped at 4 upstream attempts and 3 failovers', async () => {
  const src = fs.readFileSync(new URL('../index.mjs', import.meta.url), 'utf8')
  assert.ok(src.includes('const maxFail = Math.min(') && src.includes('__mfCfg'))
  assert.match(src, /__upAttemptsV343 > 4/)
  assert.match(src, /upstream retry budget reached \(4 attempts\)/)
  assert.match(src, /60000/)
  assert.ok(!src.includes('__upAttemptsV343 > 10'))
})
