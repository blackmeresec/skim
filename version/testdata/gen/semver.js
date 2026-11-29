'use strict'
// Makes semver.tsv: pairs of version strings and the order node-semver gives them, one pair a
// line: a, b, and -1, 0 or 1 from semver.compare(a, b), or "invalid" when either is not
// Semantic Versioning. Run by semver.sh inside a throwaway container; see ../README.md.
//
// The pairs come from two places: every version a dozen well-used packages ever published,
// read from the registry's own metadata (nothing is installed or downloaded but that JSON); and
// versions made up from a grammar of Semantic Versioning 2.0.0, with near misses that are not
// versions. The grammar's random choices come from a fixed seed, so the same registry
// metadata always makes the same file.

const semver = require('semver')

const SEED = 20261126
// Only versions published before this moment are read, so that the file can be made again.
const CUTOFF = Date.parse('2026-11-26T00:00:00Z')
const PACKAGES = [
  'react', 'typescript', 'webpack', 'lodash', '@babel/core', 'next',
  'node-ipc', 'ua-parser-js', 'colors', 'event-stream', 'express', 'semver',
]

// The regular expression semver.org suggests ("Is there a suggested regular expression (RegEx)
// to check a SemVer string?", the one with numbered capture groups), exactly as it stands
// there. It, and not semver.valid, decides what is a version: node-semver also reads a leading
// "v" and space around a version, which Semantic Versioning does not allow.
const SPEC = /^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)(?:-((?:0|[1-9]\d*|\d*[a-zA-Z-][0-9a-zA-Z-]*)(?:\.(?:0|[1-9]\d*|\d*[a-zA-Z-][0-9a-zA-Z-]*))*))?(?:\+([0-9a-zA-Z-]+(?:\.[0-9a-zA-Z-]+)*))?$/

// node-semver refuses a version over 256 characters and a number above 2^53 - 1 in the
// release, and compares a larger pre-release number as a floating point number, so it cannot
// decide any of those: a pair with one in it is left out of the file.
const MAX_LENGTH = 256
const MAX_SAFE = BigInt(Number.MAX_SAFE_INTEGER)

// kind is "version" for Semantic Versioning node-semver can decide, "beyond" for Semantic
// Versioning it cannot, and "invalid" for anything else.
function kind (v) {
  const m = SPEC.exec(v)
  if (m === null) {
    return 'invalid'
  }
  const pre = m[4] === undefined ? [] : m[4].split('.').filter((id) => /^[0-9]+$/.test(id))
  if (v.length > MAX_LENGTH || [m[1], m[2], m[3], ...pre].some((n) => BigInt(n) > MAX_SAFE)) {
    return 'beyond'
  }
  return 'version'
}

const isVersion = (v) => kind(v) === 'version'

// mulberry32: a small generator that gives the same numbers on every machine.
function generator (seed) {
  let state = seed >>> 0
  return () => {
    state = (state + 0x6d2b79f5) >>> 0
    let t = state
    t = Math.imul(t ^ (t >>> 15), t | 1)
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61)
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296
  }
}

const random = generator(SEED)
const below = (n) => Math.floor(random() * n)
const pick = (list) => list[below(list.length)]
const chance = (p) => random() < p
const repeat = (n, make) => Array.from({ length: n }, () => make())

// A field is written as the inside of a Go string literal: backslash, quote, tab, newline and
// carriage return by their escapes, other control characters as \xHH, and anything beyond
// ASCII as \uHHHH or \UHHHHHHHH. The file is then plain ASCII, one pair a line.
function escape (s) {
  const hex = (n, width) => n.toString(16).padStart(width, '0')
  let out = ''
  for (const ch of s) {
    const c = ch.codePointAt(0)
    if (ch === '\\' || ch === '"') {
      out += '\\' + ch
    } else if (ch === '\t') {
      out += '\\t'
    } else if (ch === '\n') {
      out += '\\n'
    } else if (ch === '\r') {
      out += '\\r'
    } else if (c < 0x20 || c === 0x7f) {
      out += '\\x' + hex(c, 2)
    } else if (c < 0x80) {
      out += ch
    } else if (c <= 0xffff) {
      out += '\\u' + hex(c, 4)
    } else {
      out += '\\U' + hex(c, 8)
    }
  }
  return out
}

const lines = []
const seen = new Set()
const counts = new Map()

const count = (source) => counts.set(source, (counts.get(source) || 0) + 1)

// add writes one pair, either way round, once; the result is node-semver's.
function add (source, a, b) {
  if (chance(0.5)) {
    [a, b] = [b, a]
  }
  if (seen.has(JSON.stringify([a, b])) || seen.has(JSON.stringify([b, a]))) {
    return
  }
  seen.add(JSON.stringify([a, b]))
  const kinds = [kind(a), kind(b)]
  if (kinds.includes('beyond')) {
    count('left out: beyond what node-semver reads')
    return
  }
  const result = kinds[0] === 'version' && kinds[1] === 'version' ? String(semver.compare(a, b)) : 'invalid'
  lines.push(`${escape(a)}\t${escape(b)}\t${result}`)
  count(source)
}

const byOrder = (x, y) => semver.compare(x, y) || (x < y ? -1 : x > y ? 1 : 0)

// ---- The grammar

const ALNUM = '0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ-'
const WORDS = [
  'alpha', 'beta', 'rc', 'pre', 'dev', 'next', 'canary', 'nightly', 'experimental', 'insiders',
  'Alpha', 'ALPHA', 'Beta', 'RC', 'a', 'b', 'A', 'B', 'z', 'Z', 'x', '-', '--', 'a-', '-a', '-1',
  'a-b', 'alpha-1', 'rc-1', '0a', '00a', '01a', '1a', '9z', '0-', '1-', '123abc', 'a0', 'a00',
  'alpha0', 'e1a885ac', 'g5114f85', 'liberty', 'next-1',
]
// Numbers where an order by text and an order by value part, up to the largest node-semver reads.
const BOUNDARY = [
  '9', '10', '99', '100', '999', '1000', '65535', '65536', '2147483647', '2147483648',
  '4294967295', '4294967296', '9007199254740990', '9007199254740991',
]

function number () {
  const r = random()
  if (r < 0.3) {
    return '0'
  }
  if (r < 0.6) {
    return String(below(10))
  }
  if (r < 0.75) {
    return String(10 + below(90))
  }
  if (r < 0.85) {
    return String(below(100000))
  }
  if (r < 0.92) {
    return pick(['2024', '2025', '2026', '20240521', '20261126'])
  }
  return pick(BOUNDARY)
}

function word () {
  if (chance(0.6)) {
    return pick(WORDS)
  }
  return repeat(1 + below(8), () => pick(ALNUM)).join('')
}

const identifier = () => (chance(0.45) ? number() : word())
const buildIdentifier = () => (chance(0.3) ? pick(['', '0', '00']) + number() : word())

function version () {
  return {
    core: [number(), number(), number()],
    pre: chance(0.55) ? repeat(1 + below(4), identifier) : [],
    build: chance(0.2) ? repeat(1 + below(3), buildIdentifier) : [],
  }
}

function text (v) {
  let s = v.core.join('.')
  if (v.pre.length > 0) {
    s += '-' + v.pre.join('.')
  }
  if (v.build.length > 0) {
    s += '+' + v.build.join('.')
  }
  return s
}

// near is a number next to n: one more or one less, ten times, or past the next power of ten;
// never below zero and never above what node-semver reads.
function near (n) {
  const x = BigInt(n)
  for (const y of [pick([x + 1n, x - 1n, x * 10n, x + 9n]), x - 1n, x + 1n]) {
    if (y >= 0n && y <= MAX_SAFE) {
      return String(y)
    }
  }
  throw new Error(`no number near ${n}`)
}

// nearWord is a word next to w: longer by a character, shorter by one, in the other case, or
// with one character changed.
function nearWord (w) {
  switch (below(5)) {
    case 0:
      return w + pick(['-', '0', 'a', 'A'])
    case 1:
      return w.length > 1 ? w.slice(0, -1) : w + 'a'
    case 2:
      return w.toUpperCase() === w ? w.toLowerCase() : w.toUpperCase()
    case 3: {
      const i = below(w.length)
      return w.slice(0, i) + pick(ALNUM) + w.slice(i + 1)
    }
    default:
      return pick(WORDS)
  }
}

// mutate makes a version close to v, so that the pair tests one rule of the order at a time.
function mutate (v) {
  const w = { core: [...v.core], pre: [...v.pre], build: [...v.build] }
  switch (below(8)) {
    case 0: { // a release number moves, and the ones after it may go back to zero
      const i = below(3)
      w.core[i] = near(w.core[i])
      if (chance(0.5)) {
        w.core.fill('0', i + 1)
      }
      break
    }
    case 1: // a release against a pre-release of it
      w.pre = w.pre.length > 0 ? [] : [identifier()]
      break
    case 2: // one identifier more
      w.pre.push(identifier())
      break
    case 3: // one identifier less
      w.pre.pop()
      break
    case 4: { // one identifier changes a little
      if (w.pre.length === 0) {
        w.pre = repeat(2, identifier)
        break
      }
      const i = below(w.pre.length)
      w.pre[i] = /^[0-9]+$/.test(w.pre[i]) ? near(w.pre[i]) : nearWord(w.pre[i])
      break
    }
    case 5: { // a number against a word with the same digits
      if (w.pre.length === 0) {
        w.pre = [number()]
      }
      const i = below(w.pre.length)
      const id = w.pre[i]
      w.pre[i] = pick([id + 'a', id + '-', 'a' + id, '-' + id, id.replace(/[^0-9]/g, '') || '0'])
      break
    }
    case 6: // only the build metadata differs, which takes no part in the order
      w.build = w.build.length > 0 && chance(0.5) ? [] : repeat(1 + below(2), buildIdentifier)
      break
    default: // the very same version
      break
  }
  return w
}

// Not Semantic Versioning, each for its own reason: a leading v or =, leading zeros, missing or
// extra parts, empty identifiers, characters outside [0-9A-Za-z-], digits that are not ASCII,
// ranges and tags in place of a version, and control characters.
const NEAR_MISSES = [
  '', '1', '1.2', '1.2.3.4', '1.2.3.4.5', 'v1.2.3', 'V1.2.3', '=1.2.3', '==1.2.3', 'v=1.2.3',
  '=v1.2.3', 'vv1.2.3', '01.2.3', '1.02.3', '1.2.03', '00.0.0', '0.0.00', '1.2.3-01', '1.2.3-00',
  '1.2.3-rc.01', '1.2.3-0.01', '1.2.3-', '1.2.3+', '1.2.3-+', '1.2.3-+a', '1.2.3-.', '1.2.3-a.',
  '1.2.3-.a', '1.2.3-a..b', '1.2.3+a..b', '1.2.3+a.', '1.2.3+.a', '1.2.3++a', '1.2.3+a+b',
  '1.2.3-a+b+c', '1.2.3-a_b', '1.2.3-a b', '1.2.3 -a', '1.2.3-a~b', '1.2.3-a/b', '1.2.3+a_b',
  '1.2.3-\u00e9', '1.2.3-\u03b1', '1.2.3+\u00fc', '1.2.3-\uff41', '\uff11.2.3', '1.\uff12.3',
  '\u0661.2.3', '1.2.3-\u0661', '1.2.\u0663', '-1.2.3', '1.-2.3', '1.2.-3', '+1.2.3', '1.2.x',
  '1.x.x', '1.2.*', '1.2.X', '*', 'x', '^1.2.3', '~1.2.3', '>=1.2.3', '<1.2.3', '1.2.3 - 2.0.0',
  '1.2.3 || 2.0.0', 'latest', 'next', 'beta', '1.2.3\u0000', '\u00001.2.3', '1.2.3\ufeff',
  '\ufeff1.2.3', '1.2.3\u200b', '\u200b1.2.3', '\u180e1.2.3', '1.2.3_4', '1,2,3', '1 .2.3',
  '1. 2.3', '1.2.3-a\nb', '1.2.3-a\tb', 'one.two.three', '0x1.0.0', '1e3.0.0', '1.2.3.',
  '.1.2.3', '1..2.3', '1.2..3', '1.2.3-alpha..1', '1.2.3-\u0130', '1.2.3-\u212a',
  '1.2.3-a\u0000', '1.2.3+\u0007', '1.2.3-\u007f', '1.2.3"', '1.2.3\\', 'x'.repeat(300),
  '1.2.3-' + 'x'.repeat(290) + '_',
]

// Space and other white characters around a version. Semantic Versioning has no room for
// them, whatever node-semver's own trimming does.
const SPACES = [
  ' ', '  ', '\t', '\n', '\r\n', '\v', '\f', '\u0085', '\u00a0', '\u1680', '\u2000', '\u200a',
  '\u2028', '\u2029', '\u202f', '\u205f', '\u3000', '\ufeff', '\u180e', '\u200b',
]

// One character added, taken away or changed: mostly near misses, now and then a version.
const EDITS = '0123456789.-+_ =vVxX*~^aAz\u00e9\u00a0\t\u0000'
function edit (v) {
  const i = below(v.length + 1)
  switch (below(3)) {
    case 0:
      return v.slice(0, i) + pick(EDITS) + v.slice(i)
    case 1:
      return v.slice(0, i) + v.slice(i + 1)
    default:
      return v.slice(0, i) + pick(EDITS) + v.slice(i + 1)
  }
}

// long is a version of exactly the given length, padded with "x" after its start.
const long = (start, length) => start + 'x'.repeat(length - start.length)

function fromGrammar () {
  for (let i = 0; i < 1800; i++) {
    const v = version()
    const w = chance(0.3) ? mutate(mutate(v)) : mutate(v)
    add('grammar: close pairs', text(v), text(w))
  }
  const pool = repeat(400, () => text(version())).filter(isVersion).sort(byOrder)
  for (let i = 1; i < pool.length; i++) {
    add('grammar: neighbours in order', pool[i - 1], pool[i])
  }
  for (let i = 0; i < 400; i++) {
    add('grammar: random pairs', text(version()), text(version()))
  }
  for (const v of NEAR_MISSES) {
    add('grammar: near misses', v, text(version()))
    add('grammar: near misses', v, '1.2.3')
  }
  for (const space of SPACES) {
    const v = text(version())
    add('grammar: space around', space + v, v)
    add('grammar: space around', v + space, v)
    add('grammar: space around', space + v + space, text(version()))
  }
  for (let i = 0; i < 800; i++) {
    const v = text(version())
    add('grammar: one character changed', edit(v), chance(0.5) ? v : text(version()))
  }
  // Either side of 128 characters, up to the 256 node-semver reads.
  for (const length of [100, 127, 128, 129, 130, 200, 255, 256]) {
    add('grammar: long', long('1.2.3-', length), '1.2.3')
    add('grammar: long', long('1.2.3-', length), long('1.2.3-', length).slice(0, -1) + 'y')
    add('grammar: long', long('1.2.3+', length), '1.2.3')
  }
}

// ---- The registry

async function published (name) {
  const response = await fetch('https://registry.npmjs.org/' + name.replace('/', '%2F'))
  if (!response.ok) {
    throw new Error(`${name}: HTTP ${response.status}`)
  }
  const doc = await response.json()
  return Object.keys(doc.versions).filter((v) => {
    const time = Date.parse(doc.time?.[v])
    if (Number.isNaN(time)) {
      throw new Error(`${name} ${v}: no time of publication`)
    }
    return time < CUTOFF
  }).sort()
}

async function fromRegistry () {
  const all = []
  for (const name of PACKAGES) {
    const versions = await published(name)
    const valid = versions.filter(isVersion).sort(byOrder)
    const invalid = versions.filter((v) => !isVersion(v))
    // Each version against the next one up: the whole history in node-semver's order.
    for (let i = 1; i < valid.length; i++) {
      add('registry: neighbours in order', valid[i - 1], valid[i])
    }
    for (const v of invalid) {
      add('registry: not Semantic Versioning', v, valid.length > 0 ? pick(valid) : v)
    }
    console.error(`${name}: ${versions.length} versions, ${invalid.length} of them not Semantic Versioning`)
    all.push(...versions)
  }
  for (let i = 0; i < 400; i++) {
    add('registry: across packages', pick(all), pick(all))
  }
}

async function main () {
  console.error(`semver ${require('semver/package.json').version}, node ${process.version}, seed ${SEED}`)
  // The grammar first, so that its pairs do not change when the registry does.
  fromGrammar()
  await fromRegistry()
  process.stdout.write('a\tb\tresult\n' + lines.join('\n') + '\n')
  for (const [source, n] of counts) {
    console.error(`${source}: ${n} pairs`)
  }
  const results = new Map()
  for (const line of lines) {
    const result = line.slice(line.lastIndexOf('\t') + 1)
    results.set(result, (results.get(result) || 0) + 1)
  }
  console.error(`${lines.length} pairs: ${[...results].map(([r, n]) => `${n} ${r}`).join(', ')}`)
}

main().catch((err) => {
  console.error(err)
  process.exit(1)
})
