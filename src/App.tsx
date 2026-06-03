import { useEffect, useMemo, useRef, useState, type RefObject } from 'react'
import {
  ArrowLeft,
  ArrowRight,
  Check,
  CircleAlert,
  CircleCheck,
  Clock3,
  Clipboard,
  Info,
  KeyRound,
  RefreshCcw,
  ShieldCheck,
} from 'lucide-react'
import {
  SignJWT,
  compactVerify,
  decodeJwt,
  decodeProtectedHeader,
  importPKCS8,
  importSPKI,
  jwtVerify,
  type JWTPayload,
} from 'jose'
import './App.css'

type JwtAlg =
  | 'RS256'
  | 'RS384'
  | 'RS512'
  | 'PS256'
  | 'PS384'
  | 'PS512'
  | 'ES256'
  | 'ES384'
  | 'ES512'
  | 'HS256'
  | 'HS384'
  | 'HS512'

const ALG_OPTIONS: JwtAlg[] = [
  'RS256',
  'RS384',
  'RS512',
  'PS256',
  'PS384',
  'PS512',
  'ES256',
  'ES384',
  'ES512',
  'HS256',
  'HS384',
  'HS512',
]

const DEFAULT_ALGORITHM: JwtAlg = 'HS256'
const DEFAULT_SECRET = 'azwhikaru'

const DEFAULT_HEADER = {
  alg: DEFAULT_ALGORITHM,
  typ: 'JWT',
}

const DEFAULT_PAYLOAD = {
  username: 'azwhikaru',
  sub: 'demo',
}

type CodeLanguage = 'jwt' | 'json'
type StatusTone = 'error' | 'info' | 'success'
type TimestampUnit = 'milliseconds' | 'seconds'

type OperationStatus = {
  message: string
  tone: StatusTone
}

type CodeTextareaProps = {
  id: string
  value: string
  language: CodeLanguage
  label: string
  className?: string
  inputRef?: RefObject<HTMLTextAreaElement | null>
  onChange: (value: string) => void
}

const formatJson = (value: unknown) => JSON.stringify(value, null, 2)

const getTimestampUnitLabel = (unit: TimestampUnit) =>
  unit === 'seconds' ? '秒级' : '毫秒级'

const getCurrentTimestamp = (unit: TimestampUnit) =>
  unit === 'seconds' ? Math.floor(Date.now() / 1000) : Date.now()

const getCurrentTimestampClaims = (unit: TimestampUnit) => {
  const now = getCurrentTimestamp(unit)
  const oneDay = unit === 'seconds' ? 86400 : 86400000

  return {
    iat: now,
    nbf: now,
    exp: now + oneDay,
  }
}

const createDefaultPayload = (
  unit: TimestampUnit,
  shouldRandomizeSubject = false,
) => ({
  ...DEFAULT_PAYLOAD,
  sub: shouldRandomizeSubject
    ? `demo-${Math.floor(Math.random() * 9000 + 1000)}`
    : DEFAULT_PAYLOAD.sub,
  ...getCurrentTimestampClaims(unit),
})

const INITIAL_PAYLOAD = createDefaultPayload('seconds')

const escapeHtml = (value: string) =>
  value
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;')

const highlightJwt = (value: string) => {
  const parts = value.split('.')

  return parts
    .map((part, index) => {
      const tokenClass =
        index === 0
          ? 'jwt-header'
          : index === 1
            ? 'jwt-payload'
            : 'jwt-signature'

      return `<span class="${tokenClass}">${escapeHtml(part)}</span>`
    })
    .join('<span class="jwt-dot">.</span>')
}

const highlightJson = (value: string) => {
  const tokenPattern =
    /("(?:\\u[\da-fA-F]{4}|\\[^u]|[^\\"])*"\s*:)|("(?:\\u[\da-fA-F]{4}|\\[^u]|[^\\"])*")|\b(true|false)\b|\bnull\b|-?\d+(?:\.\d+)?(?:[eE][+-]?\d+)?/g
  let output = ''
  let cursor = 0

  for (const match of value.matchAll(tokenPattern)) {
    const token = match[0]
    const index = match.index ?? 0

    output += escapeHtml(value.slice(cursor, index))

    if (match[1]) {
      const colonIndex = token.lastIndexOf(':')
      output += `<span class="json-key">${escapeHtml(token.slice(0, colonIndex))}</span>${escapeHtml(token.slice(colonIndex))}`
    } else if (match[2]) {
      output += `<span class="json-string">${escapeHtml(token)}</span>`
    } else if (match[3]) {
      output += `<span class="json-boolean">${escapeHtml(token)}</span>`
    } else if (token === 'null') {
      output += `<span class="json-null">null</span>`
    } else {
      output += `<span class="json-number">${escapeHtml(token)}</span>`
    }

    cursor = index + token.length
  }

  return output + escapeHtml(value.slice(cursor))
}

const highlightCode = (value: string, language: CodeLanguage) => {
  const highlighted = language === 'jwt' ? highlightJwt(value) : highlightJson(value)

  return highlighted || '<br />'
}

function CodeTextarea({
  id,
  value,
  language,
  label,
  className = '',
  inputRef,
  onChange,
}: CodeTextareaProps) {
  const [scroll, setScroll] = useState({ left: 0, top: 0 })

  return (
    <div className={`code-editor ${className}`}>
      <pre
        className="code-highlight"
        aria-hidden="true"
        style={{
          transform: `translate(${-scroll.left}px, ${-scroll.top}px)`,
        }}
      >
        <code
          dangerouslySetInnerHTML={{
            __html: highlightCode(value, language),
          }}
        />
      </pre>
      <textarea
        ref={inputRef}
        id={id}
        className="form-control code-input"
        spellCheck={false}
        value={value}
        onChange={(event) => onChange(event.target.value)}
        onScroll={(event) =>
          setScroll({
            left: event.currentTarget.scrollLeft,
            top: event.currentTarget.scrollTop,
          })
        }
        aria-label={label}
      />
    </div>
  )
}

const parseObjectJson = (text: string, fieldName: string) => {
  const parsed = JSON.parse(text)

  if (!parsed || Array.isArray(parsed) || typeof parsed !== 'object') {
    throw new Error(`${fieldName} 必须是 JSON 对象`)
  }

  return parsed as Record<string, unknown>
}

const isHmacAlg = (alg: JwtAlg) => alg.startsWith('HS')
const isAsymmetricAlg = (alg: JwtAlg) => !isHmacAlg(alg)

const randomSecret = () => {
  const bytes = new Uint8Array(32)
  crypto.getRandomValues(bytes)

  return btoa(String.fromCharCode(...bytes))
    .replace(/\+/g, '-')
    .replace(/\//g, '_')
    .replace(/=+$/g, '')
}

const asJwtAlg = (value: string | undefined): JwtAlg => {
  if (ALG_OPTIONS.includes(value as JwtAlg)) {
    return value as JwtAlg
  }

  throw new Error(`不支持的签名算法：${value || '未指定'}`)
}

const ERROR_MESSAGES: Record<string, string> = {
  ERR_JWS_SIGNATURE_VERIFICATION_FAILED: 'JWT 校验失败：签名无效或密钥不匹配',
  ERR_JWT_CLAIM_VALIDATION_FAILED: 'JWT 校验失败：声明校验未通过',
  ERR_JWT_EXPIRED: 'JWT 校验失败：Token 已过期',
}

const getErrorMessage = (error: unknown, fallback: string) => {
  if (!(error instanceof Error)) {
    return fallback
  }

  const errorCode =
    'code' in error && typeof error.code === 'string' ? error.code : ''

  if (ERROR_MESSAGES[errorCode]) {
    return ERROR_MESSAGES[errorCode]
  }

  if (error instanceof SyntaxError) {
    return 'JSON 格式无效，请检查输入内容'
  }

  if (/signature verification failed/i.test(error.message)) {
    return ERROR_MESSAGES.ERR_JWS_SIGNATURE_VERIFICATION_FAILED
  }

  if (/Invalid Token|Protected Header|JWS|JWT/i.test(error.message)) {
    return 'JWT 格式无效，请检查 Token 内容'
  }

  if (/PKCS#8|SPKI|PEM/i.test(error.message)) {
    return '密钥格式无效，请检查 PEM 内容'
  }

  return /[\u3400-\u9fff]/.test(error.message) ? error.message : fallback
}

const copyToClipboard = async (value: string) => {
  try {
    await navigator.clipboard.writeText(value)
    return
  } catch {
    const activeElement = document.activeElement
    const copyInput = document.createElement('textarea')

    copyInput.value = value
    copyInput.setAttribute('readonly', '')
    copyInput.style.position = 'fixed'
    copyInput.style.opacity = '0'
    document.body.append(copyInput)
    copyInput.focus()
    copyInput.select()
    copyInput.setSelectionRange(0, copyInput.value.length)

    const copied = document.execCommand('copy')
    copyInput.remove()

    if (activeElement instanceof HTMLElement) {
      activeElement.focus()
    }

    if (!copied) {
      throw new Error('复制失败')
    }
  }
}

const getSigningKey = async (
  alg: JwtAlg,
  secret: string,
  privateKey: string,
) => {
  if (isHmacAlg(alg)) {
    if (!secret.trim()) {
      throw new Error('请输入对称密钥')
    }

    return new TextEncoder().encode(secret)
  }

  if (!privateKey.trim()) {
    throw new Error(`${alg} 编码需要填写 PEM 私钥`)
  }

  return importPKCS8(privateKey.trim(), alg)
}

const getVerifyKey = async (alg: JwtAlg, secret: string, publicKey: string) => {
  if (isHmacAlg(alg)) {
    if (!secret.trim()) {
      throw new Error('请输入对称密钥')
    }

    return new TextEncoder().encode(secret)
  }

  if (!publicKey.trim()) {
    throw new Error(`${alg} 校验需要填写 PEM 公钥`)
  }

  return importSPKI(publicKey.trim(), alg)
}

const signJwt = async (
  alg: JwtAlg,
  header: Record<string, unknown>,
  payload: JWTPayload,
  secret: string,
  privateKey: string,
) => {
  const key = await getSigningKey(alg, secret, privateKey)

  return new SignJWT(payload)
    .setProtectedHeader({
      ...header,
      alg,
      typ: typeof header.typ === 'string' ? header.typ : 'JWT',
    })
    .sign(key)
}

const isMillisecondNumericDate = (value: unknown) =>
  typeof value === 'number' && Number.isFinite(value) && value >= 100000000000

const hasMillisecondNumericDates = (payload: JWTPayload) =>
  [payload.iat, payload.nbf, payload.exp].some(isMillisecondNumericDate)

const asSeconds = (value: number) =>
  isMillisecondNumericDate(value) ? value / 1000 : value

const validateNumericDates = (payload: JWTPayload) => {
  const now = Date.now() / 1000

  if (typeof payload.nbf === 'number' && now < asSeconds(payload.nbf)) {
    throw new Error('JWT 校验失败：Token 尚未生效')
  }

  if (typeof payload.exp === 'number' && now >= asSeconds(payload.exp)) {
    throw new Error('JWT 校验失败：Token 已过期')
  }
}

function App() {
  const [token, setToken] = useState('')
  const [algorithm, setAlgorithm] = useState<JwtAlg>(DEFAULT_ALGORITHM)
  const [headerJson, setHeaderJson] = useState(formatJson(DEFAULT_HEADER))
  const [payloadJson, setPayloadJson] = useState(formatJson(INITIAL_PAYLOAD))
  const [secret, setSecret] = useState(DEFAULT_SECRET)
  const [privateKey, setPrivateKey] = useState('')
  const [publicKey, setPublicKey] = useState('')
  const [timestampUnit, setTimestampUnit] = useState<TimestampUnit>('seconds')
  const payloadInputRef = useRef<HTMLTextAreaElement>(null)
  const [status, setStatus] = useState<OperationStatus>({
    message: '正在生成默认 JWT...',
    tone: 'info',
  })

  const keyMode = useMemo(
    () => (isAsymmetricAlg(algorithm) ? 'asymmetric' : 'hmac'),
    [algorithm],
  )

  const showStatus = (tone: StatusTone, message: string) => {
    setStatus({ message, tone })
  }

  useEffect(() => {
    let ignoreResult = false

    const initializeToken = async () => {
      try {
        const nextToken = await signJwt(
          DEFAULT_ALGORITHM,
          DEFAULT_HEADER,
          INITIAL_PAYLOAD,
          DEFAULT_SECRET,
          '',
        )

        if (!ignoreResult) {
          setToken(nextToken)
          showStatus('success', '默认 JWT 已生成')
        }
      } catch (error) {
        if (!ignoreResult) {
          showStatus(
            'error',
            getErrorMessage(error, '默认 JWT 生成失败，请检查默认参数'),
          )
        }
      }
    }

    void initializeToken()

    return () => {
      ignoreResult = true
    }
  }, [])

  const handleDecode = () => {
    try {
      const protectedHeader = decodeProtectedHeader(token.trim())
      const payload = decodeJwt(token.trim())
      const nextAlg = asJwtAlg(protectedHeader.alg)

      setAlgorithm(nextAlg)
      setHeaderJson(formatJson(protectedHeader))
      setPayloadJson(formatJson(payload))
      showStatus('success', 'JWT 解码成功')
    } catch (error) {
      showStatus('error', getErrorMessage(error, 'JWT 解码失败，请检查 Token 内容'))
    }
  }

  const handleEncode = async () => {
    showStatus('info', '正在编码 JWT...')

    try {
      const header = parseObjectJson(headerJson, '头部/Header')
      const payload = parseObjectJson(payloadJson, '载荷/Payload') as JWTPayload
      const nextToken = await signJwt(
        algorithm,
        header,
        payload,
        secret,
        privateKey,
      )

      setToken(nextToken)
      setHeaderJson(formatJson({ ...header, alg: algorithm, typ: 'JWT' }))
      showStatus('success', 'JWT 编码成功')
    } catch (error) {
      showStatus('error', getErrorMessage(error, 'JWT 编码失败，请检查输入内容'))
    }
  }

  const handleVerify = async () => {
    showStatus('info', '正在校验 JWT...')

    try {
      const protectedHeader = decodeProtectedHeader(token.trim())
      const payload = decodeJwt(token.trim())
      const tokenAlg = asJwtAlg(protectedHeader.alg)
      const key = await getVerifyKey(tokenAlg, secret, publicKey)
      const verified = hasMillisecondNumericDates(payload)
        ? await compactVerify(token.trim(), key, {
            algorithms: [tokenAlg],
          }).then(() => {
            validateNumericDates(payload)
            return { payload, protectedHeader }
          })
        : await jwtVerify(token.trim(), key, {
            algorithms: [tokenAlg],
          })

      setAlgorithm(tokenAlg)
      setHeaderJson(formatJson(verified.protectedHeader))
      setPayloadJson(formatJson(verified.payload))
      showStatus('success', 'JWT 校验成功')
    } catch (error) {
      showStatus('error', getErrorMessage(error, 'JWT 校验失败，请检查 Token 和密钥'))
    }
  }

  const handleCopy = async (value: string, label: string) => {
    try {
      await copyToClipboard(value)
      showStatus('success', `${label} 复制成功`)
    } catch {
      showStatus('error', `${label} 复制失败，请手动选择复制。`)
    }
  }

  const handleRandomPayload = () => {
    setPayloadJson(formatJson(createDefaultPayload(timestampUnit, true)))
    showStatus('success', 'Payload 已随机生成')
  }

  const handleInsertCurrentTime = () => {
    const input = payloadInputRef.current
    const timestamp = String(getCurrentTimestamp(timestampUnit))
    const selectionStart = input?.selectionStart ?? payloadJson.length
    const selectionEnd = input?.selectionEnd ?? selectionStart
    const nextCursor = selectionStart + timestamp.length

    setPayloadJson(
      `${payloadJson.slice(0, selectionStart)}${timestamp}${payloadJson.slice(selectionEnd)}`,
    )
    showStatus(
      'success',
      `已在光标处插入当前${getTimestampUnitLabel(timestampUnit)}时间戳`,
    )

    requestAnimationFrame(() => {
      input?.focus()
      input?.setSelectionRange(nextCursor, nextCursor)
    })
  }

  const handleTimestampUnitChange = (nextUnit: TimestampUnit) => {
    setTimestampUnit(nextUnit)
    showStatus('success', `时间戳单位已切换为${getTimestampUnitLabel(nextUnit)}`)
  }

  const handleRandomSecret = () => {
    setSecret(randomSecret())
    showStatus('success', '对称密钥已随机生成')
  }

  const handleAlgorithmChange = (nextAlg: JwtAlg) => {
    setAlgorithm(nextAlg)
    setHeaderJson(formatJson({ alg: nextAlg, typ: 'JWT' }))
    showStatus('success', `签名算法已切换为 ${nextAlg}`)
  }

  const StatusIcon =
    status.tone === 'success'
      ? CircleCheck
      : status.tone === 'error'
        ? CircleAlert
        : Info

  return (
    <div className="app-shell">
      <main className="container-xl py-3">
        <section className="jwt-grid" aria-label="JWT 工具">
          <div className="card tool-card encode-panel">
            <div className="card-header fw-semibold">编码区域</div>
            <div className="card-body p-0">
              <div className="field-row">
                <label className="form-label mb-0" htmlFor="jwt-token">
                  预览
                </label>
                <button
                  className="btn btn-outline-secondary btn-sm"
                  type="button"
                  onClick={() => handleCopy(token, 'JWT Token')}
                >
                  <Clipboard size={15} />
                  复制
                </button>
              </div>
              <CodeTextarea
                id="jwt-token"
                className="token-area"
                language="jwt"
                value={token}
                label="JWT Token"
                onChange={setToken}
              />
              <div
                className={`card-footer status-bar status-${status.tone}`}
                role={status.tone === 'error' ? 'alert' : 'status'}
                aria-live="polite"
                data-testid="operation-status"
              >
                <StatusIcon size={15} aria-hidden="true" />
                <span>{status.message}</span>
              </div>
            </div>
          </div>

          <div className="card tool-card action-panel">
            <div className="card-header fw-semibold">操作区域</div>
            <div className="card-body">
              <label className="form-label small fw-semibold" htmlFor="algorithm">
                签名算法：
              </label>
              <select
                id="algorithm"
                className="form-select form-select-sm mb-3"
                value={algorithm}
                onChange={(event) =>
                  handleAlgorithmChange(event.target.value as JwtAlg)
                }
              >
                {ALG_OPTIONS.map((alg) => (
                  <option key={alg} value={alg}>
                    {alg}
                  </option>
                ))}
              </select>

              <div className="d-grid gap-2">
                <button
                  className="btn btn-outline-primary"
                  type="button"
                  onClick={handleEncode}
                >
                  <ArrowLeft size={16} />
                  编码
                </button>
                <button
                  className="btn btn-outline-primary"
                  type="button"
                  onClick={handleDecode}
                >
                  <ArrowRight size={16} />
                  解码
                </button>
                <button
                  className="btn btn-primary"
                  type="button"
                  onClick={handleVerify}
                >
                  <Check size={16} />
                  校验
                </button>
              </div>

            </div>
          </div>

          <div className="card tool-card decode-panel">
            <div className="card-header fw-semibold">解码区域</div>
            <div className="card-body p-0">
              <section className="json-block" aria-label="Header">
                <div className="field-row header-field-row">
                  <label className="form-label mb-0" htmlFor="header-json">
                    头部
                  </label>
                  <div className="btn-group btn-group-sm">
                    <button
                      className="btn btn-outline-secondary"
                      type="button"
                      onClick={() => handleCopy(headerJson, 'Header')}
                    >
                      <Clipboard size={15} />
                      复制
                    </button>
                  </div>
                </div>
                <CodeTextarea
                  id="header-json"
                  className="header-area"
                  language="json"
                  value={headerJson}
                  label="Header JSON"
                  onChange={setHeaderJson}
                />
              </section>

              <section className="json-block" aria-label="Payload">
                <div className="field-row payload-field-row">
                  <label className="form-label mb-0" htmlFor="payload-json">
                    载荷
                  </label>
                  <div className="payload-actions">
                    <div
                      className="btn-group btn-group-sm timestamp-unit-group"
                      role="group"
                      aria-label="时间戳单位"
                    >
                      <button
                        className={`btn btn-outline-secondary${timestampUnit === 'seconds' ? ' active' : ''}`}
                        type="button"
                        aria-pressed={timestampUnit === 'seconds'}
                        onClick={() => handleTimestampUnitChange('seconds')}
                      >
                        秒
                      </button>
                      <button
                        className={`btn btn-outline-secondary${timestampUnit === 'milliseconds' ? ' active' : ''}`}
                        type="button"
                        aria-pressed={timestampUnit === 'milliseconds'}
                        onClick={() => handleTimestampUnitChange('milliseconds')}
                      >
                        毫秒
                      </button>
                    </div>
                    <div className="btn-group btn-group-sm">
                      <button
                        className="btn btn-outline-secondary"
                        type="button"
                        onMouseDown={(event) => event.preventDefault()}
                        onClick={handleInsertCurrentTime}
                      >
                        <Clock3 size={15} />
                        插入时间
                      </button>
                      <button
                        className="btn btn-outline-secondary"
                        type="button"
                        onClick={handleRandomPayload}
                      >
                        <RefreshCcw size={15} />
                        随机
                      </button>
                      <button
                        className="btn btn-outline-secondary"
                        type="button"
                        onClick={() => handleCopy(payloadJson, 'Payload')}
                      >
                        <Clipboard size={15} />
                        复制
                      </button>
                    </div>
                  </div>
                </div>
                <CodeTextarea
                  id="payload-json"
                  className="payload-area"
                  language="json"
                  value={payloadJson}
                  label="Payload JSON"
                  inputRef={payloadInputRef}
                  onChange={setPayloadJson}
                />
              </section>

              {keyMode === 'hmac' ? (
                <section className="secret-block" aria-label="对称密钥">
                  <div className="field-row">
                    <label className="form-label mb-0" htmlFor="secret">
                      对称密钥
                    </label>
                    <button
                      className="btn btn-outline-secondary btn-sm"
                      type="button"
                      onClick={handleRandomSecret}
                    >
                      <RefreshCcw size={15} />
                      随机
                    </button>
                  </div>
                  <div className="input-group input-group-sm px-3 pb-3">
                    <span className="input-group-text">
                      <KeyRound size={15} />
                    </span>
                    <input
                      id="secret"
                      className="form-control"
                      value={secret}
                      onChange={(event) => setSecret(event.target.value)}
                      aria-label="对称密钥"
                    />
                  </div>
                </section>
              ) : (
                <section className="secret-block keypair-block" aria-label="密钥">
                  <div className="field-row">
                    <label className="form-label mb-0" htmlFor="private-key">
                      私钥 / Private Key
                    </label>
                    <ShieldCheck size={16} className="text-secondary" />
                  </div>
                  <textarea
                    id="private-key"
                    className="form-control code-area key-area"
                    spellCheck={false}
                    value={privateKey}
                    onChange={(event) => setPrivateKey(event.target.value)}
                    placeholder="编码时粘贴 PEM 私钥"
                    aria-label="私钥"
                  />
                  <div className="field-row">
                    <label className="form-label mb-0" htmlFor="public-key">
                      公钥 / Public Key
                    </label>
                    <ShieldCheck size={16} className="text-secondary" />
                  </div>
                  <textarea
                    id="public-key"
                    className="form-control code-area key-area"
                    spellCheck={false}
                    value={publicKey}
                    onChange={(event) => setPublicKey(event.target.value)}
                    placeholder="校验时粘贴 PEM 公钥"
                    aria-label="公钥"
                  />
                </section>
              )}
            </div>
          </div>
        </section>
      </main>
    </div>
  )
}

export default App
